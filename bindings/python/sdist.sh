#!/usr/bin/env bash
# Build the Latchet Python source distribution.
#
# Usage: bindings/python/sdist.sh [--out-dir DIR] [--check]
#
# maturin packs the crates this package depends on, but not the patched
# quinn-proto that the workspace patches crates.io to (it refuses paths outside
# the package), so a build from the plain sdist fails when cargo looks for it.
# This script runs `maturin sdist`, then adds `third_party/quinn-proto` to the
# archive at the path the patch entry expects. Without --check it writes
# the archive to DIR (default bindings/python/dist/sdist) and stops. With --check
# it also unpacks the archive in a scratch directory and builds a wheel from it,
# which fails if anything the build needs is missing. Nothing is published.
set -euo pipefail
cd "$(dirname "$0")"
HERE="$PWD"
ROOT="$(cd ../.. && pwd)"

command -v maturin >/dev/null || {
  echo "maturin not found on PATH" >&2
  exit 1
}

out_dir="$HERE/dist/sdist"
check=false
while (($#)); do
  case "$1" in
    --out-dir)
      out_dir="$(mkdir -p "${2:?--out-dir needs a directory}" && cd "$2" && pwd)"
      shift 2
      ;;
    --check)
      check=true
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$out_dir"
work="$(mktemp -d "${TMPDIR:-/tmp}/latchet-sdist.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
maturin sdist --out "$work"
archive="$(ls "$work"/*.tar.gz)"

python3 - "$archive" "$ROOT/third_party/quinn-proto" "$out_dir" <<'PY'
import os, sys, tarfile

archive, vendored, out_dir = sys.argv[1:4]
name = os.path.basename(archive)
top = name[: -len(".tar.gz")]
target = os.path.join(out_dir, name)
with tarfile.open(archive) as src, tarfile.open(target, "w:gz", format=tarfile.PAX_FORMAT) as dst:
    for member in src.getmembers():
        dst.addfile(member, src.extractfile(member) if member.isfile() else None)
    for root, dirs, files in os.walk(vendored):
        dirs[:] = sorted(d for d in dirs if d != "target")
        for file in sorted(files):
            full = os.path.join(root, file)
            rel = os.path.relpath(full, os.path.dirname(vendored))
            info = dst.gettarinfo(full, arcname=f"{top}/third_party/{rel}")
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            with open(full, "rb") as handle:
                dst.addfile(info, handle)
print(target)
PY

if [ "$check" = true ]; then
  tar -xzf "$out_dir"/latchet-*.tar.gz -C "$work"
  unpacked="$(ls -d "$work"/latchet-*/)"
  (cd "$unpacked" && maturin build --release --out "$work/wheel")
  ls "$work"/wheel
fi
