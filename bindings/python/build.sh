#!/usr/bin/env bash
# Build the Latchet Python wheel.
#
# Usage: bindings/python/build.sh [--debug] [--check] [--target <triple>]... [--all] [extra maturin arguments...]
#
# Without --target the wheel is built for the host and gets the manylinux tag
# auditwheel derives from the host glibc. Each --target cross builds one target;
# --all tries every supported target and skips the ones this machine has no
# toolchain for. The release wheel is abi3 (cp39-abi3), so one artifact covers
# every supported Python version.
#
# Wheels are written to bindings/python/dist/ and nothing is published.
#
# Cross compilation: Linux targets other than the host need zig on PATH (maturin
# --zig); macOS targets need a macOS host; Windows targets cross-compile from
# Linux with scripts/xwin.sh or build natively on Windows. A target this machine
# cannot build is reported and skipped, so the same script works on a plain Linux
# build machine and on the release machines.
set -euo pipefail
cd "$(dirname "$0")"

# The SDK packages go to the public package registries: they carry the
# production site names, never a staging build's.
if [ -n "${LATCHET_DOWNLOAD_URL:-}${LATCHET_DOCS_URL:-}${LATCHET_LOGIN_URL:-}" ]; then
    echo "bindings/python/build.sh: LATCHET_DOWNLOAD_URL / LATCHET_DOCS_URL / LATCHET_LOGIN_URL are set; SDK packages are built with the production site names" >&2
    exit 1
fi

command -v maturin >/dev/null || {
  echo "maturin not found on PATH" >&2
  exit 1
}

profile=(--release)
if [[ ${1:-} == --debug ]]; then
  profile=()
  shift
fi

targets=()
all=false
check=false
out_dir=dist
extra=()
while (($#)); do
  case "$1" in
    --all)
      all=true
      shift
      ;;
    --check)
      check=true
      shift
      ;;
    --target)
      targets+=("${2:?--target needs a triple}")
      shift 2
      ;;
    --out-dir)
      out_dir="${2:?--out-dir needs a directory}"
      shift 2
      ;;
    --track-alloc)
      extra+=(--features track-alloc)
      shift
      ;;
    *)
      extra+=("$1")
      shift
      ;;
  esac
done

if $check; then
  command -v cargo >/dev/null || {
    echo "cargo is required for --check" >&2
    exit 1
  }
  cargo fmt --check
  cargo clippy --all-targets -- -D warnings
fi

# Every platform the SDK supports: Linux (glibc manylinux and musl musllinux
# wheels), macOS and Windows for the SDKs.
supported=(
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  riscv64gc-unknown-linux-gnu
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  x86_64-apple-darwin
  aarch64-apple-darwin
  x86_64-pc-windows-msvc
  aarch64-pc-windows-msvc
)
if $all; then
  targets=("${supported[@]}")
fi

# Start from an empty output directory: a wheel left behind by an older build
# would otherwise be mistaken for the artifact of this one.
if [[ "$out_dir" == dist ]]; then
  rm -rf dist
fi
mkdir -p "$out_dir"

REPO_ROOT="$(cd ../.. && pwd)"

# Strip build-machine paths from compiled extensions and generated CycloneDX SBOMs.
sanitize_wheel_sbom() {
  local whl="$1"
  python3 - "$whl" "$REPO_ROOT" <<'PY'
import base64, hashlib, os, sys, tempfile, zipfile

whl_path, repo_root = sys.argv[1], sys.argv[2].rstrip("/")
replacements = [
    (f"path+file://{repo_root}/", "path+latchet/"),
    (f"file://{repo_root}/", "latchet/"),
    ("path+file:///work/", "path+latchet/"),
    ("file:///work/", "latchet/"),
]

with zipfile.ZipFile(whl_path, "r") as zin:
    names = zin.namelist()
    sbom_names = [n for n in names if ".dist-info/sboms/" in n and n.endswith(".json")]
    if not sbom_names:
        sys.exit(0)
    record_name = next((n for n in names if n.endswith(".dist-info/RECORD")), None)
    updated = {}
    for sname in sbom_names:
        raw = zin.read(sname).decode("utf-8")
        new = raw
        for old, dst in replacements:
            new = new.replace(old, dst)
        if new != raw:
            updated[sname] = new.encode("utf-8")
    if not updated:
        sys.exit(0)

    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(whl_path)), suffix=".whl")
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                if item.filename in updated:
                    zout.writestr(item, updated[item.filename])
                elif item.filename == record_name:
                    lines = []
                    for line in zin.read(item.filename).decode("utf-8").splitlines():
                        parts = line.split(",")
                        if len(parts) == 3 and parts[0] in updated:
                            payload = updated[parts[0]]
                            digest = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode("ascii")
                            lines.append(f"{parts[0]},sha256={digest},{len(payload)}")
                        else:
                            lines.append(line)
                    zout.writestr(item, ("\n".join(lines) + "\n").encode("utf-8"))
                else:
                    zout.writestr(item, zin.read(item.filename))
        os.chmod(tmp_path, os.stat(whl_path).st_mode)
        os.replace(tmp_path, whl_path)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
PY
}

build_for() {
  local target="$1"
  local -a args=(${profile[@]+"${profile[@]}"} --out "$out_dir")
  if [[ -n "$target" ]]; then
    args+=(--target "$target")
  fi
  case "$target" in
    x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu | riscv64gc-unknown-linux-gnu)
      # zig on PATH, or the ziglang Python package maturin also understands.
      if command -v zig >/dev/null 2>&1 || python3 -c 'import ziglang' >/dev/null 2>&1; then
        args+=(--zig)
      fi
      ;;
  esac
  local remap_flags="--remap-path-prefix=${REPO_ROOT}=latchet --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=/work=latchet"
  local eff_target="$target"
  if [[ -z "$eff_target" ]]; then
    eff_target="$(rustc -vV | sed -n 's/^host: //p')"
  fi
  local upper_target var_name cur_flags extra_target_flags=""
  upper_target="$(printf '%s' "$eff_target" | tr '[:lower:]-' '[:upper:]_')"
  var_name="CARGO_TARGET_${upper_target}_RUSTFLAGS"
  cur_flags="${!var_name:-}"
  if [[ "$eff_target" == *-pc-windows-msvc ]]; then
    # Bundle the static C runtime so Windows wheels do not depend on VCRUNTIME140.
    extra_target_flags=" -C target-feature=+crt-static"
  elif [[ "$eff_target" == *-linux-musl ]]; then
    local host_triple
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    if [[ "$host_triple" != *-linux-musl ]]; then
      echo "build.sh: $eff_target requires a musl host (for example rust:1.89-alpine) to build a musllinux wheel" >&2
      return 1
    fi
    # musl links statically by default, which cannot produce a Python cdylib;
    # maturin/patchelf bundles libgcc_s.so.1 so the wheel loads on bare Alpine.
    extra_target_flags=" -C target-feature=-crt-static"
  fi
  local status=0
  (
    export "$var_name=${cur_flags:+$cur_flags }${remap_flags}${extra_target_flags}"
    if [[ "$eff_target" == *-pc-windows-msvc ]] && [[ "$(uname -s)" == Linux ]] && [[ -x "$REPO_ROOT/scripts/xwin.sh" ]]; then
      "$REPO_ROOT/scripts/xwin.sh" --run maturin build "${args[@]}" ${extra[@]+"${extra[@]}"}
    else
      maturin build "${args[@]}" ${extra[@]+"${extra[@]}"}
    fi
  ) || status=$?
  # A failed build must fail the caller even when an older wheel is present.
  ((status == 0)) || return "$status"
  for whl in "$out_dir"/latchet-*.whl; do
    [[ -f "$whl" ]] || continue
    sanitize_wheel_sbom "$whl"
  done
}

wheels=0
failures=0
if ((${#targets[@]} == 0)); then
  build_for ""
  wheels=1
else
  for target in "${targets[@]}"; do
    if build_for "$target"; then
      wheels=$((wheels + 1))
    else
      failures=$((failures + 1))
      echo "build.sh: could not build $target on this host; it needs its own toolchain" >&2
    fi
  done
fi

echo "wheel(s): $out_dir"
ls -1 "$out_dir"
if [[ $wheels -eq 0 ]]; then
  exit 1
fi
# --all is best effort on any single host; an explicitly requested target is not.
if ! $all && [[ $failures -gt 0 ]]; then
  exit 1
fi
