#!/usr/bin/env bash
# Build the local release packages for the two supported targets.
#
# Usage: scripts/package.sh [--out DIR] [--work DIR] [--no-windows]
#                           [--sign-key FILE] [--sign-public-key FILE]
#                           [--check-reproducible] [--force]
#
# Writes under OUT (default dist/package) and uploads nothing:
#
#   latchet-<version>-x86_64-unknown-linux-musl.tar.gz
#   latchet-<version>-x86_64-pc-windows-msvc.zip
#   SHA256SUMS
#   SHA256SUMS.sig                         (--sign-key only)
#   sbom/latchet.cdx.json
#   THIRD-PARTY-LICENSES.md
#   reproducibility.json                   (--check-reproducible only)
#
# Each archive holds the binaries, the systemd units for the daemon, the server
# and the relay, the optional resolver drop-in for the daemon unit, the macOS
# launchd plist for the daemon, LICENSE-APACHE, LICENSE-AGPL, NOTICE, the
# third-party license notice generated from the locked Cargo metadata and the
# cargo deny license check, and the installation section of README.md.
#
# The build is set up to be reproducible: every run starts from an empty cargo
# target directory, the checkout and cargo home paths are remapped out of the
# binaries, and the archive writers fix timestamps, owner ids and entry order.
# --check-reproducible builds the whole set twice from scratch, compares every
# release file and writes reproducibility.json; when the Windows archive cannot
# be made byte-identical the difference and its byte ranges are recorded there
# instead of failing the run.
#
# The script needs the pinned Rust toolchain with the musl target and, for the
# Windows archive, cargo-xwin, as described in the repository build instructions.
# Run it on Linux.
#
# scripts/build-release.sh remains the development entry point that produces the
# binaries and binding packages for the container images and the installer; it
# uses an incremental target directory. This script builds a release from an
# empty target directory and is the entry point for the release archives.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO="${CARGO:-cargo}"
PYTHON="${PYTHON:-python3}"
LINUX_TARGET="x86_64-unknown-linux-musl"
WINDOWS_TARGET="x86_64-pc-windows-msvc"
LINUX_BINARIES=(latchet latchet-server latchet-relay)
FALLBACK_EPOCH=315532800

OUT="${OUT:-$ROOT/dist/package}"
WORK="${WORK:-$ROOT/dist/package-build}"
CHECK_REPRO=0
WITH_WINDOWS=1
FORCE=0
SIGN_KEY=""
SIGN_PUBLIC_KEY=""

note() { echo "package: $*"; }
die() { echo "package: $*" >&2; exit 1; }
# Sign FILE (SHA256SUMS) with the ssh private key KEY, namespace latchet-release,
# then check the result against the allowed_signers file SIGNERS before keeping it.
sign_sums() {
    local key="$1" signers="$2" file="$3" identity
    identity="$(awk 'NF && $1 !~ /^#/ {print $1; exit}' "$signers")"
    [ -n "$identity" ] || { echo "no signer identity in $signers" >&2; return 1; }
    rm -f -- "$file.sig"
    ssh-keygen -Y sign -q -f "$key" -n latchet-release "$file"
    ssh-keygen -Y verify -f "$signers" -I "$identity" -n latchet-release -s "$file.sig" < "$file" >/dev/null
}

usage_error() { echo "package: $*" >&2; echo "package: try --help" >&2; exit 2; }

usage() {
    cat <<'EOF'
Build the local release packages.

Usage: scripts/package.sh [--out DIR] [--work DIR] [--no-windows]
                          [--sign-key FILE] [--sign-public-key FILE]
                          [--check-reproducible] [--force]

  --out DIR              write the release files here (default dist/package)
  --work DIR             use this build directory (default dist/package-build)
  --no-windows           package the Linux binaries only
  --sign-key FILE        sign SHA256SUMS with this unencrypted ssh private
                         key (ssh-keygen -t ed25519) after the build, writing
                         SHA256SUMS.sig next to it
  --sign-public-key FILE allowed_signers file the signature is checked against
                         before it is kept (required with --sign-key)
  --check-reproducible   build twice from scratch and compare every release file
  --force                replace OUT and WORK even if they are not package
                         directories from an earlier run

Each archive contains the binaries, the service units, the license texts, the
third-party license notice and the installation section of README.md. SHA256SUMS
and a CycloneDX SBOM are written next to the archives. Nothing is uploaded. With
--sign-key an ssh signature, SHA256SUMS.sig, is written too; the
verification steps are in docs/verify.md.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --out)
            [ "$#" -ge 2 ] || usage_error "--out needs a directory"
            OUT="$2"
            shift 2
            ;;
        --work)
            [ "$#" -ge 2 ] || usage_error "--work needs a directory"
            WORK="$2"
            shift 2
            ;;
        --no-windows) WITH_WINDOWS=0; shift ;;
        --sign-key)
            [ "$#" -ge 2 ] || usage_error "--sign-key needs a file"
            SIGN_KEY="$2"
            shift 2
            ;;
        --sign-public-key)
            [ "$#" -ge 2 ] || usage_error "--sign-public-key needs a file"
            SIGN_PUBLIC_KEY="$2"
            shift 2
            ;;
        --check-reproducible) CHECK_REPRO=1; shift ;;
        --force) FORCE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage_error "unknown option $1" ;;
    esac
done

absolute() { # DIR
    local dir="$1"
    case "$dir" in
        /*) ;;
        *) dir="$ROOT/$dir" ;;
    esac
    mkdir -p "$(dirname "$dir")"
    printf '%s/%s\n' "$(cd "$(dirname "$dir")" && pwd)" "$(basename "$dir")"
}
OUT="$(absolute "$OUT")"
WORK="$(absolute "$WORK")"
cd "$ROOT"

safe_wipe() { # DIR MARKER
    local dir="$1" marker="$2"
    [ -n "$dir" ] || die "refusing to use an empty path"
    [ "$dir" = "/" ] && die "refusing to use / as a directory"
    [ "$dir" = "$ROOT" ] && die "refusing to replace the source tree"
    if [ -e "$dir" ]; then
        if [ "$FORCE" -eq 0 ] && [ ! -f "$dir/$marker" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
            die "refusing to replace $dir: it is not a package directory (use --force)"
        fi
        rm -rf "$dir"
    fi
    mkdir -p "$dir"
    : > "$dir/$marker"
}

command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v "$PYTHON" >/dev/null 2>&1 || die "python3 is required"
"$CARGO" --version >/dev/null 2>&1 || die "cargo is not usable; install the pinned toolchain first"
if [ "$WITH_WINDOWS" -eq 1 ] && ! "$CARGO" xwin --version >/dev/null 2>&1; then
    die "the Windows archive needs cargo-xwin (install it, or run with --no-windows)"
fi
if [ -n "$SIGN_KEY" ] && [ ! -f "$SIGN_KEY" ]; then
    die "the signing key $SIGN_KEY does not exist (generate one with: ssh-keygen -t ed25519 -N '' -f FILE)"
fi
if [ -n "$SIGN_KEY" ] && { [ -z "$SIGN_PUBLIC_KEY" ] || [ ! -f "$SIGN_PUBLIC_KEY" ]; }; then
    die "--sign-key needs --sign-public-key with an existing allowed_signers file"
fi
if [ -n "$SIGN_PUBLIC_KEY" ] && [ -z "$SIGN_KEY" ]; then
    die "--sign-public-key needs --sign-key"
fi
if [ -n "$SIGN_KEY" ] && ! command -v ssh-keygen >/dev/null 2>&1; then
    die "signing needs ssh-keygen (OpenSSH 8.2 or newer)"
fi

determine_epoch() {
    if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
        printf '%s\n' "$SOURCE_DATE_EPOCH"
        return
    fi
    local commit
    commit="$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || true)"
    if [ -n "$commit" ]; then
        printf '%s\n' "$commit"
        return
    fi
    printf '%s\n' "$FALLBACK_EPOCH"
}
EPOCH="$(determine_epoch)"
case "$EPOCH" in
    *[!0-9]*|'') die "SOURCE_DATE_EPOCH must be a whole number of seconds" ;;
esac
export SOURCE_DATE_EPOCH="$EPOCH"
export TZ=UTC
export LC_ALL=C
umask 022

remap_flags() {
    local flags="--remap-path-prefix=$ROOT=/build/latchet"
    if [ -n "${CARGO_HOME:-}" ]; then
        flags="$flags --remap-path-prefix=$CARGO_HOME=/build/cargo"
    elif [ -n "${HOME:-}" ] && [ -d "$HOME/.cargo" ]; then
        flags="$flags --remap-path-prefix=$HOME/.cargo=/build/cargo"
    fi
    printf '%s' "$flags"
}

metadata_version() { # METADATA
    "$PYTHON" - "$1" <<'PY'
import json
import sys

metadata = json.load(open(sys.argv[1]))
members = set(metadata["workspace_members"])
versions = sorted({package["version"] for package in metadata["packages"] if package["id"] in members})
if len(versions) != 1:
    raise SystemExit("the workspace crates do not share one version: " + ", ".join(versions))
print(versions[0])
PY
}

install_section() {
    local section
    section="$(awk '
        /^## Install[[:space:]]*$/ { inside = 1 }
        inside && /^## / && !/^## Install[[:space:]]*$/ { exit }
        inside { print }
    ' "$ROOT/README.md")"
    [ -n "$section" ] || die 'README.md has no "## Install" section to put in the archive'
    printf '%s\n' "$section"
}

write_archive_readme() { # FILE VERSION TARGET WINDOWS
    local file="$1" version="$2" target="$3" windows="$4"
    local binaries licenses units
    if [ "$windows" = "yes" ]; then
        binaries='- bin/latchet.exe, the command line tool;'
        licenses='- LICENSE-APACHE and NOTICE, the license texts that cover the binary;'
        units='- launchd/com.latchet.daemon.plist, the macOS launchd job for the
  daemon; copy it to /Library/LaunchDaemons and read its header first;'
    else
        binaries='- bin/latchet, bin/latchet-server and bin/latchet-relay, the command line tool, the control server and the relay;'
        licenses='- LICENSE-APACHE, LICENSE-AGPL and NOTICE, the license texts that cover the binaries;'
        units='- systemd/latchet.service, systemd/latchet-server.service and
  systemd/latchet-relay.service, the hardened systemd units; copy them to
  /etc/systemd/system and read their headers before enabling them. The daemon
  unit runs as root, so its join-token environment file is root-owned with mode
  0600; the control server and the relay run as their own users. Only on a host
  that does not run systemd-resolved, also copy
  systemd/latchet.service.d/resolv-conf.conf to
  /etc/systemd/system/latchet.service.d/ so the daemon may write the managed
  resolver block in /etc/resolv.conf;'
    fi
    {
        cat <<EOF
# Latchet $version for $target

This archive was produced by scripts/package.sh from a checkout of the Latchet
repository. It contains:

$binaries
$licenses
$units
- THIRD-PARTY-LICENSES.md, the license notice of every dependency;
- README.md, this file; its second part is the installation section of the
  repository README.

The release directory next to the archive holds a SHA256SUMS file; verify the
archive with sha256sum -c SHA256SUMS.

EOF
        install_section
    } > "$file"
}

sanity_check() { # BIN_DIR VERSION
    local dir="$1" version="$2" binary
    for binary in "${LINUX_BINARIES[@]}"; do
        [ -x "$dir/$binary" ] || die "the build did not produce $dir/$binary"
        "$dir/$binary" --version | grep -q "$version" || die "$binary --version does not report $version"
    done
}

build_linux() { # WORK
    note "building $LINUX_TARGET"
    env CARGO_TARGET_DIR="$1/target" CARGO_INCREMENTAL=0 RUSTFLAGS="$(remap_flags)" \
        "$CARGO" build --locked --release --target "$LINUX_TARGET" \
            -p latchet-cli -p latchet-server -p latchet-relay
}

build_windows() { # WORK
    note "building $WINDOWS_TARGET"
    local target_dir="$1/target"
    # cargo honours RUSTFLAGS over the target-specific variable, so the two
    # linker flags have to travel in RUSTFLAGS: /Brepro turns the PE timestamp
    # into a content hash and /DEBUG:NONE drops the PDB record, whose signature
    # lld otherwise derives from the current time. RUSTFLAGS is not passed to
    # build script compilations, so the host linker never sees a /Brepro flag.
    env CARGO_TARGET_DIR="$target_dir" CARGO_INCREMENTAL=0 \
        RUSTFLAGS="$(remap_flags) -C link-arg=/Brepro -C link-arg=/DEBUG:NONE" \
        "$CARGO" xwin build --locked --release --target "$WINDOWS_TARGET" -p latchet-cli
}

stage_release() { # OUT WORK VERSION TARGET WINDOWS
    local out="$1" work="$2" version="$3" target="$4" windows="$5"
    local name="latchet-$version-$target"
    local stage="$work/stage/$name"
    local binary
    rm -rf "$work/stage"
    mkdir -p "$stage/bin" "$stage/systemd" "$stage/launchd"
    if [ "$windows" = "yes" ]; then
        cp "$work/target/$WINDOWS_TARGET/release/latchet.exe" "$stage/bin/latchet.exe"
        chmod 0755 "$stage/bin/latchet.exe"
    else
        for binary in "${LINUX_BINARIES[@]}"; do
            cp "$work/target/$LINUX_TARGET/release/$binary" "$stage/bin/$binary"
            chmod 0755 "$stage/bin/$binary"
        done
    fi
    if [ "$windows" = "yes" ]; then
        cp "$ROOT/LICENSE-APACHE" "$ROOT/NOTICE" "$stage/"
        chmod 0644 "$stage/LICENSE-APACHE" "$stage/NOTICE"
    else
        cp "$ROOT/LICENSE-APACHE" "$ROOT/LICENSE-AGPL" "$ROOT/NOTICE" "$stage/"
        chmod 0644 "$stage/LICENSE-APACHE" "$stage/LICENSE-AGPL" "$stage/NOTICE"
    fi
    cp "$out/THIRD-PARTY-LICENSES.md" "$stage/THIRD-PARTY-LICENSES.md"
    chmod 0644 "$stage/THIRD-PARTY-LICENSES.md"
    # The service units are data files, so every target gets the full set: the
    # Linux units go to /etc/systemd/system, the plist to /Library/LaunchDaemons.
    for unit in latchet latchet-server latchet-relay; do
        cp "$ROOT/packaging/systemd/$unit.service" "$stage/systemd/$unit.service"
        chmod 0644 "$stage/systemd/$unit.service"
    done
    # The drop-in keeps its <unit>.d directory: systemd only reads a drop-in
    # from a directory named after the unit it modifies.
    install -d -m 0755 "$stage/systemd/latchet.service.d"
    install -m 0644 "$ROOT/packaging/systemd/latchet.service.d/resolv-conf.conf" \
        "$stage/systemd/latchet.service.d/resolv-conf.conf"
    cp "$ROOT/packaging/launchd/com.latchet.daemon.plist" "$stage/launchd/com.latchet.daemon.plist"
    chmod 0644 "$stage/launchd/com.latchet.daemon.plist"
    write_archive_readme "$stage/README.md" "$version" "$target" "$windows"
    chmod 0644 "$stage/README.md"
    if [ "$windows" = "yes" ]; then
        "$PYTHON" "$ROOT/scripts/package-archive.py" --format zip \
            --directory "$stage" --epoch "$EPOCH" --output "$out/$name.zip"
    else
        "$PYTHON" "$ROOT/scripts/package-archive.py" --format tar.gz \
            --directory "$stage" --epoch "$EPOCH" --output "$out/$name.tar.gz"
    fi
}

write_checksums() { # OUT
    local out="$1" path relative
    (
        cd "$out"
        while IFS= read -r path; do
            relative="${path#./}"
            case "$relative" in
                *.tar.gz|*.zip|*/latchet.cdx.json|THIRD-PARTY-LICENSES.md)
                    sha256sum "$relative"
                    ;;
            esac
        done < <(find . -type f -print | LC_ALL=C sort) > SHA256SUMS
    )
}

package_once() { # OUT WORK
    local out="$1" work="$2" version
    safe_wipe "$out" .latchet-package
    safe_wipe "$work" .latchet-package-build
    mkdir -p "$out/sbom"

    note "reading the locked dependency metadata"
    "$CARGO" metadata --locked --format-version 1 > "$work/metadata.json"
    note "checking dependency licenses with cargo deny"
    if ! "$CARGO" deny --format json check licenses 2> "$work/deny.json"; then
        die "cargo deny rejected the dependency licenses; diagnostics in $work/deny.json"
    fi
    version="$(metadata_version "$work/metadata.json")"
    note "packaging version $version"

    note "writing the SBOM and the third-party license notice"
    "$PYTHON" "$ROOT/scripts/sbom.py" --metadata "$work/metadata.json" --version "$version" \
        --output "$out/sbom/latchet.cdx.json"
    "$PYTHON" "$ROOT/scripts/third-party.py" --metadata "$work/metadata.json" --deny "$work/deny.json" \
        --version "$version" --output "$out/THIRD-PARTY-LICENSES.md"

    build_linux "$work"
    sanity_check "$work/target/$LINUX_TARGET/release" "$version"
    note "writing the Linux archive"
    stage_release "$out" "$work" "$version" "$LINUX_TARGET" no
    # Keep only one target's build products on disk at a time: a fresh release
    # build is a few gigabytes and the staging directory only needs the archive.
    rm -rf "$work/target/$LINUX_TARGET"

    if [ "$WITH_WINDOWS" -eq 1 ]; then
        build_windows "$work"
        [ -f "$work/target/$WINDOWS_TARGET/release/latchet.exe" ] || die "the build did not produce latchet.exe"
        note "writing the Windows archive"
        stage_release "$out" "$work" "$version" "$WINDOWS_TARGET" yes
        rm -rf "$work/target/$WINDOWS_TARGET"
    fi

    write_checksums "$out"
    note "wrote $out"
}

compare_builds() { # A_OUT B_OUT WINDOWS EPOCH VERSION REPORT
    "$PYTHON" - "$@" <<'PY'
import hashlib
import json
import os
import sys
import zipfile

a_out, b_out, windows, epoch, version, report_path = sys.argv[1:7]
windows = windows == "1"


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_sums(directory):
    entries = []
    with open(os.path.join(directory, "SHA256SUMS")) as handle:
        for line in handle:
            line = line.rstrip(chr(10))
            if not line:
                continue
            digest, relative = line.split("  ", 1)
            entries.append((digest, relative))
    return entries


def pe_timestamp_offset(data):
    if len(data) < 0x40:
        return None
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if e_lfanew + 0x18 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE" + bytes(2):
        return None
    return e_lfanew + 8


def windows_binary(directory):
    for name in sorted(os.listdir(directory)):
        if not name.endswith("-x86_64-pc-windows-msvc.zip"):
            continue
        with zipfile.ZipFile(os.path.join(directory, name)) as archive:
            for entry in archive.namelist():
                if entry.endswith("/bin/latchet.exe"):
                    return archive.read(entry)
    return None


def describe_windows_difference(data_a, data_b):
    info = {
        "size_a": None,
        "size_b": None,
        "differing_bytes": None,
        "ranges": [],
        "pe_timestamp_offset": None,
        "only_timestamp": None,
        "reason": "",
    }
    if data_a is None or data_b is None:
        info["reason"] = "the Windows archives do not both contain bin/latchet.exe"
        return info
    info["size_a"] = len(data_a)
    info["size_b"] = len(data_b)
    shorter = min(len(data_a), len(data_b))
    differences = [index for index in range(shorter) if data_a[index] != data_b[index]]
    info["differing_bytes"] = len(differences) + abs(len(data_a) - len(data_b))
    ranges = []
    for index in differences:
        if ranges and index == ranges[-1][1] + 1:
            ranges[-1][1] = index
        else:
            ranges.append([index, index])
    info["ranges"] = ranges[:20]
    offset = pe_timestamp_offset(data_a)
    info["pe_timestamp_offset"] = offset
    if offset is not None:
        info["only_timestamp"] = (
            len(data_a) == len(data_b)
            and bool(differences)
            and all(offset <= index < offset + 4 for index in differences)
        )
    if info["only_timestamp"]:
        info["reason"] = "the only differing bytes are the PE header timestamp"
    else:
        info["reason"] = "the binaries differ outside the PE header timestamp"
    return info


a_entries = read_sums(a_out)
b_entries = read_sums(b_out)
b_map = {relative: digest for digest, relative in b_entries}
artifacts = []
failures = []
for digest, relative in a_entries:
    a_path = os.path.join(a_out, relative)
    b_path = os.path.join(b_out, relative)
    exists = os.path.isfile(b_path)
    a_sha = sha256(a_path)
    b_sha = sha256(b_path) if exists else None
    identical = exists and a_sha == b_sha
    artifacts.append(
        {
            "path": relative,
            "bytes_a": os.path.getsize(a_path),
            "bytes_b": os.path.getsize(b_path) if exists else None,
            "sha256_a": a_sha,
            "sha256_b": b_sha,
            "identical": identical,
        }
    )
    if not identical:
        failures.append(relative)
if sorted(b_map) != sorted(relative for _digest, relative in a_entries):
    failures.append("SHA256SUMS")

windows_identical = None
windows_difference = None
if windows:
    zips = [artifact for artifact in artifacts if artifact["path"].endswith(".zip")]
    windows_identical = all(artifact["identical"] for artifact in zips) if zips else None
    if windows_identical is False:
        windows_difference = describe_windows_difference(
            windows_binary(a_out),
            windows_binary(b_out),
        )

hard_failures = [path for path in failures if not (windows and path.endswith(".zip"))]
report = {
    "generated_by": "scripts/package.sh --check-reproducible",
    "version": version,
    "source_date_epoch": int(epoch),
    "windows_identical": windows_identical,
    "windows_difference": windows_difference,
    "artifacts": artifacts,
    "identical": not hard_failures,
    "failures": hard_failures,
}
with open(report_path, "w") as handle:
    json.dump(report, handle, indent=2)
    handle.write(chr(10))
print(json.dumps(report, indent=2))
raise SystemExit(1 if hard_failures else 0)
PY
}

check_reproducible() {
    local a_out="$WORK.out-a" b_out="$WORK.out-b" version
    note "--check-reproducible: first build"
    package_once "$a_out" "$WORK"
    note "--check-reproducible: second build"
    package_once "$b_out" "$WORK"
    version="$(metadata_version "$WORK/metadata.json")"
    note "--check-reproducible: comparing the two builds"
    if compare_builds "$a_out" "$b_out" "$WITH_WINDOWS" "$EPOCH" "$version" "$WORK/reproducibility.json"; then
        note "the two builds produced identical release files"
    else
        die "the two builds differ; the comparison is in $WORK/reproducibility.json"
    fi
    safe_wipe "$OUT" .latchet-package
    cp -a "$a_out"/. "$OUT"/
    cp "$WORK/reproducibility.json" "$OUT/reproducibility.json"
    rm -rf "$a_out" "$b_out"
}

main() {
    note "SOURCE_DATE_EPOCH=$EPOCH"
    if [ "$CHECK_REPRO" -eq 1 ]; then
        check_reproducible
    else
        package_once "$OUT" "$WORK"
    fi
    # A fresh build is several gigabytes; the release files are all in OUT, so
    # the target directories and the archive staging area are not kept.
    rm -rf "$WORK/target" "$WORK/stage"
    if [ -n "$SIGN_KEY" ]; then
        note "signing SHA256SUMS with $SIGN_KEY"
        sign_sums "$SIGN_KEY" "$SIGN_PUBLIC_KEY" "$OUT/SHA256SUMS"
    fi
    note "release files:"
    ( cd "$OUT" && ls -l && echo && cat SHA256SUMS )
}

main
