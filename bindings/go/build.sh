#!/usr/bin/env bash
# Builds the C library and header the Go binding links against.
#
# Usage: bindings/go/build.sh [--debug] [--packet] [--router] [--targets "OS/ARCH ..."] [--all]
#
#   with no argument   builds for the host platform
#   --packet           builds the packet variant (liblatchet_ffi_packet.a),
#                      which a Go build selects with -tags latchet_packet
#   --router           includes the subnet router role (latchet-ffi/router)
#   --debug            builds without optimisation (slow; for debugging only)
#   --targets "linux/amd64 linux/arm64 linux/riscv64"
#                      builds the listed platforms; each needs its Rust target
#                      installed and, for a foreign architecture, a cross C
#                      compiler
#   --all              builds every platform this host has a toolchain for
#
# The archive goes to lib/<goos>_<goarch>/liblatchet_ffi.a and the generated
# headers to include/. They are build products and are not committed;
# run this script (or the repository's build image) before go build.
set -uo pipefail

GO_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$GO_DIR/../.." && pwd)
# Cargo honours CARGO_TARGET_DIR; the lab container points it at a volume so a
# Go build does not contend with the other builds on the shared target directory
# and does not recompile the SDK for every scenario run.
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
PROFILE=release
ARCHIVE_NAME=liblatchet_ffi.a
FEATURES=()
PLATFORMS=()

platform_for_triple() {
    case "$1" in
        x86_64-unknown-linux-gnu) echo "linux/amd64" ;;
        aarch64-unknown-linux-gnu) echo "linux/arm64" ;;
        riscv64gc-unknown-linux-gnu) echo "linux/riscv64" ;;
        x86_64-apple-darwin) echo "darwin/amd64" ;;
        aarch64-apple-darwin) echo "darwin/arm64" ;;
        *) echo "" ;;
    esac
}

triple_for_platform() {
    case "$1" in
        linux/amd64) echo "x86_64-unknown-linux-gnu" ;;
        linux/arm64) echo "aarch64-unknown-linux-gnu" ;;
        linux/riscv64) echo "riscv64gc-unknown-linux-gnu" ;;
        darwin/amd64) echo "x86_64-apple-darwin" ;;
        darwin/arm64) echo "aarch64-apple-darwin" ;;
        *) echo "" ;;
    esac
}

host_platform() {
    local os arch
    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=darwin ;;
        *) os=$(uname -s | tr '[:upper:]' '[:lower:]') ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        riscv64) arch=riscv64 ;;
        *) arch=$(uname -m) ;;
    esac
    echo "$os/$arch"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --debug) PROFILE=debug ;;
        --packet)
            ARCHIVE_NAME=liblatchet_ffi_packet.a
            FEATURES+=(--features packet)
            ;;
        --router)
            FEATURES+=(--features router)
            ;;
        --track-alloc)
            FEATURES+=(--features track-alloc)
            ;;
        --targets)
            shift
            read -r -a listed <<< "${1:-}"
            PLATFORMS+=("${listed[@]}")
            ;;
        --all)
            PLATFORMS=(linux/amd64 linux/arm64 linux/riscv64 darwin/amd64 darwin/arm64)
            ;;
        *)
            echo "build.sh: unknown argument $1" >&2
            exit 2
            ;;
    esac
    shift
done
if [ "${#PLATFORMS[@]}" -eq 0 ]; then
    PLATFORMS=("$(host_platform)")
fi

# A foreign Linux architecture needs its C compiler for ring's assembly and its
# linker for the shared library cargo builds next to the static one.
cross_compiler() {
    case "$1" in
        aarch64-unknown-linux-gnu)
            if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
                export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
                export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
                export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
            fi
            ;;
        riscv64gc-unknown-linux-gnu)
            if command -v riscv64-linux-gnu-gcc >/dev/null 2>&1; then
                export CC_riscv64gc_unknown_linux_gnu=riscv64-linux-gnu-gcc
                export AR_riscv64gc_unknown_linux_gnu=riscv64-linux-gnu-ar
                export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc
            fi
            ;;
        x86_64-unknown-linux-gnu)
            if command -v x86_64-linux-gnu-gcc >/dev/null 2>&1; then
                export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc
                export AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar
                export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
            fi
            ;;
    esac
}

built=0
failed=()

for platform in "${PLATFORMS[@]}"; do
    triple=$(triple_for_platform "$platform")
    if [ -z "$triple" ]; then
        echo "build.sh: $platform is not a supported platform" >&2
        failed+=("$platform")
        continue
    fi
    flags=()
    if [ "$PROFILE" = release ]; then
        # Use the workspace size setting for the QUIC wrapper, keeping quinn-proto at 3.
        flags+=(--release --config 'profile.release.package.quinn.opt-level="s"')
    fi
    cross_compiler "$triple"
    upper_target="$(printf '%s' "$triple" | tr '[:lower:]-' '[:upper:]_')"
    var_name="CARGO_TARGET_${upper_target}_RUSTFLAGS"
    cur_flags="${!var_name:-}"
    remap_flags="--remap-path-prefix=${ROOT}=latchet --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"
    # The archive is built as the only crate type: with the rlib and cdylib
    # types alongside, rustc skips link-time optimisation for the whole crate,
    # and a whole-program (fat) LTO of the static library is what drops the
    # unreachable parts of the dependencies from the archive (about 20 MiB to
    # 11 MiB on linux/amd64).
    if ! ( cd "$ROOT" && export "$var_name=${cur_flags:+$cur_flags }${remap_flags}" && CARGO_PROFILE_RELEASE_LTO=fat \
        cargo rustc "${flags[@]}" ${FEATURES[@]+"${FEATURES[@]}"} --target "$triple" -p latchet-ffi --lib --crate-type staticlib ); then
        echo "build.sh: could not build $platform ($triple); is the target installed and the linker available?" >&2
        failed+=("$platform")
        continue
    fi
    archive="$TARGET_DIR/$triple/$PROFILE/liblatchet_ffi.a"
    if [ ! -f "$archive" ]; then
        echo "build.sh: $archive is missing after the build" >&2
        failed+=("$platform")
        continue
    fi
    destination="$GO_DIR/lib/${platform%/*}_${platform#*/}"
    mkdir -p "$destination" "$GO_DIR/include"
    cp "$archive" "$destination/$ARCHIVE_NAME"
    # Keep the archive to machine code only. The release profile keeps embedded
    # LLVM bitcode in every object for a later thin LTO link, which is most of
    # the archive size and is never used when a Go program links the archive.
    # The binutils tools are target specific, so a cross build needs the cross
    # prefixed ones; a missing tool leaves the archive as cargo produced it.
    case "$triple" in
        aarch64-*) prefix="aarch64-linux-gnu-" ;;
        riscv64gc-*) prefix="riscv64-linux-gnu-" ;;
        *) prefix="" ;;
    esac
    # Compiler version strings repeat in each object and are unused by the linker.
    if command -v "${prefix}objcopy" >/dev/null 2>&1; then
        "${prefix}objcopy" --remove-section=.comment --remove-section=.llvmbc --remove-section=.llvmcmd \
            "$destination/$ARCHIVE_NAME" 2>/dev/null || true
    fi
    if command -v "${prefix}strip" >/dev/null 2>&1; then
        if [ "$(uname -s)" = Darwin ] && [ -z "$prefix" ]; then
            strip -S "$destination/$ARCHIVE_NAME" 2>/dev/null || true
        else
            "${prefix}strip" --strip-unneeded "$destination/$ARCHIVE_NAME" 2>/dev/null || true
        fi
    fi
    # The headers come from the crate; a test there fails when one is stale.
    if [ -f "$ROOT/crates/latchet-ffi/include/latchet.h" ]; then
        cp "$ROOT/crates/latchet-ffi/include/latchet.h" "$GO_DIR/include/latchet.h"
        cp "$ROOT/crates/latchet-ffi/include/latchet_packet.h" "$GO_DIR/include/latchet_packet.h"
    else
        echo "build.sh: the C header is missing; run scripts/gen-ffi-header.sh" >&2
        failed+=("$platform")
        continue
    fi
    size=$(wc -c < "$destination/$ARCHIVE_NAME")
    echo "built $platform: $destination/$ARCHIVE_NAME ($size bytes, $((size / 1024 / 1024)) MiB)"
    built=$((built + 1))
done

if [ "$built" -eq 0 ]; then
    echo "build.sh: no platform was built" >&2
    exit 1
fi
if [ "${#failed[@]}" -gt 0 ]; then
    echo "build.sh: not built: ${failed[*]}" >&2
    exit 1
fi
