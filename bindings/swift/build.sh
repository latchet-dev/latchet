#!/usr/bin/env bash
# Builds the static library and header the Swift package links against, for the
# machine this runs on (Linux x86_64 or macOS). The XCFramework for iOS and
# macOS is built by build-xcframework.sh.
#
# Usage: bindings/swift/build.sh [--debug] [--size]
#
#   --debug   builds without optimisation (slow; for debugging only)
#   --size    after the build, reports what the library adds to a linked
#             program: the stripped archive, and a C program that calls into it
#             with unused code removed, compared with the same program without it
#
# The archive goes to lib/<os>-<arch>/liblatchet_ffi.a and the header to
# Sources/CLatchet/latchet.h. Both are build products and are not committed.
# Afterwards: swift build -Xlinker -Llib/<os>-<arch>   (or swift test, same flag).
set -uo pipefail

SWIFT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$SWIFT_DIR/../.." && pwd)
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
PROFILE=release
SIZE=false
TRACK_ALLOC=false

while [ $# -gt 0 ]; do
    case "$1" in
        --debug) PROFILE=debug ;;
        --size) SIZE=true ;;
        --track-alloc) TRACK_ALLOC=true ;;
        *)
            echo "build.sh: unknown argument $1" >&2
            exit 2
            ;;
    esac
    shift
done

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) triple=x86_64-unknown-linux-gnu; platform=linux-x86_64 ;;
    Linux-aarch64) triple=aarch64-unknown-linux-gnu; platform=linux-aarch64 ;;
    Darwin-arm64) triple=aarch64-apple-darwin; platform=macos-arm64 ;;
    Darwin-x86_64) triple=x86_64-apple-darwin; platform=macos-x86_64 ;;
    *)
        echo "build.sh: unsupported host $(uname -s)-$(uname -m)" >&2
        exit 1
        ;;
esac

# The static library as the only crate type, with whole-program LTO: that is
# what drops the unreachable parts of the dependencies (same as the Go build).
flags=()
# The oldest macOS Package.swift supports, so consumers' links do not warn that
# the objects were built for a newer system.
export MACOSX_DEPLOYMENT_TARGET=12.0
[ "$PROFILE" = release ] && flags+=(--release)
# Keep the Linux host library compact without changing the transport profile.
if [[ "$platform" == linux-* && "$PROFILE" == release ]]; then
    for package in latchet-core latchet-proto latchet-ffi; do
        flags+=(--config "profile.release.package.$package.opt-level=\"z\"")
    done
fi
[ "$TRACK_ALLOC" = true ] && flags+=(--features track-alloc)
upper_target="$(printf '%s' "$triple" | tr '[:lower:]-' '[:upper:]_')"
var_name="CARGO_TARGET_${upper_target}_RUSTFLAGS"
cur_flags="${!var_name:-}"
remap_flags="--remap-path-prefix=${ROOT}=latchet --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=/work=latchet"
( cd "$ROOT" && export "$var_name=${cur_flags:+$cur_flags }${remap_flags}" && CARGO_PROFILE_RELEASE_LTO=fat \
    cargo rustc --no-default-features ${flags[@]+"${flags[@]}"} --target "$triple" -p latchet-ffi --lib --crate-type staticlib ) \
    || { echo "build.sh: the Rust library did not build" >&2; exit 1; }

archive="$TARGET_DIR/$triple/$PROFILE/liblatchet_ffi.a"
[ -f "$archive" ] || { echo "build.sh: $archive is missing" >&2; exit 1; }

mkdir -p "$SWIFT_DIR/lib/$platform"
# Swift links native code. Drop the extra LLVM bitcode as in the Go archive.
if [[ "$platform" == linux-* && "$PROFILE" == release ]]; then
    objcopy --remove-section=.llvmbc --remove-section=.llvmcmd \
        "$archive" "$SWIFT_DIR/lib/$platform/liblatchet_ffi.a" || exit 1
else
    cp "$archive" "$SWIFT_DIR/lib/$platform/liblatchet_ffi.a"
fi
archive="$SWIFT_DIR/lib/$platform/liblatchet_ffi.a"
cp "$ROOT/crates/latchet-ffi/include/latchet.h" "$SWIFT_DIR/Sources/CLatchet/latchet.h"
echo "built lib/$platform/liblatchet_ffi.a ($(wc -c < "$archive") bytes, as built)"

if [ "$SIZE" = true ]; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cp "$archive" "$work/liblatchet_ffi.a"
    strip -S "$work/liblatchet_ffi.a" 2>/dev/null
    echo "stripped archive: $(wc -c < "$work/liblatchet_ffi.a") bytes"
    cat > "$work/base.c" <<'EOF'
int main(void) { return 0; }
EOF
    cat > "$work/with.c" <<'EOF'
#include "latchet.h"
int main(void) {
    latchet_options options = {0};
    options.size = sizeof(options);
    latchet_node node = 0;
    char *error = 0;
    latchet_up(&options, &node, &error);
    return (int)node;
}
EOF
    if [ "$(uname -s)" = Linux ]; then
        gc=("-Wl,--gc-sections")
        libs=(-lpthread -ldl -lm)
    else
        gc=("-Wl,-dead_strip")
        libs=(-framework Security -framework CoreFoundation -lc++)
    fi
    cc -O2 -ffunction-sections -fdata-sections "${gc[@]}" "$work/base.c" -o "$work/base" "${libs[@]}" \
        && cc -O2 -ffunction-sections -fdata-sections "${gc[@]}" -I "$SWIFT_DIR/Sources/CLatchet" "$work/with.c" \
            "$work/liblatchet_ffi.a" -o "$work/with" "${libs[@]}" \
        || { echo "build.sh: the size probe did not link" >&2; exit 1; }
    strip "$work/base" "$work/with" 2>/dev/null
    echo "linked and stripped, with the library: $(wc -c < "$work/with") bytes; without: $(wc -c < "$work/base") bytes"
    echo "increment: $(( $(wc -c < "$work/with") - $(wc -c < "$work/base") )) bytes"
fi
