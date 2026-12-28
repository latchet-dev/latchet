#!/usr/bin/env bash
# Builds Latchet.xcframework: the static library for iOS devices, the iOS
# simulator and macOS, with the C header and its module map. It needs a Mac
# with Xcode and the Rust targets listed below. When the framework sits next to
# Package.swift, the package links it instead of lib/.
#
# Usage: bindings/swift/build-xcframework.sh [--ios-only] [--sizes]
#
#   --ios-only  skips the macOS slice
#   --sizes     prints the stripped size of each architecture's archive and what
#               the library adds to a linked arm64 iOS program
#
# Rust targets: rustup target add aarch64-apple-ios aarch64-apple-ios-sim
#   x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin
#
# The output is a build product and is not committed.
set -euo pipefail

SWIFT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$SWIFT_DIR/../.." && pwd)
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
WORK="$SWIFT_DIR/build/xcframework"
OUT="$SWIFT_DIR/Latchet.xcframework"
MACOS=true
SIZES=false

for argument in "$@"; do
    case "$argument" in
        --ios-only) MACOS=false ;;
        --sizes) SIZES=true ;;
        *)
            echo "build-xcframework.sh: unknown argument $argument" >&2
            exit 2
            ;;
    esac
done

if [ "$(uname -s)" != Darwin ] || ! command -v xcodebuild >/dev/null; then
    echo "build-xcframework.sh: this needs macOS with Xcode" >&2
    exit 1
fi

# The oldest systems Package.swift supports. Without these the objects are
# stamped with the SDK's version (the newest), and every app that targets an
# older system gets a linker warning for each object file.
export IPHONEOS_DEPLOYMENT_TARGET=15.0 MACOSX_DEPLOYMENT_TARGET=12.0

build() { # TRIPLE
    local upper_target var_name cur_flags remap_flags
    upper_target="$(printf '%s' "$1" | tr '[:lower:]-' '[:upper:]_')"
    var_name="CARGO_TARGET_${upper_target}_RUSTFLAGS"
    cur_flags="${!var_name:-}"
    remap_flags="--remap-path-prefix=${ROOT}=latchet --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=/work=latchet"
    ( cd "$ROOT" && export "$var_name=${cur_flags:+$cur_flags }${remap_flags}" && CARGO_PROFILE_RELEASE_LTO=fat \
        cargo rustc --no-default-features --release --target "$1" -p latchet-ffi --lib --crate-type staticlib )
    # No object in the archive, Rust or C, may need a newer system than that
    # (Rust itself stamps the arm64 simulator with an older minimum, which is fine).
    local want=$IPHONEOS_DEPLOYMENT_TARGET highest
    case "$1" in *-darwin) want=$MACOSX_DEPLOYMENT_TARGET ;; esac
    highest=$(otool -l "$TARGET_DIR/$1/release/liblatchet_ffi.a" 2>/dev/null \
        | awk '$1 == "minos" { print $2 }' | sort -V | tail -1)
    if [ -z "$highest" ] || [ "$(printf '%s\n%s\n' "$highest" "$want" | sort -V | tail -1)" != "$want" ]; then
        echo "build-xcframework.sh: $1 objects need '$highest', newer than $want" >&2
        exit 1
    fi
}

rm -rf "$WORK" "$OUT"
mkdir -p "$WORK/headers" "$WORK/ios" "$WORK/ios-sim" "$WORK/macos"
cp "$ROOT/crates/latchet-ffi/include/latchet.h" "$WORK/headers/latchet.h"
cat > "$WORK/headers/module.modulemap" <<'EOF'
module CLatchet {
    header "latchet.h"
    export *
}
EOF

triples=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios)
$MACOS && triples+=(aarch64-apple-darwin x86_64-apple-darwin)
for triple in "${triples[@]}"; do
    build "$triple"
    if [ "$SIZES" = true ]; then
        copy="$WORK/$triple.a"
        cp "$TARGET_DIR/$triple/release/liblatchet_ffi.a" "$copy"
        strip -S "$copy"
        echo "$triple: stripped archive $(wc -c < "$copy") bytes"
    fi
done

if [ "$SIZES" = true ]; then
    # What the library adds to an arm64 iOS program: a C program that calls into
    # it, linked with unused code removed and stripped, against one without it.
    probe="$WORK/probe"
    mkdir -p "$probe"
    cat > "$probe/base.c" <<'EOF'
int main(void) { return 0; }
EOF
    cat > "$probe/with.c" <<'EOF'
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
    cc_ios=(xcrun --sdk iphoneos clang -arch arm64 "-miphoneos-version-min=$IPHONEOS_DEPLOYMENT_TARGET" -O2
            -ffunction-sections -fdata-sections "-Wl,-dead_strip")
    "${cc_ios[@]}" "$probe/base.c" -o "$probe/base" \
        && "${cc_ios[@]}" -I "$WORK/headers" "$probe/with.c" "$WORK/aarch64-apple-ios.a" \
            -framework Security -framework CoreFoundation -lc++ -o "$probe/with" \
        || { echo "build-xcframework.sh: the iOS size probe did not link" >&2; exit 1; }
    strip "$probe/base" "$probe/with" 2>/dev/null
    echo "aarch64-apple-ios: linked and stripped, with the library $(wc -c < "$probe/with") bytes, without $(wc -c < "$probe/base") bytes, increment $(( $(wc -c < "$probe/with") - $(wc -c < "$probe/base") )) bytes"
fi

cp "$TARGET_DIR/aarch64-apple-ios/release/liblatchet_ffi.a" "$WORK/ios/liblatchet_ffi.a"
lipo -create \
    "$TARGET_DIR/aarch64-apple-ios-sim/release/liblatchet_ffi.a" \
    "$TARGET_DIR/x86_64-apple-ios/release/liblatchet_ffi.a" \
    -output "$WORK/ios-sim/liblatchet_ffi.a"

args=(-library "$WORK/ios/liblatchet_ffi.a" -headers "$WORK/headers"
      -library "$WORK/ios-sim/liblatchet_ffi.a" -headers "$WORK/headers")
if [ "$MACOS" = true ]; then
    lipo -create \
        "$TARGET_DIR/aarch64-apple-darwin/release/liblatchet_ffi.a" \
        "$TARGET_DIR/x86_64-apple-darwin/release/liblatchet_ffi.a" \
        -output "$WORK/macos/liblatchet_ffi.a"
    args+=(-library "$WORK/macos/liblatchet_ffi.a" -headers "$WORK/headers")
fi
xcodebuild -create-xcframework "${args[@]}" -output "$OUT"
echo "built $OUT"
