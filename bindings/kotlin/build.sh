#!/usr/bin/env bash
# Builds the native library the Kotlin binding loads: the Rust static library
# plus the thin JNI layer, linked into one shared object per platform.
#
# Usage: bindings/kotlin/build.sh [--jvm] [--android] [--debug]
#
#   --jvm      builds liblatchet_jni.so for Linux x86_64 into
#              build/native-jvm/native/linux-x86_64/, which the desktop jar
#              packages as a resource
#   --android  builds arm64-v8a and x86_64 with the Android NDK into
#              build/native-android/<abi>/, which the AAR packages
#   --android-packet DIR  link DIR/packet.c with the packet API on Android 29+
#              using DIR/exports.map, writing build/native-packet/<abi>/
#   --debug    skips optimisation and stripping (slow; for debugging only)
#
# With no flag it builds --jvm. --android needs ANDROID_NDK_HOME and the Rust
# targets aarch64-linux-android and x86_64-linux-android. The outputs are build
# products and are not committed; run the Gradle build afterwards.
set -uo pipefail

KOTLIN_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$KOTLIN_DIR/../.." && pwd)
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
PROFILE=release
JVM=false
ANDROID=false
TRACK_ALLOC=false
PACKET_DIR=
API_LEVEL=26

while [ $# -gt 0 ]; do
    case "$1" in
        --jvm) JVM=true ;;
        --android-packet) ANDROID=true; PACKET_DIR=${2:?provide a JNI source directory}; shift; API_LEVEL=29 ;;
        --android) ANDROID=true ;;
        --track-alloc) TRACK_ALLOC=true ;;
        --debug) PROFILE=debug ;;
        *)
            echo "build.sh: unknown argument $1" >&2
            exit 2
            ;;
    esac
    shift
done
if [ "$JVM" = false ] && [ "$ANDROID" = false ]; then
    JVM=true
fi

# The static library built as the only crate type, with whole-program LTO: that
# is what drops the unreachable parts of the dependencies (same as the Go build).
build_archive() { # TRIPLE
    local flags=()
    [ "$PROFILE" = release ] && flags+=(--release)
    [ "$TRACK_ALLOC" = true ] && flags+=(--features track-alloc)
    [ -n "$PACKET_DIR" ] && flags+=(--features packet)
    local upper_target var_name cur_flags remap_flags
    upper_target="$(printf '%s' "$1" | tr '[:lower:]-' '[:upper:]_')"
    var_name="CARGO_TARGET_${upper_target}_RUSTFLAGS"
    cur_flags="${!var_name:-}"
    remap_flags="--remap-path-prefix=${ROOT}=latchet --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=/work=latchet"
    ( cd "$ROOT" && export "$var_name=${cur_flags:+$cur_flags }${remap_flags}" && \
        CARGO_PROFILE_RELEASE_LTO=fat \
        cargo rustc --no-default-features "${flags[@]}" --target "$1" -p latchet-ffi --lib --crate-type staticlib ) || return 1
    [ -f "$TARGET_DIR/$1/$PROFILE/liblatchet_ffi.a" ]
}

# The shared object exports only the JNI entry points, so the linker can drop
# every library function the layer does not call.
EXPORTS="$KOTLIN_DIR/native/exports.map"
link_flags() {
    echo -shared -fPIC -O2 -Wall -Wextra -Werror \
        -I "$ROOT/crates/latchet-ffi/include" \
        -Wl,--gc-sections "-Wl,--version-script=$EXPORTS"
}

report() { # FILE
    echo "built $1 ($(wc -c < "$1") bytes)"
}

if [ "$JVM" = true ]; then
    triple=x86_64-unknown-linux-gnu
    build_archive "$triple" || { echo "build.sh: the Rust library did not build" >&2; exit 1; }
    java_home="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
    out="$KOTLIN_DIR/build/native-jvm/native/linux-x86_64"
    mkdir -p "$out"
    # shellcheck disable=SC2046
    gcc $(link_flags) -I "$java_home/include" -I "$java_home/include/linux" \
        "$KOTLIN_DIR/native/latchet_jni.c" "$TARGET_DIR/$triple/$PROFILE/liblatchet_ffi.a" \
        -lpthread -ldl -lm -o "$out/liblatchet_jni.so" || exit 1
    echo "unstripped: $(wc -c < "$out/liblatchet_jni.so") bytes"
    [ "$PROFILE" = release ] && strip --strip-all "$out/liblatchet_jni.so"
    report "$out/liblatchet_jni.so"
fi

if [ "$ANDROID" = true ]; then
    if [ -z "${ANDROID_NDK_HOME:-}" ]; then
        echo "build.sh: set ANDROID_NDK_HOME to the NDK directory" >&2
        exit 1
    fi
    # The macOS NDK ships one x86_64 toolchain directory, which also runs on Apple Silicon.
    case "$(uname -s)" in
        Darwin) ndk_host=darwin-x86_64 ;;
        *) ndk_host=linux-x86_64 ;;
    esac
    bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$ndk_host/bin"
    for abi in arm64-v8a x86_64; do
        case "$abi" in
            arm64-v8a) triple=aarch64-linux-android; clang="$bin/aarch64-linux-android$API_LEVEL-clang" ;;
            x86_64) triple=x86_64-linux-android; clang="$bin/x86_64-linux-android$API_LEVEL-clang" ;;
        esac
        env_triple=${triple//-/_}
        upper=$(echo "$env_triple" | tr '[:lower:]' '[:upper:]')
        # ring compiles C and assembly for the target with the NDK compiler.
        export "CC_$env_triple=$clang" "AR_$env_triple=$bin/llvm-ar" "CARGO_TARGET_${upper}_LINKER=$clang"
        build_archive "$triple" || { echo "build.sh: the Rust library did not build for $abi" >&2; exit 1; }
        out="$KOTLIN_DIR/build/native-android/$abi"
        extra=()
        if [ -n "$PACKET_DIR" ]; then
            out="$KOTLIN_DIR/build/native-packet/$abi"
            EXPORTS="$PACKET_DIR/exports.map"
            extra+=("$PACKET_DIR/packet.c" -landroid)
        fi
        mkdir -p "$out"
        # shellcheck disable=SC2046
        "$clang" $(link_flags) -Wl,-z,max-page-size=16384 -Wl,--icf=safe \
            "${extra[@]}" "$KOTLIN_DIR/native/latchet_jni.c" "$TARGET_DIR/$triple/$PROFILE/liblatchet_ffi.a" \
            -ldl -lm -o "$out/liblatchet_jni.so" || exit 1
        echo "unstripped $abi: $(wc -c < "$out/liblatchet_jni.so") bytes"
        [ "$PROFILE" = release ] && "$bin/llvm-strip" --strip-all "$out/liblatchet_jni.so"
        report "$out/liblatchet_jni.so"
    done
fi
