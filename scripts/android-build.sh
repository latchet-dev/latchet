#!/usr/bin/env bash
# Android cross-build for the Apache crates the SDK and TUN mode need.
#
# Usage: scripts/android-build.sh [target...]
#   Targets default to aarch64-linux-android and x86_64-linux-android.
#
# The Rust standard library for Android is installed on demand. Linking and the
# C dependencies (ring) need the Android NDK; set ANDROID_NDK_HOME (or
# ANDROID_NDK_ROOT) to an installed NDK. The script never downloads the NDK.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

NDK=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
    cat >&2 <<'EOF'
the Android NDK is not available in this environment

Set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) to an installed NDK. The Rust
targets alone are not enough: ring's C code and the final link need the NDK's
clang wrappers (aarch64-linux-android-clang, x86_64-linux-android-clang).
EOF
    exit 2
fi

HOST_TAG=linux-x86_64
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
if [ ! -d "$TOOLCHAIN" ]; then
    echo "the NDK has no $HOST_TAG toolchain: $TOOLCHAIN" >&2
    exit 2
fi
export PATH="$TOOLCHAIN:$PATH"

targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
    targets=(aarch64-linux-android x86_64-linux-android)
fi
rustup target add "${targets[@]}"

for target in "${targets[@]}"; do
    case "$target" in
        aarch64-linux-android) abi=arm64-v8a; api=24 ;;
        x86_64-linux-android) abi=x86_64; api=24 ;;
        *) echo "unsupported Android target: $target" >&2; exit 2 ;;
    esac
    echo "== $target ($abi)"
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android${api}-clang" \
    CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$TOOLCHAIN/x86_64-linux-android${api}-clang" \
    CC_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android${api}-clang" \
    CC_x86_64_linux_android="$TOOLCHAIN/x86_64-linux-android${api}-clang" \
    AR_aarch64_linux_android="$TOOLCHAIN/llvm-ar" \
    AR_x86_64_linux_android="$TOOLCHAIN/llvm-ar" \
    RANLIB_aarch64_linux_android="$TOOLCHAIN/llvm-ranlib" \
    RANLIB_x86_64_linux_android="$TOOLCHAIN/llvm-ranlib" \
        cargo build --no-default-features --target "$target" -p latchet-core -p latchet-tun -p latchet-ffi \
            --features latchet-ffi/packet
done
