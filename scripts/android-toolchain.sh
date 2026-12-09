#!/usr/bin/env bash
# Installs what the Android memory measurement needs and exports it to the
# following workflow steps: the pinned Rust toolchain with the Android targets,
# a JDK, Gradle, and the Android SDK (platform, NDK, emulator, and the system
# image of the host's architecture: x86_64 on Linux, arm64-v8a on macOS).
#
# Everything lives under one directory (default: the runner's tool cache), so
# the machine outside that directory stays untouched.
#
# Usage: LATCHET_ACCEPT_ANDROID_LICENSES=yes scripts/android-toolchain.sh [DIR]
#        (DIR defaults to $RUNNER_TOOL_CACHE/latchet-android)
# Needs GITHUB_ENV and GITHUB_PATH when run in a workflow; outside one it only
# installs. The Android SDK license is accepted only through the variable above.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BASE="${1:-${RUNNER_TOOL_CACHE:?pass a directory or run inside a workflow}/latchet-android}"
mkdir -p "$BASE"
BASE=$(cd "$BASE" && pwd)

JDK_BASE="https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2"
case "$(uname -s)" in
    Darwin)
        JDK_URL="$JDK_BASE/OpenJDK17U-jdk_aarch64_mac_hotspot_17.0.21.1_2.tar.gz"
        JDK_SHA256="2a88ccb044a8fb00957be93245da6357c11b55717511509d147cbcc5d93b2109"
        JDK_HOME_SUFFIX="Contents/Home"
        ;;
    *)
        JDK_URL="$JDK_BASE/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz"
        JDK_SHA256="0b0ac5eab6db6abaec68c9913bcddb31321e5da411c45073d520d9c125e6f7b4"
        JDK_HOME_SUFFIX=""
        ;;
esac
JDK_DIR="jdk-17.0.21.1+2"
GRADLE_VERSION=8.10.2
GRADLE_SHA256=31c55713e40233a8303827ceb42ca48a47267a0ad4bab9177123121e71524c26

fetch() { # URL SHA256 FILE
    curl -fsSL -o "$3" "$1"
    echo "$2  $3" | { sha256sum -c - 2>/dev/null || shasum -a 256 -c -; } >/dev/null
}

# Rust: the shared script installs the pinned channel under the runner
# directory and exports its environment; the Android targets go on top.
"$ROOT/scripts/apple-toolchain.sh" "$BASE/rust"
RUSTUP_HOME="$BASE/rust/rustup" CARGO_HOME="$BASE/rust/cargo" \
    "$BASE/rust/cargo/bin/rustup" target add aarch64-linux-android x86_64-linux-android

JDK_HOME="$BASE/jdk/$JDK_DIR${JDK_HOME_SUFFIX:+/$JDK_HOME_SUFFIX}"
if [ ! -d "$JDK_HOME" ]; then
    work=$(mktemp -d)
    mkdir -p "$BASE/jdk"
    fetch "$JDK_URL" "$JDK_SHA256" "$work/jdk.tar.gz"
    tar -xzf "$work/jdk.tar.gz" -C "$BASE/jdk"
    rm -rf "$work"
fi
export JAVA_HOME="$JDK_HOME"

if [ ! -x "$BASE/gradle-$GRADLE_VERSION/bin/gradle" ]; then
    work=$(mktemp -d)
    fetch "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" "$GRADLE_SHA256" "$work/gradle.zip"
    unzip -q "$work/gradle.zip" -d "$BASE"
    rm -rf "$work"
fi

export ANDROID_HOME="$BASE/sdk"
mkdir -p "$ANDROID_HOME"
"$ROOT/bindings/kotlin/lab/android-sdk.sh"

if [ -n "${GITHUB_ENV:-}" ]; then
    {
        echo "JAVA_HOME=$JAVA_HOME"
        echo "ANDROID_HOME=$ANDROID_HOME"
        echo "ANDROID_SDK_ROOT=$ANDROID_HOME"
        echo "ANDROID_NDK_HOME=$ANDROID_HOME/ndk/27.2.12479018"
        echo "GRADLE_USER_HOME=$BASE/gradle-home"
        echo "CARGO_TARGET_DIR=$BASE/target-android"
    } >> "$GITHUB_ENV"
    {
        echo "$BASE/gradle-$GRADLE_VERSION/bin"
        echo "$JAVA_HOME/bin"
        echo "$ANDROID_HOME/platform-tools"
        echo "$ANDROID_HOME/emulator"
        echo "$ANDROID_HOME/cmdline-tools/latest/bin"
    } >> "$GITHUB_PATH"
fi
"$JAVA_HOME/bin/java" -version
