#!/usr/bin/env bash
# Installs the Android SDK pieces the Kotlin binding needs into $ANDROID_HOME:
# the command line tools, platform 34, build tools, the NDK, the emulator and a
# system image (x86_64 on Linux, arm64-v8a on macOS: the host's own architecture,
# so the emulator can use hardware acceleration).
#
# Usage: LATCHET_ACCEPT_ANDROID_LICENSES=yes bindings/kotlin/lab/android-sdk.sh
#
# Run it inside the Kotlin lab image with $ANDROID_HOME on a persistent volume;
# a second run finds everything in place and downloads nothing. The downloads
# are under the Android SDK license (https://developer.android.com/studio/terms),
# which is why the caller has to accept it explicitly.
set -euo pipefail

case "$(uname -s)" in
    Darwin)
        TOOLS_URL="https://dl.google.com/android/repository/commandlinetools-mac-11076708_latest.zip"
        TOOLS_SHA256="7bc5c72ba0275c80a8f19684fb92793b83a6b5c94d4d179fc5988930282d7e64"
        IMAGE_ABI=arm64-v8a
        ;;
    *)
        TOOLS_URL="https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
        TOOLS_SHA256="2d2d50857e4eb553af5a6dc3ad507a17adf43d115264b1afc116f95c92e5e258"
        IMAGE_ABI=x86_64
        ;;
esac
NDK_VERSION="27.2.12479018"
PACKAGES=(
    "platform-tools"
    "platforms;android-34"
    "build-tools;34.0.0"
    "ndk;${NDK_VERSION}"
)
if [ "${LATCHET_ANDROID_BUILD_ONLY:-}" != 1 ]; then
    PACKAGES+=("emulator" "system-images;android-34;default;${IMAGE_ABI}")
fi

if [ "${LATCHET_ACCEPT_ANDROID_LICENSES:-}" != yes ]; then
    echo "android-sdk.sh: set LATCHET_ACCEPT_ANDROID_LICENSES=yes to accept the Android SDK license" >&2
    exit 2
fi
: "${ANDROID_HOME:?set ANDROID_HOME}"

SDKMANAGER="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
if [ ! -x "$SDKMANAGER" ]; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    curl -fsSL -o "$work/tools.zip" "$TOOLS_URL"
    echo "$TOOLS_SHA256  $work/tools.zip" | { sha256sum -c - 2>/dev/null || shasum -a 256 -c -; }
    mkdir -p "$ANDROID_HOME/cmdline-tools"
    unzip -q "$work/tools.zip" -d "$work/unpacked"
    rm -rf "$ANDROID_HOME/cmdline-tools/latest"
    mv "$work/unpacked/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest"
fi

yes | "$SDKMANAGER" --licenses >/dev/null || true
"$SDKMANAGER" "${PACKAGES[@]}"
echo "android-sdk: installed into $ANDROID_HOME (NDK $NDK_VERSION)"
