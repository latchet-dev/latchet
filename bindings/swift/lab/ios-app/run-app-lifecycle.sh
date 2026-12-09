#!/usr/bin/env bash
# Builds and installs a minimal UIKit iOS app inside the booted simulator, moves
# it to the background by opening Settings, holds it there, brings the same app
# process back to the foreground, and verifies Latchet connectivity recovers.
#
# Usage: SIMULATOR_UDID=... LATCHET_JOIN=... bindings/swift/lab/ios-app/run-app-lifecycle.sh
set -euo pipefail

: "${SIMULATOR_UDID:?set SIMULATOR_UDID}"
: "${LATCHET_JOIN:?set LATCHET_JOIN}"

APP_DIR=$(cd "$(dirname "$0")" && pwd)
SWIFT_DIR=$(cd "$APP_DIR/../.." && pwd)
BUNDLE_ID="dev.latchet.DevApp"
HOLD_SECS="${LATCHET_APP_HOLD_SECS:-15}"
WORK=$(mktemp -d "${RUNNER_TEMP:-/tmp}/latchet-ios-app.XXXXXX")
APP="$WORK/LatchetDevApp.app"
XCF_SIM="$SWIFT_DIR/Latchet.xcframework/ios-arm64_x86_64-simulator"
[ -d "$XCF_SIM" ] || { echo "run-app-lifecycle: missing $XCF_SIM" >&2; exit 1; }

cleanup() {
    xcrun simctl terminate "$SIMULATOR_UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
    xcrun simctl uninstall "$SIMULATOR_UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$APP"
cp "$APP_DIR/Info.plist" "$APP/Info.plist"

ARCH=$(uname -m)
TARGET="${ARCH}-apple-ios15.0-simulator"
xcrun --sdk iphonesimulator swiftc \
    -target "$TARGET" \
    -whole-module-optimization \
    -module-name Latchet \
    -emit-module \
    -emit-module-path "$WORK/Latchet.swiftmodule" \
    -emit-object \
    -parse-as-library \
    -O \
    -I "$XCF_SIM/Headers" \
    "$SWIFT_DIR/Sources/Latchet/"*.swift \
    -o "$WORK/Latchet.o"

xcrun --sdk iphonesimulator swiftc \
    -target "$TARGET" \
    -module-name LatchetDevApp \
    -parse-as-library \
    -O \
    -I "$WORK" \
    -I "$XCF_SIM/Headers" \
    -L "$XCF_SIM" \
    -llatchet_ffi \
    -framework UIKit \
    -framework Foundation \
    -framework Security \
    -framework CoreFoundation \
    -lc++ \
    "$APP_DIR/App.swift" \
    "$WORK/Latchet.o" \
    -o "$APP/LatchetDevApp"

codesign --force --sign - "$APP"
xcrun simctl install "$SIMULATOR_UDID" "$APP"

OTHER_APP=$(python3 - "$SIMULATOR_UDID" <<'PY'
import subprocess, sys
raw = subprocess.check_output(["xcrun", "simctl", "listapps", sys.argv[1]], text=True)
for candidate in ("com.apple.Preferences", "com.apple.mobilesafari", "com.apple.Maps"):
    if candidate in raw:
        print(candidate)
        sys.exit(0)
print("com.apple.Preferences")
PY
)
echo "ios-app: background switch target=$OTHER_APP"

wait_for_log() { # LOG_FILE PATTERN TIMEOUT_SECS
    local file="$1" pat="$2" deadline=$((SECONDS + $3))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if grep -q "$pat" "$file" 2>/dev/null; then
            return 0
        fi
        if grep -q "EVENT:error" "$file" 2>/dev/null; then
            echo "ios-app: app reported error:" >&2
            cat "$file" >&2
            return 1
        fi
        sleep 0.25
    done
    echo "ios-app: timed out waiting for $pat in $file" >&2
    cat "$file" >&2 || true
    xcrun simctl spawn "$SIMULATOR_UDID" log show --last 2m --predicate 'process == "LatchetDevApp"' >&2 || true
    return 1
}

if [ -n "${LATCHET_NET_PROXY_ADMIN:-}" ]; then
    curl -fsS "${LATCHET_NET_PROXY_ADMIN}/fault?mode=pass" >/dev/null || true
fi

for mode in default background silent; do
    xcrun simctl terminate "$SIMULATOR_UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
    sleep 1
    out=$(
        SIMCTL_CHILD_LATCHET_JOIN="$LATCHET_JOIN" \
        SIMCTL_CHILD_LATCHET_ECHO_TARGET="${LATCHET_ECHO_TARGET:-rustecho}" \
        SIMCTL_CHILD_LATCHET_ECHO_PORT="${LATCHET_ECHO_PORT:-9100}" \
        SIMCTL_CHILD_LATCHET_POWER_MODE="$mode" \
        xcrun simctl launch "$SIMULATOR_UDID" "$BUNDLE_ID"
    )
    pid1=$(printf '%s' "$out" | awk -F': ' '{print $2}' | tr -d '[:space:]')
    [ -n "$pid1" ] || { echo "ios-app: failed to launch ($out)" >&2; exit 1; }

    data_dir=$(xcrun simctl get_app_container "$SIMULATOR_UDID" "$BUNDLE_ID" data)
    log_file="$data_dir/Documents/dev1.log"
    wait_for_log "$log_file" "EVENT:ready" 60

    xcrun simctl launch "$SIMULATOR_UDID" "$OTHER_APP" >/dev/null
    wait_for_log "$log_file" "EVENT:did_enter_background" 30
    if [ "$mode" = silent ]; then
        wait_for_log "$log_file" "EVENT:paused" 10
    fi
    sleep "$HOLD_SECS"

    fg_out=$(xcrun simctl launch "$SIMULATOR_UDID" "$BUNDLE_ID")
    pid2=$(printf '%s' "$fg_out" | awk -F': ' '{print $2}' | tr -d '[:space:]')
    if [ "$pid1" != "$pid2" ]; then
        echo "ios-app: process relaunched instead of resuming (pid1=$pid1 pid2=$pid2)" >&2
        cat "$log_file" >&2 || true
        exit 1
    fi

    wait_for_log "$log_file" "EVENT:recovered" 60
    echo "ios-app [$mode] pid1=$pid1 pid2=$pid2:"
    sed 's/^/  /' "$log_file"
    xcrun simctl terminate "$SIMULATOR_UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
done
