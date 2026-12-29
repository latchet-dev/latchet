#!/usr/bin/env bash
# Host orchestrator for AndroidPowerAndRecoveryTest on an Android emulator.
# Synchronizes window boundaries, dumpsys batterystats, adb svc wifi/data toggles,
# and userspace proxy fault injection over ADB broadcasts.
#
# Usage: bindings/kotlin/lab/android-dev-suite.sh [WINDOW_SECONDS]
set -uo pipefail

: "${LATCHET_JOIN:?set LATCHET_JOIN}"
WINDOW_SECONDS="${1:-${LATCHET_POWER_WINDOW_SECS:-600}}"
if [[ ! "$WINDOW_SECONDS" =~ ^[1-9][0-9]*$ ]]; then
    printf 'Invalid WINDOW_SECONDS: %s. Pass a positive integer.\n' "$WINDOW_SECONDS" >&2
    exit 1
fi
ECHO_TARGET="${LATCHET_ECHO_TARGET:-rustecho}"
ECHO_PORT="${LATCHET_ECHO_PORT:-9100}"
MULTI_ENDPOINT="${LATCHET_MULTI_ENDPOINT:-1}"
PROXY_ADMIN="${LATCHET_NET_PROXY_ADMIN:-http://127.0.0.1:17399}"
WORK="${RUNNER_TEMP:-/tmp}/latchet-android-dev"
mkdir -p "$WORK"
FIFO="$WORK/inst.fifo"
LOG="$WORK/inst.raw"
PKG="dev.latchet.test"

cleanup() {
    adb shell svc wifi enable >/dev/null 2>&1 || true
    adb shell svc data enable >/dev/null 2>&1 || true
    curl -fsS "$PROXY_ADMIN/fault?mode=pass" >/dev/null 2>&1 || true
    rm -f "$FIFO"
}
trap cleanup EXIT

send_phase() {
    adb shell am broadcast -a dev.latchet.test.SYNC -p "$PKG" --es phase "$1" >/dev/null
}

dump_batterystats() {
    local label="$1" uid
    echo "=== dumpsys batterystats ($label) ==="
    adb shell dumpsys batterystats "$PKG" 2>&1 | tr -d '\r' | head -n 90 || true
    uid=$(adb shell dumpsys package "$PKG" 2>/dev/null | tr -d '\r' | awk -F'[= ]' '/(appId|userId)=/{for(i=1;i<=NF;i++) if($i~/^(appId|userId)$/) {print $(i+1); exit}}' || true)
    if [ -n "$uid" ]; then
        echo "=== dumpsys batterystats checkin ($label uid=$uid) ==="
        adb shell dumpsys batterystats --checkin 2>/dev/null | tr -d '\r' | grep -E "^[0-9]+,${uid}," | head -n 40 || true
    fi
}

dump_connectivity() {
    local label="$1"
    echo "=== connectivity ($label) ==="
    adb shell ip route 2>&1 | tr -d '\r' || true
    adb shell dumpsys connectivity 2>&1 | tr -d '\r' | grep -E "NetworkAgentInfo|VALIDATED|CELLULAR|WIFI|ETHERNET" | head -n 12 || true
}

curl -fsS "$PROXY_ADMIN/fault?mode=pass" >/dev/null
adb shell svc wifi enable >/dev/null 2>&1 || true
adb shell svc data enable >/dev/null 2>&1 || true

rm -f "$FIFO" "$LOG"
mkfifo "$FIFO"

adb shell am instrument -w -r \
    -e class dev.latchet.AndroidPowerAndRecoveryTest \
    -e powerRecovery 1 \
    -e joinKey "$LATCHET_JOIN" \
    -e echoTarget "$ECHO_TARGET" \
    -e echoPort "$ECHO_PORT" \
    -e windowSeconds "$WINDOW_SECONDS" \
    -e multiEndpoint "$MULTI_ENDPOINT" \
    dev.latchet.test/androidx.test.runner.AndroidJUnitRunner > "$FIFO" 2>&1 &
inst_pid=$!

while IFS= read -r raw_line; do
    line=${raw_line%$'\r'}
    safe=${line//"$LATCHET_JOIN"/<token>}
    printf '%s\n' "$safe" >> "$LOG"
    case "$safe" in
        INSTRUMENTATION_STATUS:\ stream=*|INSTRUMENTATION_STATUS:\ current=*|INSTRUMENTATION_STATUS:\ id=*|INSTRUMENTATION_STATUS:\ numtests=*|INSTRUMENTATION_STATUS:\ class=*|INSTRUMENTATION_STATUS:\ test=*)
            continue
            ;;
    esac
    printf '%s\n' "$safe"

    if [[ "$safe" == INSTRUMENTATION_STATUS:\ power=* ]]; then
        payload=${safe#INSTRUMENTATION_STATUS: power=}
        case "$payload" in
            PKG:*)
                PKG=${payload#PKG:}
                ;;
            WAIT:bg_start)
                curl -fsS "$PROXY_ADMIN/reset" >/dev/null
                adb shell dumpsys batterystats --reset >/dev/null 2>&1 || true
                send_phase bg_start
                ;;
            WAIT:bg_end)
                echo "=== proxy stats (background) ==="
                curl -fsS "$PROXY_ADMIN/stats"
                echo
                dump_batterystats background
                send_phase bg_end
                ;;
            WAIT:silent_start)
                curl -fsS "$PROXY_ADMIN/reset" >/dev/null
                adb shell dumpsys batterystats --reset >/dev/null 2>&1 || true
                send_phase silent_start
                ;;
            WAIT:silent_end)
                echo "=== proxy stats (silent) ==="
                curl -fsS "$PROXY_ADMIN/stats"
                echo
                dump_batterystats silent
                send_phase silent_end
                ;;
            WAIT:disc_cut_*)
                adb shell svc wifi disable >/dev/null 2>&1 || true
                adb shell svc data disable >/dev/null 2>&1 || true
                dump_connectivity "$payload"
                send_phase "${payload#WAIT:}"
                ;;
            WAIT:disc_proxy_drop_*)
                curl -fsS "$PROXY_ADMIN/fault?mode=drop" >/dev/null
                send_phase "${payload#WAIT:}"
                ;;
            WAIT:disc_restore_*)
                adb shell svc wifi enable >/dev/null 2>&1 || true
                adb shell svc data enable >/dev/null 2>&1 || true
                curl -fsS "$PROXY_ADMIN/fault?mode=pass" >/dev/null
                send_phase "${payload#WAIT:}"
                ;;
            WAIT:net_switch_wifi_off)
                adb shell svc wifi disable >/dev/null 2>&1 || true
                adb shell svc data enable >/dev/null 2>&1 || true
                sleep 2
                dump_connectivity wifi_off
                send_phase net_switch_wifi_off
                ;;
            WAIT:net_switch_wifi_on)
                adb shell svc wifi enable >/dev/null 2>&1 || true
                sleep 2
                dump_connectivity wifi_on
                send_phase net_switch_wifi_on
                ;;
            WAIT:ep_cut_primary)
                curl -fsS "$PROXY_ADMIN/fault?mode=cut_primary" >/dev/null
                send_phase ep_cut_primary
                ;;
            WAIT:ep_cut_secondary)
                curl -fsS "$PROXY_ADMIN/fault?mode=cut_secondary" >/dev/null
                send_phase ep_cut_secondary
                ;;
            WAIT:ep_pass)
                curl -fsS "$PROXY_ADMIN/fault?mode=pass" >/dev/null
                send_phase ep_pass
                ;;
        esac
    fi
done < "$FIFO"

wait "$inst_pid" || true
grep -q '^OK (1 test)' "$LOG"
