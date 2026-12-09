#!/usr/bin/env bash
# Hourly alternating UDP vs TCP-fallback transport probe runner.
#
# Runs one measurement cycle per configured target & direction across
# direct-udp, relay-udp, and relay-tcp, flipping the order between even and odd
# UTC hours so temporal drift never biases one transport over another.
#
# Usage:
#   scripts/transport-probe/run-hourly.sh [ENV_FILE]
set -euo pipefail

if [ "$#" -gt 1 ]; then
    echo "Usage: $0 [ENV_FILE]" >&2
    exit 2
fi

if [ "$#" -eq 1 ]; then
    # shellcheck disable=SC1090
    source "$1"
fi

: "${LATCHET_JOIN:?LATCHET_JOIN must be set (via env or ENV_FILE)}"
PROBE_TARGET="${PROBE_TARGET:-probe-listener}"
PROBE_PORT="${PROBE_PORT:-18000}"
PROBE_HOST="${PROBE_HOST:-$(hostname -s 2>/dev/null || hostname)}"
PROBE_NETWORK="${PROBE_NETWORK:-$PROBE_HOST}"
PROBE_MODES="${PROBE_MODES:-direct-udp relay-udp relay-tcp}"
PROBE_DIRECTIONS="${PROBE_DIRECTIONS:-upload download}"
PROBE_SECONDS="${PROBE_SECONDS:-8}"
PROBE_MAX_BYTES="${PROBE_MAX_BYTES:-33554432}"
PROBE_SAMPLE_MS="${PROBE_SAMPLE_MS:-200}"
PROBE_PING_COUNT="${PROBE_PING_COUNT:-15}"
PROBE_WAIT_PEER_SECS="${PROBE_WAIT_PEER_SECS:-30}"
PROBE_WAIT_PATH_SECS="${PROBE_WAIT_PATH_SECS:-8}"
PROBE_STATE_DIR="${PROBE_STATE_DIR:-${HOME}/.local/state/latchet-transport-probe/state}"
PROBE_DATA_DIR="${PROBE_DATA_DIR:-${HOME}/.local/state/latchet-transport-probe/data}"
PROBE_BIN="${PROBE_BIN:-latchet-transport-probe}"
PROBE_INTER_GAP_SECS="${PROBE_INTER_GAP_SECS:-2}"

if [ ! -x "$PROBE_BIN" ] && ! command -v "$PROBE_BIN" >/dev/null 2>&1; then
    echo "probe binary not found or executable: $PROBE_BIN" >&2
    exit 1
fi

mkdir -p "$PROBE_STATE_DIR" "$PROBE_DATA_DIR/$PROBE_HOST"

# Portable lock across Linux & macOS via atomic mkdir so overlapping cron/timer ticks skip cleanly.
LOCK_DIR="$PROBE_STATE_DIR/.run.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    echo "run-hourly: lock $LOCK_DIR already held; skipping overlap" >&2
    exit 0
fi
trap 'rmdir "$LOCK_DIR" >/dev/null 2>&1 || true' EXIT

hour_utc="$(date -u +%H)"
day_utc="$(date -u +%Y-%m-%d)"
ts_compact="$(date -u +%Y%m%dT%H%M%SZ)"
cycle_id="${ts_compact}-${PROBE_HOST}"
out_file="${PROBE_DATA_DIR}/${PROBE_HOST}/${day_utc}.jsonl"

# Build mode list and reverse order on odd hours to counterbalance ordering effects.
read -r -a mode_arr <<<"$PROBE_MODES"
if [ "$((10#$hour_utc % 2))" -eq 1 ]; then
    rev_modes=()
    for ((i = ${#mode_arr[@]} - 1; i >= 0; i--)); do
        rev_modes+=("${mode_arr[$i]}")
    done
    mode_arr=("${rev_modes[@]}")
fi

read -r -a dir_arr <<<"$PROBE_DIRECTIONS"

export LATCHET_JOIN
failures=0
for dir in "${dir_arr[@]}"; do
    for mode in "${mode_arr[@]}"; do
        state_sub="$PROBE_STATE_DIR/${PROBE_HOST}-${mode}"
        mkdir -p "$state_sub"
        chmod 700 "$state_sub"
        node_name="probe-${PROBE_HOST}-${mode}"
        if ! "$PROBE_BIN" \
            --mode probe \
            --target "$PROBE_TARGET" \
            --port "$PROBE_PORT" \
            --name "$node_name" \
            --state-dir "$state_sub" \
            --transport "$mode" \
            --direction "$dir" \
            --seconds "$PROBE_SECONDS" \
            --max-bytes "$PROBE_MAX_BYTES" \
            --sample-ms "$PROBE_SAMPLE_MS" \
            --ping-count "$PROBE_PING_COUNT" \
            --wait-peer-secs "$PROBE_WAIT_PEER_SECS" \
            --wait-path-secs "$PROBE_WAIT_PATH_SECS" \
            --network-label "$PROBE_NETWORK" \
            --host-label "$PROBE_HOST" \
            --cycle-id "$cycle_id" \
            --out "$out_file"; then
            failures=$((failures + 1))
        fi
        if [ "$PROBE_INTER_GAP_SECS" -gt 0 ]; then
            sleep "$PROBE_INTER_GAP_SECS"
        fi
    done
done

echo "run-hourly: cycle=$cycle_id out=$out_file failures=$failures"
[ "$failures" -eq 0 ]
