#!/usr/bin/env bash
# Relay aggregate forwarding capacity: several concurrent relayed sessions.
#
# Usage: lab/relay-multistream.sh [PAIRS] [BYTES] [ROUNDS]
#
#   PAIRS   concurrent relayed transfers, each between its own listener on
#           node_b and its own dialer on node_e (default 4)
#   BYTES   echo payload per transfer (default 33554432)
#   ROUNDS  repetitions (default 3)
#
# Starts the control plane without its embedded relay, a standalone relay with
# the conservative per-session limits raised (so the rate limit is not what is
# being measured), one echo listener per pair behind the first symmetric NAT and
# one dialer per pair behind the second. Two symmetric NATs cannot punch a hole,
# so every transfer is forced through the relay.
#
# Every dialer joins, waits for its target and then blocks on a shared go file,
# so the measured windows start together; the aggregate figure divides the bytes
# of all transfers by the longest transfer, which understates rather than
# overstates the aggregate.
#
# Prints one JSON line with the per-round and median figures and writes
# target/lab-work/relay-multistream.json. Runs one bare TCP baseline on the same NAT
# path in the same run.
#
# The lab is shared: this script takes the lab lock itself (lab/lock.sh).
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

TARGET_DIR="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$TARGET_DIR/latchet-server"
LISTEN="$TARGET_DIR/node-listen"
BENCH="$TARGET_DIR/node-bench"
DATA=/tmp/srv
OUT="$LAB_WORK_DIR"
PAIRS="${1:-4}"
BYTES="${2:-33554432}"
ROUNDS="${3:-3}"
BASE_PORT=8000
# Raised per-session buckets: the specification's defaults (20000 packets/s,
# 25 MiB/s) carry an ordinary stream; this script raises them further to
# measure the forwarding capacity.
RAISED=(--session-packets-per-sec 200000 --session-packets-burst 200000
        --session-bytes-per-sec 50000000 --session-bytes-burst 50000000)
WAN=${LAB_NET_WAN}.20

cleanup() {
    local service
    for service in node_wan node_b node_e; do
        lab_stop_helpers "$service"
        # The dialers and the bare TCP baseline server are the helpers
        # lab_stop_helpers does not name.
        lab_compose exec -T "$service" pkill -9 -f '[n]ode-bench' >/dev/null 2>&1 || true
        lab_compose exec -T "$service" pkill -9 -f '[t]cp_echo.py' >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

relay_cpu_seconds() {
    lab_compose exec -T node_wan sh -c "pid=\$(pgrep -f '^/latchet-target/.*/latchet-relay' | head -1); [ -n \"\$pid\" ] && awk '{print \$14 + \$15}' /proc/\$pid/stat" 2>/dev/null | tr -d '\r' | head -1
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1 || { echo '{"event":"relay-multistream","ok":false,"detail":"topology failed"}' ; exit 1; }
for service in node_wan node_b node_e; do
    lab_stop_helpers "$service"
    lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/server.log /tmp/listen-*.log /tmp/bench-*.log >/dev/null 2>&1 || true
done

init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --relay 0.0.0.0:7301 --no-relay --advertise "$WAN" --relay-packets-per-second 200000 --relay-bytes-per-second 50000000 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
SERVER_KEY="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["server_key"])' 2>/dev/null)"
[ -n "$TOKEN" ] && [ -n "$SERVER_KEY" ] || { echo '{"event":"relay-multistream","ok":false,"detail":"server init failed"}'; exit 1; }
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
printf '%s' "$SERVER_KEY" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/server.key'
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do lab_check node_wan test -S "$DATA/admin.sock" && break; sleep 0.5; done
lab_check node_wan test -S "$DATA/admin.sock" || { echo '{"event":"relay-multistream","ok":false,"detail":"no admin socket"}'; exit 1; }
lab_relay_start r1 7301 "${RAISED[@]}" >/dev/null || { echo '{"event":"relay-multistream","ok":false,"detail":"relay did not start"}'; exit 1; }

for i in $(seq 0 $((PAIRS - 1))); do
    port=$((BASE_PORT + i))
    lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port $port --name api$i --count 100000 --linger-ms 2000 >/tmp/listen-$i.log 2>&1"
    lab_wait_for_text node_b "/tmp/listen-$i.log" "listening" 30 >/dev/null || { echo "{\"event\":\"relay-multistream\",\"ok\":false,\"detail\":\"listener $i did not start\"}"; exit 1; }
done

# One bare TCP baseline on the same NAT path, measured in this run.
lab_exec_detached node_wan python3 /lab/tcp_echo.py server 9000
sleep 1
baseline="$(lab_compose exec -T node_b python3 /lab/tcp_echo.py client "$WAN" 9000 134217728 2>/dev/null | grep -E '^\{"event":"baseline' | tail -1)"

: >"$OUT/relay-multistream.jsonl"
for round in $(seq 1 "$ROUNDS"); do
    lab_compose exec -T node_e sh -c "rm -f /tmp/v9-go /tmp/v9-ready-*" >/dev/null 2>&1
    for i in $(seq 0 $((PAIRS - 1))); do
        port=$((BASE_PORT + i))
        lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BENCH --mode measure --target api$i --port $port --bytes $BYTES --count 3 --name multi$round-$i --ready-file /tmp/v9-ready-$i --go-file /tmp/v9-go >/tmp/bench-$i.log 2>&1"
    done
    # Wait until every dialer has joined and seen its target, then release them
    # together.
    deadline=$((SECONDS + 120))
    started=$SECONDS
    ready=0
    while [ "$SECONDS" -lt "$deadline" ]; do
        ready="$(lab_compose exec -T node_e sh -c 'ls /tmp/v9-ready-* 2>/dev/null | wc -l' | tr -d '\r')"
        [ "${ready:-0}" -ge "$PAIRS" ] && break
        # A dialer that gave up before announcing itself ends the wait instead
        # of burning the whole deadline; the round then reports fewer streams.
        # The first seconds are a grace period, while the exec sessions are
        # still being created and do not all show up in the process table yet.
        if [ "$((SECONDS - started))" -ge 5 ]; then
            alive="$(lab_compose exec -T node_e sh -c "pgrep -f '^/latchet-target/.*/node-bench --mode measure' | wc -l" | tr -d '\r')"
            [ "${alive:-0}" -lt "$PAIRS" ] && break
        fi
        sleep 0.2
    done
    cpu_before="$(relay_cpu_seconds)"
    lab_compose exec -T node_e sh -c ': > /tmp/v9-go' >/dev/null 2>&1
    # Wait until no dialer is running any more; a dialer that failed exits
    # without a result, and the round then reports fewer streams.
    deadline=$((SECONDS + 240))
    while [ "$SECONDS" -lt "$deadline" ]; do
        running="$(lab_compose exec -T node_e sh -c "pgrep -f '^/latchet-target/.*/node-bench --mode measure' | wc -l" | tr -d '\r')"
        [ "${running:-0}" -eq 0 ] && break
        sleep 0.2
    done
    sleep 0.3
    cpu_after="$(relay_cpu_seconds)"
    rows="$(lab_compose exec -T node_e sh -c 'grep -h "\"event\":\"measure\"" /tmp/bench-*.log' | tr -d '\r')"
    python3 - "$rows" "$round" "$cpu_before" "$cpu_after" "$PAIRS" >>"$OUT/relay-multistream.jsonl" <<'PY'
import json
import sys

text, round_text, before, after, pairs = sys.argv[1:6]
rows = []
for line in text.splitlines():
    line = line.strip()
    if not line:
        continue
    try:
        rows.append(json.loads(line))
    except ValueError:
        pass
if len(rows) < int(pairs):
    print(json.dumps({"ok": False, "round": int(round_text), "streams": len(rows)}, separators=(",", ":")))
    raise SystemExit
bytes_total = sum(int(row.get("sent_bytes", 0)) + int(row.get("received_bytes", 0)) for row in rows)
# The longest transfer bounds the concurrent window: the slowest stream still
# ran while every other one did, so the aggregate is never overstated.
window = max(float(row.get("transfer_secs", 0.0)) for row in rows)
mbit = bytes_total * 8.0 / 1_000_000.0 / max(0.001, window)
def ticks(text):
    try:
        return int(text)
    except (TypeError, ValueError):
        return 0

# The relay CPU is advisory; an unreadable sample must not lose the round.
seconds = max(1, ticks(after) - ticks(before)) / 100.0
paths = sorted({row.get("path_at_first_byte") for row in rows})
print(json.dumps({
    "ok": True,
    "round": int(round_text),
    "streams": len(rows),
    "aggregate_mbit_per_sec": round(mbit, 2),
    "per_stream_mbit_per_sec": [round(float(row.get("echo_mbit_per_sec", 0.0)), 2) for row in rows],
    "window_secs": round(window, 3),
    "relay_cpu_seconds": round(seconds, 3),
    "relay_mbit_per_core": round(bytes_total * 8.0 / 1_000_000.0 / max(0.001, seconds), 1),
    "paths": paths,
}, separators=(",", ":")))
PY
    sleep 1
done

python3 - "$OUT/relay-multistream.jsonl" "$OUT/relay-multistream.json" "$PAIRS" "$ROUNDS" "$BYTES" "$baseline" <<'PY'
import json
import sys

rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
pairs, rounds, payload, baseline = sys.argv[3:7]
good = [row for row in rows if row.get("ok")]
def median(values):
    values = sorted(values)
    return values[len(values) // 2] if values else None
try:
    baseline_row = json.loads(baseline) if baseline.strip() else None
except ValueError:
    baseline_row = None
document = {
    "event": "relay-multistream",
    "pairs": int(pairs),
    "rounds_requested": int(rounds),
    "bytes_per_stream": int(payload),
    "raised_session_limits": {"packets_per_sec": 200000, "bytes_per_sec": 50000000},
    "note": "aggregate = bytes of every stream divided by the longest stream window",
    "rounds": rows,
    "aggregate_mbit_per_sec_median": median([row["aggregate_mbit_per_sec"] for row in good]),
    "relay_mbit_per_core_median": median([row["relay_mbit_per_core"] for row in good]),
    "bare_tcp_nat_baseline": baseline_row,
    "ok": len(good) == int(rounds),
}
open(sys.argv[2], "w").write(json.dumps(document, indent=2) + "\n")
print(json.dumps(document, separators=(",", ":")))
PY
