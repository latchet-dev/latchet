#!/usr/bin/env bash
# Relay forwarding capacity: how much one relay core moves.
#
# Usage: lab/relay-capacity.sh
#
# Starts the control plane without its embedded relay, a standalone relay with
# the conservative per-session limits raised (so the rate limit is not what is
# being measured), a listener on node_b and a dialer on node_e behind a second
# symmetric NAT. Measures the forwarded throughput and the relay process's CPU
# time, then reports Mbit/s and packets/s per core of relay CPU.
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
OUT="$ROOT_DIR/.scratch"
BYTES="${RELAY_CAPACITY_BYTES:-67108864}"
ROUNDS="${RELAY_CAPACITY_ROUNDS:-3}"

cleanup() {
    local service
    for service in node_wan node_b node_e; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

relay_cpu_seconds() {
    lab_compose exec -T node_wan sh -c "pid=\$(pgrep -f '^/latchet-target/.*/latchet-relay' | head -1); [ -n \"\$pid\" ] && awk '{print \$14 + \$15}' /proc/\$pid/stat" 2>/dev/null | tr -d '\r' | head -1
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1 || { echo "the lab topology did not come up" >&2; exit 1; }
for service in node_wan node_b node_e; do
    lab_stop_helpers "$service"
    lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/server.log /tmp/listen.log >/dev/null 2>&1 || true
done

init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --relay 0.0.0.0:7301 --no-relay --advertise ${LAB_NET_WAN}.20 --relay-packets-per-second 200000 --relay-bytes-per-second 50000000 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
SERVER_KEY="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["server_key"])' 2>/dev/null)"
[ -n "$TOKEN" ] && [ -n "$SERVER_KEY" ] || { echo "server init failed" >&2; exit 1; }
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
# The standalone relay authenticates against this network's server key; the
# shared secrets directory may hold a key from an earlier network.
printf '%s' "$SERVER_KEY" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/server.key'
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do lab_check node_wan test -S "$DATA/admin.sock" && break; sleep 0.5; done
lab_check node_wan test -S "$DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }
lab_relay_start r1 7301 >/dev/null || { echo "the relay did not start" >&2; exit 1; }
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name api --count 100000 --linger-ms 2000 >/tmp/listen.log 2>&1"
lab_wait_for_text node_b /tmp/listen.log "listening" 30 >/dev/null || { echo "the listener did not start" >&2; exit 1; }

: >"$OUT/relay-capacity.jsonl"
for _ in $(seq 1 "$ROUNDS"); do
    cpu_before="$(relay_cpu_seconds)"
    row="$(lab_compose_timeout 300 exec -T node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BENCH --mode measure --target api --port 8000 --bytes $BYTES --count 5 --name capacity" 2>/dev/null | grep -F '"event":"measure"' | tail -1)"
    cpu_after="$(relay_cpu_seconds)"
    python3 - "$row" "$cpu_before" "$cpu_after" "$BYTES" >>"$OUT/relay-capacity.jsonl" <<'PY'
import json
import sys

row_text, before, after, payload = sys.argv[1:5]
try:
    row = json.loads(row_text) if row_text.strip() else None
except ValueError:
    row = None
if row is None:
    print(json.dumps({"ok": False}, separators=(",", ":")))
    raise SystemExit
ticks = max(1, int(after) - int(before))
seconds = ticks / 100.0
bytes_total = int(row.get("sent_bytes", 0)) + int(row.get("received_bytes", 0))
# Two directions cross the relay; the payload per forwarded datagram is bounded
# by the relay's 1350 byte payload limit, so packets are estimated from bytes.
packets = bytes_total / 1200.0
print(json.dumps({
    "ok": True,
    "path": row.get("path_at_first_byte"),
    "mbit": round(bytes_total * 8.0 / 1_000_000.0 / max(0.001, row.get("transfer_secs", 1)), 2),
    "relay_cpu_seconds": round(seconds, 3),
    "relay_mbit_per_core": round(bytes_total * 8.0 / 1_000_000.0 / max(0.001, seconds), 1),
    "relay_packets_per_core": round(packets / max(0.001, seconds)),
}, separators=(",", ":")))
PY
    sleep 1
done

python3 - "$OUT/relay-capacity.jsonl" "$OUT/relay-capacity.json" <<'PY'
import json
import sys

rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
good = [row for row in rows if row.get("ok")]
def median(values):
    values = sorted(values)
    return values[len(values) // 2] if values else None
document = {
    "event": "relay-capacity",
    "rounds": rows,
    "relay_mbit_per_core_median": median([row["relay_mbit_per_core"] for row in good]),
    "relay_packets_per_core_median": median([row["relay_packets_per_core"] for row in good]),
    "conservative_limits_raised": True,
}
open(sys.argv[2], "w").write(json.dumps(document, indent=2) + "\n")
print(json.dumps(document, separators=(",", ":")))
PY
