#!/usr/bin/env bash
# Soak test: 30 minutes of traffic while other nodes join and leave, with no
# panic and bounded resident memory in the long running processes.
#
# Usage: lab/soak.sh            (30 minutes, the acceptance duration)
#        SOAK_SECONDS=120 lab/soak.sh   (short smoke run of the same code)
#
# Prints one JSON line: {"event":"soak",...} with the node's own report, the RSS
# growth of every long running process and the panic count from all logs.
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
WAITNODE="$TARGET_DIR/node-wait"
DATA="/tmp/srv"
SECONDS_TO_RUN="${SOAK_SECONDS:-1800}"
SECRETS="$LAB_SECRETS_DIR"
CHURN_CONTAINERS=(node_b node_b2 node_c node_c2 node_d node_e node_f)
churn_index=0

cleanup() {
    local service
    for service in node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

# Match the binary's own command line, which starts with the mounted path. The
# "sh -c" wrapper that starts a helper also contains the name, and its RSS says
# nothing about the helper.
rss_kb() {
    lab_compose exec -T "$1" sh -c "pid=\$(pgrep -f '^$2' | head -1); [ -n \"\$pid\" ] && awk '/VmRSS/ {print \$2}' /proc/\$pid/status" 2>/dev/null | tr -d '\r' | head -1
}

if [ "${LAB_SKIP_RESET:-}" != "1" ]; then
    lab/down.sh >/dev/null 2>&1 || true
    lab/up.sh --no-check >/dev/null 2>&1 || { echo "the lab topology did not come up" >&2; exit 1; }
fi
mkdir -p "$SECRETS"
for service in node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f; do
    lab_stop_helpers "$service"
    lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/server.log /tmp/listen.log /tmp/soak.log >/dev/null 2>&1 || true
done

init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
if [ -z "$TOKEN" ]; then
    echo "server init failed" >&2
    exit 1
fi
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    lab_check node_wan test -S "$DATA/admin.sock" && break
    sleep 0.5
done
lab_check node_wan test -S "$DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 >/dev/null || { echo "the embedded relay did not start" >&2; exit 1; }

lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name api --count 100000 --linger-ms 2000 >/tmp/listen.log 2>&1"
lab_wait_for_text node_a /tmp/listen.log "listening" 30 >/dev/null || { echo "the listener did not start" >&2; exit 1; }

lab_exec_detached node_a2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BENCH --mode soak --target api --port 8000 --seconds $SECONDS_TO_RUN --name soak >/tmp/soak.log 2>&1"

# Give the soak node time to join before the baseline sample.
sleep 10
server_start_rss="$(rss_kb node_wan '/latchet-target/.*/latchet-server')"
listener_start_rss="$(rss_kb node_a '/latchet-target/.*/node-listen')"
node_start_rss="$(rss_kb node_a2 '/latchet-target/.*/node-bench --mode soak')"

deadline=$((SECONDS + SECONDS_TO_RUN + 60))
last_churn=$SECONDS
while [ "$SECONDS" -lt "$deadline" ]; do
    if ! lab_check node_a2 sh -c "pgrep -f 'node-bench --mode soak' >/dev/null"; then
        break
    fi
    # Start and stop a short lived node on a rotating container every 90 s.
    if [ $((SECONDS - last_churn)) -ge 90 ]; then
        service="${CHURN_CONTAINERS[$((churn_index % ${#CHURN_CONTAINERS[@]}))]}"
        churn_index=$((churn_index + 1))
        last_churn=$SECONDS
        lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 45 $WAITNODE --name churn$RANDOM --interval-ms 5000 --seconds 40 >/tmp/churn.log 2>&1"
    fi
    sleep 5
done

# Wait for the soak report to be written, then pick its JSON line on the host.
for _ in $(seq 1 30); do
    lab_compose exec -T node_a2 sh -c 'cat /tmp/soak.log' >"$SECRETS/soak.log" 2>/dev/null || true
    [ -s "$SECRETS/soak.log" ] && grep -q '"event": "soak"\|"event":"soak"' "$SECRETS/soak.log" && break
    sleep 1
done
soak_line="$(python3 -c 'import json, sys
line = None
for raw in open(sys.argv[1], errors="replace"):
    raw = raw.strip()
    if not raw.startswith("{"):
        continue
    try:
        row = json.loads(raw)
    except ValueError:
        continue
    if row.get("event") == "soak":
        line = raw
print(line or "")' "$SECRETS/soak.log" 2>/dev/null)"
server_end_rss="$(rss_kb node_wan '/latchet-target/.*/latchet-server')"
listener_end_rss="$(rss_kb node_a '/latchet-target/.*/node-listen')"
node_end_rss="$(rss_kb node_a2 '/latchet-target/.*/node-bench --mode soak')"

panics=0
for service in node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f; do
    count="$(lab_compose exec -T "$service" sh -c "grep -c 'panicked at' /tmp/*.log 2>/dev/null | awk -F: '{sum += \$NF} END {print sum + 0}'" 2>/dev/null | tr -d '\r' | head -1)"
    panics=$((panics + ${count:-0}))
done

python3 - "$soak_line" "$SECONDS_TO_RUN" "$panics" "$server_start_rss" "$server_end_rss" "$listener_start_rss" "$listener_end_rss" "$node_start_rss" "$node_end_rss" <<'PY'
import json
import sys

(soak_line, seconds, panics, server_start, server_end,
 listener_start, listener_end, node_start, node_end) = sys.argv[1:10]
try:
    soak = json.loads(soak_line) if soak_line.strip() else {}
except ValueError:
    soak = {}


def growth(start, end):
    try:
        start_value, end_value = int(start), int(end)
    except (TypeError, ValueError):
        return None
    if start_value <= 0:
        return None
    return round((end_value - start_value) / start_value * 100.0, 2)


document = {
    "event": "soak",
    "seconds": int(seconds),
    "iterations": soak.get("iterations"),
    "errors": soak.get("errors"),
    "panics": int(panics),
    "node_rss_start_kb": int(node_start) if node_start else None,
    "node_rss_end_kb": int(node_end) if node_end else None,
    "node_rss_growth_percent": growth(node_start, node_end),
    "server_rss_start_kb": int(server_start) if server_start else None,
    "server_rss_end_kb": int(server_end) if server_end else None,
    "server_rss_growth_percent": growth(server_start, server_end),
    "listener_rss_start_kb": int(listener_start) if listener_start else None,
    "listener_rss_end_kb": int(listener_end) if listener_end else None,
    "listener_rss_growth_percent": growth(listener_start, listener_end),
    "soak_report": soak or None,
}
print(json.dumps(document))
PY
