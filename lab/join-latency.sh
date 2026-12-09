#!/usr/bin/env bash
# How long one new node needs to see an existing 500 node network.
#
# Usage: CONVERGENCE_NODES=500 lab/join-latency.sh
#
# The plan's convergence gate is about a new node joining an established
# network. lab/convergence.sh measures the stricter cold start (500 nodes at
# once); this script measures the gate itself: start the network, let it settle,
# then start one more node and time it until its network map lists every peer.
#
# Prints one JSON line: {"event":"join-latency",...}.
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

TARGET_DIR="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$TARGET_DIR/latchet-server"
WAITNODE="$TARGET_DIR/node-wait"
DRIVER="/lab/convergence_driver.py"
PROBE="/lab/join_probe.py"
DATA="/tmp/srv"
NODES="${CONVERGENCE_NODES:-500}"
CONTAINERS=(node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f)
PER_CONTAINER=$(( (NODES + ${#CONTAINERS[@]} - 1) / ${#CONTAINERS[@]} ))
REGISTRATION_PER_MINUTE="${CONVERGENCE_REGISTRATION_PER_MINUTE:-200}"
MAX_UNREGISTERED="${CONVERGENCE_MAX_UNREGISTERED:-1024}"
SETTLE_SECONDS="${JOIN_SETTLE_SECONDS:-90}"
SECRETS="$LAB_SECRETS_DIR"

cleanup() {
    local service
    for service in "${CONTAINERS[@]}"; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[n]ode-wait' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

if [ "${LAB_SKIP_RESET:-}" != "1" ]; then
    lab/down.sh >/dev/null 2>&1 || true
    lab/up.sh --no-check >/dev/null 2>&1 || { echo "the lab topology did not come up" >&2; exit 1; }
fi
mkdir -p "$SECRETS"
rm -f "$SECRETS"/join-*.json
for service in "${CONTAINERS[@]}"; do
    lab_stop_helpers "$service"
done

lab_compose exec -T node_wan rm -rf "$DATA" /tmp/server.log >/dev/null 2>&1 || true
init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
if [ -z "$TOKEN" ]; then
    echo "server init failed" >&2
    exit 1
fi
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run --registration-attempts-per-minute $REGISTRATION_PER_MINUTE --max-unregistered $MAX_UNREGISTERED >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    lab_check node_wan test -S "$DATA/admin.sock" && break
    sleep 0.5
done
lab_check node_wan test -S "$DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }

# Baseline network. The driver's readiness counter is not needed here: it just
# keeps every node alive for the hold window while the network settles.
start_at_ms=$(( $(date +%s%3N) + 3000 ))
index=0
for service in "${CONTAINERS[@]}"; do
    lab_exec_detached "$service" python3 "$DRIVER" \
        --binary "$WAITNODE" \
        --count "$PER_CONTAINER" \
        --prefix "b${index}" \
        --start-at-ms "$start_at_ms" \
        --peers 0 \
        --hold-seconds 240 \
        --token-file /lab-secrets/join.token \
        --out "/lab-secrets/join-${index}.json" >/dev/null 2>&1
    index=$((index + 1))
done

# Let the network settle: 500 nodes at once converge in about 16 s (the cold
# start measurement), and this wait is deliberately longer so the joiner meets a
# stable network.
# Wait until the control plane reports every baseline node online, so the joiner
# really meets a ${NODES} node network rather than one still forming.
echo "join-latency: waiting for the ${NODES} node network (up to ${SETTLE_SECONDS}s)" >&2
online=0
deadline=$((SECONDS + SETTLE_SECONDS))
while [ "$SECONDS" -lt "$deadline" ]; do
    online="$(lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin node list --json 2>/dev/null | python3 -c 'import json,sys
try:
    nodes = json.load(sys.stdin).get("nodes", [])
except ValueError:
    nodes = []
print(sum(1 for node in nodes if node.get("online")))' 2>/dev/null)"
    case "$online" in ""|*[!0-9]*) online=0 ;; esac
    [ "${online:-0}" -ge "$NODES" ] && break
    sleep 1
done
echo "join-latency: baseline online nodes: ${online:-0}" >&2
if [ "${online:-0}" -lt "$NODES" ]; then
    echo "the baseline network did not reach ${NODES} online nodes" >&2
    exit 1
fi

# One new node on the server's own container (spare CPU, and it is not part of
# the baseline count).
join_json="$(lab_compose exec -T node_wan sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) python3 $PROBE --binary $WAITNODE --name joiner --peers $NODES --timeout-seconds 30" 2>&1 | grep -E '^\{"event":"join"' | tail -1)"
if [ -z "$join_json" ]; then
    echo "the joiner produced no result" >&2
    exit 1
fi
echo "join-latency: joiner says $join_json" >&2

python3 - "$join_json" "$NODES" <<'PY'
import json
import sys

row = json.loads(sys.argv[1])
nodes = int(sys.argv[2])
join_ms = row.get("join_ms")
document = {
    "event": "join-latency",
    "nodes": nodes,
    "join_ms": join_ms,
    "peers_seen_max": row.get("peers_seen_max"),
    "seconds_to_join": round(join_ms / 1000.0, 2) if join_ms is not None else None,
    "ok": join_ms is not None and join_ms <= 15000,
}
print(json.dumps(document, separators=(",", ":")))
sys.exit(0 if document["ok"] else 1)
PY
