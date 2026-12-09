#!/usr/bin/env bash
# How many bytes one network map push costs when a node joins a large network.
#
# Usage: lab/netmap-delta.sh
#        NETMAP_DELTA_NODES=2000 lab/netmap-delta.sh
#
# Starts the lab topology, brings up one control plane and NETMAP_DELTA_NODES
# node-wait processes spread over the ten lab containers, waits until they hold
# their control connections, then joins one extra node and reads the control
# plane's push statistics. A node that holds the previous map receives the
# change instead of the whole map, so the extra join should cost every online
# node a small delta rather than a full map.
#
# Prints one JSON line: the largest whole map frame before the join (bytes), the
# number of deltas and their size histogram produced by the join, and the upper
# bound of the median delta. The gate is a median at or below 2 KiB.
#
# The histogram is cumulative since the server started, so the script takes a
# sample before the join and reports the difference. Node-wait drives the public
# Rust SDK, and the server chooses the delivery form per connection.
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
DATA="/tmp/srv"
NODES="${NETMAP_DELTA_NODES:-2000}"
INTERVAL_MS="${NETMAP_DELTA_INTERVAL_MS:-1000}"
CONTAINERS=(node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f)
PER_CONTAINER=$(( (NODES + ${#CONTAINERS[@]} - 1) / ${#CONTAINERS[@]} ))
REGISTRATION_PER_MINUTE="${NETMAP_DELTA_REGISTRATION_PER_MINUTE:-100000}"
MAX_UNREGISTERED="${NETMAP_DELTA_MAX_UNREGISTERED:-4096}"
SECRETS="$LAB_SECRETS_DIR"
HOLD_SECONDS="${NETMAP_DELTA_HOLD_SECS:-$((NODES * 3 / 5 + 120))}"
# The gate this script reports against.
MEDIAN_LIMIT_BYTES=2048

cleanup() {
    local service
    for service in "${CONTAINERS[@]}"; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[n]ode-wait' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

admin_status() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin status 2>/dev/null
}

status_field() {
    # status_field <status json> <python expression over the document named s>
    python3 -c 'import json,sys
try:
    s = json.loads(sys.argv[1])
except (ValueError, IndexError):
    print(0)
    raise SystemExit
print(eval(sys.argv[2]))' "$1" "$2" 2>/dev/null || echo 0
}

if [ "${LAB_SKIP_RESET:-}" != "1" ]; then
    lab/down.sh >/dev/null 2>&1 || true
    lab/up.sh --no-check >/dev/null 2>&1 || { echo "the lab topology did not come up" >&2; exit 1; }
fi
mkdir -p "$SECRETS"
rm -f "$SECRETS"/conv-*.json
for service in "${CONTAINERS[@]}"; do
    lab_stop_helpers "$service"
done

lab_compose exec -T node_wan rm -rf "$DATA" /tmp/server.log >/dev/null 2>&1 || true
init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
if [ -z "$TOKEN" ]; then
    echo "server init failed: $init_json" >&2
    exit 1
fi
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
lab_exec_detached node_wan sh -c "ulimit -n 65535; RUST_LOG=${LAB_SERVER_LOG:-info} $SERVER --data $DATA run --registration-attempts-per-minute $REGISTRATION_PER_MINUTE --max-unregistered $MAX_UNREGISTERED >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    lab_check node_wan test -S "$DATA/admin.sock" && break
    sleep 0.5
done
lab_check node_wan test -S "$DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 >/dev/null || { echo "the embedded relay did not start" >&2; exit 1; }

# An allow-all policy, applied before the nodes join: every node must see every
# peer for the delta to be the only thing that differs between the runs.
lab_compose exec -T node_wan sh -c 'cat > /tmp/policy.json <<JSON
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": []}
JSON'
proposal_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /tmp/policy.json 2>/dev/null |
    python3 -c 'import json,sys
text = sys.stdin.read()
print(json.loads(text[text.find("{"):]).get("id", ""))' 2>/dev/null)"
if [ -n "$proposal_id" ]; then
    lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin policy apply "$proposal_id" --yes-i-reviewed "$proposal_id" >/dev/null 2>&1
fi

start_at_ms=$(( $(date +%s%3N) + 3000 ))
index=0
for service in "${CONTAINERS[@]}"; do
    lab_compose exec -T -d "$service" python3 "$DRIVER" \
        --binary "$WAITNODE" \
        --count "$PER_CONTAINER" \
        --prefix "d${index}" \
        --start-at-ms "$start_at_ms" \
        --peers $((NODES - 1)) \
        --hold-seconds "$HOLD_SECONDS" \
        --interval-ms "$INTERVAL_MS" \
        --token-file /lab-secrets/join.token \
        --out "/lab-secrets/conv-${index}.json"
    index=$((index + 1))
done

# Wait until nearly every node holds its watched connection. The histogram only
# counts pushes to connected nodes, so a low count would not measure the gate.
WAIT_SECS="${NETMAP_DELTA_WAIT_SECS:-$((NODES * 3 / 10 + 300))}"
target_online=$(( NODES * 99 / 100 ))
online=0
registered=0
connections=0
deadline=$((SECONDS + WAIT_SECS))
while [ "$SECONDS" -lt "$deadline" ]; do
    status="$(admin_status || true)"
    online="$(status_field "$status" 's.get("online_nodes", 0)')"
    registered="$(status_field "$status" 's.get("registered_nodes", 0)')"
    connections="$(status_field "$status" 's.get("control_connections", 0)')"
    # A stable network, not just a large count: with reconnects in flight a node
    # holds two connections and the join this script measures would be lost
    # among the re-registrations.
    if [ "$registered" -ge "$NODES" ] &&
        [ "$online" -ge "$target_online" ] &&
        [ "$connections" -le $(( registered * 105 / 100 )) ]; then
        break
    fi
    sleep 2
done
if [ "$online" -lt "$target_online" ]; then
    cleanup
    python3 -c 'import json,sys
nodes, online, target = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
print(json.dumps({"event": "netmap-delta", "nodes": nodes, "online": online, "ok": False, "reason": "nodes did not connect"}))' "$NODES" "$online" "$target_online"
    exit 1
fi
# Let the last joins and their pushes settle before taking the before sample.
sleep 10

# A warm-up join and its logout. The first change after a cold start is often
# delivered whole (a reconnecting node receives a first map, and a lagging
# compile makes the step full), so the measured delta is the second change on a
# network that is already current.
for _ in 1 2 3; do
    lab_compose exec -T node_wan sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 120 $WAITNODE --name delta-warmup --once --interval-ms 100 >/tmp/netmap-delta-warmup.out 2>&1" >/dev/null 2>&1 || true
    if lab_compose exec -T node_wan grep -q '"event":"joined"' /tmp/netmap-delta-warmup.out 2>/dev/null; then
        break
    fi
    sleep 5
done
# Give the whole-map wave (if the first change needed one) time to land before
# sampling the counters.
sleep 25

before="$(admin_status || true)"
before_delta="$(status_field "$before" 's["pushes"]["delta"]')"
before_full="$(status_field "$before" 's["pushes"]["full"]')"
before_map="$(status_field "$before" 's.get("max_map_bytes", 0)')"
before_buckets="$(python3 -c 'import json,sys
try:
    s = json.loads(sys.argv[1])
    value = s["pushes"]["delta_bytes"]
    print(json.dumps(value if isinstance(value, dict) else {}))
except Exception:
    print("{}")' "$before")"

# One node joins the settled network. It registers, receives its first (whole)
# map, exits and logs out, so the watchers see the join and the departure.
joined=0
for _ in 1 2 3; do
    lab_compose exec -T node_wan sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 120 $WAITNODE --name delta-extra --once --interval-ms 100 >/tmp/netmap-delta-extra.out 2>&1" >/dev/null 2>&1 || true
    if lab_compose exec -T node_wan grep -q '"event":"joined"' /tmp/netmap-delta-extra.out 2>/dev/null; then
        joined=1
        break
    fi
    sleep 5
done
# The join and the logout it causes are two version steps; give both waves of
# pushes time to land before the after sample.
sleep 20

after="$(admin_status || true)"
after_delta="$(status_field "$after" 's["pushes"]["delta"]')"
after_full="$(status_field "$after" 's["pushes"]["full"]')"
after_buckets="$(python3 -c 'import json,sys
try:
    s = json.loads(sys.argv[1])
    value = s["pushes"]["delta_bytes"]
    print(json.dumps(value if isinstance(value, dict) else {}))
except Exception:
    print("{}")' "$after")"

python3 - "$NODES" "$online" "$registered" "$connections" "$joined" "$before_map" "$before_delta" "$after_delta" "$before_full" "$after_full" "$before_buckets" "$after_buckets" "$MEDIAN_LIMIT_BYTES" "$WAIT_SECS" "$HOLD_SECONDS" <<'PY'
import json
import sys

nodes = int(sys.argv[1])
online = int(sys.argv[2])
registered = int(sys.argv[3])
connections = int(sys.argv[4])
joined = int(sys.argv[5]) == 1
before_map = int(sys.argv[6])
before_delta = int(sys.argv[7])
after_delta = int(sys.argv[8])
before_full = int(sys.argv[9])
after_full = int(sys.argv[10])
before_buckets = json.loads(sys.argv[11])
after_buckets = json.loads(sys.argv[12])
limit = int(sys.argv[13])
wait_secs = int(sys.argv[14])
hold_secs = int(sys.argv[15])

names = [
    "up_to_256",
    "up_to_1024",
    "up_to_4096",
    "up_to_16384",
    "up_to_65536",
    "up_to_262144",
    "above_262144",
]
bounds = [256, 1024, 4096, 16384, 65536, 262144, None]
delta_buckets = {}
for name in names:
    delta_buckets[name] = max(0, after_buckets.get(name, 0) - before_buckets.get(name, 0))
total = sum(delta_buckets.values())
# The median is inside the first bucket whose cumulative count reaches half.
median_upper = None
seen = 0
for name, bound in zip(names, bounds):
    seen += delta_buckets[name]
    if seen * 2 >= total and total > 0:
        median_upper = bound
        break
ok = joined and total >= nodes and median_upper is not None and median_upper <= limit
print(json.dumps({
    "event": "netmap-delta",
    "nodes": nodes,
    "online": online,
    "registered": registered,
    "control_connections": connections,
    "extra_node_joined": joined,
    "whole_map_bytes_before": before_map,
    "deltas_in_window": total,
    "whole_maps_in_window": max(0, after_full - before_full),
    "delta_histogram": delta_buckets,
    "delta_median_upper_bound_bytes": median_upper,
    "median_limit_bytes": limit,
    "wait_secs": wait_secs,
    "hold_secs": hold_secs,
    "ok": ok,
}, separators=(",", ":")))
sys.exit(0 if ok else 1)
PY
