#!/usr/bin/env bash
# Resource budget of one node: idle memory against the network size, memory of
# open streams, and the time one policy change takes to revoke many streams.
#
# Usage: lab/resource-budget.sh
#
# One measured Rust SDK node (node-budget --mode dial on node_a) and one echo
# node (node-budget --mode serve on node_a2, named so it sorts last in the map)
# join a fresh network. Idle background nodes (node-wait) on the other hosts fill
# the network until the measured node sees 10, 100 and then 1000 peers; after
# each size has settled the measured node's VmRSS is read. With 1000 peers the
# measured node opens BUDGET_STREAMS (1000) streams to the echo node, each
# carrying one byte both ways, and both nodes' VmRSS growth divided by the stream
# count is the memory of one open stream on each side; the same is read again
# after every stream echoed BUDGET_FILL_BYTES. Last, a policy change
# withdraws the echo port from the measured node (every peer stays in its map)
# and the measured node reports the time from the revoking map to the first and
# the last of its streams ending.
#
# Each memory reading is the largest of three 0.5 s apart. Writes one JSON line
# with every number to target/lab-work/resource-budget.json.
#
# Environment: BUDGET_STREAMS (1000), BUDGET_SIZES ("10 100 1000"),
# BUDGET_SETTLE_SECS (10), BUDGET_FILL_BYTES (131072). LAB_NODE_BIN_DIR picks
# another build of the node binaries (for example /latchet-target/release for
# glibc); BUDGET_BUILD names it in the result.
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

SERVER="$(lab_binary latchet-server)"
PROBE="$(lab_binary node-budget)"
WAITNODE="$(lab_binary node-wait)"
DATA="/tmp/srv"
PORT=9500
STREAMS="${BUDGET_STREAMS:-1000}"
SIZES="${BUDGET_SIZES:-10 100 1000}"
SETTLE="${BUDGET_SETTLE_SECS:-10}"
FILL="${BUDGET_FILL_BYTES:-131072}"
build_triple="${LAB_NODE_BIN_DIR#/latchet-target/}"
BUILD="${BUDGET_BUILD:-${build_triple%/release} release}"
BACKGROUND=(node_wan node_b node_b2 node_c node_c2 node_d node_e node_f)
OUT_JSON="$LAB_WORK_DIR/resource-budget.json"
mkdir -p "$(dirname "$OUT_JSON")"

note() { echo "budget: $*" >&2; }

cleanup() {
    local service
    for service in node_a node_a2 "${BACKGROUND[@]}"; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[n]ode-budget' >/dev/null 2>&1; pkill -9 -f '[n]ode-wait' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1 || { note "the lab topology did not come up"; exit 1; }
for service in node_a node_a2 "${BACKGROUND[@]}"; do
    lab_stop_helpers "$service"
    lab_compose exec -T "$service" rm -rf /tmp/budget "$DATA" /tmp/server.log >/dev/null 2>&1 || true
done

init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_key"])' 2>/dev/null)"
[ -n "$TOKEN" ] || { note "server init failed"; exit 1; }
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
# Many nodes register from the same few addresses; the limits that protect a
# production network from one source are raised as the convergence run does.
lab_exec_detached node_wan sh -c "ulimit -n 65535; $SERVER --data $DATA run --registration-attempts-per-minute 100000 --max-unregistered 4096 >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    lab_check node_wan test -S "$DATA/admin.sock" && break
    sleep 0.5
done
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60 || { note "the control plane did not start"; exit 1; }

# Applies a policy document (python literal) through the admin socket.
apply_policy() { # RULES
    local proposal proposal_id
    lab_compose exec -T node_wan python3 -c "import json; json.dump({'rules': $1, 'tests': [], 'endpoints': []}, open('/tmp/budget-policy.json', 'w'))"
    proposal="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /tmp/budget-policy.json 2>&1)"
    proposal_id="$(printf '%s' "$proposal" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' 2>/dev/null)"
    [ -n "$proposal_id" ] || { note "policy proposal failed: $proposal"; return 1; }
    lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin policy apply "$proposal_id" --yes-i-reviewed "$proposal_id" >/dev/null 2>&1 || { note "policy apply failed"; return 1; }
}

start_probe() { # SERVICE ARGS...
    local service="$1"
    shift
    lab_compose exec -T "$service" sh -c 'rm -rf /tmp/budget; mkdir -p /tmp/budget/ctl' >/dev/null
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $PROBE $* >/tmp/budget/out 2>/tmp/budget/err & echo \$! >/tmp/budget/pid; wait"
}

wait_event() { # SERVICE EVENT TIMEOUT [NTH]: the NTH (1) event of that name
    local deadline=$((SECONDS + $3)) nth="${4:-1}" out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(lab_compose exec -T "$1" cat /tmp/budget/out 2>/dev/null)"
        if [ "$(printf '%s\n' "$out" | grep -Ec "\"event\": ?\"$2\"")" -ge "$nth" ]; then
            printf '%s\n' "$out" | grep -E "\"event\": ?\"$2\"" | tail -1
            return 0
        fi
        if printf '%s' "$out" | grep -Eq '"event": ?"error"'; then
            printf '%s\n' "$out" | grep -E '"event": ?"error"' | tail -1 >&2
            return 1
        fi
        sleep 0.5
    done
    return 1
}

step() { # SERVICE NAME
    lab_compose exec -T "$1" touch "/tmp/budget/ctl/$2"
}

rss() { # SERVICE -> largest VmRSS in kB of three readings
    lab_compose exec -T "$1" sh -c 'max=0
for _ in 1 2 3; do
    v=$(awk "/VmRSS/ {print \$2}" /proc/$(cat /tmp/budget/pid)/status 2>/dev/null)
    [ -n "$v" ] && [ "$v" -gt "$max" ] && max=$v
    sleep 0.5
done
echo $max' | tr -d '\r'
}

background=0
add_background() { # TOTAL wanted background nodes
    local want="$1" index=0 service count
    local missing=$((want - background))
    [ "$missing" -gt 0 ] || return 0
    local per=$(( (missing + ${#BACKGROUND[@]} - 1) / ${#BACKGROUND[@]} ))
    for service in "${BACKGROUND[@]}"; do
        count=$(( missing < per ? missing : per ))
        [ "$count" -gt 0 ] || break
        lab_exec_detached "$service" sh -c "for i in \$(seq 1 $count); do LATCHET_JOIN=\$(cat /lab-secrets/join.token) $WAITNODE --name bg-$background-$index-\$i --interval-ms 600000 --seconds 7200 >/dev/null 2>&1 & done; wait"
        missing=$((missing - count))
        index=$((index + 1))
    done
    background="$want"
}

start_probe node_a2 --mode serve --name zz-echo --port "$PORT"
wait_event node_a2 listening 60 >/dev/null || { note "the echo node did not start"; exit 1; }
start_probe node_a --mode dial --name budget --target zz-echo --port "$PORT" --ctl-dir /tmp/budget/ctl --streams "$STREAMS" --fill-bytes "$FILL"
wait_event node_a joined 60 >/dev/null || { note "the measured node did not join"; exit 1; }

# Every node reaches every other one on all ports but the echo port, which only
# the measured node may reach. The revocation later drops that one grant, so the
# change touches one pair and every peer stays in the map.
OTHER_PORTS="'tcp:1-$((PORT - 1))', 'tcp:$((PORT + 1))-65535', 'udp:1-65535'"
EVERYONE="{'src': ['*'], 'dst': ['*'], 'ports': [$OTHER_PORTS]}"
apply_policy "[$EVERYONE, {'src': ['node:budget'], 'dst': ['node:zz-echo'], 'ports': ['tcp:$PORT']}]" || exit 1

idle_json="{"
sizes_done=0
for size in $SIZES; do
    sizes_done=$((sizes_done + 1))
    # The echo node is one of the peers.
    add_background $((size - 1))
    step node_a "peers-$size"
    wait_event node_a peers $((size / 2 + 120)) "$sizes_done" >/dev/null || { note "the measured node never saw $size peers"; exit 1; }
    sleep "$SETTLE"
    kb="$(rss node_a)"
    note "idle with $size peers: $kb kB"
    idle_json="$idle_json\"$size\":$kb,"
done
idle_json="${idle_json%,}}"

dial_before="$(rss node_a)"
serve_before="$(rss node_a2)"
step node_a open
wait_event node_a open 300 >/dev/null || { note "the streams did not open"; exit 1; }
sleep "$SETTLE"
dial_after="$(rss node_a)"
serve_after="$(rss node_a2)"
note "streams: dialler $dial_before -> $dial_after kB, acceptor $serve_before -> $serve_after kB"

# The same streams after each carried --fill-bytes both ways: the buffers a
# stream touched while moving data stay with it while it is open.
step node_a fill
wait_event node_a filled 600 >/dev/null || { note "the streams did not carry the fill"; exit 1; }
sleep "$SETTLE"
dial_filled="$(rss node_a)"
serve_filled="$(rss node_a2)"
note "after $FILL bytes per stream: dialler $dial_filled kB, acceptor $serve_filled kB"

step node_a revoke
wait_event node_a armed 30 >/dev/null || { note "the revocation was not armed"; exit 1; }
sleep 2
apply_policy "[$EVERYONE]" || exit 1
revoked="$(wait_event node_a revoked 90)" || { note "no revocation result"; exit 1; }
note "revocation: $revoked"
step node_a quit

BUILD="$BUILD" FILL="$FILL" python3 - "$OUT_JSON" "$idle_json" "$STREAMS" "$dial_before" "$dial_after" "$serve_before" "$serve_after" "$dial_filled" "$serve_filled" "$revoked" <<'PY'
import json, os, sys
out, idle, streams = sys.argv[1], json.loads(sys.argv[2]), int(sys.argv[3])
dial_before, dial_after, serve_before, serve_after, dial_filled, serve_filled = (int(v) for v in sys.argv[4:10])
revoked = json.loads(sys.argv[10])
row = {
    "event": "resource-budget",
    "build": os.environ["BUILD"],
    "fill_bytes": int(os.environ["FILL"]),
    "idle_rss_kb": idle,
    "streams": streams,
    "dialler_rss_kb": {"before": dial_before, "open": dial_after, "filled": dial_filled},
    "acceptor_rss_kb": {"before": serve_before, "open": serve_after, "filled": serve_filled},
    "dialler_kb_per_stream": round((dial_after - dial_before) / streams, 1),
    "acceptor_kb_per_stream": round((serve_after - serve_before) / streams, 1),
    "dialler_kb_per_stream_after_fill": round((dial_filled - dial_before) / streams, 1),
    "acceptor_kb_per_stream_after_fill": round((serve_filled - serve_before) / streams, 1),
    "revocation": {k: revoked.get(k) for k in ("streams", "ended", "map_seen", "first_ms", "last_ms")},
}
open(out, "w").write(json.dumps(row) + "\n")
print(json.dumps(row))
PY
