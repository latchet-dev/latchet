#!/usr/bin/env bash
# lab: exclusive
# idle-probing: how many direct-path PINGs one idle node sends per second in a
# network of 200 nodes.
#
# 199 background nodes join and stay idle (no sessions between any of them).
# Then one more idle node joins, waits until its map shows them, and its
# PING counter is read twice, 60 seconds apart. A node only probes peers it has
# a connection with or is dialling, so the rate must stay near zero; probing
# every peer of the map would grow with the size of the network.
#
# Optional comparison, for a report:
#   P3_BASELINE_BIN_DIR  in-container directory with a node-wait build to measure
#                        the same way after the current one.
#   IDLE_PEERS           background nodes (199)
#   IDLE_SECONDS         measured window (60)
#   IDLE_MAX_RATE        gate on the current build, PINGs per second (1)
#
# Usage: bash lab/lock.sh lab/scenarios/idle-probing.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="idle-probing"
PEERS="${IDLE_PEERS:-199}"
WINDOW="${IDLE_SECONDS:-60}"
MAX_RATE="${IDLE_MAX_RATE:-1}"
# One host per NAT (and the WAN host): the control plane admits 10 registrations
# per source address per minute, and nodes behind one NAT share an address.
# The measured node runs on node_a, whose NAT no background node uses.
HOSTS="node_b node_c node_d node_e node_f node_wan node_j node_k node_l node_m node_p node_n node_o"
# Seconds between two background starts on one host, under that limit.
SPACING=7
CURRENT_BIN_DIR="$LAB_NODE_BIN_DIR"

cleanup() {
    local service
    for service in node_a $HOSTS; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

# Starts COUNT idle node-wait processes on SERVICE, each with its own state.
start_background() {
    local service="$1" first="$2" count="$3"
    lab_exec_detached "$service" sh -c "
        i=$first
        while [ \$i -lt $((first + count)) ]; do
            LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-wait) \
                --name bg-\$i --state-dir /tmp/bg-\$i --interval-ms 600000 >/dev/null 2>&1 &
            i=\$((i + 1))
            sleep $SPACING
        done
        wait"
}

# One measurement with node-wait from $1: prints "rate peers" or nothing.
measure_with() {
    local bin_dir="$1" label="$2" out="/tmp/idle-$2.out"
    LAB_NODE_BIN_DIR="$bin_dir"
    lab_exec node_a sh -c "rm -rf /tmp/idle-$label; : >$out" >/dev/null 2>&1 || true
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-wait) --name idle-$label --state-dir /tmp/idle-$label --interval-ms 5000 --seconds $((WINDOW + 60)) >$out 2>/dev/null"
    # Read until the first complete window. The extra minute in node-wait
    # is a budget for map propagation, not part of the measurement.
    lab_compose_timeout $((WINDOW + 120)) exec -T node_a python3 -c '
import json, sys, time
peers, window = int(sys.argv[1]), int(sys.argv[2])
start = None
most = 0
deadline = time.monotonic() + window + 60
while time.monotonic() < deadline:
    with open(sys.argv[3]) as stream:
        rows = [json.loads(line) for line in stream if line.startswith("{") and line.endswith("\n")]
    status = [s for s in rows if s.get("event") == "status"]
    most = max([most] + [len(s["peers"]) for s in status])
    start = next((s for s in status if len(s["peers"]) >= peers), None)
    if start:
        end = next((s for s in status if s["elapsed_s"] >= start["elapsed_s"] + window), None)
        if end:
            break
    time.sleep(1)
else:
    if start is None:
        print(f"short {most}")
    sys.exit(0)
seconds = end["elapsed_s"] - start["elapsed_s"]
online = sum(1 for p in end["peers"] if p["online"])
rate = (end["pings_sent"] - start["pings_sent"]) / seconds
count = len(end["peers"])
print(f"{rate:.2f} {count} {online}")
' "$PEERS" "$WINDOW" "$out"
    lab_stop_one node_a
}

lab_stop_one() {
    lab_compose exec -T "$1" sh -c "pkill -9 -f '[i]dle-' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

set -- $HOSTS
per_host=$(((PEERS + $# - 1) / $#))
first=0
for service in $HOSTS; do
    count=$per_host
    if [ $((first + count)) -gt "$PEERS" ]; then
        count=$((PEERS - first))
    fi
    start_background "$service" "$first" "$count"
    first=$((first + count))
done
# Let the background nodes register before the measured node joins.
sleep $((per_host * SPACING + 30))

current="$(measure_with "$CURRENT_BIN_DIR" current)"
case "$current" in
"" | short*)
    last_line="$(lab_exec node_a sh -c "grep -v '^{\"event\":\"status' /tmp/idle-current.out | tail -1" 2>/dev/null | cut -c1-300)"
    lab_result "$SCENARIO" false "the measured node did not see $PEERS peers over the window (most seen: ${current#short }; last non-status line: ${last_line:-none})"
    exit 1
    ;;
esac
read -r rate seen online <<<"$current"
detail="current ${rate} PING/s with ${seen} peers (${online} online) over ${WINDOW}s"
ok=true
if python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) <= float(sys.argv[2]) else 1)" "$rate" "$MAX_RATE"; then
    :
else
    ok=false
    detail="$detail; above $MAX_RATE PING/s"
fi

if [ -n "${P3_BASELINE_BIN_DIR:-}" ]; then
    baseline="$(measure_with "$P3_BASELINE_BIN_DIR" baseline)"
    if [ -z "$baseline" ] || [ "${baseline#short}" != "$baseline" ]; then
        detail="$detail; baseline produced no result (${baseline:-none})"
    else
        read -r rate seen online <<<"$baseline"
        detail="$detail; baseline ${rate} PING/s with ${seen} peers (${online} online)"
    fi
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
