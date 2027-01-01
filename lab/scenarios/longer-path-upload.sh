#!/usr/bin/env bash
# lab: dedicated
# longer-path-upload: an upload keeps its rate when the round trip grows from a
# few milliseconds to 80 ms halfway, as it does when traffic is rerouted or a
# local path is replaced by a distant one.
#
# The sender sizes its window from the bandwidth and the lowest round trip it
# measured. A lowest round trip that is never measured again makes the window
# too small for the longer path, and the lower rate that follows makes it
# smaller still, down to a few packets for the rest of the connection.
#
# Usage: lab/scenarios/longer-path-upload.sh
# Env: LAB_NODE_BIN_DIR points at another build of the nodes.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO=longer-path-upload
NODES="node_wan node_a node_d"
SECONDS_TOTAL=60
SHAPER="udp-ratelimit:50mbit:32kb:312kb"
# At 50 Mbit/s, 5 s before the change, some 20 s to notice it and the climb
# back leave about 30 Mbit/s over the whole transfer.
MIN_MBIT=25

cleanup() {
    local service
    bash "$LAB_DIR/transport-tc.sh" clear router_d wan >/dev/null 2>&1 || true
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

give_up() {
    lab_collect_fail_logs "$SCENARIO" $NODES
    lab_result "$SCENARIO" false "$1"
    exit 1
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
lab_network_init || give_up "server init failed"
lab_server_start || give_up "the control plane did not start"
bash "$LAB_DIR/transport-tc.sh" apply router_d "$SHAPER:1ms" wan >/dev/null || give_up "tc failed"

lab_node_start node_a node-listen sink --port 8000 --sink
lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 30 || give_up "the listener did not start"
lab_exec node_d rm -f /tmp/upload.ready /tmp/upload.go
lab_node_start node_d node-bench uploader --mode upload --target sink --port 8000 \
    --seconds "$SECONDS_TOTAL" --ready-file /tmp/upload.ready --go-file /tmp/upload.go
ready=false
for _ in $(seq 1 120); do
    if lab_check node_d test -f /tmp/upload.ready; then
        ready=true
        break
    fi
    sleep 0.5
done
[ "$ready" = true ] || give_up "no direct path"

lab_exec node_d touch /tmp/upload.go
sleep 5
bash "$LAB_DIR/transport-tc.sh" apply router_d "$SHAPER:80ms" wan >/dev/null || give_up "tc failed"

lab_wait_for_text node_d /tmp/node-bench-node_d.out '"event":"upload"' $((SECONDS_TOTAL + 60)) || give_up "the upload did not finish"
read -r mbit write_ok not_direct <<<"$(lab_compose exec -T node_d cat /tmp/node-bench-node_d.out | python3 -c '
import json, sys
row = next(json.loads(line) for line in sys.stdin if "\"event\":\"upload\"" in line)
print("%.1f" % row["mbit_per_sec"], str(row["write_error"] is None).lower(), row["not_direct_samples"])
')"
detail="mbit=$mbit;min=$MIN_MBIT;write-ok=$write_ok;not-direct=$not_direct"
if [ "$write_ok" != true ] || ! awk -v got="$mbit" -v min="$MIN_MBIT" 'BEGIN { exit !(got >= min) }'; then
    give_up "$detail"
fi
lab_result "$SCENARIO" true "$detail"
