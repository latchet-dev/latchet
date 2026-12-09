#!/usr/bin/env bash
# single-port: a network whose only allowed WAN port is TCP 443.
#
# The control channel and the relay TCP fallback share one port through
# single-port mode; UDP never leaves the LAN, so the relay trail has to be the
# TLS fallback. Joins plus a 100 MB echo between a node that can only use 443
# and a node on an ordinary LAN.
#
# Usage: lab/scenarios/single-port.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

# Keep enough detail in the node logs that a failed run explains itself.
export LAB_NODE_LOG="${LAB_NODE_LOG:-latchet_core=debug,latchet=info}"

# Prints the tail of every node log this scenario touched, so a failed run
# explains itself in the scenario output instead of disappearing with the lab.
dump_logs() {
    local artifact_dir
    artifact_dir="${LAB_ARTIFACTS_DIR:-$LAB_WORK_DIR/lab-artifacts}/$(basename "$0" .sh)-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$artifact_dir"
    for service in "$@"; do
        echo "=== $service log tails ===" >&2
        lab_compose exec -T "$service" sh -c 'for f in /tmp/node-*.out /tmp/node-*.log /tmp/doctor-*.out /tmp/server.log /tmp/server.out /tmp/proxy.log; do [ -e "$f" ] && { echo "--- $f"; tail -5 "$f"; }; done' >&2 2>/dev/null || true
        # Keep the complete logs, not just the tail that fits the report.
        lab_compose cp "$service:/tmp" "$artifact_dir/$service" >/dev/null 2>&1 || true
    done
    echo "artifacts: $artifact_dir" >&2
}

NODES="node_wan node_a node_a2 node_h proxy"
BYTES=104857600
detail=""
ok=true

cleanup() {
    local service
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

mark() {
    local name="$1" passed="$2"
    if [ "$passed" = true ]; then
        detail="${detail}${name}:ok;"
    else
        detail="${detail}${name}:FAIL;"
        ok=false
    fi
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

# The control channel is published on 443 so join keys name it; the relay
# keeps its UDP listener but no TCP listener of its own: the single port serves
# both profiles.
if ! lab_network_init_full --listen 0.0.0.0:443 --advertise ${LAB_NET_WAN}.20 \
        --relay-bytes-per-second 83886080 --relay-packets-per-second 20000; then
lab_result "single-port" false "server init failed"
    exit 1
fi
lab_exec_detached node_wan sh -c "$(lab_binary latchet-server) --data $LATCHET_LAB_DATA run --single-port 0.0.0.0:443 >/tmp/server.out 2>/tmp/server.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_check node_wan test -S "$LATCHET_LAB_DATA/admin.sock"; then
        break
    fi
    sleep 0.5
done
if lab_check node_wan test -S "$LATCHET_LAB_DATA/admin.sock"; then
    mark single-port-server true
else
    mark single-port-server false
    lab_compose exec -T node_wan tail -10 /tmp/server.log >&2 2>/dev/null || true
fi
if lab_compose exec -T node_wan grep -q 'single-port listener ready' /tmp/server.log 2>/dev/null; then
    mark single-port-listener true
else
    mark single-port-listener false
fi

# node_a is on an ordinary LAN and only uses TCP 443 for control; node_h may
# only reach the WAN on TCP 443 at all.
lab_node_start node_a node-listen api --port 8000
if lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 30; then
    mark listener true
else
    mark listener false
fi

lab_node_start node_h node-wait probe --ping api
lab_node_start node_h node-dial sender1 --target api --port 8000 --bytes $BYTES --timeout 300
for _ in $(seq 1 300); do
    if lab_compose exec -T node_h grep -q '"match"' /tmp/node-dial-node_h.out 2>/dev/null; then
        break
    fi
    sleep 1
done
if lab_compose exec -T node_h grep -qF '"match":true' /tmp/node-dial-node_h.out 2>/dev/null; then
    mark transfer true
else
    mark transfer false
    lab_compose exec -T node_h tail -5 /tmp/node-dial-node_h.log >&2 2>/dev/null || true
fi
case "$(lab_last_path node_h /tmp/node-wait-node_h.out api)" in
*relay-tcp*) mark relay-tcp-path true ;;
*) mark relay-tcp-path false ;;
esac

if [ "$ok" != true ]; then dump_logs node_wan node_a node_h; fi
lab_result "single-port" "$ok" "$detail"
[ "$ok" = true ]
