#!/usr/bin/env bash
# hole-punch: two easy NATs connect through the relay first and upgrade to a direct path within 10 seconds, without breaking the transfer.
# Usage: lab/scenarios/hole-punch.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

NODES="node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f"
detail=""
ok=true

cleanup() {
    local service
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

if ! lab_network_init "$@"; then
    lab_result "hole-punch" false "server init failed"
    exit 1
fi
detail="${detail}server-init:ok;"
if ! lab_server_start; then
    lab_result "hole-punch" false "the control plane did not start"
    exit 1
fi
detail="${detail}server-run:ok;"

# node_a is behind port preserving NAT (lan_a), node_d behind a second one (lan_d).
lab_node_start node_a node-listen api --port 8000
if ! lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 20; then
    lab_result "hole-punch" false "the listener did not start"
    exit 1
fi
lab_node_start node_d node-wait probe --ping api

# Start the transfer before the direct path exists: the upgrade must happen
# while data is flowing and must not corrupt it.
lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) RUST_LOG=${LAB_NODE_LOG:-} $(lab_binary node-dial) --target api --port 8000 --bytes 33554432 --timeout 400 >/tmp/node-dial-node_d.out 2>/tmp/node-dial-node_d.log"

saw_relay=false
direct_found=false
direct_at=0
start=$SECONDS
while [ $((SECONDS - start)) -lt 20 ]; do
    path="$(lab_last_path node_d /tmp/node-wait-node_d.out api)"
    case "$path" in *relay*) saw_relay=true ;; esac
    case "$path" in
    *direct*)
        direct_found=true
        direct_at=$((SECONDS - start))
        break
        ;;
    esac
    sleep 0.5
done
if [ "$direct_found" = true ] && [ "$direct_at" -le 10 ]; then
    detail="${detail}direct_in_${direct_at}s:ok;"
else
    detail="${detail}direct:FAIL(after ${direct_at}s);"
    ok=false
fi
if [ "$saw_relay" = true ]; then detail="${detail}relay-first:ok;"; else detail="${detail}relay-first:not-sampled;"; fi

while [ $SECONDS -lt $((start + 420)) ]; do
    if lab_compose exec -T node_d grep -qF '"event":"done"' /tmp/node-dial-node_d.out; then break; fi
    sleep 1
done
if lab_compose exec -T node_d grep -qF '"match":true' /tmp/node-dial-node_d.out; then
    detail="${detail}transfer-during-upgrade:ok;"
else
    detail="${detail}transfer-during-upgrade:FAIL;"
    ok=false
    lab_compose exec -T node_d tail -3 /tmp/node-dial-node_d.out >&2 || true
fi

lab_result "hole-punch" "$ok" "$detail"
[ "$ok" = true ]
