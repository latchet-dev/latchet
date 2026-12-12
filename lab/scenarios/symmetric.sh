#!/usr/bin/env bash
# symmetric: two nodes behind two different symmetric NATs stay on the relay
# path and the transfer is intact.
# Usage: lab/scenarios/symmetric.sh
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

# A scenario starts from a known state so a stray helper cannot look like a
# direct path.
lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

if ! lab_network_init; then
    lab_result "symmetric" false "server init failed"
    exit 1
fi
detail="${detail}server-init:ok;"
if ! lab_server_start; then
    lab_result "symmetric" false "the control plane did not start"
    exit 1
fi
detail="${detail}server-run:ok;"

# node_b sits behind lan_b, node_e behind lan_e: two different symmetric NATs.
lab_node_start node_b node-listen api --port 8000
if ! lab_wait_for_text node_b /tmp/node-listen-node_b.out '"listening"' 20; then
    lab_result "symmetric" false "the listener did not start"
    exit 1
fi
lab_node_start node_e node-wait probe --ping api
lab_compose exec -T node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-dial) --target api --port 8000 --bytes 10485760 --timeout 300 >/tmp/node-dial-node_e.out 2>&1"
dial_status=$?
last="$(lab_last_path node_e /tmp/node-wait-node_e.out api)"
case "$last" in
*relay*) detail="${detail}relay-path:ok;" ;;
*) detail="${detail}relay-path:FAIL(${last});"; ok=false ;;
esac
if [ "$dial_status" -eq 0 ] && lab_compose exec -T node_e grep -qF '"match":true' /tmp/node-dial-node_e.out; then
    detail="${detail}transfer:ok;"
else
    detail="${detail}transfer:FAIL;"
    ok=false
fi
case "$last" in
*direct*)
    detail="${detail}unexpected-direct:FAIL;"
    ok=false
    ;;
esac

lab_result "symmetric" "$ok" "$detail"
[ "$ok" = true ]
