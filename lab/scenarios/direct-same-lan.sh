#!/usr/bin/env bash
# direct-same-lan: two nodes on the same LAN choose the direct path within 10 seconds.
# Usage: lab/scenarios/direct-same-lan.sh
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
    lab_result "direct-same-lan" false "server init failed"
    exit 1
fi
detail="${detail}server-init:ok;"
if ! lab_server_start; then
    lab_result "direct-same-lan" false "the control plane did not start"
    exit 1
fi
detail="${detail}server-run:ok;"

# Listener and observer share lan_a, so no NAT is in the way.
lab_node_start node_a node-listen api --port 8000
if ! lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 20; then
    lab_result "direct-same-lan" false "the listener did not start"
    exit 1
fi
lab_node_start node_a2 node-wait probe --ping api

start=$SECONDS
path=""
while [ $((SECONDS - start)) -lt 10 ]; do
    path="$(lab_last_path node_a2 /tmp/node-wait-node_a2.out api)"
    case "$path" in *direct*) break ;; esac
    sleep 0.5
done
case "$path" in
*direct*)
    detail="${detail}direct:ok;elapsed_s=$((SECONDS - start));"
    ;;
*)
    detail="${detail}direct:FAIL;"
    ok=false
    ;;
esac

# The path must also carry traffic correctly.
lab_compose exec -T node_a2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-dial) --target api --port 8000 --bytes 1048576 --timeout 60 >/tmp/node-dial-node_a2.out 2>&1"
if lab_compose exec -T node_a2 grep -qF '"match":true' /tmp/node-dial-node_a2.out; then
    detail="${detail}transfer:ok;"
else
    detail="${detail}transfer:FAIL;"
    ok=false
fi

lab_result "direct-same-lan" "$ok" "$detail"
[ "$ok" = true ]
