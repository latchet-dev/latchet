#!/usr/bin/env bash
# udp-blocked: nodes behind NATs that drop all UDP fall back to the relay over TCP/TLS.
# Usage: lab/scenarios/udp-blocked.sh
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
    lab_result "udp-blocked" false "server init failed"
    exit 1
fi
detail="${detail}server-init:ok;"
if ! lab_server_start; then
    lab_result "udp-blocked" false "the control plane did not start"
    exit 1
fi
detail="${detail}server-run:ok;"

# node_c sits behind lan_c and node_f behind lan_f: both NATs drop every
# outgoing UDP packet, so only the relay over TCP/TLS can carry the traffic.
lab_node_start node_c node-listen api --port 8000
if ! lab_wait_for_text node_c /tmp/node-listen-node_c.out '"listening"' 20; then
    lab_result "udp-blocked" false "the listener did not start"
    exit 1
fi
lab_node_start node_f node-wait probe --ping api

start=$SECONDS
tcp_at=0
while [ $((SECONDS - start)) -lt 45 ]; do
    path="$(lab_last_path node_f /tmp/node-wait-node_f.out api)"
    case "$path" in
    *relay-tcp*) tcp_at=$((SECONDS - start)); break ;;
    esac
    sleep 1
done
if [ "$tcp_at" -gt 0 ]; then
    detail="${detail}relay-tcp:ok(${tcp_at}s);"
else
    detail="${detail}relay-tcp:FAIL;"
    ok=false
fi
lab_compose exec -T node_f sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-dial) --target api --port 8000 --bytes 1048576 --timeout 120 >/tmp/node-dial-node_f.out 2>&1"
if lab_compose exec -T node_f grep -qF '"match":true' /tmp/node-dial-node_f.out; then
    detail="${detail}transfer:ok;"
else
    detail="${detail}transfer:FAIL;"
    ok=false
fi

lab_result "udp-blocked" "$ok" "$detail"
[ "$ok" = true ]
