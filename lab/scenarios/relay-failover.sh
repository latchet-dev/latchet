#!/usr/bin/env bash
# relay-failover: killing the home relay while a second relay exists is
# survived: the path moves to the second relay within 15 seconds and traffic
# works again afterwards.
# Usage: lab/scenarios/relay-failover.sh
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

# Both nodes sit behind different symmetric NATs, so no direct path can appear
# and the relay really is the only way through. The server must not embed a
# relay: this scenario needs two standalone ones so the home relay can die.
if ! lab_network_init --no-relay; then
    lab_result "relay-failover" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "relay-failover" false "the control plane did not start"
    exit 1
fi
if ! lab_relay_start r1 7301 || ! lab_relay_start r2 7302; then
    lab_result "relay-failover" false "a relay did not start"
    exit 1
fi
detail="${detail}relays:ok;"

lab_node_start node_b node-listen api --port 8000
if ! lab_wait_for_text node_b /tmp/node-listen-node_b.out '"listening"' 20; then
    lab_result "relay-failover" false "the listener did not start"
    exit 1
fi
lab_node_start node_e node-wait probe --ping api

# Wait until the nodes settled on a relay.
relay_ready=false
start=$SECONDS
while [ $((SECONDS - start)) -lt 60 ]; do
    path="$(lab_last_path node_e /tmp/node-wait-node_e.out api)"
    case "$path" in *relay*) relay_ready=true; break ;; esac
    sleep 1
done
if [ "$relay_ready" != true ]; then
    lab_result "relay-failover" false "the nodes never used a relay path"
    exit 1
fi
home_relay="$(printf "%s" "$path" | sed -e "s/.*relay:\([a-z0-9]*\).*/\1/")"
detail="${detail}home-relay:${home_relay};"

# Kill whichever relay the traffic currently uses (port 7301 carries r1).
kill_port=7301
if [ "$home_relay" = "r2" ]; then kill_port=7302; fi
pid="$(lab_compose exec -T node_wan sh -c "ss -lunp 2>/dev/null | grep \":$kill_port \" | grep -o \"pid=[0-9]*\" | head -1 | cut -d= -f2")"
if [ -n "$pid" ]; then
    lab_compose exec -T node_wan kill -9 "$pid" >/dev/null 2>&1 || true
    detail="${detail}relay-killed:ok;"
else
    detail="${detail}relay-killed:FAIL;"
    ok=false
fi

# The surviving relay must take over within the recovery budget.
survivor=r1
if [ "$home_relay" = "r1" ]; then survivor=r2; fi
recovered=0
start=$SECONDS
while [ $((SECONDS - start)) -lt 20 ]; do
    path="$(lab_last_path node_e /tmp/node-wait-node_e.out api)"
    case "$path" in
    *"relay:${survivor}"*) recovered=$((SECONDS - start)); break ;;
    esac
    sleep 0.5
done
if [ "$recovered" -gt 0 ] && [ "$recovered" -le 15 ]; then
    detail="${detail}failover:ok(${recovered}s);"
else
    detail="${detail}failover:FAIL;"
    ok=false
fi

# And a fresh transfer must work after the failover.
lab_compose exec -T node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) RUST_LOG=${LAB_NODE_LOG:-} $(lab_binary node-dial) --target api --port 8000 --bytes 1048576 --timeout 120 >/tmp/node-dial-node_e.out 2>/tmp/node-dial-node_e.log"
dial_status=$?
if [ "$dial_status" -eq 0 ] && lab_compose exec -T node_e grep -qF '"match":true' /tmp/node-dial-node_e.out; then
    detail="${detail}transfer-after-failover:ok;"
else
    detail="${detail}transfer-after-failover:FAIL;"
    ok=false
fi

lab_result "relay-failover" "$ok" "$detail"
[ "$ok" = true ]
