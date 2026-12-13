#!/usr/bin/env bash
# topology: the base topology works - both LAN nodes reach the WAN through their NAT,
# the WAN sees the router address as the source, and the LANs are isolated.
# Two nodes then join one control plane asking for the same name: the second is
# given the name with a number, and both stay registered.
# Usage: lab/scenarios/topology.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

detail=""
ok=true

# HTTP probe on the WAN node that records the source address of every request.
lab_compose exec -T node_wan sh -c 'rm -f /tmp/http_probe.log; pkill -f http_probe.py >/dev/null 2>&1; true'
lab_compose exec -T -d node_wan sh -c 'python3 /lab/http_probe.py 8099 /tmp/http_probe.log'
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if lab_compose exec -T node_wan curl -fsS -m 1 -o /dev/null http://127.0.0.1:8099/ 2>/dev/null; then break; fi
    sleep 0.5
done

for node in node_a node_b; do
    if lab_compose exec -T "$node" curl -fsS -m 5 -o /dev/null "http://${LATCHET_LAB_WAN_IP}:8099/"; then
        detail="${detail}${node}:wan-ok;"
    else
        ok=false
        detail="${detail}${node}:wan-FAIL;"
    fi
done

# The WAN node must see a router address as the source, not a LAN address. This
# also proves the NAT rules are installed rather than plain routing.
wan_re="$(lab_regex_escape "$LAB_NET_WAN")"
if lab_compose exec -T node_wan grep -qE "^(${wan_re}\.1[012])$" /tmp/http_probe.log; then
    detail="${detail}nat-applied:ok;"
else
    ok=false
    detail="${detail}nat-applied:FAIL;"
fi

# The LANs must not be able to reach each other.
if lab_compose exec -T node_a curl -fsS -m 2 -o /dev/null "http://${LAB_NET_LAN_B}.20:8099/" 2>/dev/null; then
    ok=false
    detail="${detail}lan-isolation:FAIL;"
else
    detail="${detail}lan-isolation:ok;"
fi

# Two nodes ask for one name; the control plane numbers the second.
LATCHET="$(lab_binary latchet)"
dup_state=/tmp/topology-dup
cleanup() {
    for node in node_a node_b; do
        lab_compose exec -T "$node" "$LATCHET" --state-dir "$dup_state" down >/dev/null 2>&1 || true
        # The identity must not stay behind for scenarios that look for state files.
        lab_compose exec -T "$node" rm -rf "$dup_state" "$dup_state.log" >/dev/null 2>&1 || true
    done
    lab_stop_helpers node_wan
}
trap cleanup EXIT
dup_name() { # SERVICE -> the name the node registered under, or nothing
    lab_compose_timeout 15 exec -T "$1" "$LATCHET" --json --state-dir "$dup_state" status 2>/dev/null | python3 -c '
import json, sys
status = json.load(sys.stdin)
if status["control"]["state"] == "registered":
    print(status["name"])' 2>/dev/null
}
dup_join() { # SERVICE
    lab_exec_detached "$1" sh -c '
        export LATCHET_JOIN="$(cat /lab-secrets/join.token)"
        rm -rf "$2"
        exec "$1" up --name dup --state-dir "$2" >"$2.log" 2>&1
    ' sh "$LATCHET" "$dup_state"
    local deadline=$((SECONDS + 40))
    until [ -n "$(dup_name "$1")" ]; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}
if lab_network_init --no-relay && lab_server_start && dup_join node_a && dup_join node_b; then
    first="$(dup_name node_a)"
    second="$(dup_name node_b)"
    if [ "$first" = dup ] && [ "$second" = dup-2 ]; then
        detail="${detail}same-name-numbered:ok;"
    else
        ok=false
        detail="${detail}same-name-numbered:FAIL(first=${first:-none} second=${second:-none});"
    fi
else
    ok=false
    detail="${detail}same-name-numbered:FAIL(the nodes did not join);"
fi

lab_result "topology" "$ok" "$detail"
[ "$ok" = true ]
