#!/usr/bin/env bash
# topology: the base topology works - both LAN nodes reach the WAN through their NAT,
# the WAN sees the router address as the source, and the LANs are isolated.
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

lab_result "topology" "$ok" "$detail"
[ "$ok" = true ]
