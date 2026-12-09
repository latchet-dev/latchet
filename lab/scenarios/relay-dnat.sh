#!/usr/bin/env bash
# relay-dnat: reach a privately bound relay through one-to-one IPv4 NAT.
# Usage: bash lab/lock.sh bash lab/scenarios/relay-dnat.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO=relay-dnat
SERVER="$(lab_binary latchet-server)"
RELAY="$(lab_binary latchet-relay)"
DATA=/tmp/s48-server
PRIVATE="${LAB_NET_LAN_D}.20"
PUBLIC="${LAB_NET_WAN}.13"
RELAY_HOST=relay.s48.test
start=$SECONDS
step=topology
services=(router_a router_d node_a node_a2 node_d)
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed after $((SECONDS - start))s"
        lab_exec node_d tail -n 20 /tmp/s48-server.log /tmp/s48-relay.log >&2 2>/dev/null || true
        lab_exec node_a2 tail -20 /tmp/s48-dial.log >&2 2>/dev/null || true
    fi
    lab_compose rm -fs "${services[@]}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

lab_build_image >&2
mkdir -p "$LAB_SECRETS_DIR"
lab_compose up -d --force-recreate "${services[@]}" >&2
lab_set_default_route node_d "${LAB_NET_LAN_D}.10"
for node in node_a node_a2; do
    lab_set_default_route "$node" "${LAB_NET_LAN_A}.10"
done
lab_apply_nft router_a port-preserving.nft "$(lab_iface_for_addr router_a "${LAB_NET_WAN}.")" \
    "$(lab_iface_for_addr router_a "${LAB_NET_LAN_A}.")" "${LAB_NET_LAN_A}.0/24" "${LAB_NET_WAN}.10" "${LAB_NET_LAN_A}.20"

wan_iface="$(lab_iface_for_addr router_d "${LAB_NET_WAN}.")"
lab_exec router_d nft -f - <<EOF
table ip s48_nat {
    chain inbound {
        type nat hook prerouting priority dstnat;
        iifname "$wan_iface" ip daddr $PUBLIC udp dport 7301 counter
        iifname "$wan_iface" ip daddr $PUBLIC dnat to $PRIVATE
    }
    chain outbound {
        type nat hook postrouting priority srcnat;
        oifname "$wan_iface" ip saddr $PRIVATE snat to $PUBLIC
    }
}
EOF
# Both peers share a LAN. Their only permitted UDP destination is the relay.
for node in node_a node_a2; do
    lab_exec "$node" nft -f - <<EOF
table inet s48_peer {
    chain output {
        type filter hook output priority filter;
        ip daddr $PUBLIC udp dport 7301 accept
        meta l4proto udp counter drop
    }
}
EOF
done
# Resolve the advertised name at the server. Neither peer needs that name.
lab_exec node_d sh -c 'printf "%s %s\n" "$1" "$2" >> /etc/hosts' sh "$PUBLIC" "$RELAY_HOST"

step=embedded-init
lab_exec node_d sh -ec 'umask 077; "$1" --json --data "$2" init --listen "$3:7300" \
    --advertise "$4" --relay "$3:7301" --relay-advertise "$5:7301" > /tmp/s48-init.json
    python3 -c '\''import json; print(json.load(open("/tmp/s48-init.json"))["join_token"])'\'' > /lab-secrets/join.token' \
    sh "$SERVER" "$DATA" "$PRIVATE" "$PUBLIC" "$RELAY_HOST"

step=unresolvable-address
if invalid_output="$(lab_compose_timeout 15 exec -T node_d "$SERVER" --data "$DATA" run \
    --relay-advertise no-such-relay.invalid.:7301 2>&1)"; then
    echo 'server started with an unresolvable relay address' >&2
    exit 1
fi
printf '%s
' "$invalid_output"
[[ "$invalid_output" == *'hint: Set --relay-advertise'* ]]

step=embedded-map
lab_exec_detached node_d sh -c "exec $SERVER --data $DATA run >/tmp/s48-server.out 2>/tmp/s48-server.log"
lab_wait_for_text node_d /tmp/s48-server.log 'embedded relay listening' 20
lab_exec node_d ss -lun | awk -v bind="$PRIVATE:7301" '$4 == bind { found = 1 } END { exit !found }'
lab_wait_for_text node_d /tmp/s48-server.out "relay-udp: $PUBLIC:7301" 5

step=relayed-transfer
lab_node_start node_a node-listen dnat-api --port 8000
lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 20
transfer_start=$SECONDS
lab_compose_timeout 45 exec -T node_a2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-dial) --target dnat-api --port 8000 --bytes 1048576 --timeout 35 >/tmp/s48-dial.out 2>/tmp/s48-dial.log"
transfer_secs=$((SECONDS - transfer_start))
lab_exec node_a2 python3 -c '
import json
with open("/tmp/s48-dial.out") as f:
    result = next(row for row in map(json.loads, f) if row["event"] == "done")
assert result["match"] and result["path"] == "relay:r1", result
print(json.dumps(result))'
lab_exec router_d nft -j list chain ip s48_nat inbound | python3 -c '
import json, sys
for item in json.load(sys.stdin)["nftables"]:
    for expr in item.get("rule", {}).get("expr", []):
        if "counter" in expr:
            count = expr["counter"]["packets"]
            assert count > 0
            print(f"UDP relay DNAT flows: {count}")
            sys.exit(0)
sys.exit("DNAT counter missing")'

step=standalone-endpoint
lab_exec_detached node_d sh -c "exec $RELAY run --server-key \$(python3 -c 'import json; print(json.load(open(\"/tmp/s48-init.json\"))[\"server_key\"])') --listen $PRIVATE:7302 --advertise $RELAY_HOST:7302 --key-file /tmp/s48-relay.key >/tmp/s48-relay.out 2>/tmp/s48-relay.log"
lab_wait_for_text node_d /tmp/s48-relay.out "relay-udp: $PUBLIC:7302" 15
lab_wait_for_text node_d /tmp/s48-relay.out "relay-tcp: $PUBLIC:7302" 5
key="$(lab_exec node_d awk '/^relay-key: / { print $2; exit }' /tmp/s48-relay.out)"

step=replace-registered-address
lab_exec node_d "$SERVER" --data "$DATA" admin relay add standalone "$key" --udp "$PUBLIC:8302"
lab_exec node_d "$SERVER" --data "$DATA" admin relay add standalone "$key" --replace \
    --udp "$RELAY_HOST:7302" --tcp "$RELAY_HOST:7302"
lab_exec node_d "$SERVER" --data "$DATA" --json admin relay list | python3 -c '
import json, sys
relays = [item for item in json.load(sys.stdin)["relays"] if item["id"] == "standalone"]
assert len(relays) == 1 and relays[0]["udp"] == relays[0]["tcp"] == [sys.argv[1]], relays
' "$PUBLIC:7302"

lab_result "$SCENARIO" true "ipv4-dnat:ok, udp-direct-blocked:ok, relay:r1 1 MiB:ok (${transfer_secs}s), DNS failure hint:ok, standalone address replacement:ok, elapsed=$((SECONDS - start))s"
