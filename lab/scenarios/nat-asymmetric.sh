#!/usr/bin/env bash
# nat-asymmetric: verifies direct-path verification and relay fallback under
# asymmetric NAT and black-holed direct paths:
#
#   1. A dual-stack node behind NAT66 talking to a dual-stack peer when the
#      relay is IPv4-only (so no relay ever observed the node's IPv6 NAT
#      address), with direct IPv4 blocked so only the NAT66 IPv6 path can go
#      direct: the reverse IPv6 PING must still be accepted, completing a
#      working direct IPv6 path and 4 MiB transfer.
#   2. Two NATed peers whose direct path passes small PING/PONG probes
#      (<= 300 B) while silently dropping larger QUIC datagrams (> 300 B),
#      with the relay path unobstructed: after direct probes verify, outbound
#      QUIC hits the black hole (confirmed by router drop counters), the node
#      must fall back to the relay within bounded time, and complete a 4 MiB
#      transfer.
#
# Usage: lab/scenarios/nat-asymmetric.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

export LAB_NODE_LOG="${LAB_NODE_LOG:-latchet_core=debug,latchet=info}"

NODES="node_wan node_ds node_a node_d"
detail=""
ok=true
router_ds_wan_attached=false

mark() {
    local name="$1" passed="$2"
    if [ "$passed" = true ]; then
        detail="${detail}${name}:ok;"
    else
        detail="${detail}${name}:FAIL;"
        ok=false
    fi
}

dump_logs() {
    for service in "$@"; do
        echo "=== $service logs ===" >&2
        lab_compose exec -T "$service" sh -c 'for f in /tmp/node-*.out /tmp/node-*.log /tmp/server.log; do [ -e "$f" ] && { echo "--- $f"; tail -20 "$f"; }; done' >&2 2>/dev/null || true
    done
}

cleanup() {
    local service
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
    lab_compose exec -T router_a nft delete table ip lab_blackhole >/dev/null 2>&1 || true
    lab_compose exec -T router_ds nft delete table ip lab_ds_v4 >/dev/null 2>&1 || true
    lab_compose exec -T node_ds nft delete table ip lab_ds_filter >/dev/null 2>&1 || true
    if [ "$router_ds_wan_attached" = true ]; then
        docker network disconnect "$(lab_network wan)" "$(lab_container router_ds)" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

# Start the control plane and an IPv4-only relay on node_wan.
if ! lab_network_init "$@"; then
    lab_result "nat-asymmetric" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "nat-asymmetric" false "the control plane did not start"
    exit 1
fi
detail="${detail}server:ok;"

# ---------------------------------------------------------------------------
# Case 1: dual-stack node behind NAT66 with an IPv4-only relay.
# ---------------------------------------------------------------------------
# Attach router_ds to the IPv4 WAN and enable IPv4 masquerade alongside its
# existing nat66.nft table so node_ds reaches the IPv4-only relay over IPv4
# while reaching node_wan's IPv6 address through NAT66.
if docker network connect --ip "${LAB_NET_WAN}.59" "$(lab_network wan)" "$(lab_container router_ds)" >/dev/null 2>&1; then
    router_ds_wan_attached=true
fi
ds_wan_if="$(lab_iface_for_addr router_ds "${LAB_NET_WAN}.")"
if [ -n "$ds_wan_if" ]; then
    lab_compose exec -T router_ds nft -f - <<EOF
table ip lab_ds_v4 {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "$ds_wan_if" ip saddr ${LAB_NET_LAN_DS}.0/24 masquerade
    }
}
EOF
fi
# Allow IPv4 to the control plane (7300) and relay (7301), but block direct
# IPv4 UDP to node_wan so the only direct path is IPv6 through NAT66.
lab_compose exec -T node_ds nft -f - <<EOF
table ip lab_ds_filter {
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr ${LATCHET_LAB_WAN_IP} udp dport != 7301 drop
    }
}
EOF

if lab_check node_ds ping -c 1 -W 2 "$LATCHET_LAB_WAN_IP" && lab_check node_ds ping -6 -c 1 -W 2 "$LATCHET_LAB_WAN6_IP"; then
    mark nat66-topology true
else
    mark nat66-topology false
fi

# node_wan listens on dual-stack so its map entry advertises both 172.30.0.20
# and fd00:40::20, while the relay only reports node_ds's IPv4 NAT address.
lab_node_start node_wan node-listen v6peer --port 8000
if lab_wait_for_text node_wan /tmp/node-listen-node_wan.out '"listening"' 30; then
    mark nat66-listener true
else
    mark nat66-listener false
fi

lab_node_start node_ds node-wait dswait --ping v6peer
lab_node_start node_ds node-dial dsclient --target v6peer --port 8000 --bytes 4194304 --timeout 45
for _ in $(seq 1 45); do
    if lab_compose exec -T node_ds grep -q '"match"' /tmp/node-dial-node_ds.out 2>/dev/null; then
        break
    fi
    sleep 1
done
if lab_compose exec -T node_ds grep -qF '"match":true' /tmp/node-dial-node_ds.out 2>/dev/null; then
    mark nat66-transfer true
else
    mark nat66-transfer false
fi

nat66_direct=false
for _ in $(seq 1 15); do
    case "$(lab_last_path node_ds /tmp/node-wait-node_ds.out v6peer)" in
    *direct*)
        nat66_direct=true
        break
        ;;
    esac
    sleep 1
done
mark nat66-direct "$nat66_direct"

# ---------------------------------------------------------------------------
# Case 2: direct path passes small PING/PONG probes but drops QUIC datagrams.
# ---------------------------------------------------------------------------
# On router_a, drop UDP packets larger than 300 bytes between lan_a (node_a)
# and router_d (172.30.0.13, where node_d is NATed), leaving PING/PONG
# (<= 168 B) and all traffic to the relay/server (172.30.0.20) untouched.
lab_compose exec -T router_a nft -f - <<EOF
table ip lab_blackhole {
    chain forward {
        type filter hook forward priority -10; policy accept;
        ip saddr ${LAB_NET_LAN_A}.0/24 ip daddr ${LAB_NET_WAN}.13 udp length > 300 counter drop
        ip saddr ${LAB_NET_WAN}.13 ip daddr ${LAB_NET_LAN_A}.0/24 udp length > 300 counter drop
    }
}
EOF

lab_node_start node_a node-listen bhpeer --port 8001
if lab_wait_for_text node_a /tmp/node-listen-node_a.out '"listening"' 30; then
    mark blackhole-listener true
else
    mark blackhole-listener false
fi

lab_node_start node_d node-dial bhclient --target bhpeer --port 8001 --bytes 4194304 --timeout 45
for _ in $(seq 1 45); do
    if lab_compose exec -T node_d grep -q '"match"' /tmp/node-dial-node_d.out 2>/dev/null; then
        break
    fi
    sleep 1
done
if lab_compose exec -T node_d grep -qF '"match":true' /tmp/node-dial-node_d.out 2>/dev/null; then
    mark blackhole-transfer true
else
    mark blackhole-transfer false
fi

bh_drops="$(lab_compose exec -T router_a nft list table ip lab_blackhole 2>/dev/null | awk '/counter packets/ { for (i=1; i<=NF; i++) if ($i=="packets") s += $(i+1) } END { print s+0 }')"
if [ "${bh_drops:-0}" -gt 0 ]; then
    mark blackhole-triggered true
    detail="${detail}bh-dropped=${bh_drops};"
else
    mark blackhole-triggered false
fi

bh_path="$(lab_compose exec -T node_d sh -c "grep -o '\"path\":\"[^\"]*\"' /tmp/node-dial-node_d.out | tail -1" 2>/dev/null | tr -d '\r')"
case "$bh_path" in
*relay*) mark blackhole-fallback-relay true ;;
*) mark blackhole-fallback-relay false; detail="${detail}bh-path=${bh_path:-none};" ;;
esac

if [ "$ok" != true ]; then
    dump_logs node_wan node_ds node_a node_d
fi
lab_result "nat-asymmetric" "$ok" "$detail"
[ "$ok" = true ]
