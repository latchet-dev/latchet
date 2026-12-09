#!/usr/bin/env bash
# direct-forged-liveness: a direct path that died must fall back to the relay
# on time even while someone keeps sending garbage that carries the peer's
# address.
#
# node_a (behind router_a) and node_d (behind router_d) ping each other over a
# hole-punched direct path. Then router_d drops all direct UDP between them,
# while router_a injects forged QUIC-looking datagrams towards node_a with
# node_d's public address and port as the source. Only traffic the QUIC engine
# authenticated may count as a sign of life, so node_a must still declare the
# direct path dead within the dead-path window (6 s) and move to the relay,
# and stay there while the garbage keeps arriving.
#
# Usage: lab/scenarios/direct-forged-liveness.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

export LAB_NODE_LOG="${LAB_NODE_LOG:-latchet_core=debug,latchet=info}"

NODES="node_wan node_a node_d"
detail=""
ok=true
# Dead-path window plus one path tick, one status line and scheduling slack.
FALLBACK_LIMIT_S=10
# How long the path must then stay on the relay under the garbage.
HOLD_S=12

mark() {
    local name="$1" passed="$2"
    if [ "$passed" = true ]; then
        detail="${detail}${name}:ok;"
    else
        detail="${detail}${name}:FAIL;"
        ok=false
    fi
}

cleanup() {
    local service
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
    lab_compose exec -T router_a pkill -9 -f '[u]dp_forge' >/dev/null 2>&1 || true
    lab_compose exec -T router_a nft delete table ip lab_forge >/dev/null 2>&1 || true
    lab_compose exec -T router_d nft delete table ip lab_cut >/dev/null 2>&1 || true
    lab_compose exec -T node_a nft delete table ip lab_forged >/dev/null 2>&1 || true
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

if ! lab_network_init "$@"; then
    lab_result "direct-forged-liveness" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "direct-forged-liveness" false "the control plane did not start"
    exit 1
fi

lab_node_start node_d node-listen dpeer --port 8000
if ! lab_wait_for_text node_d /tmp/node-listen-node_d.out '"listening"' 30; then
    lab_result "direct-forged-liveness" false "the listener did not start"
    exit 1
fi
lab_node_start node_a node-wait victim --ping dpeer --interval-ms 500

direct=false
for _ in $(seq 1 60); do
    case "$(lab_last_path node_a /tmp/node-wait-node_a.out dpeer)" in
    *direct*)
        direct=true
        break
        ;;
    esac
    sleep 0.5
done
mark direct-before "$direct"
if [ "$direct" != true ]; then
    lab_collect_fail_logs direct-forged-liveness $NODES
    lab_result "direct-forged-liveness" false "$detail"
    exit 1
fi

# node_d's direct datagrams reach node_a from router_d's public address; read
# that port and node_a's own port off the wire.
peer_ip="${LAB_NET_WAN}.13"
victim_ip="${LAB_NET_LAN_A}.20"
ports="$(lab_compose exec -T node_a sh -c "timeout 10 tcpdump -lni any -c 1 'udp and src host $peer_ip' 2>/dev/null" |
    sed -nE "s/.*IP $(lab_regex_escape "$peer_ip")\.([0-9]+) > $(lab_regex_escape "$victim_ip")\.([0-9]+):.*/\1 \2/p" | head -1)"
peer_port="${ports%% *}"
victim_port="${ports##* }"
if [ -z "$peer_port" ] || [ -z "$victim_port" ]; then
    mark direct-ports false
    lab_result "direct-forged-liveness" false "$detail"
    exit 1
fi
detail="${detail}direct=${peer_ip}:${peer_port}->${victim_port};"

# Count the forged datagrams that reach node_a.
lab_compose exec -T node_a nft -f - <<EOF
table ip lab_forged {
    chain input {
        type filter hook input priority 0; policy accept;
        ip saddr $peer_ip udp sport $peer_port udp dport $victim_port udp length 1208 counter
    }
}
EOF

# router_a's connection tracking would otherwise see the forged flow as the
# reverse of node_a's own mapping and rewrite its source port.
lab_compose exec -T router_a nft -f - <<EOF
table ip lab_forge {
    chain output {
        type filter hook output priority -300; policy accept;
        ip saddr $peer_ip ip daddr $victim_ip udp dport $victim_port notrack
    }
}
EOF
docker cp "$LAB_DIR/helpers/udp_forge.py" "$(lab_container router_a):/tmp/udp_forge.py" >/dev/null
forge_seconds=$((FALLBACK_LIMIT_S + HOLD_S + 10))
lab_exec_detached router_a sh -c "python3 /tmp/udp_forge.py $peer_ip $peer_port $victim_ip $victim_port $forge_seconds 50 1200 >/tmp/udp_forge.out 2>&1"
sleep 2

# Cut the direct path both ways at router_d; the relay and the control plane
# (on ${LAB_NET_WAN}.20) stay reachable.
lab_compose exec -T router_d nft -f - <<EOF
table ip lab_cut {
    chain forward {
        type filter hook forward priority -10; policy accept;
        ip daddr ${LAB_NET_WAN}.10 meta l4proto udp counter drop
        ip saddr ${LAB_NET_WAN}.10 meta l4proto udp counter drop
    }
}
EOF
cut_at=$SECONDS

fallback_s=""
while [ $((SECONDS - cut_at)) -le $((FALLBACK_LIMIT_S + 5)) ]; do
    case "$(lab_last_path node_a /tmp/node-wait-node_a.out dpeer)" in
    *relay*)
        fallback_s=$((SECONDS - cut_at))
        break
        ;;
    esac
    sleep 0.5
done
if [ -n "$fallback_s" ] && [ "$fallback_s" -le "$FALLBACK_LIMIT_S" ]; then
    mark "relay-in-${fallback_s}s" true
else
    mark "relay-in-${fallback_s:-never}${fallback_s:+s}" false
fi

# The garbage keeps coming; it must not bring the direct path back.
stayed=true
hold_until=$((SECONDS + HOLD_S))
while [ "$SECONDS" -lt "$hold_until" ]; do
    case "$(lab_last_path node_a /tmp/node-wait-node_a.out dpeer)" in
    *relay*) ;;
    *) stayed=false ;;
    esac
    sleep 1
done
mark stayed-on-relay "$stayed"

forged="$(lab_compose exec -T node_a nft list table ip lab_forged 2>/dev/null | awk '/counter packets/ { for (i=1; i<=NF; i++) if ($i=="packets") s += $(i+1) } END { print s+0 }')"
detail="${detail}forged-received=${forged:-0};"
if [ "${forged:-0}" -ge 200 ]; then
    mark forged-arrived true
else
    mark forged-arrived false
fi
cut_drops="$(lab_compose exec -T router_d nft list table ip lab_cut 2>/dev/null | awk '/counter packets/ { for (i=1; i<=NF; i++) if ($i=="packets") s += $(i+1) } END { print s+0 }')"
detail="${detail}cut-dropped=${cut_drops:-0};"

if [ "$ok" != true ]; then
    lab_collect_fail_logs direct-forged-liveness $NODES
fi
lab_result "direct-forged-liveness" "$ok" "$detail"
[ "$ok" = true ]
