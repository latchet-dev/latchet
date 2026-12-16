#!/usr/bin/env bash
# happy-eyeballs: control domain resolves to a blackholed IPv6 address first
# and a reachable IPv4 address second; a node joins within normal time using
# RFC 8305 (Happy Eyeballs v2).
#
# Steps:
#   dns-ipv6-first          getaddrinfo returns the blackholed IPv6 address
#                           before the reachable IPv4 address
#   ipv6-is-blackhole       a direct TCP connect to the IPv6 address silently
#                           times out (real SYN blackhole, not ENETUNREACH/RST)
#   join-over-blackhole-v6  a node joins the control plane named by the domain
#                           and comes online within normal time
#   reconnect-after-restart after the control plane restarts, the node
#                           reconnects promptly over the working IPv4 path
#
# Usage: lab/scenarios/happy-eyeballs.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="happy-eyeballs"
DOMAIN="control.latchet.test"
CONTROL_PORT=7300
WAN_V4="$LATCHET_LAB_WAN_IP"
# Global-scope RFC 3849 IPv6 addresses so glibc RFC 6724 sorts AAAA ahead of A.
NODE_V6="2001:db8:cafe:1::2"
BLACKHOLE_V6="2001:db8:cafe:2::1"
BLACKHOLE_PREFIX="2001:db8:cafe:2::/64"
NODE_STATE="/tmp/he-node"
HE_CONTAINER="${LATCHET_LAB_PROJECT}-he-node"

ok=true
detail=""
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

node_online() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null | python3 -c "
import json, sys
try:
    nodes = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no')
    raise SystemExit
row = next((node for node in nodes if node.get('name') == '$1'), None)
print('yes' if row and row.get('online') else 'no')
" 2>/dev/null | tr -d '\r' | tail -1
}

wait_online() {
    local deadline=$((SECONDS + ${2:-30}))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(node_online "$1")" = "yes" ]; then return 0; fi
        sleep 0.25
    done
    return 1
}

cleanup() {
    docker exec "$HE_CONTAINER" "$LATCHET" --state-dir "$NODE_STATE" down >/dev/null 2>&1 || true
    docker stop "$HE_CONTAINER" >/dev/null 2>&1 || true
    lab_stop_helpers node_wan
}
trap cleanup EXIT

lab_reset

if ! lab_network_init_full --listen "0.0.0.0:$CONTROL_PORT" --advertise "$DOMAIN" \
        --relay-advertise "${WAN_V4}:7301"; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

# Start a node container on the WAN IPv4 network with IPv6 explicitly enabled
# so we can install a global-scope IPv6 route and an nftables SYN blackhole
# while keeping real IPv4 reachability to the control plane.
docker stop "$HE_CONTAINER" >/dev/null 2>&1 || true
if ! docker run -d --rm --name "$HE_CONTAINER" \
    --init \
    --cap-add NET_ADMIN \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    --network "$(lab_network wan)" \
    -v "$LAB_SECRETS_DIR:/lab-secrets:ro" \
    -v "$ROOT_DIR/target:/latchet-target:ro" \
    "${LATCHET_LAB_IMAGE:-latchet-lab:local}" sleep infinity >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "could not start happy-eyeballs client container"
    exit 1
fi

# Give the client container a global-scope IPv6 address, a route and permanent
# neighbor entry for BLACKHOLE_V6, and an nftables output drop rule so TCP SYNs
# to BLACKHOLE_V6 are silently dropped instead of returning immediate
# ENETUNREACH/EHOSTUNREACH.
if ! docker exec "$HE_CONTAINER" sh -c "
    ip link add he6 type dummy
    ip link set he6 up
    ip -6 addr replace '${NODE_V6}/64' dev he6 nodad
    ip -6 route replace '$BLACKHOLE_PREFIX' dev he6
    ip -6 neigh replace '$BLACKHOLE_V6' lladdr 02:00:00:00:00:01 dev he6 nud permanent
    nft add table ip6 latchet_he
    nft 'add chain ip6 latchet_he output { type filter hook output priority 0; policy accept; }'
    nft add rule ip6 latchet_he output ip6 daddr '$BLACKHOLE_V6' drop
    grep -v '$DOMAIN' /etc/hosts > /tmp/he-hosts
    printf '%s %s\n%s %s\n' '$BLACKHOLE_V6' '$DOMAIN' '$WAN_V4' '$DOMAIN' >> /tmp/he-hosts
    cat /tmp/he-hosts > /etc/hosts
"; then
    lab_result "$SCENARIO" false "could not configure IPv6 blackhole on client container"
    exit 1
fi

# Verify getaddrinfo returns the blackholed IPv6 address first and IPv4 second.
resolved="$(docker exec -i "$HE_CONTAINER" python3 - "$DOMAIN" "$CONTROL_PORT" <<'PY'
import socket, sys
infos = socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), 0, socket.SOCK_STREAM)
addrs = [info[4][0] for info in infos]
print(",".join(addrs))
PY
)"
resolved="$(printf '%s' "$resolved" | tr -d '\r\n')"
if [ "$resolved" = "${BLACKHOLE_V6},${WAN_V4}" ]; then
    pass_step "dns-ipv6-first"
else
    fail_step "dns-ipv6-first" "got:${resolved:-empty}"
fi

# Prove the IPv6 address is a true SYN blackhole (times out rather than failing fast).
bh_check="$(docker exec -i "$HE_CONTAINER" python3 - "$BLACKHOLE_V6" "$CONTROL_PORT" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(1.5)
t0 = time.monotonic()
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("connected")
except socket.timeout:
    dt = int((time.monotonic() - t0) * 1000)
    print(f"timeout:{dt}")
except OSError as e:
    print(f"oserror:{e.errno}")
finally:
    s.close()
PY
)"
bh_check="$(printf '%s' "$bh_check" | tr -d '\r\n')"
case "$bh_check" in
    timeout:*)
        pass_step "ipv6-is-blackhole"
        ;;
    *)
        fail_step "ipv6-is-blackhole" "${bh_check:-empty}"
        ;;
esac

# Join the network from the client container; without Happy Eyeballs every 5s
# TCP connect attempt stalls on BLACKHOLE_V6 and the node never comes online.
start_ms="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
docker exec -d "$HE_CONTAINER" sh -c \
    "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name he-node --state-dir $NODE_STATE >$NODE_STATE.out 2>$NODE_STATE.log"
if wait_online he-node 15; then
    end_ms="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
    pass_step "join-over-blackhole-v6"
    detail="${detail}join_ms:$((end_ms - start_ms));"
else
    fail_step "join-over-blackhole-v6" "$(docker exec "$HE_CONTAINER" tail -5 "$NODE_STATE.log" 2>/dev/null | tr '\n' ' ' | cut -c1-240)"
fi

# Restart the control plane to exercise reconnect (and remembered IPv4 family).
if [ "$ok" = true ]; then
    lab_compose exec -T node_wan sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if ! lab_check node_wan pgrep -f '[l]atchet-server'; then break; fi
        sleep 0.2
    done
    lab_compose exec -T node_wan rm -f "$DATA/admin.sock" >/dev/null 2>&1 || true
    reconn_start="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
    if lab_server_start && wait_online he-node 20; then
        reconn_end="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
        pass_step "reconnect-after-restart"
        detail="${detail}reconnect_ms:$((reconn_end - reconn_start));"
    else
        fail_step "reconnect-after-restart" "$(docker exec "$HE_CONTAINER" tail -5 "$NODE_STATE.log" 2>/dev/null | tr '\n' ' ' | cut -c1-240)"
    fi
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
