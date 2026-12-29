#!/usr/bin/env bash
# tun-docker-bridge: a container on the host's bridge network names and
# reaches peers through --dns-listen, and the device carries only traffic that
# has an address of the host.
#
# The lab containers cannot create network namespaces, so the shared LAN of
# node_a and node_a2 stands in for a Docker bridge: node_a is the host, with
# its LAN address as the bridge address, and node_a2 is the container, which
# routes the host's local block through the host and uses the bridge address
# as its only name server, as a container with "dns" set to the bridge
# address does. node_a runs --tun --dns --dns-listen on that address and
# masquerades what the container sends out of the bridge, as Docker does.
# node_b publishes an identity page (TCP 8000) and a UDP echo (9000).
#
# Steps:
#   container-resolves  the container resolves b.<suffix> through the bridge
#                       address to an address of node_a's local block
#   forwarded-refused   before the masquerade rule, the host forwards what the
#                       container sends, and neither TCP, UDP, ping nor a query
#                       to the answerer in the block gets anything back
#   refusal-logged      the daemon said so, once
#   container-tcp       an HTTP request from the container reaches node_b
#   container-udp       a UDP round trip from the container reaches node_b
#   container-ping      a ping from the container is answered
#   host-same-address   the host resolves the name to the same address
#   host-lan-address    a program of the host bound to its LAN address, and one
#                       bound to an address added while the daemon runs, reach
#                       node_b
#   userspace-refused   the same as forwarded-refused with --tun-userspace
#   userspace-carried   and with the masquerade rule TCP, UDP and ping work
#
# Usage: lab/scenarios/tun-docker-bridge.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-docker-bridge"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tdb-a
STATE_B=/tmp/tdb-b
BRIDGE_ADDR="$LAB_NET_LAN_A.20"
CTR_ADDR="$LAB_NET_LAN_A.21"
ADDED_ADDR=10.98.7.1
block=""

masquerade() { # -A|-D
    lab_compose exec -T node_a iptables -t nat "$1" POSTROUTING -s "$CTR_ADDR" -o latchet0 -j MASQUERADE >/dev/null 2>&1
}

cleanup() {
    masquerade -D
    lab_compose exec -T node_a ip addr del "$ADDED_ADDR/32" dev lo >/dev/null 2>&1
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_compose exec -T node_a2 sh -c "[ -f /tmp/tdb-resolv.conf ] && cat /tmp/tdb-resolv.conf > /etc/resolv.conf && rm -f /tmp/tdb-resolv.conf; [ -n '$block' ] && ip route del '$block' 2>/dev/null; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
lab_compose exec -T node_a rm -rf /run/systemd/resolve >/dev/null 2>&1
lab_compose exec -T node_a sh -c "rm -rf $STATE_A; sysctl -w net.ipv4.ip_forward=1" >/dev/null 2>&1
tl_up node_a a "$STATE_A" --tun --dns --dns-listen "$BRIDGE_ADDR:53" || { fail_step "start" "the TUN daemon did not start"; exit 1; }
block="$(tl_block node_a "$STATE_A")"
host_addr="$(tl_wait_addr node_a "b.$SUFFIX")"

if ! lab_compose exec -T node_a2 sh -c "
    cp /etc/resolv.conf /tmp/tdb-resolv.conf && printf 'nameserver $BRIDGE_ADDR\n' > /etc/resolv.conf \
    && ip route replace $block via $BRIDGE_ADDR" >/dev/null 2>&1; then
    fail_step "setup" "the container could not be pointed at the host"
    exit 1
fi

in_ctr() { lab_compose exec -T node_a2 "$@"; }
ctr_addr=""
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
    ctr_addr="$(in_ctr getent ahostsv4 "b.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
    [ -n "$ctr_addr" ] && break
    sleep 0.5
done
case "$ctr_addr" in
    "${block%%.0.0/16}".*) pass_step "container-resolves" ;;
    *) fail_step "container-resolves" "block=$block address=$ctr_addr" ;;
esac
page() { in_ctr curl -sS --max-time 4 "http://$ctr_addr:8000/" 2>/dev/null | tr -d '\r\n'; }
echoes() { in_ctr python3 /lab/udp_roundtrip.py "$ctr_addr" 9000 2 >/dev/null 2>&1; }
pings() { in_ctr ping -c 2 -W 2 "$ctr_addr" >/dev/null 2>&1; }
# Fails when the container gets an answer from b or the answerer, and says of what.
refused() {
    local got=""
    [ -z "$(page)" ] || got="$got tcp"
    ! echoes || got="$got udp"
    ! pings || got="$got ping"
    ! in_ctr dig +time=2 +tries=1 "@${block%%.0.0/16}.255.53" "b.$SUFFIX" >/dev/null 2>&1 || got="$got dns"
    [ -z "$got" ] || { echo "$got"; return 1; }
}

got="$(refused)"
check_step "forwarded-refused" $? "the container got:$got"
said="$(lab_compose exec -T node_a grep -c "traffic of another machine was not carried" /tmp/daemon-a.log 2>/dev/null | tr -d '\r')"
if [ "$said" = 1 ]; then pass_step "refusal-logged"; else fail_step "refusal-logged" "logged $said times"; fi
masquerade -A || fail_step "masquerade" "the rule could not be added"

body=""
for _ in $(seq 1 20); do
    body="$(in_ctr curl -sS --max-time 5 "http://b.$SUFFIX:8000/" 2>/dev/null | tr -d '\r\n')"
    [ "$body" = b ] && break
    sleep 1
done
[ "$body" = b ] && pass_step "container-tcp" || fail_step "container-tcp" "body=$body"
if in_ctr python3 /lab/udp_roundtrip.py "b.$SUFFIX" 9000 2 >/dev/null 2>&1; then pass_step "container-udp"; else
    fail_step "container-udp" "no echo"
fi
pings
check_step "container-ping" $? "no reply"
[ -n "$host_addr" ] && [ "$host_addr" = "$ctr_addr" ] && pass_step "host-same-address" \
    || fail_step "host-same-address" "host=$host_addr container=$ctr_addr"

from_host() { # SOURCE
    lab_compose exec -T node_a curl -sS --max-time 6 --interface "$1" "http://$host_addr:8000/" 2>/dev/null | tr -d '\r\n'
}
lan="$(from_host "$BRIDGE_ADDR")"
lab_compose exec -T node_a ip addr add "$ADDED_ADDR/32" dev lo >/dev/null 2>&1
added="$(from_host "$ADDED_ADDR")"
if [ "$lan$added" = bb ]; then pass_step "host-lan-address"; else
    fail_step "host-lan-address" "lan=$lan added=$added"
fi

masquerade -D
tl_down node_a "$STATE_A"
if ! tl_up node_a a "$STATE_A" --tun --tun-userspace; then
    fail_step "userspace-start" "the TUN daemon did not start"
    exit 1
fi
block="$(tl_block node_a "$STATE_A")"
ctr_addr="$(tl_wait_addr node_a "b.$SUFFIX")"
got="$(refused)"
check_step "userspace-refused" $? "the container got:$got"
masquerade -A || fail_step "masquerade" "the rule could not be added"
got=""
[ "$(page)" = b ] || got="$got tcp"
echoes || got="$got udp"
pings || got="$got ping"
if [ -z "$got" ]; then pass_step "userspace-carried"; else fail_step "userspace-carried" "no answer to:$got"; fi
