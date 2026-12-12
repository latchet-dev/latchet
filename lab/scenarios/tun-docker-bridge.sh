#!/usr/bin/env bash
# tun-docker-bridge: a container on the host's bridge network names and
# reaches peers through --dns-listen.
#
# The lab containers cannot create network namespaces, so the shared LAN of
# node_a and node_a2 stands in for a Docker bridge: node_a is the host, with
# its LAN address as the bridge address, and node_a2 is the container, which
# routes the host's local block through the host and uses the bridge address
# as its only name server, as a container with "dns" set to the bridge
# address does. node_a runs --tun --dns --dns-listen on that address. node_b
# publishes an identity page (TCP 8000) and a UDP echo (9000).
#
# Steps:
#   container-resolves  the container resolves b.<suffix> through the bridge
#                       address to an address of node_a's local block
#   container-tcp       an HTTP request from the container reaches node_b
#   container-udp       a UDP round trip from the container reaches node_b
#   host-same-address   the host resolves the name to the same address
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
block=""

cleanup() {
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
[ -n "$host_addr" ] && [ "$host_addr" = "$ctr_addr" ] && pass_step "host-same-address" \
    || fail_step "host-same-address" "host=$host_addr container=$ctr_addr"
