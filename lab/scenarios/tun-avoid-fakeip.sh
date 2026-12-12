#!/usr/bin/env bash
# tun-avoid-fakeip: TUN mode stays out of a proxy tool's fake-ip range.
#
# Clash, mihomo and Surge route their fake-ip range 198.18.0.0/15 into their
# own device. A dummy interface carries that route here. node_b publishes an
# identity page (TCP 8000) and a UDP echo (9000).
#
# Steps:
#   plain.block          without Tailscale the first candidate 100.127.0.0/16 is
#                        chosen; the fake-ip route does not touch it
#   plain.tcp            TCP by name reaches node_b
#   tailscale.block      with a stand-in tailscale0 as well, 100.127.0.0/16 and
#                        both 198.18/198.19 candidates are taken, so the last
#                        candidate 10.213.0.0/16 is chosen
#   tailscale.tcp / udp / ping   traffic by name reaches node_b
#   fakeip-route-kept    the proxy's route still points at its own interface
#
# Usage: lab/scenarios/tun-avoid-fakeip.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-avoid-fakeip"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/taf-a
STATE_B=/tmp/taf-b

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_compose exec -T node_a sh -c "ip link del fakeip0 2>/dev/null; ip link del tailscale0 2>/dev/null; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }

lab_compose exec -T node_a sh -c "ip link del fakeip0 2>/dev/null; ip link del tailscale0 2>/dev/null; true" >/dev/null 2>&1
if ! lab_compose exec -T node_a sh -c "
    ip link add fakeip0 type dummy && ip addr add 198.18.0.1/32 dev fakeip0 && ip link set fakeip0 up \
    && ip route add 198.18.0.0/15 dev fakeip0" >/dev/null 2>&1; then
    fail_step "setup" "the fake-ip interface could not be created"
    exit 1
fi

lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
if tl_up node_a a "$STATE_A" --tun; then
    block="$(tl_block node_a "$STATE_A")"
    [ "$block" = 100.127.0.0/16 ] && pass_step "plain.block" || fail_step "plain.block" "block=$block"
    [ "$(tl_identity node_a "b.$SUFFIX")" = b ] && pass_step "plain.tcp" || fail_step "plain.tcp" "no answer by name"
else
    fail_step "plain.start" "the TUN daemon did not start"
fi
tl_down node_a "$STATE_A"

# A fresh node next to both: no candidate before the last one is free.
lab_compose exec -T node_a sh -c "rm -rf $STATE_A; ip link add tailscale0 type dummy && ip addr add 100.99.0.9/32 dev tailscale0 && ip link set tailscale0 up" >/dev/null 2>&1 \
    || fail_step "tailscale.setup" "the stand-in interface could not be created"
if tl_up node_a a "$STATE_A" --tun; then
    block="$(tl_block node_a "$STATE_A")"
    [ "$block" = 10.213.0.0/16 ] && pass_step "tailscale.block" || fail_step "tailscale.block" "block=$block"
    [ "$(tl_identity node_a "b.$SUFFIX")" = b ] && pass_step "tailscale.tcp" || fail_step "tailscale.tcp" "no answer by name"
    tl_udp node_a "b.$SUFFIX" && pass_step "tailscale.udp" || fail_step "tailscale.udp" "no echo"
    tl_ping node_a "b.$SUFFIX" && pass_step "tailscale.ping" || fail_step "tailscale.ping" "no reply"
    route="$(lab_compose exec -T node_a ip -4 route get 198.18.5.5 2>/dev/null | tr -d '\r' | head -1)"
    printf '%s' "$route" | grep -q 'dev fakeip0' && pass_step "fakeip-route-kept" || fail_step "fakeip-route-kept" "$route"
else
    fail_step "tailscale.start" "the TUN daemon did not start"
fi
