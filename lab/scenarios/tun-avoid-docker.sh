#!/usr/bin/env bash
# tun-avoid-docker: TUN mode stays out of a bridge network that already uses
# its first candidate block.
#
# The lab containers run no Docker of their own and cannot create network
# namespaces, so a bridge device with the address 100.127.0.1/16 stands in for
# a container network. node_b publishes an identity page (TCP 8000) and a UDP
# echo (9000).
#
# Steps:
#   block           the block is 198.19.0.0/16 and the log names the bridge
#   tcp / udp       traffic by name reaches node_b
#   bridge-kept     the bridge network keeps its route: an address on it is
#                   sent through the bridge, not the TUN device, and the
#                   bridge address answers ping
#
# Usage: lab/scenarios/tun-avoid-docker.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-avoid-docker"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tad-a
STATE_B=/tmp/tad-b

remove_bridge() {
    lab_compose exec -T node_a sh -c "ip link del tadbr0 2>/dev/null; true" >/dev/null 2>&1 || true
}

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    remove_bridge
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }

remove_bridge
if ! lab_compose exec -T node_a sh -c "
    ip link add tadbr0 type bridge && ip addr add 100.127.0.1/16 dev tadbr0 && ip link set tadbr0 up" >/dev/null 2>&1; then
    fail_step "setup" "the bridge could not be built"
    exit 1
fi

lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
# The block choice is logged at info level, which the default filter hides.
TL_ENV=RUST_LOG=info tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start"; exit 1; }
block="$(tl_block node_a "$STATE_A")"
if [ "$block" = 198.19.0.0/16 ] && lab_compose exec -T node_a grep -q 'tadbr0' /tmp/daemon-a.log; then
    pass_step "block"
else
    fail_step "block" "block=$block log=$(lab_compose exec -T node_a grep -i 'local addresses' /tmp/daemon-a.log 2>/dev/null | tail -1 | head -c 200)"
fi
[ "$(tl_identity node_a "b.$SUFFIX")" = b ] && pass_step "tcp" || fail_step "tcp" "no answer by name"
tl_udp node_a "b.$SUFFIX" && pass_step "udp" || fail_step "udp" "no echo"
route="$(lab_compose exec -T node_a ip -4 route get 100.127.0.2 2>/dev/null | tr -d '\r' | head -1)"
if printf '%s' "$route" | grep -q 'dev tadbr0' && lab_compose exec -T node_a ping -c 2 -W 2 -q 100.127.0.1 >/dev/null 2>&1; then
    pass_step "bridge-kept"
else
    fail_step "bridge-kept" "route=$route"
fi
