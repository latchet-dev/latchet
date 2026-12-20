#!/usr/bin/env bash
# tun-avoid-runtime-dns-listen: the extra DNS listener (--dns-listen) survives
# a move to another local address block.
#
# node_a runs --tun --dns --dns-listen on a bridge address. Once a route steals
# the current block, as tun-avoid-runtime does, the bridge is rebuilt on
# another block; the DNS listener must answer again afterwards, on the same
# address, without the daemon failing the move over a port already in use.
#
# Steps:
#   before   the listener answers b.<suffix> before the move
#   moved    the block changed
#   after    the listener answers b.<suffix> again, with an address of the new
#            block
#
# Usage: lab/scenarios/tun-avoid-runtime-dns-listen.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-avoid-runtime-dns-listen"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tardl-a
STATE_B=/tmp/tardl-b
BRIDGE_ADDR=172.30.0.1

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_compose exec -T node_a sh -c "ip link del tardl0 2>/dev/null; ip addr del $BRIDGE_ADDR/16 dev lo 2>/dev/null; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
lab_compose exec -T node_a sh -c "rm -rf $STATE_A; ip link del tardl0 2>/dev/null; ip addr add $BRIDGE_ADDR/16 dev lo 2>/dev/null; true" >/dev/null 2>&1
tl_up node_a a "$STATE_A" --tun --dns --dns-listen "$BRIDGE_ADDR:53" || { fail_step "start" "the TUN daemon did not start"; exit 1; }

block="$(tl_block node_a "$STATE_A")"
answer_before="$(lab_compose exec -T node_a dig +short +time=3 +tries=2 "@$BRIDGE_ADDR" "b.$SUFFIX" 2>/dev/null | tr -d '\r' | head -1)"
if [ -n "$answer_before" ]; then pass_step "before"; else fail_step "before" "no answer on $BRIDGE_ADDR"; exit 1; fi

if ! lab_compose exec -T node_a sh -c "ip link add tardl0 type dummy && ip link set tardl0 up && ip route add ${block%%.0.0/16}.64.0/18 dev tardl0" >/dev/null 2>&1; then
    fail_step "setup" "the stealing route could not be added"
    exit 1
fi
# Keep the 80-second observation window inside the node. Starting a new
# container exec for every sample can consume the window on a busy host.
started=$SECONDS
new_block="$(lab_compose exec -T node_a timeout 80 sh -c '
    while :; do
        current=$("$1" --json --state-dir "$2" status | jq -r ".tun.local_block // empty")
        if [ -n "$current" ] && [ "$current" != "$3" ]; then
            echo "$current"
            exit 0
        fi
        sleep 2
    done
' sh "$LATCHET" "$STATE_A" "$block")"
if [ -n "$new_block" ] && [ "$new_block" != "$block" ]; then pass_step "moved"; else
    fail_step "moved" "after $((SECONDS - started))s block=$new_block"
fi

answer_after=""
for _ in $(seq 1 20); do
    answer_after="$(lab_compose exec -T node_a dig +short +time=3 +tries=1 "@$BRIDGE_ADDR" "b.$SUFFIX" 2>/dev/null | tr -d '\r' | head -1)"
    [ -n "$answer_after" ] && break
    sleep 1
done
case "$answer_after" in
    "${new_block%%.0.0/16}".*) pass_step "after" ;;
    *) fail_step "after" "answer=$answer_after new_block=$new_block" ;;
esac
