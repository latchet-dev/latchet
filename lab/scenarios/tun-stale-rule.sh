#!/usr/bin/env bash
# tun-stale-rule: a killed TUN daemon's policy-routing rule is removed by the
# next start even when that start picks another block, and nobody else's
# rule is touched.
#
# Steps:
#   rule-written     the run adds `to 100.127.0.0/16 lookup main pref 5200`
#   killed           after kill -9 the rule is still there (nothing cleaned it)
#   moved            a stand-in tailscale0 makes the next start take 198.19.0.0/16
#   old-rule-gone    the rule for 100.127.0.0/16 is gone, the one for
#                    198.19.0.0/16 is there once
#   other-kept       a similar rule someone else added (pref 5300) is untouched
#   after-down       after `down` no pref 5200 rule of ours is left, the other
#                    rule still is
#   other-node-*     a second node on the same host takes the block a killed
#                    node left its rule on, then the killed node starts again:
#     other-node-block  the second node runs on 100.127.0.0/16 with one rule
#     other-node-kept   the restart does not delete the rule the second node
#                       uses, and drops its own note
#     other-node-name   the second node still reaches a peer by name
#
# Usage: lab/scenarios/tun-stale-rule.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-stale-rule"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tsr-a
STATE_B=/tmp/tsr-b
STATE_C=/tmp/tsr-c
OLD=100.127.0.0/16
NEW=198.19.0.0/16
OTHER_RULE="to $OLD lookup main pref 5300"

rules() { lab_compose exec -T node_a ip rule show 2>/dev/null | tr -d '\r'; }
count() { rules | grep -c -E "^5200:[[:space:]]+from all to $1 lookup main" || true; }

cleanup() {
    tl_down node_a "$STATE_C"
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_stop_helpers node_b
    lab_compose exec -T node_a sh -c "ip rule del $OTHER_RULE 2>/dev/null; ip link del tailscale0 2>/dev/null; true" >/dev/null 2>&1 || true
}
trap 'cleanup; tl_finish' EXIT

tl_setup
lab_compose exec -T node_a sh -c "rm -rf $STATE_A; ip link del tailscale0 2>/dev/null; ip rule del $OTHER_RULE 2>/dev/null; ip rule add $OTHER_RULE" >/dev/null 2>&1
if ! tl_up node_a a "$STATE_A" --tun; then
    fail_step "start" "the TUN daemon did not start"
    exit 1
fi
[ "$(count "$OLD")" = 1 ] && pass_step "rule-written" || fail_step "rule-written" "$(rules | tr '\n' ' ')"

lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up --name a ' >/dev/null 2>&1; ip link del latchet0 >/dev/null 2>&1; true" >/dev/null 2>&1
sleep 1
[ "$(count "$OLD")" = 1 ] && pass_step "killed" || fail_step "killed" "the rule was not left behind: $(rules | tr '\n' ' ')"

if ! lab_compose exec -T node_a sh -c "ip link add tailscale0 type dummy && ip addr add 100.99.0.9/32 dev tailscale0 && ip link set tailscale0 up" >/dev/null 2>&1; then
    fail_step "setup" "the stand-in interface could not be created"
    exit 1
fi
if ! tl_up node_a a "$STATE_A" --tun; then
    fail_step "restart" "the TUN daemon did not start again"
    exit 1
fi
[ "$(tl_block node_a "$STATE_A")" = "$NEW" ] && pass_step "moved" || fail_step "moved" "block=$(tl_block node_a "$STATE_A")"
if [ "$(count "$OLD")" = 0 ] && [ "$(count "$NEW")" = 1 ]; then pass_step "old-rule-gone"; else
    fail_step "old-rule-gone" "old=$(count "$OLD") new=$(count "$NEW") rules=$(rules | tr '\n' ' ')"
fi
rules | grep -q -E "^5300:[[:space:]]+from all to $OLD lookup main" && pass_step "other-kept" || fail_step "other-kept" "$(rules | tr '\n' ' ')"

tl_down node_a "$STATE_A"
if [ "$(count "$OLD")" = 0 ] && [ "$(count "$NEW")" = 0 ] && rules | grep -q -E "^5300:"; then pass_step "after-down"; else
    fail_step "after-down" "$(rules | tr '\n' ' ')"
fi

# A second node on the same host takes the block that a killed node left its
# rule on. When the killed node starts again it must not delete the rule the
# second node runs on.
lab_compose exec -T node_a sh -c "ip link del tailscale0 2>/dev/null; ip rule del $OTHER_RULE 2>/dev/null; rm -rf $STATE_A $STATE_C" >/dev/null 2>&1
if ! tl_peer node_b b "$STATE_B"; then
    fail_step "other-node-peer" "node_b did not start"
    exit 1
fi
if ! tl_up node_a a "$STATE_A" --tun; then
    fail_step "other-node-start" "the first node did not start"
    exit 1
fi
lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up --name a ' >/dev/null 2>&1; ip link del latchet0 >/dev/null 2>&1; true" >/dev/null 2>&1
sleep 1
if ! tl_up node_a c "$STATE_C" --tun; then
    fail_step "other-node-start" "the second node did not start"
    exit 1
fi
if [ "$(tl_block node_a "$STATE_C")" = "$OLD" ] && [ "$(count "$OLD")" = 1 ]; then pass_step "other-node-block"; else
    fail_step "other-node-block" "block=$(tl_block node_a "$STATE_C") rules=$(rules | tr '\n' ' ')"
fi
# The first node starts again, without TUN: the device name is taken, and what
# matters is what its start does to the rule table.
if ! tl_up node_a a "$STATE_A"; then
    fail_step "other-node-restart" "the first node did not start again"
    exit 1
fi
if [ "$(count "$OLD")" = 1 ] && lab_compose exec -T node_a test ! -e "$STATE_A/bypass-rules"; then pass_step "other-node-kept"; else
    fail_step "other-node-kept" "rules=$(rules | tr '\n' ' ')"
fi
[ "$(tl_identity node_a "b.$SUFFIX")" = b ] && pass_step "other-node-name" || fail_step "other-node-name" "no answer by name"
