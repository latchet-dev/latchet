#!/usr/bin/env bash
# tun-avoid-tailscale: TUN mode starts next to Tailscale and keeps out of
# 100.64.0.0/10, also across restarts.
#
# The lab has no tailscaled. A dummy interface called tailscale0 stands in for
# its device, and a firewall chain called ts-input does what Tailscale's does:
# it drops every packet from 100.64.0.0/10 that does not come in through
# tailscale0. A Latchet device inside that range would lose every reply.
# node_b publishes an identity page (TCP 8000) and a UDP echo (9000).
#
# Steps:
#   starts             `latchet up --tun` starts and creates latchet0
#   avoids-cgnat       the block is 198.19.0.0/16 and node-config.json keeps it
#   first-choice-wording status says "Local addresses use 198.19.0.0/16 because ...",
#                      not "moved", on a first start
#   chosen-event       `latchet up --json` printed a local_block_chosen event
#                      for 198.19.0.0/16 (no `from`)
#   tcp / udp / ping   TCP, UDP and ICMP echo by name reach node_b
#   restart-same       after a restart the block is still 198.19.0.0/16
#   kept-after-gone    with tailscale0 and the chain removed, a restart keeps
#                      198.19.0.0/16 instead of moving back, and TCP by name
#                      still works
#
#   exit-node-*        with an exit node (Tailscale's table 52 holds a default
#                      route and its `ip rule`s sit in front of the main table):
#   exit-node-first      the block route still wins: `ip route get` for the
#                        peer's pinned address leaves through latchet0
#   exit-node-tcp        TCP by name reaches node_b
#   exit-node-no-leak    the doctor's egress check is green
#   exit-node-rule       our rule is ahead of Tailscale's lowest priority (5210)
#   rule-removed         after `down` our rule is gone and Tailscale's rules and
#                        table are exactly as they were
#   stale-rule-cleaned   a rule left by a killed daemon is not stacked on by the
#                        next start
#
# Usage: lab/scenarios/tun-avoid-tailscale.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-avoid-tailscale"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tat-a
STATE_B=/tmp/tat-b
WANT=198.19.0.0/16

remove_tailscale() {
    lab_compose exec -T node_a sh -c "
        iptables -D INPUT -j ts-input 2>/dev/null
        iptables -F ts-input 2>/dev/null
        iptables -X ts-input 2>/dev/null
        ip link del tailscale0 2>/dev/null
        for pref in 5100 5200 5210 5230 5250 5270; do
            while ip rule del pref \$pref 2>/dev/null; do :; done
            while ip -6 rule del pref \$pref 2>/dev/null; do :; done
        done
        ip route flush table 52 2>/dev/null
        true" >/dev/null 2>&1 || true
}

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    remove_tailscale
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }

remove_tailscale
if ! lab_compose exec -T node_a sh -c "
    ip link add tailscale0 type dummy && ip addr add 100.99.0.9/32 dev tailscale0 && ip link set tailscale0 up \
    && iptables -N ts-input && iptables -A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP \
    && iptables -I INPUT 1 -j ts-input" >/dev/null 2>&1; then
    fail_step "setup" "the stand-in interface or chain could not be created"
    exit 1
fi

lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
if tl_up node_a a "$STATE_A" --tun && lab_compose exec -T node_a ip -o link show latchet0 >/dev/null 2>&1; then
    pass_step "starts"
else
    fail_step "starts" "$(lab_compose exec -T node_a tail -3 /tmp/daemon-a.log 2>/dev/null | tr '\n' ' ')"
    exit 1
fi

block="$(tl_block node_a "$STATE_A")"
saved="$(tl_saved_block node_a "$STATE_A")"
if [ "$block" = "$WANT" ] && [ "$saved" = "${WANT%/16}" ]; then pass_step "avoids-cgnat"; else
    fail_step "avoids-cgnat" "block=$block saved=$saved"
fi
# Nothing was left on a first start, so status says the block was chosen.
moves="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r' | python3 -c 'import json,sys
try:
    print(" ".join((json.load(sys.stdin).get("tun") or {}).get("moves", [])))
except Exception:
    print("")')"
case "$moves" in
"Local addresses use $WANT because "*) pass_step "first-choice-wording" ;;
*) fail_step "first-choice-wording" "moves=$moves" ;;
esac
# The same choice reaches `latchet up --json` as an event of its own.
event="$(lab_compose exec -T node_a cat /tmp/daemon-a.out 2>/dev/null | tr -d '\r' | python3 -c 'import json,sys
for line in sys.stdin:
    try:
        item = json.loads(line)
    except ValueError:
        continue
    if item.get("event") == "local_block_chosen":
        print(item.get("to", ""), "from" in item)')"
[ "$event" = "$WANT False" ] && pass_step "chosen-event" || fail_step "chosen-event" "event=[$event]"
[ "$(tl_identity node_a "b.$SUFFIX")" = b ] && pass_step "tcp" || fail_step "tcp" "no answer by name"
tl_udp node_a "b.$SUFFIX" && pass_step "udp" || fail_step "udp" "no echo"
tl_ping node_a "b.$SUFFIX" && pass_step "ping" || fail_step "ping" "no reply"

tl_down node_a "$STATE_A"
tl_up node_a a "$STATE_A" --tun || fail_step "restart-same" "the daemon did not start again"
block="$(tl_block node_a "$STATE_A")"
[ "$block" = "$WANT" ] && pass_step "restart-same" || fail_step "restart-same" "block=$block"

tl_down node_a "$STATE_A"
remove_tailscale
tl_up node_a a "$STATE_A" --tun || fail_step "kept-after-gone" "the daemon did not start again"
block="$(tl_block node_a "$STATE_A")"
body="$(tl_identity node_a "b.$SUFFIX")"
if [ "$block" = "$WANT" ] && [ "$body" = b ]; then pass_step "kept-after-gone"; else
    fail_step "kept-after-gone" "block=$block body=$body"
fi

# --- Exit node ---------------------------------------------------------------
# Tailscale with an exit node: rules 5210 to 5270 and a default route in table
# 52. Every lab network but the Latchet block is exempted at 5100 (what
# Tailscale's fwmark rule does for its own traffic), so the control channel and
# the peers keep working while only the Latchet block is exposed to the
# shadowing.
tl_down node_a "$STATE_A"
remove_tailscale
if [ -n "${LAB_SUBNET_PREFIX:-}" ]; then LAB_EXEMPT="${LAB_SUBNET_PREFIX}.0.0/16"; else LAB_EXEMPT="172.0.0.0/8"; fi
if ! lab_compose exec -T node_a sh -c "
    ip link add tailscale0 type dummy && ip addr add 100.99.0.9/32 dev tailscale0 && ip link set tailscale0 up || exit 1
    ip rule add to $LAB_EXEMPT lookup main pref 5100 || exit 1
    ip rule add fwmark 0x80000/0xff0000 lookup main pref 5210 &&
    ip rule add fwmark 0x80000/0xff0000 lookup default pref 5230 &&
    ip rule add fwmark 0x80000/0xff0000 unreachable pref 5250 &&
    ip rule add lookup 52 pref 5270 &&
    ip route add default dev tailscale0 table 52" >/dev/null 2>&1; then
    fail_step "exit-node-setup" "the exit node stand-in could not be created"
    exit 1
fi
rules_before="$(lab_compose exec -T node_a sh -c "ip rule show | grep -E '^(5210|5230|5250|5270):'; ip route show table 52" 2>/dev/null | tr -d '\r')"
own_rules() { lab_compose exec -T node_a sh -c "ip rule show | grep -c '^5200:.*to $WANT lookup main'" 2>/dev/null | tr -d '\r'; }

if tl_up node_a a "$STATE_A" --tun && lab_compose exec -T node_a ip -o link show latchet0 >/dev/null 2>&1; then
    peer_addr="$(tl_wait_addr node_a "b.$SUFFIX" 30)"
    via="$(lab_compose exec -T node_a ip -4 route get "$peer_addr" 2>/dev/null | tr -d '\r' | head -1)"
    case "$via" in
    *"dev latchet0"*) pass_step "exit-node-first" ;;
    *) fail_step "exit-node-first" "$peer_addr: $via" ;;
    esac
    [ "$(tl_identity node_a "b.$SUFFIX")" = b ] && pass_step "exit-node-tcp" || fail_step "exit-node-tcp" "no answer by name through the exit node setup"
    verdict=""
    deadline=$((SECONDS + 45))
    while [ "$SECONDS" -lt "$deadline" ]; do
        verdict="$(lab_compose exec -T node_a "$LATCHET" doctor --json --state-dir "$STATE_A" 2>/dev/null | tr -d '\r' | python3 -c "
import json, sys
text = sys.stdin.read()
try:
    report = json.JSONDecoder().raw_decode(text[text.find('{'):])[0]
except ValueError:
    raise SystemExit
for check in report.get('checks', []):
    if check.get('name') == 'tun-egress':
        print(check.get('verdict'))
" 2>/dev/null)"
        [ "$verdict" = ok ] && break
        sleep 3
    done
    [ "$verdict" = ok ] && pass_step "exit-node-no-leak" || fail_step "exit-node-no-leak" "tun-egress verdict [$verdict]"
    [ "$(own_rules)" = 1 ] && pass_step "exit-node-rule" || fail_step "exit-node-rule" "no single 5200 rule for $WANT"
else
    fail_step "exit-node-first" "$(lab_compose exec -T node_a tail -3 /tmp/daemon-a.log 2>/dev/null | tr '\n' ' ')"
fi

# A killed daemon leaves its rule; the next start must not add a second one.
lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up --name a ' >/dev/null 2>&1; ip link del latchet0 >/dev/null 2>&1; true" >/dev/null 2>&1
sleep 1
tl_up node_a a "$STATE_A" --tun || fail_step "stale-rule-cleaned" "the daemon did not start again"
[ "$(own_rules)" = 1 ] && pass_step "stale-rule-cleaned" || fail_step "stale-rule-cleaned" "rules for $WANT: $(own_rules)"

tl_down node_a "$STATE_A"
rules_after="$(lab_compose exec -T node_a sh -c "ip rule show | grep -E '^(5210|5230|5250|5270):'; ip route show table 52" 2>/dev/null | tr -d '\r')"
if [ "$(own_rules)" = 0 ] && [ "$rules_before" = "$rules_after" ]; then pass_step "rule-removed"; else
    fail_step "rule-removed" "own=$(own_rules) before=[$rules_before] after=[$rules_after]"
fi
