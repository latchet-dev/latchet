#!/usr/bin/env bash
# tun-avoid-runtime: a running TUN daemon moves to the next local address
# block when something on the host takes its block, and a second TUN daemon on
# the same host starts on a block of its own.
#
# node_b publishes an identity page (TCP 8000) and a UDP echo (9000). node_a
# runs TUN mode on 100.127.0.0/16 with a TCP connection to node_b open by name.
# Then a route for 100.127.64.0/18 is put on another interface, as a VPN that
# starts after the daemon would do. Nothing else changes: no network map
# update, no restart.
#
# Steps:
#   before          the block is 100.127.0.0/16 and node_b answers by name
#   moved           within one monitor period (60 s, plus margin) status shows
#                   198.19.0.0/16 and the line that says why
#   moved-json      status --json: tun.moves names both blocks, access.mode is
#                   tun, peers --json gives node_b a tun_addr in the new block
#   event           the events list has the move
#   rules           the policy rule and the route follow the block: the ones
#                   for 100.127.0.0/16 are gone, the ones for 198.19.0.0/16 are
#                   there
#   hosts           getent gives node_b's name an address in 198.19.0.0/16
#   tcp / udp / ping  new TCP, UDP and ICMP echo by name reach node_b
#   kept            node-config.json keeps 198.19.0.0/16
#   restart-same    after a restart the block is still 198.19.0.0/16
#   second-block    with the extra route gone, a second daemon (node c, its
#                   own state directory) starts TUN mode on the same host and
#                   takes a block other than the first daemon's
#   second-by-name  each daemon's DNS answerer names node_b with an address in
#                   its own block, and TCP to each address reaches node_b
#   second-hosts    /etc/hosts holds one block per daemon, each with node_b at
#                   an address of its own block, and the system resolver gives
#                   node_b's name
#   second-ipv6     the reserved IPv6 range of mapped names stays routed into
#                   the first daemon's device, and the second runs IPv4 only
#   second-stop     stopping the second daemon leaves the first daemon's block
#                   in /etc/hosts byte for byte, and removes only its own, and
#                   the IPv6 range stays with the first daemon
#
# Usage: lab/scenarios/tun-avoid-runtime.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-avoid-runtime"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tar-a
STATE_B=/tmp/tar-b
STATE_C=/tmp/tar-c

remove_route() {
    lab_compose exec -T node_a sh -c "ip link del tar0 2>/dev/null; true" >/dev/null 2>&1 || true
}

cleanup() {
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_C" >/dev/null 2>&1 || true
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_compose exec -T node_a sh -c "pkill -9 -f '[t]ar-hold' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    remove_route
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

# A field of node_a's status document, by a Python expression over `d`.
status_expr() { # STATE EXPR
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$1" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    print(eval(sys.argv[1]))
except Exception:
    print("")' "$2"
}

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
remove_route
lab_compose exec -T node_a sh -c "rm -rf $STATE_A $STATE_C" >/dev/null 2>&1
TL_ENV=RUST_LOG=info tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start"; exit 1; }

block="$(tl_block node_a "$STATE_A")"
body="$(tl_identity node_a "b.$SUFFIX")"
old_address="$(tl_addr node_a "b.$SUFFIX")"
if [ "$block" = 100.127.0.0/16 ] && [ "$body" = b ]; then pass_step "before"; else
    fail_step "before" "block=$block body=$body"
fi

# A connection by name that stays open across the move.
lab_exec_detached node_a python3 -c '
import socket, sys, time
sys.argv[0] = "tar-hold"
s = socket.create_connection((sys.argv[1], 8000), timeout=10)
time.sleep(600)
' "b.$SUFFIX"

if ! lab_compose exec -T node_a sh -c "ip link add tar0 type dummy && ip link set tar0 up && ip route add 100.127.64.0/18 dev tar0" >/dev/null 2>&1; then
    fail_step "setup" "the route could not be added"
    exit 1
fi
started=$SECONDS
block=""
while [ $((SECONDS - started)) -lt 80 ]; do
    block="$(tl_block node_a "$STATE_A")"
    [ "$block" = 198.19.0.0/16 ] && break
    sleep 2
done
human="$(lab_compose exec -T node_a "$LATCHET" --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r')"
if [ "$block" = 198.19.0.0/16 ] \
    && printf '%s' "$human" | grep -q 'Local addresses moved from 100.127.0.0/16 to 198.19.0.0/16 because .*tar0'; then
    pass_step "moved"
else
    fail_step "moved" "after $((SECONDS - started))s block=$block status=$(printf '%s' "$human" | grep tun | tr '\n' ' ' | head -c 300)"
fi

moves="$(status_expr "$STATE_A" '" | ".join(d["tun"]["moves"])')"
mode="$(status_expr "$STATE_A" 'd["access"]["mode"]')"
tun_addr="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" peers 2>/dev/null | tr -d '\r' \
    | python3 -c 'import json,sys
print(next((p.get("tun_addr", "") for p in json.load(sys.stdin)["peers"] if p["name"] == "b"), ""))' 2>/dev/null)"
case "$moves|$mode|$tun_addr" in
    *"from 100.127.0.0/16 to 198.19.0.0/16"*"|tun|198.19."*) pass_step "moved-json" ;;
    *) fail_step "moved-json" "moves=$moves mode=$mode tun_addr=$tun_addr" ;;
esac

events="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" events 2>/dev/null | tr -d '\r')"
if printf '%s' "$events" | python3 -c 'import json,sys
events = json.load(sys.stdin)["events"]
sys.exit(0 if any(e["kind"] == "tun" and e["result"] == "moved" and "198.19.0.0/16" in e.get("message", "") for e in events) else 1)'; then
    pass_step "event"
else
    fail_step "event" "$(printf '%s' "$events" | head -c 300)"
fi

rules="$(lab_compose exec -T node_a ip rule show 2>/dev/null | tr -d '\r')"
routes="$(lab_compose exec -T node_a ip -4 route show 2>/dev/null | tr -d '\r')"
if printf '%s' "$rules" | grep -q 'to 198.19.0.0/16 lookup main' \
    && ! printf '%s' "$rules" | grep -q 'to 100.127.0.0/16' \
    && printf '%s' "$routes" | grep -q '^198.19.0.0/16 dev latchet' \
    && ! printf '%s' "$routes" | grep -q '^100.127.0.0/16'; then
    pass_step "rules"
else
    fail_step "rules" "rules=$(printf '%s' "$rules" | tr '\n' ' ') routes=$(printf '%s' "$routes" | tr '\n' ' ')"
fi

address="$(tl_wait_changed node_a "b.$SUFFIX" "$old_address")"
case "$address" in
    198.19.*) pass_step "hosts" ;;
    *) fail_step "hosts" "address=$address before=$old_address" ;;
esac
[ "$(tl_identity node_a "b.$SUFFIX")" = b ] && pass_step "tcp" || fail_step "tcp" "no answer by name"
tl_udp node_a "b.$SUFFIX" && pass_step "udp" || fail_step "udp" "no echo"
tl_ping node_a "b.$SUFFIX" && pass_step "ping" || fail_step "ping" "no echo reply"

saved="$(tl_saved_block node_a "$STATE_A")"
[ "$saved" = 198.19.0.0 ] && pass_step "kept" || fail_step "kept" "node-config.json local_block=$saved"

lab_compose exec -T node_a sh -c "pkill -9 -f '[t]ar-hold' >/dev/null 2>&1; true" >/dev/null 2>&1
tl_down node_a "$STATE_A"
TL_ENV=RUST_LOG=info tl_up node_a a "$STATE_A" --tun || fail_step "restart" "the TUN daemon did not start again"
block="$(tl_block node_a "$STATE_A")"
if [ "$block" = 198.19.0.0/16 ] && [ "$(tl_identity node_a "b.$SUFFIX")" = b ]; then
    pass_step "restart-same"
else
    fail_step "restart-same" "block=$block"
fi

# A second daemon on the same host. With the extra route gone the first
# candidate is free again, but the first daemon keeps its block; the second
# must not take that one.
remove_route
TL_ENV=RUST_LOG=info tl_up node_a c "$STATE_C" --tun || { fail_step "second-start" "the second daemon did not start"; exit 1; }
first="$(tl_block node_a "$STATE_A")"
second="$(tl_block node_a "$STATE_C")"
second_mode="$(status_expr "$STATE_C" 'd["access"]["mode"]')"
if [ -n "$second" ] && [ "$second" != "$first" ] && [ "$second_mode" = tun ]; then
    pass_step "second-block"
else
    fail_step "second-block" "first=$first second=$second mode=$second_mode log=$(lab_compose exec -T node_a grep -E 'WARN|ERROR|moved' /tmp/daemon-c.log 2>&1 | tr -d '\r' | tr '\n' ' ' | head -c 900)"
fi
# The reserved IPv6 range of mapped names is the same for both daemons: the
# first keeps its route, the second runs IPv4 only.
MAPPING6="fd81:a0f3:8d5a:1::/64"
mapping_dev() {
    lab_compose exec -T node_a ip -6 route show exact "$MAPPING6" 2>/dev/null | tr -d '\r' \
        | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | head -1
}
first_dev="$(status_expr "$STATE_A" 'd["tun"]["device"]')"
first6="$(status_expr "$STATE_A" 'd["tun"].get("ip6_prefix") or ""')"
second_dev="$(status_expr "$STATE_C" 'd["tun"]["device"]')"
second6="$(status_expr "$STATE_C" 'd["tun"].get("ip6_prefix") or ""')"
owner6="$(mapping_dev)"
if [ -n "$first6" ] && [ -z "$second6" ] && [ -n "$first_dev" ] && [ "$owner6" = "$first_dev" ]; then
    pass_step "second-ipv6-stays-with-first"
else
    fail_step "second-ipv6-stays-with-first" "first=$first6 second=$second6 route=$owner6 first_dev=$first_dev"
fi

# Each daemon's answerer names node_b in its own block, and both addresses
# carry TCP to node_b.
by_name_ok=true
why=""
for pair in "$first:$STATE_A" "$second:$STATE_C"; do
    range="${pair%%:*}"
    resolver="${range%%.0.0/16}.255.53"
    answer=""
    for _ in $(seq 1 20); do
        answer="$(lab_compose exec -T node_a dig +short +time=2 +tries=1 "@$resolver" "b.$SUFFIX" 2>/dev/null | tr -d '\r' | head -1)"
        [ -n "$answer" ] && break
        sleep 1
    done
    body="$(tl_identity node_a "$answer" 20)"
    case "$answer" in
        "${range%%.0.0/16}".*) [ "$body" = b ] || { by_name_ok=false; why="$why $range:body=$body"; } ;;
        *) by_name_ok=false; why="$why $range:answer=$answer" ;;
    esac
done
[ "$by_name_ok" = true ] && pass_step "second-by-name" || fail_step "second-by-name" "$why"

# Both daemons write the same hosts file. Each keeps a block of its own: the
# second one starting must not remove the first one's, and stopping it must
# not either.
hosts_text() { lab_compose exec -T node_a cat /etc/hosts 2>/dev/null | tr -d '\r'; }
# One line per managed block of /etc/hosts, its lines joined with "|".
hosts_blocks() {
    hosts_text | awk '/^# latchet.*managed host names below/{inside=1} inside{printf "%s|", $0} /^# latchet.*end of managed host names/{inside=0; print ""}'
}
first_prefix="${first%%.0.0/16}"
second_prefix="${second%%.0.0/16}"
blocks="$(hosts_blocks)"
count="$(printf '%s\n' "$blocks" | grep -c .)"
if [ "$count" = 2 ] \
    && printf '%s\n' "$blocks" | grep -q "|${first_prefix}\.[0-9.]*[[:space:]]b\.$SUFFIX|" \
    && printf '%s\n' "$blocks" | grep -q "|${second_prefix}\.[0-9.]*[[:space:]]b\.$SUFFIX|" \
    && [ -n "$(lab_compose exec -T node_a getent hosts "b.$SUFFIX" | tr -d '\r')" ]; then
    pass_step "second-hosts"
else
    fail_step "second-hosts" "blocks=$count hosts=$(hosts_text | grep -n -i 'latchet\|b\.' | tr '\n' ' ' | head -c 600)"
fi
before_first="$(hosts_blocks | grep "|${first_prefix}\." | head -1)"
# The down RPC acknowledges before the daemon starts teardown. Wait for
# the second device to disappear, then read hosts once for the exact check.
if ! lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_C" >/dev/null 2>&1 || [ -z "$second_dev" ]; then
    fail_step "second-down" "could not stop the second TUN daemon"
elif ! lab_compose_timeout 20 exec -T node_a sh -c 'while ip -o link show dev "$1" >/dev/null 2>&1; do sleep 0.1; done' sh "$second_dev"; then
    fail_step "second-down" "the second TUN device did not disappear"
fi
after="$(hosts_blocks)"
if [ -n "$before_first" ] && [ "$after" = "$before_first" ]; then
    pass_step "second-stop"
else
    fail_step "second-stop" "before=$before_first after=$after"
fi
owner6="$(mapping_dev)"
if [ -n "$first_dev" ] && [ "$owner6" = "$first_dev" ]; then
    pass_step "second-stop-keeps-ipv6"
else
    fail_step "second-stop-keeps-ipv6" "route=$owner6 first_dev=$first_dev"
fi
