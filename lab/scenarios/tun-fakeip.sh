#!/usr/bin/env bash
# tun-fakeip: TUN mode names peers with local addresses from its own block.
#
# node_b publishes an identity page (TCP 8000) and a UDP echo (9000) without
# TUN. node_a and node_d run TUN mode; node_a is checked in both termination
# modes (system stack, then userspace).
#
# Steps, per mode on node_a:
#   <mode>.pinned-address     `getent hosts b.<suffix>` gives an address in the
#                             pinned range (.64.0/18) of the block status shows
#   <mode>.tcp / udp / ping   TCP, UDP and ICMP echo by name reach node_b
#   <mode>.reverse            the answerer maps the address back to the full name
#   <mode>.ip6-literal        a TCP connection to node_b's IPv6 address works
#   <mode>.one-block-route    latchet0 carries one /16 route and no /32 routes
#   <mode>.unused-refused     a TCP connection to an unused address of the
#                             block is refused at once
# And once:
#   addresses-are-local       node_d, with its own seed, gives node_b another
#                             address than node_a does
#
# Usage: lab/scenarios/tun-fakeip.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-fakeip"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tf-a
STATE_B=/tmp/tf-b
STATE_D=/tmp/tf-d

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_d "$STATE_D"
    tl_down node_b "$STATE_B"
    lab_stop_helpers node_a
    lab_stop_helpers node_b
    lab_stop_helpers node_d
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
b_ip6="$(lab_compose exec -T node_b "$LATCHET" --json --state-dir "$STATE_B" status 2>/dev/null | tr -d '\r' \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ip6") or "")')"

check_mode() { # LABEL [extra up flags]
    local mode="$1"
    shift
    lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
    if ! tl_up node_a a "$STATE_A" --tun "$@"; then
        fail_step "$mode.start" "the TUN daemon did not start"
        return
    fi
    local block address prefix
    block="$(tl_block node_a "$STATE_A")"
    address="$(tl_wait_addr node_a "b.$SUFFIX")"
    prefix="${block%%.0.0/16}"
    case "$address" in
        "$prefix".6[4-9].*|"$prefix".[7-9][0-9].*|"$prefix".1[01][0-9].*|"$prefix".12[0-7].*)
            pass_step "$mode.pinned-address" ;;
        *) fail_step "$mode.pinned-address" "block=$block address=$address" ;;
    esac
    local body
    body="$(tl_identity node_a "b.$SUFFIX")"
    [ "$body" = b ] && pass_step "$mode.tcp" || fail_step "$mode.tcp" "body=$body"
    tl_udp node_a "b.$SUFFIX" && pass_step "$mode.udp" || fail_step "$mode.udp" "no echo"
    tl_ping node_a "b.$SUFFIX" && pass_step "$mode.ping" || fail_step "$mode.ping" "no reply"
    local reverse
    reverse="$(lab_compose exec -T node_a dig +short +time=2 +tries=2 @"$prefix.255.53" -x "$address" 2>/dev/null | tr -d '\r' | head -1)"
    [ "$reverse" = "b.$SUFFIX." ] && pass_step "$mode.reverse" || fail_step "$mode.reverse" "got=$reverse"
    if [ -n "$b_ip6" ]; then
        body="$(lab_compose exec -T node_a curl -g -sS --max-time 5 "http://[$b_ip6]:8000/" 2>/dev/null | tr -d '\r\n')"
        [ "$body" = b ] && pass_step "$mode.ip6-literal" || fail_step "$mode.ip6-literal" "ip6=$b_ip6 body=$body"
    else
        fail_step "$mode.ip6-literal" "node_b reports no ip6"
    fi
    local routes wide hosts
    routes="$(tl_routes node_a)"
    wide="$(printf '%s\n' "$routes" | awk '{print $1}' | grep -c '/16$')"
    hosts="$(printf '%s\n' "$routes" | awk '{print $1}' | grep -Ec '/32$|^[0-9.]+$')"
    if [ "$wide" = 1 ] && [ "$hosts" = 0 ] && printf '%s' "$routes" | grep -q "^$block "; then
        pass_step "$mode.one-block-route"
    else
        fail_step "$mode.one-block-route" "$(printf '%s' "$routes" | tr '\n' ' ')"
    fi
    if tl_refused node_a "$prefix.100.200" 8000; then
        pass_step "$mode.unused-refused"
    else
        fail_step "$mode.unused-refused" "a connection to $prefix.100.200 was not refused"
    fi
    tl_down node_a "$STATE_A"
}

check_mode system
check_mode userspace --tun-userspace

# A second TUN node has its own seed, so the same peer gets another address.
lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
lab_compose exec -T node_d sh -c "rm -rf $STATE_D" >/dev/null 2>&1
if tl_up node_a a "$STATE_A" --tun && tl_up node_d d "$STATE_D" --tun; then
    on_a="$(tl_wait_addr node_a "b.$SUFFIX")"
    on_d="$(tl_wait_addr node_d "b.$SUFFIX")"
    body_d="$(tl_identity node_d "b.$SUFFIX")"
    if [ -n "$on_a" ] && [ -n "$on_d" ] && [ "$on_a" != "$on_d" ] && [ "$body_d" = b ]; then
        pass_step "addresses-are-local"
    else
        fail_step "addresses-are-local" "a=$on_a d=$on_d body_d=$body_d"
    fi
else
    fail_step "addresses-are-local" "a TUN daemon did not start"
fi
