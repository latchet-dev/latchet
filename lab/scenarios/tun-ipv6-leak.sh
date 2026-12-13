#!/usr/bin/env bash
# tun-ipv6-leak: when the IPv6 address of a peer is routed through another
# interface, the daemon takes IPv6 off the TUN device and keeps IPv4 going.
#
# node_b publishes an identity page (TCP 8000). node_a runs TUN mode. Once the
# names work over both families, a host route for node_b's IPv6 overlay address
# is pointed at another interface, as a careless VPN would do. Nothing else
# changes: no network map update, no restart.
#
# Steps:
#   before    b.<suffix> has an IPv6 address, TCP over IPv6 works, and status
#             --json shows the overlay's /48 as tun.ip6_prefix
#   withdrawn within one monitor period (60 s, plus margin) the device has no
#             IPv6 address and no route of the overlay, status --json shows no
#             tun.ip6_prefix any more, and the TUN device stays up with the
#             same IPv4 block
#   names     the name no longer resolves to an IPv6 address (hosts file and
#             answerer), and TCP by name over IPv4 still reaches node_b
#   status    status --json carries the note that says IPv6 is off
#
# Usage: lab/scenarios/tun-ipv6-leak.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-ipv6-leak"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/til-a
STATE_B=/tmp/til-b

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_compose exec -T node_a sh -c "ip link del leak6 2>/dev/null; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

status_expr() { # EXPR over the status document `d`
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    print(eval(sys.argv[1]))
except Exception:
    print("")' "$1"
}

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
lab_compose exec -T node_a sh -c "rm -rf $STATE_A; ip link del leak6 2>/dev/null; true" >/dev/null 2>&1
TL_ENV=RUST_LOG=info tl_up node_a a "$STATE_A" --tun --dns || { fail_step "start" "the TUN daemon did not start"; exit 1; }

b_ip6="$(lab_compose exec -T node_b "$LATCHET" --json --state-dir "$STATE_B" status 2>/dev/null | tr -d '\r' \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ip6", ""))' 2>/dev/null)"
block="$(tl_block node_a "$STATE_A")"
tl_wait_addr node_a "b.$SUFFIX" >/dev/null
v6=""
for _ in $(seq 1 30); do
    v6="$(lab_compose exec -T node_a getent ahostsv6 "b.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}')"
    [ -n "$v6" ] && break
    sleep 1
done
code=""
for _ in $(seq 1 20); do
    code="$(lab_compose exec -T node_a curl -6 -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://b.$SUFFIX:8000/" 2>/dev/null | tr -d '\r')"
    [ "$code" = 200 ] && break
    sleep 1
done
prefix6="$(status_expr 'd["tun"].get("ip6_prefix")')"
if [ -n "$b_ip6" ] && [ "$v6" = "$b_ip6" ] && [ "$code" = 200 ] && [ "${prefix6%/48}" != "$prefix6" ]; then pass_step "before"; else
    fail_step "before" "b_ip6=$b_ip6 resolved=$v6 http=$code ip6_prefix=$prefix6"
    exit 1
fi

if ! lab_compose exec -T node_a sh -c "ip link add leak6 type dummy && ip link set leak6 up && ip -6 route add $b_ip6/128 dev leak6" >/dev/null 2>&1; then
    fail_step "setup" "the stealing route could not be added"
    exit 1
fi
started=$SECONDS
off=false
while [ $((SECONDS - started)) -lt 90 ]; do
    if ! lab_compose exec -T node_a sh -c "ip -6 addr show dev latchet0 scope global | grep -q inet6" >/dev/null 2>&1; then
        off=true
        break
    fi
    sleep 3
done
routes6="$(lab_compose exec -T node_a ip -6 route show dev latchet0 2>/dev/null | tr -d '\r' | grep -v '^fe80::/64' | tr '\n' ' ')"
still="$(tl_block node_a "$STATE_A")"
mode="$(status_expr 'd["access"]["mode"]')"
prefix6="$(status_expr 'd["tun"].get("ip6_prefix")')"
if [ "$off" = true ] && [ -z "$routes6" ] && [ "$still" = "$block" ] && [ "$mode" = tun ] && [ "$prefix6" = None ]; then
    pass_step "withdrawn"
else
    fail_step "withdrawn" "off=$off after $((SECONDS - started))s routes6=$routes6 block=$still mode=$mode ip6_prefix=$prefix6"
fi

v6=""
for _ in $(seq 1 20); do
    # getent falls back to an IPv4-mapped address once no AAAA exists; only a
    # real IPv6 literal here would mean the overlay still answers one.
    v6="$(lab_compose exec -T node_a getent ahostsv6 "b.$SUFFIX" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}' | grep -v '^::ffff:')"
    [ -z "$v6" ] && break
    sleep 1
done
aaaa="$(lab_compose exec -T node_a dig +short +time=3 +tries=1 "@${block%%.0.0/16}.255.53" "b.$SUFFIX" AAAA 2>/dev/null | tr -d '\r' | head -1)"
if [ -z "$v6" ] && [ -z "$aaaa" ] && [ "$(tl_identity node_a "b.$SUFFIX")" = b ]; then
    pass_step "names"
else
    fail_step "names" "getent v6=$v6 AAAA=$aaaa"
fi

notes="$(status_expr '" | ".join(n["place"] + ": " + n["did"] for n in d["tun"]["checks"].get("notes", []))')"
if printf '%s' "$notes" | grep -q "IPv6 overlay"; then pass_step "status"; else fail_step "status" "notes=$notes"; fi
