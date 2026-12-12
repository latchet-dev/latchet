#!/usr/bin/env bash
# tun-avoid-fakeip-dns: TUN mode stays out of 198.18.0.0/15 when the DNS server
# hands out fake-ip addresses, as a router running a proxy tool in fake-ip mode
# does. No route on the host shows it: the router routes those addresses.
#
# node_a's resolver points at a small DNS server that answers the probe name
# with 198.18.61.252 and forwards everything else. A dummy interface takes the
# first candidate 100.127.0.0/16, so without the fake-ip answers 198.19.0.0/16
# would be chosen. node_b publishes an identity page (TCP 8000).
#
# Steps:
#   plain.block        with the ordinary DNS server, 198.19.0.0/16 is chosen
#   runtime.moved      once the DNS server hands out fake-ip addresses, the
#                      running daemon moves to 10.213.0.0/16 within one monitor
#                      period (60 s, plus margin), and the move names fake-ip
#   runtime.tcp        TCP by name reaches node_b on the new block
#   start.block        a fresh node started next to that DNS server takes
#                      10.213.0.0/16 at once
#
# Usage: lab/scenarios/tun-avoid-fakeip-dns.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-avoid-fakeip-dns"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tafd-a
STATE_B=/tmp/tafd-b
FAKE_DNS=127.0.0.99
PROBE="$(sed -n 's/^pub const FAKE_IP_PROBE_NAME: &str = "\(.*\)";/\1/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"

a() { lab_compose exec -T node_a "$@"; }

restore_dns() {
    a sh -c "pkill -9 -f '[f]ake_ip_dns' >/dev/null 2>&1; [ -f /tmp/tafd-resolv.conf ] && cat /tmp/tafd-resolv.conf > /etc/resolv.conf; true" >/dev/null 2>&1 || true
}

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    restore_dns
    a sh -c "ip link del tafd0 2>/dev/null; rm -f /tmp/tafd-resolv.conf; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

# A field of node_a's status document, by a Python expression over `d`.
status_expr() { # STATE EXPR
    a "$LATCHET" --json --state-dir "$1" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    print(eval(sys.argv[1]))
except Exception:
    print("")' "$2"
}

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
[ -n "$PROBE" ] || { fail_step "probe-name" "FAKE_IP_PROBE_NAME not found"; exit 1; }

if ! a sh -c "ip link del tafd0 2>/dev/null; ip link add tafd0 type dummy && ip link set tafd0 up \
    && ip route add 100.127.0.0/16 dev tafd0 && cp /etc/resolv.conf /tmp/tafd-resolv.conf" >/dev/null 2>&1; then
    fail_step "setup" "the route over the first candidate could not be added"
    exit 1
fi
upstream="$(a sh -c "sed -n 's/^nameserver[[:space:]]*\([0-9.]*\).*/\1/p' /tmp/tafd-resolv.conf | head -1" | tr -d '\r')"
lab_exec_detached node_a python3 -u /lab/fake_ip_dns.py "$FAKE_DNS" "$PROBE" 198.18.61.252 "${upstream:-127.0.0.11}"

a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
TL_ENV=RUST_LOG=info tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start"; exit 1; }
block="$(tl_block node_a "$STATE_A")"
[ "$block" = 198.19.0.0/16 ] && pass_step "plain.block" || fail_step "plain.block" "block=$block"

# The DNS server starts handing out fake-ip addresses.
a sh -c "printf 'nameserver $FAKE_DNS\n' > /etc/resolv.conf" >/dev/null 2>&1
answer="$(a sh -c "getent ahostsv4 $PROBE | head -1" | awk '{print $1}' | tr -d '\r')"
[ "$answer" = 198.18.61.252 ] || fail_step "setup.fake-answer" "answer=$answer"
moved=""
for _ in $(seq 1 90); do
    block="$(tl_block node_a "$STATE_A")"
    [ "$block" = 10.213.0.0/16 ] && { moved=yes; break; }
    sleep 1
done
moves="$(status_expr "$STATE_A" '" | ".join(d["tun"]["moves"])')"
if [ -n "$moved" ] && printf '%s' "$moves" | grep -q "fake-ip"; then
    pass_step "runtime.moved"
else
    fail_step "runtime.moved" "block=$block moves=$moves"
fi
[ "$(tl_identity node_a "b.$SUFFIX" 20)" = b ] && pass_step "runtime.tcp" || fail_step "runtime.tcp" "no answer by name"
tl_down node_a "$STATE_A"

a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
if tl_up node_a a "$STATE_A" --tun; then
    block="$(tl_block node_a "$STATE_A")"
    [ "$block" = 10.213.0.0/16 ] && pass_step "start.block" || fail_step "start.block" "block=$block"
else
    fail_step "start.start" "the TUN daemon did not start"
fi
