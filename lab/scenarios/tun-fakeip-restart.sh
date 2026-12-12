#!/usr/bin/env bash
# tun-fakeip-restart: local addresses survive a restart of the TUN daemon.
#
# node_a runs TUN mode with a fixed address seed written to node-config.json
# before its first start. The scenario picks two peer names whose first slot in
# the pinned range is the same under that seed and runs them on node_b and
# node_c; both publish an identity page (TCP 8000) and a UDP echo (9000).
#
# Steps:
#   collision-pair        the two names share their first slot
#   first-slot-order      the name that sorts first holds the first slot, the
#                         other the next one (both join before node_a starts)
#   same-after-restart    after `latchet down` and `latchet up` every name has
#                         the same address and the block is the same
#   tcp-old-address       a client that resolved the name once before the
#                         restart reconnects to that address afterwards and
#                         reaches the same node
#   udp-flow-continues    a UDP flow sending to the old address keeps getting
#                         echoes from the same node across the restart
#
# Usage: lab/scenarios/tun-fakeip-restart.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-fakeip-restart"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tr-a
STATE_B=/tmp/tr-b
STATE_C=/tmp/tr-c
SEED=6c617463686574207265737461727431

cleanup() {
    lab_compose exec -T node_a sh -c "pkill -9 -f '[u]dp_keep' >/dev/null 2>&1; true" >/dev/null 2>&1
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    tl_down node_c "$STATE_C"
    lab_stop_helpers node_a
    lab_stop_helpers node_b
    lab_stop_helpers node_c
}
trap 'cleanup; tl_finish' EXIT

# Two names with the same first slot under SEED, and that slot.
pair="$(python3 - "$SEED" "$SUFFIX" <<'EOF'
import hashlib, sys
seed = bytes.fromhex(sys.argv[1])
suffix = sys.argv[2]
seen = {}
for index in range(5000):
    name = "p%d" % index
    digest = hashlib.sha256(b"latchet local-addr v1" + seed + ("%s.%s" % (name, suffix)).encode()).digest()
    slot = int.from_bytes(digest[:4], "big") % 16382
    if slot in seen:
        first, second = sorted([seen[slot], name])
        print(first, second, slot)
        break
    seen[slot] = name
EOF
)"
read -r FIRST SECOND SLOT <<<"$pair"
if [ -n "${SLOT:-}" ]; then pass_step "collision-pair"; else fail_step "collision-pair" "no pair found"; exit 1; fi

tl_setup
tl_peer node_b "$FIRST" "$STATE_B" || { fail_step "peer-first" "node_b did not start"; exit 1; }
tl_peer node_c "$SECOND" "$STATE_C" || { fail_step "peer-second" "node_c did not start"; exit 1; }

lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
tl_seed node_a "$STATE_A" "$SEED"
tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start"; exit 1; }
block="$(tl_block node_a "$STATE_A")"
first_before="$(tl_wait_addr node_a "$FIRST.$SUFFIX")"
second_before="$(tl_wait_addr node_a "$SECOND.$SUFFIX")"
expected_first="$(python3 -c 'import ipaddress,sys; b=ipaddress.ip_network(sys.argv[1]); print(b.network_address + 64*256 + 1 + int(sys.argv[2]))' "$block" "$SLOT" 2>/dev/null)"
expected_second="$(python3 -c 'import ipaddress,sys; b=ipaddress.ip_network(sys.argv[1]); print(b.network_address + 64*256 + 1 + (int(sys.argv[2]) + 1) % 16382)' "$block" "$SLOT" 2>/dev/null)"
if [ "$first_before" = "$expected_first" ] && [ "$second_before" = "$expected_second" ]; then
    pass_step "first-slot-order"
else
    fail_step "first-slot-order" "first=$first_before/$expected_first second=$second_before/$expected_second"
fi
[ "$(tl_identity node_a "$FIRST.$SUFFIX")" = "$FIRST" ] && pass_step "tcp-before" || fail_step "tcp-before" "no answer"

# A UDP flow to the old address: one datagram every 200 ms, each reply logged
# with the time it came back.
lab_exec_detached node_a sh -c "python3 -u -c '
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.2)
end = time.time() + 90
while time.time() < end:
    s.sendto(b\"udp_keep\", (sys.argv[1], 9000))
    try:
        data, _ = s.recvfrom(2048)
        print(\"reply\", time.time(), flush=True)
    except OSError:
        pass
' $first_before >/tmp/udp-keep.out 2>&1"
sleep 3
before_udp="$(lab_compose exec -T node_a sh -c 'grep -c reply /tmp/udp-keep.out' 2>/dev/null | tr -d '\r')"

tl_down node_a "$STATE_A"
restarted_at="$(lab_compose exec -T node_a date +%s | tr -d '\r')"
tl_up node_a a "$STATE_A" --tun || { fail_step "restart" "the TUN daemon did not start again"; exit 1; }
block_after="$(tl_block node_a "$STATE_A")"
first_after="$(tl_wait_addr node_a "$FIRST.$SUFFIX")"
second_after="$(tl_wait_addr node_a "$SECOND.$SUFFIX")"
if [ "$block_after" = "$block" ] && [ "$first_after" = "$first_before" ] && [ "$second_after" = "$second_before" ] \
    && [ "$(tl_saved_block node_a "$STATE_A")" = "${block%/16}" ]; then
    pass_step "same-after-restart"
else
    fail_step "same-after-restart" "block=$block/$block_after first=$first_before/$first_after second=$second_before/$second_after"
fi

body="$(tl_identity node_a "$first_before")"
[ "$body" = "$FIRST" ] && pass_step "tcp-old-address" || fail_step "tcp-old-address" "address=$first_before body=$body"

sleep 4
after_udp="$(lab_compose exec -T node_a sh -c "awk -v t=$restarted_at '\$1==\"reply\" && \$2 > t' /tmp/udp-keep.out | wc -l" 2>/dev/null | tr -d '\r ')"
if [ "${before_udp:-0}" -gt 0 ] && [ "${after_udp:-0}" -gt 0 ]; then
    pass_step "udp-flow-continues"
else
    fail_step "udp-flow-continues" "before=$before_udp after=$after_udp"
fi
