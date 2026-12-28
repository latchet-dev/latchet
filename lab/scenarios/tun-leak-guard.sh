#!/usr/bin/env bash
# tun-leak-guard: a route that takes a pinned address away from the TUN device
# is found within one monitor period, without any other change, and the daemon
# moves to the next local address block instead of letting the traffic leave.
#
# node_b publishes an identity page (TCP 8000) and a UDP echo (9000). node_a
# runs TUN mode. Once node_b's pinned address works, a host route for exactly
# that address is pointed at another interface, as a careless VPN would do.
# Nothing else changes: no network map update, no restart.
#
# Steps:
#   restart         while the daemon stops and starts three times, nothing that
#                   programs send on open connections to node_b, over IPv4 and
#                   IPv6, or to a subnet behind it leaves in clear through
#                   another interface; the device has many other routes, which
#                   take a while to install
#   withdrawn       a connection to the subnet is reset when the policy takes the
#                   route away: a program that did not notice sends nothing in
#                   clear
#   before          traffic by name works and the egress check is ok
#   doctor-reports  within one monitor period (60 s, plus margin) the doctor's
#                   tun-block check says the addresses moved and names the
#                   other interface
#   status-reports  status shows the new block, the move names that interface,
#                   and the egress check of the new block is ok
#   works-after     node_b's name resolves into the new block and answers
#
# Usage: lab/scenarios/tun-leak-guard.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-leak-guard"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tlg-a
STATE_B=/tmp/tlg-b

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_compose exec -T node_a sh -c "ip link del leak0 2>/dev/null; ip link del leak6 2>/dev/null; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_b pkill -f '[o]pen_connections' >/dev/null 2>&1 || true
    lab_compose exec -T node_b ip addr del 10.77.1.7/32 dev lo >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

# The message of the doctor's tun-block check, which names the block moves.
block_check() {
    lab_compose exec -T node_a "$LATCHET" doctor --json --state-dir "$STATE_A" 2>/dev/null | tr -d '\r' | python3 -c '
import json, sys
text = sys.stdin.read()
start = text.find("{")
try:
    report = json.JSONDecoder().raw_decode(text[start:])[0] if start >= 0 else {}
except ValueError:
    report = {}
for check in report.get("checks", []):
    if check.get("name") == "tun-block":
        print(check.get("message", ""))
        break'
}

egress_status() {
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r' | python3 -c '
import json, sys
try:
    egress = ((json.load(sys.stdin).get("tun") or {}).get("checks") or {}).get("egress") or {}
except ValueError:
    egress = {}
print(egress.get("state", ""), " ".join(l.get("address", "") + "@" + l.get("device", "") for l in egress.get("leaks", [])))'
}

tl_setup
tl_peer node_b b "$STATE_B" --router || { fail_step "peer-b" "node_b did not start"; exit 1; }
apply_policy() { # reads the policy
    lab_compose exec -T node_wan sh -c 'cat > /lab-secrets/tlg-policy.json'
    local lock_args proposal
    mapfile -t lock_args < <(lab_lock_args)
    proposal="$(tl_admin policy propose /lab-secrets/tlg-policy.json "${lock_args[@]}" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id", ""))' 2>/dev/null)"
    lab_embedded_policy_apply "$TL_SERVER" "$LATCHET_LAB_DATA" "$proposal" "${lock_args[@]}" >/dev/null
}
python3 -c '
import json
targets = [f"10.64.{part}.0/24" for part in range(191)] + ["10.77.1.0/24"]
routes = [{"name": f"r{at}", "via": "node:b", "src": ["*"], "ports": ["*"], "targets": targets[at:at + 64]}
          for at in range(0, len(targets), 64)]
print(json.dumps({"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": [], "routes": routes}))' \
    | apply_policy || { fail_step "policy" "it was not applied"; exit 1; }
lab_compose exec -T node_b ip addr add 10.77.1.7/32 dev lo >/dev/null 2>&1
lab_exec_detached node_b python3 /lab/open_connections.py serve 10.77.1.7
lab_compose exec -T node_a sh -c "rm -rf $STATE_A; ip link del leak0 2>/dev/null; ip link del leak6 2>/dev/null; true" >/dev/null 2>&1
tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start"; exit 1; }

# open_connections.py sends to node_b over each family and to the subnet, and
# looks for that on every interface but the TUN device.
lab_compose exec -T node_a sh -c "ip link add leak6 type dummy && ip link set leak6 up && ip -6 route add default dev leak6" >/dev/null 2>&1
b_ip6="$(lab_compose exec -T node_b "$LATCHET" --json --state-dir "$STATE_B" status 2>/dev/null | tr -d '\r' \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ip6", ""))' 2>/dev/null)"
lab_exec_detached node_a python3 /lab/open_connections.py "$(tl_wait_addr node_a "b.$SUFFIX")" "$b_ip6" 8000 /tmp/tlg-seen 10.77.1.7
for _ in $(seq 1 30); do
    lab_compose exec -T node_a grep -q "open=46nu" /tmp/tlg-seen 2>/dev/null && break
    sleep 1
done
seen=""
for _ in 1 2 3; do
    tl_down node_a "$STATE_A"
    sleep 2
    tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start again"; exit 1; }
    sleep 1
done
seen="$(lab_compose exec -T node_a cat /tmp/tlg-seen | tr -d '\r')"
lab_compose exec -T node_a pkill -f '[o]pen_connections' >/dev/null 2>&1 || true
lab_compose exec -T node_a ip link del leak6 >/dev/null 2>&1 || true
if [ "$seen" = "open=46nu 4=0 6=0 n=0 u=0" ]; then pass_step "restart"; else
    fail_step "restart" "packets in clear: $seen"
fi

lab_compose exec -T node_a rm -f /tmp/tlg-go /tmp/tlg-late >/dev/null 2>&1
lab_exec_detached node_a sh -c "python3 -u /lab/open_connections.py late 10.77.1.7 /tmp/tlg-go >/tmp/tlg-late 2>&1"

gone=""
if lab_wait_for_text node_a /tmp/tlg-late "open" 20 \
    && echo '{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": [], "routes": []}' | apply_policy; then
    for _ in $(seq 1 40); do
        lab_compose exec -T node_a ip route get 10.77.1.7 | grep -q "dev latchet" || { gone="gone "; break; }
        sleep 0.5
    done
    lab_compose exec -T node_a touch /tmp/tlg-go
    lab_wait_for_text node_a /tmp/tlg-late "clear=" 20
fi
late="$gone$(lab_compose exec -T node_a cat /tmp/tlg-late | tr -d '\r' | tail -1)"
if [ "$late" = "gone clear=0" ]; then pass_step "withdrawn"; else fail_step "withdrawn" "$late"; fi

address="$(tl_wait_addr node_a "b.$SUFFIX")"
block="$(tl_block node_a "$STATE_A")"
body="$(tl_identity node_a "b.$SUFFIX")"
state=""
for _ in $(seq 1 30); do
    state="$(egress_status | awk '{print $1}')"
    [ "$state" = ok ] && break
    sleep 1
done
if [ -n "$address" ] && [ "$body" = b ] && [ "$state" = ok ]; then pass_step "before"; else
    fail_step "before" "address=$address body=$body egress=$state"
fi

if ! lab_compose exec -T node_a sh -c "ip link add leak0 type dummy && ip link set leak0 up && ip route add $address/32 dev leak0" >/dev/null 2>&1; then
    fail_step "setup" "the stealing route could not be added"
    exit 1
fi
started=$SECONDS
message=""
while [ $((SECONDS - started)) -lt 80 ]; do
    message="$(block_check message)"
    [ -n "$message" ] && break
    sleep 3
done
if printf '%s' "$message" | grep -q "Local addresses moved from $block to .* because .*leak0"; then
    pass_step "doctor-reports"
else
    fail_step "doctor-reports" "after $((SECONDS - started))s message=$message"
fi
state=""
for _ in $(seq 1 30); do
    state="$(egress_status | awk '{print $1}')"
    [ "$state" = ok ] && break
    sleep 1
done
new_block="$(tl_block node_a "$STATE_A")"
moves="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r' \
    | python3 -c 'import json,sys
print(" | ".join((json.load(sys.stdin).get("tun") or {}).get("moves", [])))' 2>/dev/null)"
if [ -n "$new_block" ] && [ "$new_block" != "$block" ] && [ "$state" = ok ] \
    && printf '%s' "$moves" | grep -q leak0; then
    pass_step "status-reports"
else
    fail_step "status-reports" "block=$new_block egress=$state moves=$moves"
fi
moved_address="$(tl_wait_changed node_a "b.$SUFFIX" "$address")"
if [ -n "$moved_address" ] && [ "$(tl_identity node_a "b.$SUFFIX")" = b ]; then
    pass_step "works-after"
else
    fail_step "works-after" "address=$moved_address"
fi
