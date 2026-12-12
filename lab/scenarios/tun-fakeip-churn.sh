#!/usr/bin/env bash
# tun-fakeip-churn: a pinned address follows its name, not its node.
#
# node_a runs TUN mode. node_b joins as `churn`, node_c as `other`; both publish
# an identity page on TCP 8000.
#
# Steps:
#   before              `churn` has a pinned address and answers on it
#   removed-refused     after `churn` is removed from the network its name
#                       leaves the hosts block and a TCP connection to its old
#                       address is refused at once
#   newcomer-elsewhere  a node joining afterwards under another name gets
#                       another address
#   same-name-back      a new node (new NodeId) joining as `churn` gets the old
#                       address back, and a connection to it reaches the new
#                       node
#
# Usage: lab/scenarios/tun-fakeip-churn.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-fakeip-churn"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tch-a
STATE_B=/tmp/tch-b
STATE_B2=/tmp/tch-b2
STATE_C=/tmp/tch-c
STATE_D=/tmp/tch-d

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    tl_down node_b "$STATE_B2"
    tl_down node_c "$STATE_C"
    tl_down node_d "$STATE_D"
    for service in node_a node_b node_c node_d; do lab_stop_helpers "$service"; done
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b churn "$STATE_B" || { fail_step "peer-churn" "node_b did not start"; exit 1; }
tl_peer node_c other "$STATE_C" || { fail_step "peer-other" "node_c did not start"; exit 1; }
lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start"; exit 1; }

old="$(tl_wait_addr node_a "churn.$SUFFIX")"
key_before="$(tl_admin node list 2>/dev/null | python3 -c '
import json, sys
for node in json.load(sys.stdin).get("nodes", []):
    if node.get("name") == "churn":
        print(node.get("key", ""))' 2>/dev/null)"
body="$(tl_identity node_a "$old")"
[ -n "$old" ] && [ "$body" = churn ] && pass_step "before" || fail_step "before" "address=$old body=$body"

tl_down node_b "$STATE_B"
tl_stop_services node_b
if tl_admin node remove churn >/dev/null 2>&1 && tl_wait_gone node_a "churn.$SUFFIX" && tl_refused node_a "$old" 8000; then
    pass_step "removed-refused"
else
    fail_step "removed-refused" "old=$old now=$(tl_addr node_a "churn.$SUFFIX")"
fi

tl_peer node_d newcomer "$STATE_D" || fail_step "newcomer" "node_d did not start"
fresh="$(tl_wait_addr node_a "newcomer.$SUFFIX")"
if [ -n "$fresh" ] && [ "$fresh" != "$old" ] && [ "$(tl_identity node_a "newcomer.$SUFFIX")" = newcomer ]; then
    pass_step "newcomer-elsewhere"
else
    fail_step "newcomer-elsewhere" "old=$old newcomer=$fresh"
fi

# The same name again, from a fresh state directory: a new key, so a new node.
lab_compose exec -T node_b sh -c "rm -rf $STATE_B2" >/dev/null 2>&1
lab_exec_detached node_b sh -c "python3 -u /lab/identity_http.py churn-new 8080 >/tmp/identity-churn-new.out 2>&1"
if tl_up node_b churn "$STATE_B2" \
    && lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir "$STATE_B2" >/dev/null 2>&1; then
    back="$(tl_wait_addr node_a "churn.$SUFFIX")"
    key_after="$(tl_admin node list 2>/dev/null | python3 -c '
import json, sys
for node in json.load(sys.stdin).get("nodes", []):
    if node.get("name") == "churn":
        print(node.get("key", ""))' 2>/dev/null)"
    body="$(tl_identity node_a "$back")"
    if [ "$back" = "$old" ] && [ "$body" = churn-new ] && [ -n "$key_after" ] && [ "$key_after" != "$key_before" ]; then
        pass_step "same-name-back"
    else
        fail_step "same-name-back" "old=$old back=$back body=$body key=$key_before/$key_after"
    fi
else
    fail_step "same-name-back" "the second churn node did not start"
fi
