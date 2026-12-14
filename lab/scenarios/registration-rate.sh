#!/usr/bin/env bash
# registration-rate: the per-address registration limit slows down joins of new
# nodes, not reconnects of nodes already in the network, and a node the control
# plane refuses for it says so instead of waiting out its start in silence.
#
# The control plane allows two registrations per source address per minute.
# Everything runs from node_a's address.
#
# Steps:
#   join-a          node rate-a joins with a fresh state directory (one of two)
#   restart-1..4    rate-a is killed with SIGKILL and started again from its
#                   saved state four times in a row; every start registers,
#                   which is more than the limit allows inside the minute
#   join-b          a second new node, rate-b, joins (two of two)
#   refused-code    a third new node, rate-c, ends with rate_limited, not
#                   timeout; the node only learns the code when the control
#                   plane answers the refused register request
#   refused-log     rate-c's log names the refusal while it retries
#   restart-after   rate-a still restarts while the address is over its limit
#
# Usage: lab/scenarios/registration-rate.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="registration-rate"
LATCHET="$(lab_binary latchet)"
STATE=/tmp/rate-node
detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup() {
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; rm -rf $STATE-rate-a $STATE-rate-b $STATE-rate-c; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_wan node_a
}
trap cleanup EXIT

if lab_cloud_mode; then
    lab_result "$SCENARIO" false "the registration rate is a flag of the embedded control plane; run it with LAB_SERVER=embedded"
    exit 1
fi

lab_reset
if ! lab_network_init || ! lab_server_start --registration-attempts-per-minute 2; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

# Starts node <name> in the background with its own state directory, writing
# /tmp/rate-<tag>.out and .log.
start_node() {
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name $1 --state-dir $STATE-$1 --json >/tmp/rate-$2.out 2>/tmp/rate-$2.log"
}

kill_node() {
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up'; true" >/dev/null 2>&1
    sleep 2
}

# Starts <name> as step <tag> and records whether it registered.
expect_start() {
    start_node "$1" "$2"
    if lab_wait_for_text node_a "/tmp/rate-$2.out" '"event":"started"' 40 >/dev/null 2>&1; then
        pass_step "$2"
    else
        fail_step "$2" "$(lab_compose exec -T node_a tail -3 "/tmp/rate-$2.log" 2>/dev/null | tr -d '\r' | tr '\n' ' ')"
    fi
    kill_node
}

expect_start rate-a join-a
for round in 1 2 3 4; do
    expect_start rate-a "restart-$round"
done
expect_start rate-b join-b

start_node rate-c refused
# The start gives up after its 30 second deadline.
if lab_wait_for_text node_a /tmp/rate-refused.out '"code"' 50 >/dev/null 2>&1; then
    out="$(lab_compose exec -T node_a cat /tmp/rate-refused.out | tr -d '\r')"
    if printf '%s' "$out" | grep -q '"code":"rate_limited"'; then
        pass_step "refused-code"
    else
        fail_step "refused-code" "$(printf '%s' "$out" | head -c 300)"
    fi
else
    fail_step "refused-code" "the third new node neither failed nor registered"
fi
if lab_check node_a grep -q 'refused this registration' /tmp/rate-refused.log; then
    pass_step "refused-log"
else
    fail_step "refused-log" "$(lab_compose exec -T node_a tail -3 /tmp/rate-refused.log 2>/dev/null | tr -d '\r' | tr '\n' ' ')"
fi
kill_node
expect_start rate-a restart-after

if [ "$ok" != true ]; then
    lab_collect_fail_logs "$SCENARIO" node_a node_wan
fi
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
