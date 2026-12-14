#!/usr/bin/env bash
# registration-rate: a node the control plane refuses for the registration rate
# of its source address says so, instead of waiting out its start in silence.
#
# The control plane allows two registrations per source address per minute.
# One node with a saved state directory starts, is killed with SIGKILL and
# starts again twice in a row, all from node_a's address. The third start is
# refused on every attempt inside the minute.
#
# Steps:
#   first, second   the first two starts register
#   refused-code    the third start ends with rate_limited, not timeout; the
#                   node only learns the code when the control plane answers
#                   the refused register request instead of closing
#   refused-log     the node's log names the refusal while it retries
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
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; rm -rf $STATE; true" >/dev/null 2>&1 || true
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

# Starts the node in the background, writing /tmp/rate-<tag>.out and .log.
start_node() {
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name rate --state-dir $STATE --json >/tmp/rate-$1.out 2>/tmp/rate-$1.log"
}

kill_node() {
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up'; true" >/dev/null 2>&1
    sleep 2
}

for tag in first second; do
    start_node "$tag"
    if lab_wait_for_text node_a "/tmp/rate-$tag.out" '"event":"started"' 40 >/dev/null 2>&1; then
        pass_step "$tag"
    else
        fail_step "$tag" "$(lab_compose exec -T node_a tail -3 "/tmp/rate-$tag.log" 2>/dev/null | tr -d '\r' | tr '\n' ' ')"
    fi
    kill_node
done

start_node third
# The start gives up after its 30 second deadline.
if lab_wait_for_text node_a /tmp/rate-third.out '"code"' 50 >/dev/null 2>&1; then
    out="$(lab_compose exec -T node_a cat /tmp/rate-third.out | tr -d '\r')"
    if printf '%s' "$out" | grep -q '"code":"rate_limited"'; then
        pass_step "refused-code"
    else
        fail_step "refused-code" "$(printf '%s' "$out" | head -c 300)"
    fi
else
    fail_step "refused-code" "the third start neither failed nor registered"
fi
if lab_check node_a grep -q 'refused this registration' /tmp/rate-third.log; then
    pass_step "refused-log"
else
    fail_step "refused-log" "$(lab_compose exec -T node_a tail -3 /tmp/rate-third.log 2>/dev/null | tr -d '\r' | tr '\n' ' ')"
fi
if [ "$ok" != true ]; then
    lab_collect_fail_logs "$SCENARIO" node_a node_wan
fi
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
