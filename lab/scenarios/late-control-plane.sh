#!/usr/bin/env bash
# late-control-plane: a node that starts before its control plane keeps trying
# and joins once the control plane is up.
#
# Steps:
#   waits-and-says   with no control plane listening, a first `latchet up` with
#                    a join key stays alive and prints that it is still trying
#   json-waiting     the same with --json: stdout holds only JSON events, and
#                    the first is a waiting event with the error code and hint
#   registers-late   the control plane starts after 40 seconds, longer than the
#                    node's own start-up timeout (30 s); the same process
#                    registers and has not exited
#   json-registers   the --json node registers too and then reports started
#   ping-late        the two late nodes reach each other
#
# Usage: lab/scenarios/late-control-plane.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="late-control-plane"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
STATE_A=/tmp/lcp-state-a
STATE_B=/tmp/lcp-state-b

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

a() { lab_compose exec -T node_a "$@"; }
b() { lab_compose exec -T node_b "$@"; }

node_online() { # NAME
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null \
        | python3 -c "
import json, sys
try:
    nodes = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no'); raise SystemExit
row = next((n for n in nodes if n.get('name') == '$1'), None)
print('yes' if row and row.get('online') else 'no')" 2>/dev/null | tr -d '\r' | tail -1
}

cleanup() {
    a sh -c "pkill -9 -f '[l]atchet up --name lcp-' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    b sh -c "pkill -9 -f '[l]atchet up --name lcp-' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

lab_reset
# Only initialise the network: the control plane is started later on purpose.
if ! lab_network_init; then
    lab_result "$SCENARIO" false "the network did not initialise"
    trap - EXIT
    exit 1
fi

a rm -rf "$STATE_A"
b rm -rf "$STATE_B"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name lcp-a --state-dir $STATE_A >/tmp/lcp.out 2>/tmp/lcp.log"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name lcp-b --state-dir $STATE_B --json >/tmp/lcp.out 2>/tmp/lcp.log"
launched=$SECONDS
sleep 6
if a pgrep -f "[l]atchet up --name lcp-a" >/dev/null 2>&1 \
    && a grep -q 'Still trying' /tmp/lcp.log 2>/dev/null; then
    pass_step "waits-and-says"
else
    fail_step "waits-and-says" "$(a tail -3 /tmp/lcp.log 2>/dev/null | tr '\n' ' ')"
fi

waiting_event="$(b sh -c "head -1 /tmp/lcp.out" | tr -d '\r' | python3 -c '
import json, sys
try:
    event = json.loads(sys.stdin.readline())
    error = event["error"]
    ok = event["event"] == "waiting" and event["phase"] == "waiting" \
        and error["code"] == "control_unavailable" and error["hint"]
    print("yes" if ok else "no")
except Exception:
    print("no")' 2>/dev/null)"
only_json="$(b sh -c "cat /tmp/lcp.out" | tr -d '\r' | python3 -c '
import json, sys
try:
    for line in sys.stdin.read().splitlines():
        json.loads(line)
    print("yes")
except Exception:
    print("no")' 2>/dev/null)"
if [ "$waiting_event" = yes ] && [ "$only_json" = yes ] && ! b grep -q 'Still trying' /tmp/lcp.out; then
    pass_step "json-waiting"
else
    fail_step "json-waiting" "$(b head -c 300 /tmp/lcp.out 2>/dev/null | tr '\n' ' ')"
fi

# Wait out the node's start-up timeout before the control plane appears.
while [ $((SECONDS - launched)) -lt 40 ]; do sleep 1; done
if ! lab_server_start; then
    fail_step "registers-late" "the control plane did not start"
    exit 1
fi
deadline=$((SECONDS + 60))
until [ "$(node_online lcp-a)" = yes ]; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done
if [ "$(node_online lcp-a)" = yes ] && a pgrep -f "[l]atchet up --name lcp-a" >/dev/null 2>&1; then
    pass_step "registers-late"
else
    fail_step "registers-late" "$(a tail -3 /tmp/lcp.log 2>/dev/null | tr '\n' ' ')"
fi

deadline=$((SECONDS + 60))
until [ "$(node_online lcp-b)" = yes ]; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done
lab_wait_for_text node_b /tmp/lcp.out '"event":"started"' 20 >/dev/null 2>&1
if [ "$(node_online lcp-b)" = yes ] && b grep -q '"event":"started"' /tmp/lcp.out; then pass_step "json-registers"; else
    fail_step "json-registers" "$(b tail -3 /tmp/lcp.out 2>/dev/null | tr '\n' ' ')"
fi
reached=no
for _ in 1 2 3 4 5 6 7 8 9 10; do
    pingout="$(b "$LATCHET" ping lcp-a --state-dir "$STATE_B" 2>&1)" && { reached=yes; break; }
    sleep 1
done
if [ "$reached" = yes ]; then pass_step "ping-late"; else
    fail_step "ping-late" "$(printf '%s' "$pingout" | tail -3 | tr '\n' ' ')"
fi
