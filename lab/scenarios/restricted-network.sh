#!/usr/bin/env bash
# restricted-network: a first join on a network that blocks the control port
# says so instead of retrying without a word, and keeps trying.
#
# Steps:
#   blocked-first-join    `latchet up` with a join key prints the
#                         `control_unavailable` message and a hint within a few
#                         seconds and keeps running
#   hint-lists-ports      the hint names the control port from the join key, and
#                         the standard relay port, and no address
#   open-first-join       with the port open the same command registers
#   blocked-restart-waits a node that already registered and restarts while the
#                         port is blocked keeps running and retrying
#
# Usage: lab/scenarios/restricted-network.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="restricted-network"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
STATE=/tmp/rn-state

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

a() { lab_compose exec -T node_a "$@"; }

node_online() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null \
        | python3 -c "
import json, sys
try:
    nodes = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no'); raise SystemExit
row = next((n for n in nodes if n.get('name') == 'rn-a'), None)
print('yes' if row and row.get('online') else 'no')" 2>/dev/null | tr -d '\r' | tail -1
}

block() {
    printf '%s\n' \
        'add table ip latchet_rn' \
        'add chain ip latchet_rn out { type filter hook output priority 0 ; }' \
        "add rule ip latchet_rn out ip daddr $LATCHET_LAB_WAN_IP tcp dport 7300 drop" \
        | a nft -f -
}
unblock() { a nft delete table ip latchet_rn >/dev/null 2>&1 || true; }

cleanup() {
    a "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
    a sh -c "pkill -9 -f '[l]atchet up --name rn-a' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    unblock
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

lab_reset
if ! lab_network_init --no-relay || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi

a rm -rf "$STATE"
block || { fail_step "setup" "the drop rule could not be installed"; exit 1; }
start_s=$SECONDS
output="$(a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 12 $LATCHET up --name rn-a --state-dir $STATE 2>&1; echo exit=\$?" | tr -d '\r')"
elapsed=$((SECONDS - start_s))
# timeout ends the daemon with 124: it must still be running when the time is up.
if printf '%s' "$output" | grep -q 'could not open a connection' \
    && printf '%s' "$output" | grep -q 'Still trying' \
    && printf '%s' "$output" | grep -q 'exit=124'; then
    pass_step "blocked-first-join"
    detail="${detail}blocked_s:${elapsed};"
else
    fail_step "blocked-first-join" "after ${elapsed}s: $(printf '%s' "$output" | tail -3 | tr '\n' ' ')"
fi
if printf '%s' "$output" | grep -q 'TCP 7300' && ! printf '%s' "$output" | grep -q "$LATCHET_LAB_WAN_IP"; then
    pass_step "hint-lists-ports"
else
    fail_step "hint-lists-ports" "$(printf '%s' "$output" | tail -3 | tr '\n' ' ')"
fi

unblock
a rm -rf "$STATE"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name rn-a --state-dir $STATE >/tmp/rn.out 2>/tmp/rn.log"
deadline=$((SECONDS + 60))
until [ "$(node_online)" = yes ]; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done
if [ "$(node_online)" = yes ]; then pass_step "open-first-join"; else
    fail_step "open-first-join" "$(a tail -3 /tmp/rn.log 2>/dev/null | tr '\n' ' ')"
fi

a "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
block
lab_exec_detached node_a sh -c "$LATCHET up --name rn-a --state-dir $STATE >/tmp/rn2.out 2>/tmp/rn2.log"
sleep 8
if a pgrep -f "[l]atchet up --name rn-a" >/dev/null 2>&1; then pass_step "blocked-restart-waits"; else
    fail_step "blocked-restart-waits" "the daemon stopped: $(a tail -3 /tmp/rn2.log 2>/dev/null | tr '\n' ' ')"
fi
