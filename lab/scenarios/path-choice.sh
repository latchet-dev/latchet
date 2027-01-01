#!/usr/bin/env bash
# lab: dedicated
# A direct path that works is left for a much shorter peer relay, kept there,
# and taken again once it is the shorter one.
# Usage: lab/scenarios/path-choice.sh
# shellcheck disable=SC2034 # SCENARIO and step are read by pc_finish
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"
source "$LAB_DIR/path-choice-lib.sh"
SCENARIO=path-choice
step=setup
trap 'pc_finish' EXIT
pc_setup 120ms 30ms

step=direct-first
pc_wait direct 30

step=to-relay
started=$SECONDS
pc_wait peer-relay 90
to_relay=$((SECONDS - started))

step=stays
sleep 60
[[ $(pc_moves) == 1 ]]

step=back
pc_delay direct 5ms
started=$SECONDS
pc_wait direct 90
back=$((SECONDS - started))

step=requests
pc_traffic_stop
step="to-relay=${to_relay}s back=${back}s moves=$(pc_moves) $(pc_requests)"
[[ $(pc_moves) == 2 && $(pc_requests) == *failed=0* ]]
