#!/usr/bin/env bash
# lab: dedicated
# Traffic begins on a relay of the server before the direct path comes up. What
# was lost on the way there does not drive it to a peer relay that is longer.
# Usage: lab/scenarios/path-choice-new-direct.sh
# shellcheck disable=SC2034 # SCENARIO and step are read by pc_finish
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"
source "$LAB_DIR/path-choice-lib.sh"
SCENARIO=path-choice-new-direct
step=setup
trap 'pc_finish' EXIT
pc_setup 150ms 200ms

step=direct-first
pc_wait direct 30
step=stays
sleep 60
moves=$(pc_moves)
pc_traffic_stop
step="moves=$moves $(pc_requests)"
[[ $moves == 0 && $(pc_requests) == *failed=0* ]]
