#!/usr/bin/env bash
# lab: dedicated
# A peer relay in use stops carrying larger packets but still answers probes.
# The direct path takes over within seconds and no request fails.
# Usage: lab/scenarios/path-choice-stalled-relay.sh
# shellcheck disable=SC2034 # SCENARIO and step are read by pc_finish
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"
source "$LAB_DIR/path-choice-lib.sh"
SCENARIO=path-choice-stalled-relay
step=setup
trap 'pc_finish' EXIT
pc_setup 120ms 30ms

step=to-relay
pc_wait peer-relay 90
# Past the time in which the change is on trial.
sleep 30

step=leaves
lab_exec node_a nft -f - <<NFT
table ip stalled {
    chain outgoing {
        type filter hook output priority 0; policy accept;
        ip daddr $LAB_NET_WAN.21 udp length > 500 drop
    }
}
NFT
started=$SECONDS
pc_wait direct 15
left=$((SECONDS - started))

step=waits
sleep 60
moves=$(pc_moves)
pc_traffic_stop
step="left=${left}s moves=$moves $(pc_requests)"
[[ $moves == 2 && $(pc_requests) == *failed=0* ]]
