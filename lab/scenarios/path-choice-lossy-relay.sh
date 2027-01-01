#!/usr/bin/env bash
# lab: dedicated
# A peer relay that answers small probes well but loses larger packets is left
# again within seconds, and not tried again soon.
# Usage: lab/scenarios/path-choice-lossy-relay.sh
# shellcheck disable=SC2034 # SCENARIO and step are read by pc_finish
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"
source "$LAB_DIR/path-choice-lib.sh"
SCENARIO=path-choice-lossy-relay
step=setup
trap 'pc_finish' EXIT
pc_setup 120ms 30ms
lab_exec node_a nft -f - <<NFT
table ip lossy {
    chain outgoing {
        type filter hook output priority 0; policy accept;
        ip daddr $LAB_NET_WAN.21 udp length > 500 numgen random mod 10 < 6 drop
    }
}
NFT

step=tries
pc_wait peer-relay 90
step=leaves
pc_wait direct 30
# The next try comes two minutes later at the earliest.
step=waits
sleep 90
moves=$(pc_moves)
pc_traffic_stop
step="moves=$moves $(pc_requests)"
[[ $moves == 2 && $(pc_requests) == *failed=0* ]]
