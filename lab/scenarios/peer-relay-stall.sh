#!/usr/bin/env bash
# A shared relay must wake a new destination again after a silent outage.
# Usage: lab/scenarios/peer-relay-stall.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"

SCENARIO=peer-relay-stall
step=setup
finish() {
    local rc=$?
    lab_stop_helpers node_a node_d node_j node_wan node_standby
    if ((rc)); then lab_result "$SCENARIO" false "$step"; else lab_result "$SCENARIO" true "$step"; fi
}
trap finish EXIT
tl_setup
# Only edge can carry data for the caller and target.
for service in node_a node_j; do
    lab_exec "$service" sh -ec "
        iptables -A OUTPUT -p udp ! -d $LAB_NET_WAN.21 -j DROP
        iptables -A OUTPUT -p tcp --dport 7301 -j DROP
    "
done
tl_up node_standby edge /tmp/edge
tl_peer node_d warm /tmp/warm
tl_peer node_j target /tmp/target
tl_up node_a caller /tmp/caller
caller() { lab_exec node_a "$LATCHET" --json --state-dir /tmp/caller "$@"; }
caller forward add 18080 warm:8000 >/dev/null
caller forward add 18081 target:8000 >/dev/null
step=shared-session
[[ $(lab_exec node_a curl -fsS --max-time 15 http://127.0.0.1:18080/) == warm ]]

# Keep control online but lose both the target's handshake and PEER_GONE.
step=outage
for service in node_a node_j; do
    lab_exec "$service" iptables -I OUTPUT -d "$LAB_NET_WAN.21" -p udp -j DROP
done
request() { lab_exec node_a curl -fsS --max-time 15 http://127.0.0.1:18081/; }
if request 2>/dev/null; then exit 1; fi
for service in node_a node_j; do
    lab_exec "$service" iptables -D OUTPUT -d "$LAB_NET_WAN.21" -p udp -j DROP
done
sleep 35
step=redial-after-stall
[[ $(request) == target ]]
