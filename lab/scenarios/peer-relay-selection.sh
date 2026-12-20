#!/usr/bin/env bash
# lab: dedicated
# A fast platform hop must not displace a peer relay onto a slower direct path.
# Usage: lab/scenarios/peer-relay-selection.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"
SCENARIO=peer-relay-selection
step=setup
finish() {
    local rc=$?
    lab_stop_helpers node_a node_d node_wan node_standby
    if ((rc)); then lab_result "$SCENARIO" false "$step"; else lab_result "$SCENARIO" true "$step"; fi
}
trap finish EXIT
tl_setup
# A sees a local platform relay, a 60 ms peer relay and a 180 ms direct path.
lab_exec node_a sh -ec "
    tc qdisc add dev eth0 root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    tc qdisc add dev eth0 parent 1:2 handle 20: netem delay 60ms
    tc qdisc add dev eth0 parent 1:3 handle 30: netem delay 180ms
    tc filter add dev eth0 protocol ip parent 1: prio 1 u32 match ip dst $LAB_NET_WAN.21/32 flowid 1:2
    tc filter add dev eth0 protocol ip parent 1: prio 2 u32 match ip dst $LAB_NET_WAN.13/32 flowid 1:3
"
# Keep the return leg on the peer relay: the platform is far from the target.
lan=$(lab_iface_for_addr router_d "$LAB_NET_LAN_D.")
lab_exec router_d sh -ec "
    tc qdisc add dev $lan root handle 1: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    tc qdisc add dev $lan parent 1:2 handle 20: netem delay 180ms
    tc filter add dev $lan protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff match ip src $LAB_NET_WAN.20/32 flowid 1:2
"
tl_up node_standby edge /tmp/edge
tl_peer node_d target /tmp/target
tl_up node_a caller /tmp/caller
caller() { lab_exec node_a "$LATCHET" --json --state-dir /tmp/caller "$@"; }
caller forward add 18080 target:8000 >/dev/null
step=peer-relay
deadline=$((SECONDS + 30))
while :; do
    [[ $(lab_exec node_a curl -fsS --max-time 10 http://127.0.0.1:18080/) == target ]]
    path=$(caller peers | python3 -c 'import json,sys; print(next(p["path"] for p in json.load(sys.stdin)["peers"] if p["name"]=="target"))')
    [[ $path == peer-relay:* ]] && break
    ((SECONDS < deadline)) || exit 1
    sleep 1
done

# Count QUIC packets, excluding direct path probes, across the 30 s hold window.
step=hold
lab_exec node_a nft -f - <<NFT
table ip selection {
    chain outgoing {
        type filter hook output priority 0; policy accept;
        ip daddr $LAB_NET_WAN.13 ip protocol udp @th,64,8 >= 0x40 counter
    }
}
NFT
lab_exec node_a python3 - <<'PY'
import time, urllib.request
end = time.monotonic() + 36
while time.monotonic() < end:
    with urllib.request.urlopen("http://127.0.0.1:18080/", timeout=5) as response:
        assert response.read() == b"target\n"
    time.sleep(0.05)
PY
direct=$(lab_exec node_a nft list chain ip selection outgoing | awk '/counter packets/ {print $(NF-2)}')
step="direct-quic=$direct"
[[ $direct == 0 ]]
