#!/usr/bin/env bash
# Verify complete UDP datagrams on direct and UDP relay paths, then count
# whole-datagram drops when one direction of the relay path loses packets.
# Usage: bash lab/lock.sh bash lab/scenarios/udp-datagrams.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=udp-datagrams
source "$LAB_DIR/lib/udp-scenarios.sh"

port=18490
count=200
step=topology
loss_iface=
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
    fi
    if [ -n "$loss_iface" ]; then
        lab_exec router_b tc qdisc del dev "$loss_iface" root >/dev/null 2>&1 || true
    fi
    for service in node_b node_d; do
        lab_exec "$service" nft delete table inet udp_relay >/dev/null 2>&1 || true
    done
    for service in node_a node_b; do
        lab_exec "$service" pkill -f '[/]lab/udp_datagrams.py echo' >/dev/null 2>&1 || true
    done
    udp_nodes_stop node_a node_a2 node_b node_d
}
trap cleanup EXIT

check_path() {
    udp_cli "$1" ping "$2" | python3 -c '
import json, sys
path = json.load(sys.stdin)["path"]
if path != sys.argv[1]:
    sys.exit(f"expected {sys.argv[1]}, got {path}")
' "$3"
}

start_pair() {
    local publisher="$1" client="$2" name="$3" expected_path="$4"
    local deadline
    udp_node_start "$publisher" "$name"
    udp_node_start "$client" "$name-client"
    lab_exec_detached "$publisher" sh -c 'exec python3 /lab/udp_datagrams.py echo "$1" >/tmp/udp-echo.log 2>&1' sh "$port"
    lab_wait_for_text "$publisher" /tmp/udp-echo.log listening 10
    udp_expose "$publisher" "$port" "$port"
    udp_forward "$client" "$port" "$name" "$port"
    deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if check_path "$client" "$name" "$expected_path" 2>/dev/null &&
            lab_check "$client" python3 /lab/udp_datagrams.py probe "$port" 1200 1; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

check_sizes() {
    local client="$1" path="$2" size
    for size in 1200 1350 1472 4000 65000; do
        step="$path $size-byte datagrams"
        lab_compose_timeout 60 exec -T "$client" python3 /lab/udp_datagrams.py probe "$port" "$size" "$count"
    done
}

udp_counts() {
    udp_cli node_b admin stats | python3 -c '
import json, sys
stats = json.load(sys.stdin)
print(*(stats[name] for name in (
    "udp_reassembly_timeout", "udp_reassembly_limit", "udp_invalid_fragment",
    "udp_send_dropped", "udp_receive_dropped",
)))
'
}

lab_reset
lab_network_init --no-relay
lab_server_start
lab_relay_start r1 7301

step=direct
start_pair node_a node_a2 udp-direct direct
check_sizes node_a2 direct
check_path node_a2 udp-direct direct

step=udp-relay
for service in node_b node_d; do
    lab_exec "$service" nft -f - <<EOF
table inet udp_relay {
    chain output {
        type filter hook output priority filter;
        oifname "lo" accept
        ip daddr $LATCHET_LAB_WAN_IP udp dport 7301 accept
        ip daddr $LATCHET_LAB_WAN_IP tcp dport 7301 drop
        meta l4proto udp drop
    }
}
EOF
done
start_pair node_b node_d udp-relay relay:r1
check_sizes node_d udp-relay
check_path node_d udp-relay relay:r1

step=netem-timeouts
# Impair relay-to-publisher traffic after it crosses the WAN. Applying loss
# here keeps a sender's UDP segmentation batches out of the loss model.
baseline=$(udp_counts)
read -r timeout_before limit_before invalid_before send_before receive_before <<<"$baseline"
loss_iface="$(lab_iface_for_addr router_b ${LAB_NET_LAN_B}.)"
lab_exec router_b tc qdisc add dev "$loss_iface" root netem loss random 1%
received="$(lab_compose_timeout 120 exec -T node_d python3 /lab/udp_datagrams.py probe "$port" 65000 "$count" --allow-loss)"
dropped=$(lab_exec router_b tc -s -j qdisc show dev "$loss_iface" | python3 -c '
import json, sys
print(next(q["drops"] for q in json.load(sys.stdin) if q["kind"] == "netem"))
')
lab_exec router_b tc qdisc del dev "$loss_iface" root
loss_iface=
missing=$((count - received))
[ "$missing" -gt 0 ]
[ "$received" -gt 0 ]
[ "$dropped" -ge "$missing" ]

# Allow the recipient to expire its incomplete packets.
expected="$((timeout_before + missing)) $limit_before $invalid_before $send_before $receive_before"
deadline=$((SECONDS + 15))
while :; do
    actual="$(udp_counts)"
    if [ "$actual" = "$expected" ]; then
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "UDP stat totals before: $baseline. Expected: $expected. Actual: $actual." >&2
        exit 1
    fi
    sleep 0.5
done

lab_result "$SCENARIO" true "direct and UDP relay: 200 matching echoes at each of five sizes, netem 1%: $dropped packet drops, $missing missing datagrams and $missing reassembly timeouts"
