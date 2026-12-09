#!/usr/bin/env bash
# pmtu-df: with a 1400 byte link under the nodes, the sender never fragments and
# the session settles on a packet size the link carries whole.
#
# The LAN-side interfaces of node_a, node_d, node_e and of their routers are set
# to MTU 1400, so the largest IP packet on the link is 1400 bytes (1372 bytes of
# UDP payload). QUIC probes 1375 and 1400 bytes of payload on the way up to its
# ceiling; a host that fragments those probes locally "succeeds" and the session
# runs at a size the link cannot carry. With local fragmentation forbidden the
# oversized probes fail at the sender instead.
#
# Two uploads to node_a, each captured on both ends:
#   direct: node_d over the hole-punched path;
#   relay:  node_e through the relay (its symmetric NAT allows no direct path).
# For each:
#   - no IP fragment leaves a node (more-fragments flag or fragment offset set);
#   - no IP packet longer than 1400 bytes leaves a node;
#   - the probe's reported current_mtu is between 1200 and 1372;
#   - the transfer completes on the expected path.
# Usage: bash lab/lock.sh lab/scenarios/pmtu-df.sh
# LAB_NODE_BIN_DIR points at another build of the nodes (for example one without
# the fix, to see this scenario fail).
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="pmtu-df"
LISTENER=node_a
PORT=18000
LINK_MTU=1400
MAX_PAYLOAD=$((LINK_MTU - 28))
BYTES="${PMTU_BYTES:-33554432}"
PROBE="$(lab_binary latchet-transport-probe)"
OUT="$LAB_WORK_DIR/pmtu-df"
mkdir -p "$OUT"

container_of() {
    printf '%s-%s' "$LATCHET_LAB_PROJECT" "$(printf '%s' "$1" | tr '_' '-')"
}

# Runs `ip link set dev IFACE ...` in the network namespace of a container.
link_set() { # SERVICE IFACE ARGS...
    local service="$1" iface="$2"
    shift 2
    docker run --rm --net="container:$(container_of "$service")" --cap-add=NET_ADMIN \
        "$LATCHET_LAB_IMAGE" ip link set dev "$iface" "$@"
}

# UDP segmentation offload hands the capture multi-packet buffers that look like
# oversized packets; making the kernel split them before the capture point shows
# what really leaves.
prepare_node() { # SERVICE ROUTER LAN_PREFIX
    local lan_if
    lan_if="$(lab_iface_for_addr "$2" "$3")"
    link_set "$1" eth0 mtu "$LINK_MTU" && link_set "$1" eth0 gso_max_segs 1 \
        && link_set "$2" "$lan_if" mtu "$LINK_MTU"
}

cleanup() {
    local service
    for service in node_wan node_a node_d node_e; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

prepare_node node_a router_a "${LAB_NET_LAN_A}." \
    && prepare_node node_d router_d "${LAB_NET_LAN_D}." \
    && prepare_node node_e router_e "${LAB_NET_LAN_E}." || {
    lab_result "$SCENARIO" false "could not lower the link MTU"
    exit 1
}

lab_exec_detached "$LISTENER" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $PROBE --mode listen --port $PORT --name probe-dst >/tmp/probe-listen.log 2>&1"
if ! lab_wait_for_text "$LISTENER" /tmp/probe-listen.log '"listening"' 30; then
    lab_result "$SCENARIO" false "the listener did not start"
    exit 1
fi

# A fragment has the more-fragments bit or a non-zero offset (low 14 bits of
# the flags and offset word).
frag_filter='ip[6:2] & 0x3fff != 0'
over_filter="ip[2:2] > $LINK_MTU"

count_matches() { # SERVICE PCAP FILTER
    lab_exec "$1" sh -c "tcpdump -nr $2 '$3' 2>/dev/null | wc -l" | tr -d '[:space:]'
}

# Prints the first value of KEY anywhere in the JSON record read from stdin.
field() { # KEY
    python3 -c '
import json, sys
key = sys.argv[1]
def find(value):
    if isinstance(value, dict):
        if key in value:
            return value[key]
        for item in value.values():
            found = find(item)
            if found is not None:
                return found
    elif isinstance(value, list):
        for item in value:
            found = find(item)
            if found is not None:
                return found
    return None
try:
    found = find(json.load(sys.stdin))
except ValueError:
    found = None
print("" if found is None else found)
' "$1"
}

ok=true
detail=""

# One upload from DIALER with the given transport, captured on both ends.
run_phase() { # LABEL DIALER TRANSPORT EXPECTED_PATH_PREFIX
    local label="$1" dialer="$2" transport="$3" node raw record
    local frags=0 over=0 total=0 phase_ok=true
    for node in "$LISTENER" "$dialer"; do
        lab_exec "$node" rm -f /tmp/pmtu.pcap >/dev/null 2>&1 || true
        lab_exec_detached "$node" sh -c "tcpdump -i eth0 -U -s 128 -w /tmp/pmtu.pcap 'udp and not port 53' >/tmp/pmtu-tcpdump.log 2>&1"
    done
    sleep 1
    raw="$(lab_compose_timeout 150 exec -T "$dialer" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $PROBE --mode probe --target probe-dst --port $PORT --transport $transport --direction upload --seconds 8 --max-bytes $BYTES --sample-ms 200 --ping-count 5 --post-ping-count 3 --network-label lab-pmtu-df --host-label $dialer --cycle-id pmtu-df-$label" 2>&1)"
    printf '%s\n' "$raw" >"$OUT/$label.log"
    record="$(printf '%s\n' "$raw" | grep -F '"schema":"latchet-transport-probe/v1"' | tail -1)"
    sleep 0.5
    for node in "$LISTENER" "$dialer"; do
        lab_exec "$node" sh -c "pkill -INT -f '[t]cpdump'; sleep 0.5" >/dev/null 2>&1 || true
    done
    for node in "$LISTENER" "$dialer"; do
        # Only packets the node itself sent count; the source address keeps a
        # router-made fragment out of it.
        local ip f o t
        ip="$(lab_exec "$node" sh -c "ip -4 -o addr show dev eth0 | awk '{print \$4}' | cut -d/ -f1" | tr -d '[:space:]')"
        f="$(count_matches "$node" /tmp/pmtu.pcap "src host $ip and ($frag_filter)")"
        o="$(count_matches "$node" /tmp/pmtu.pcap "src host $ip and ($over_filter)")"
        t="$(count_matches "$node" /tmp/pmtu.pcap "src host $ip")"
        frags=$((frags + ${f:-0}))
        over=$((over + ${o:-0}))
        total=$((total + ${t:-0}))
        lab_exec "$node" cat /tmp/pmtu.pcap >"$OUT/$label-$node.pcap" 2>/dev/null || true
    done

    local mtu="" path=""
    if [ -z "$record" ]; then
        phase_ok=false
        detail="${detail}${label}:no-result;"
    else
        mtu="$(printf '%s' "$record" | field current_mtu)"
        path="$(printf '%s' "$record" | field end_path)"
        [ "$(printf '%s' "$record" | field ok)" = True ] || phase_ok=false
        [ "$(printf '%s' "$record" | field expected_path_matched)" = True ] || phase_ok=false
        case "$mtu" in
            '' | *[!0-9]*) phase_ok=false ;;
            *) [ "$mtu" -ge 1200 ] && [ "$mtu" -le "$MAX_PAYLOAD" ] || phase_ok=false ;;
        esac
    fi
    [ "$frags" = 0 ] || phase_ok=false
    [ "$over" = 0 ] || phase_ok=false
    # A capture that saw nothing proves nothing.
    [ "$total" -gt 100 ] || phase_ok=false
    detail="${detail}${label}:fragments=${frags},over_${LINK_MTU}=${over},sent_packets=${total},current_mtu=${mtu},path=${path},ok=${phase_ok};"
    [ "$phase_ok" = true ] || ok=false
}

run_phase direct node_d direct-udp
run_phase relay node_e relay-udp

lab_result "$SCENARIO" "$ok" "${detail}max_payload=${MAX_PAYLOAD}"
[ "$ok" = true ]
