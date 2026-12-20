#!/usr/bin/env bash
# lab: dedicated
# mtu-partial-blackhole: bulk goodput on a direct path stays usable when the
# network silently drops a large share of full-size UDP packets.
#
# node_d (behind router_d) uploads 32 MiB to node_a (behind router_a) over the
# hole-punched direct path. A clean run sets the baseline. Then router_a drops
# 65% of the UDP packets longer than 1476 bytes (IP length) on their way to
# node_a, which matches a real path measured to lose 0% up to 1476 bytes, 65%
# at 1480 and send no ICMP back. QUIC's MTU discovery raises the MTU to its
# ceiling once one probe gets through and then reads the loss as congestion;
# the 1400 byte ceiling (IP length 1428) keeps data below the lossy size.
# The goodput with the rule must be at least 30% of the baseline, and the rule
# must have matched no packet at all: the sender never goes above the ceiling.
# (Goodput alone is noisy with a short transfer, the packet count is not.)
# Usage: bash lab/lock.sh lab/scenarios/mtu-partial-blackhole.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="mtu-partial-blackhole"
LISTENER=node_a
DIALER=node_d
ROUTER=router_a
PORT=8000
BYTES="${MTU_BYTES:-33554432}"
MIN_PCT="${MTU_MIN_PCT:-30}"
DROP_PROB="${MTU_DROP_PROB:-0.65}"

LAN_IF=""

container_of() {
    printf '%s-%s' "$LATCHET_LAB_PROJECT" "$(printf '%s' "$1" | tr '_' '-')"
}

# The sender's UDP segmentation offload hands the router multi-packet buffers,
# and the length match would then drop or pass a whole batch at once. Making the
# kernel split them before they leave the sender gives per-packet loss.
sender_split_batches() {
    docker run --rm --net="container:$(container_of "$DIALER")" --cap-add=NET_ADMIN \
        "$LATCHET_LAB_IMAGE" ip link set dev eth0 gso_max_segs 1
}
drop_rule=()

drop_clear() {
    [ ${#drop_rule[@]} -gt 0 ] || return 0
    lab_exec "$ROUTER" iptables -D FORWARD "${drop_rule[@]}" >/dev/null 2>&1 || true
}

cleanup() {
    drop_clear
    local service
    for service in node_wan $LISTENER $DIALER; do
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

# One bulk transfer; prints the measure event as one JSON line.
measure() { # LABEL
    local label="$1" raw
    lab_stop_helpers "$LISTENER"
    lab_stop_helpers "$DIALER"
    lab_exec "$LISTENER" rm -f /tmp/listen.out /tmp/listen.log >/dev/null 2>&1 || true
    lab_exec_detached "$LISTENER" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-listen) --port $PORT --name api-$label --linger-ms 1000 >/tmp/listen.out 2>/tmp/listen.log"
    lab_wait_for_text "$LISTENER" /tmp/listen.out '"listening"' 30 || return 1
    raw="$(lab_compose_timeout 150 exec -T "$DIALER" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-bench) --mode measure --target api-$label --port $PORT --bytes $BYTES --count 3 --name probe-$label" 2>&1)"
    printf '%s\n' "$raw" > "$LAB_WORK_DIR/mtu-$label.log"
    printf '%s\n' "$raw" | grep -F '"event":"measure"' | tail -1
}

field() { # JSON KEY
    python3 -c 'import json,sys; v=json.loads(sys.argv[1]).get(sys.argv[2]); print(v if v is not None else "")' "$1" "$2"
}

if ! sender_split_batches; then
    lab_result "$SCENARIO" false "could not turn off batching on the sender"
    exit 1
fi

base="$(measure base)"
if [ -z "$base" ]; then
    lab_result "$SCENARIO" false "the baseline transfer produced no result"
    exit 1
fi
base_mbit="$(field "$base" one_way_mbit_per_sec)"
base_path="$(field "$base" path)"

LAN_IF="$(lab_iface_for_addr "$ROUTER" "${LAB_NET_LAN_A}.")"
drop_rule=(-o "$LAN_IF" -p udp -m length --length 1477:65535 -m statistic --mode random --probability "$DROP_PROB" -j DROP)
if ! lab_exec "$ROUTER" iptables -I FORWARD 1 "${drop_rule[@]}"; then
    lab_result "$SCENARIO" false "could not install the drop rule on $ROUTER"
    exit 1
fi

lossy="$(measure lossy)"
# A transfer that dies or times out under the rule is a collapse: 0 Mbit/s.
if [ -n "$lossy" ]; then
    lossy_mbit="$(field "$lossy" one_way_mbit_per_sec)"
    lossy_path="$(field "$lossy" path)"
else
    lossy_mbit=0
    lossy_path="failed"
fi
matched="$(lab_exec "$ROUTER" iptables -L FORWARD -v -n -x | awk '/statistic/ {print $1; exit}' | tr -d '\r')"

ok=true
[ "$base_path" = direct ] || ok=false
[ -z "$lossy" ] || [ "$lossy_path" = direct ] || ok=false
pct="$(python3 -c 'import sys; b=float(sys.argv[1] or 0); l=float(sys.argv[2] or 0); print(int(100*l/b) if b else 0)' "$base_mbit" "$lossy_mbit")"
[ "$pct" -ge "$MIN_PCT" ] || ok=false
# The sender's packets stay at or below 1400 bytes of QUIC payload, so none
# reaches the lossy size. Goodput alone is noisy here; this count is not.
[ "${matched:-1}" = 0 ] || ok=false
lab_result "$SCENARIO" "$ok" "baseline_mbit=${base_mbit};lossy_mbit=${lossy_mbit};pct=${pct};min_pct=${MIN_PCT};paths=${base_path}/${lossy_path};rule_matched_pkts=${matched:-?}"
[ "$ok" = true ]
