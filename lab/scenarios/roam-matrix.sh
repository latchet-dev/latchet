#!/usr/bin/env bash
# lab: exclusive
# roam-matrix: a node changes network while a peer is talking to it. Four ways
# of changing (port restricted NAT to carrier NAT, carrier NAT to port restricted
# NAT, port restricted NAT to the same NAT with a new address, and the network
# interface down for 5 seconds), against a full cone peer and a symmetric peer.
# Each combination runs RUNS times (default 20). Records, per run, the outage,
# the path after recovery and the time back to a direct path, and reports the
# median and 95th percentile per combination.
#
# The carrier NAT side is shaped like a mobile network: 60 ms round trip with
# 20 ms of jitter and 1 % loss in each direction (tc netem on the carrier
# router, which also shapes the relay path of a node behind it).
#
# Measurement, the same for every run so two builds can be compared: the peer
# sends 20 datagrams per second through a UDP forward to an echo service on the
# roaming node; the outage is the first gap of more than 250 ms in the echoed
# replies after the move. lab/helpers/path_probe.py logs the stream and the path
# of both nodes, lab/lib/path-stats.py holds the exact definitions. The move
# is break-before-make: the old network is removed, then the new one attached,
# so the outage includes the time those commands take ("plumb_s" in the output).
#
# Usage: RUNS=20 lab/scenarios/roam-matrix.sh [combination-filter]
# Environment: RUNS (runs per combination), ROAM_PEERS (default "nat1 nat4").
# Combinations: nat3-to-cgnat cgnat-to-nat3 nat3-to-nat3 linkdown. Takes about
# two hours with the defaults. Results go to target/lab-work/roam-matrix.json.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by lib/nat-lab.sh
SCENARIO=roam-matrix
source "$LAB_DIR/lib/nat-lab.sh"

FILTER="${1:-}"
RUNS="${RUNS:-20}"
ROAM_PEERS="${ROAM_PEERS:-nat1 nat4}"
COMBOS="nat3-to-cgnat cgnat-to-nat3 nat3-to-nat3 linkdown"
RESULTS="$NAT_WORK/roam-matrix.jsonl"
OUT="$NAT_WORK/roam-matrix.json"
WORK="$(mktemp -d)"
ROAM_CONTAINER="$(lab_container node_roam)"
# Where node_roam sits: the port restricted NAT (lan_l) and the carrier NAT (lan_n).
NAT3_NET=lan_l NAT3_IP="${LAB_NET_LAN_L}.30" NAT3_ALT_IP="${LAB_NET_LAN_L}.31" NAT3_GW="${LAB_NET_LAN_L}.10"
CGNAT_NET=lan_n CGNAT_IP="${LAB_NET_LAN_N}.30" CGNAT_GW="${LAB_NET_LAN_N}.10"
ok=true

# The stationary peers. nat1 is the full cone node, nat4 the symmetric one.
peer_service() {
    case "$1" in
    nat1) echo node_a ;;
    nat4) echo node_b ;;
    esac
}

netem_set() { # on | off
    local router_if
    for router_if in "$(lab_iface_for_addr router_n "${LAB_NET_WAN}.")" "$(lab_iface_for_addr router_n "${LAB_NET_MID_N}.")"; do
        if [ "$1" = on ]; then
            lab_exec router_n tc qdisc replace dev "$router_if" root netem delay 30ms 10ms loss 1%
        else
            lab_exec router_n tc qdisc del dev "$router_if" root >/dev/null 2>&1 || true
        fi
    done
}

cleanup() {
    netem_set off >/dev/null 2>&1 || true
    nat_clean_all
    rm -rf "$WORK"
}
trap cleanup EXIT

# Put node_roam on one network, whatever it is on now.
roam_attach() { # NETWORK IP GATEWAY
    local net
    for net in "$NAT3_NET" "$CGNAT_NET"; do
        docker network disconnect "$(lab_network "$net")" "$ROAM_CONTAINER" >/dev/null 2>&1 || true
    done
    docker network connect --ip "$2" "$(lab_network "$1")" "$ROAM_CONTAINER" >/dev/null &&
        docker exec "$ROAM_CONTAINER" ip route replace default via "$3"
}

roam_start_network() { # COMBINATION
    case "$1" in
    cgnat-to-nat3) roam_attach "$CGNAT_NET" "$CGNAT_IP" "$CGNAT_GW" ;;
    *) roam_attach "$NAT3_NET" "$NAT3_IP" "$NAT3_GW" ;;
    esac
}

# The move itself; blocks until the new network is configured.
roam_move() { # COMBINATION
    case "$1" in
    nat3-to-cgnat)
        docker network disconnect "$(lab_network "$NAT3_NET")" "$ROAM_CONTAINER" >/dev/null &&
            docker network connect --ip "$CGNAT_IP" "$(lab_network "$CGNAT_NET")" "$ROAM_CONTAINER" >/dev/null &&
            docker exec "$ROAM_CONTAINER" ip route replace default via "$CGNAT_GW"
        ;;
    cgnat-to-nat3)
        docker network disconnect "$(lab_network "$CGNAT_NET")" "$ROAM_CONTAINER" >/dev/null &&
            docker network connect --ip "$NAT3_IP" "$(lab_network "$NAT3_NET")" "$ROAM_CONTAINER" >/dev/null &&
            docker exec "$ROAM_CONTAINER" ip route replace default via "$NAT3_GW"
        ;;
    nat3-to-nat3)
        docker network disconnect "$(lab_network "$NAT3_NET")" "$ROAM_CONTAINER" >/dev/null &&
            docker network connect --ip "$NAT3_ALT_IP" "$(lab_network "$NAT3_NET")" "$ROAM_CONTAINER" >/dev/null &&
            docker exec "$ROAM_CONTAINER" ip route replace default via "$NAT3_GW"
        ;;
    linkdown)
        # Taking the interface down drops its routes; the default route is put
        # back right after it comes up, as a network manager would.
        local roam_if
        roam_if="$(lab_iface_for_addr node_roam "${LAB_NET_LAN_L}.")"
        docker exec "$ROAM_CONTAINER" sh -c "
            ip link set \"$roam_if\" down
            sleep 5
            ip link set \"$roam_if\" up
            ip route replace default via $NAT3_GW"
        ;;
    esac
}

# One run. Appends one JSON line to RESULTS.
roam_run() { # COMBINATION PEER_TYPE RUN
    local combo="$1" peer_type="$2" run="$3" peer error="" pre_path="" stats="" t_move plumb_s
    peer="$(peer_service "$peer_type")"
    local max_after=40
    # A symmetric peer never goes direct: no point waiting for it.
    [ "$peer_type" = nat4 ] && max_after=20
    echo "run $combo/$peer_type #$run" >&2
    plumb_s=""
    t_move=""
    if ! roam_start_network "$combo"; then
        error="could not place the roaming node"
    elif ! nat_control_fresh; then
        error="control plane did not start"
    elif ! nat_node_up node_roam roam; then
        error="roaming node did not register"
    elif ! nat_echo_up node_roam; then
        error="echo service did not start"
    elif ! nat_node_up "$peer" peer; then
        error="peer did not register"
    elif ! nat_forward_up "$peer" roam; then
        error="forward did not start"
    else
        lab_compose exec -T "$peer" rm -f /tmp/nat-moved
        lab_exec_detached "$peer" python3 /lab/path_probe.py \
            --cli "$LATCHET" --state "$UDP_STATE" --peer roam --log /tmp/nat-probe.log \
            --send "$NAT_FORWARD_PORT" --max-seconds 180 --move-file /tmp/nat-moved \
            --min-after 12 --max-after "$max_after" --hold 3
        nat_watch_start node_roam peer /tmp/nat-roamer.log 180
        # Settle: a full cone peer must be direct before the move, otherwise the
        # run does not show what a move does to a direct path.
        local deadline=$((SECONDS + 40)) direct_for=0
        if [ "$peer_type" = nat1 ]; then
            while [ "$SECONDS" -lt "$deadline" ] && [ "$direct_for" -lt 3 ]; do
                case "$(nat_path_of "$peer" roam)" in direct*) direct_for=$((direct_for + 1)) ;; *) direct_for=0 ;; esac
                sleep 1
            done
        else
            sleep 8
        fi
        pre_path="$(nat_path_of "$peer" roam)"
        t_move="$(date +%s.%N)"
        roam_move "$combo" || error="the move command failed"
        plumb_s="$(python3 -c "import time; print(round(time.time() - $t_move, 3))")"
        lab_compose exec -T "$peer" touch /tmp/nat-moved
        if ! lab_wait_for_text "$peer" /tmp/nat-probe.log '"ev":"end"' 120; then
            error="${error:+$error; }probe did not finish"
        fi
        nat_watch_stop node_roam
        if nat_fetch "$peer" /tmp/nat-probe.log "$WORK/probe.log" && nat_fetch node_roam /tmp/nat-roamer.log "$WORK/roamer.log"; then
            stats="$(python3 "$LAB_DIR/lib/path-stats.py" roam "$t_move" "$WORK/probe.log" "$WORK/roamer.log" 2>/dev/null)"
        else
            error="${error:+$error; }could not read the logs"
        fi
    fi
    nat_node_clean node_roam
    nat_node_clean "$peer"
    lab_stop_helpers node_wan
    python3 - "$combo" "$peer_type" "$run" "$pre_path" "$plumb_s" "$error" "$stats" >>"$RESULTS" <<'PY'
import json, sys
combo, peer, run, pre_path, plumb_s, error, stats = sys.argv[1:]
row = {"combo": combo, "peer": peer, "run": int(run), "pre_path": pre_path or None,
       "plumb_s": float(plumb_s) if plumb_s else None, "error": error or None}
row.update(json.loads(stats) if stats else {"recovered": False, "outage_s": None, "path_peer": "none",
                                             "path_roamer": "none", "to_direct_s": None})
print(json.dumps(row))
PY
    tail -1 "$RESULTS" >&2
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
nat_clean_all
mkdir -p "$NAT_WORK"
: >"$RESULTS"
netem_set on

# Check the shaping on the carrier path: round trip and loss from the node
# behind it to the WAN host, recorded with the results.
netem_check="$(lab_exec node_n ping -q -c 100 -i 0.1 "$LATCHET_LAB_WAN_IP" 2>/dev/null | tr '\n' ' ')"
echo "carrier path: $netem_check" >&2

for combo in $COMBOS; do
    case "$combo" in *"$FILTER"*) ;; *) continue ;; esac
    for peer_type in $ROAM_PEERS; do
        for run in $(seq 1 "$RUNS"); do
            roam_run "$combo" "$peer_type" "$run"
        done
    done
done

commit="$(git -C "$ROOT_DIR" rev-parse --short=8 HEAD 2>/dev/null || echo unknown)"
python3 - "$RESULTS" "$OUT" "$commit" "$RUNS" "$netem_check" "$LAB_DIR/lib/path-stats.py" <<'PY'
import json, subprocess, sys
results, out, commit, runs, netem, stats = sys.argv[1:]
rows = [json.loads(line) for line in open(results) if line.startswith("{")]
summary = json.loads(subprocess.run(
    [sys.executable, stats, "summary", results, "outage_s", "to_direct_s"],
    capture_output=True, text=True, check=True).stdout)
doc = {"scenario": "roam-matrix", "commit": commit, "runs_per_combination": int(runs),
       "gap_s": 0.25, "probe_rate_hz": 20, "carrier_path_ping": netem.strip(),
       "summary": summary, "runs": rows}
with open(out, "w") as handle:
    json.dump(doc, handle, indent=1)
print("%-14s %-5s %4s %12s %12s %9s  %s" % ("combination", "peer", "runs", "outage p50", "outage p95", "direct", "paths (peer view)"))
for entry in summary:
    o = entry["outage_s"]
    print("%-14s %-5s %4d %12s %12s %9s  %s" % (
        entry["combo"], entry["peer"], entry["runs"], o["p50"], o["p95"],
        entry["runs"] - entry["to_direct_s"]["missing"], entry["path_peer"]), file=sys.stderr)
PY
errors="$(python3 -c "
import json
rows = [json.loads(line) for line in open('$RESULTS') if line.startswith('{')]
print(sum(1 for row in rows if row['error']))")"
if [ "$errors" -gt 0 ]; then ok=false; fi
lab_result "roam-matrix" "$ok" "runs=$(wc -l <"$RESULTS") setup-errors=$errors results=target/lab-work/roam-matrix.json"
[ "$ok" = true ]
