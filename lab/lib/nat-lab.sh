# shellcheck shell=bash
# Shared steps for the NAT scenarios (nat-matrix.sh, roam-matrix.sh). Source
# after lab/lib.sh with SCENARIO set; this file pulls in the UDP forwarding
# helpers, which keep each node's state under /tmp/$SCENARIO.
#
# A pair is measured with the published CLI only: the listener node exposes a
# UDP echo service, the dialer forwards it to a local port, and
# lab/helpers/path_probe.py sends a steady stream through that forward while it
# logs the selected path. lab/lib/path-stats.py turns the log into numbers.
source "$LAB_DIR/lib/udp-scenarios.sh"

NAT_ECHO_PORT=19000
NAT_FORWARD_PORT=19001
NAT_ALL_NODES="node_a node_b node_c node_d node_e node_f node_j node_k node_l node_m node_n node_o node_p node_p2 node_roam"
# shellcheck disable=SC2034 # used by the scenarios that source this file
NAT_WORK="$LAB_WORK_DIR"

# Start the daemon on SERVICE under NAME and wait until it is registered. A node
# behind a UDP block needs longer: its control channel falls back to TCP first.
nat_node_up() { # SERVICE NAME
    local service="$1" name="$2" deadline=$((SECONDS + 90))
    lab_exec_detached "$service" sh -c '
        export LATCHET_JOIN="$(cat /lab-secrets/join.token)"
        exec "$1" up --name "$2" --state-dir "$3" >"$3.log" 2>&1
    ' sh "$LATCHET" "$name" "$UDP_STATE"
    while [ "$SECONDS" -lt "$deadline" ]; do
        if udp_cli "$service" status 2>/dev/null | python3 -c '
import json, sys
sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")
' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    lab_exec "$service" tail -20 "$UDP_STATE.log" >&2
    return 1
}

# Publish a UDP echo service from SERVICE.
nat_echo_up() { # SERVICE
    lab_exec_detached "$1" sh -c "exec python3 /lab/udp_datagrams.py echo $NAT_ECHO_PORT >/tmp/nat-echo.log 2>&1"
    lab_wait_for_text "$1" /tmp/nat-echo.log listening 20 || return 1
    udp_expose "$1" "$NAT_ECHO_PORT" "$NAT_ECHO_PORT"
}

# Forward the local port NAT_FORWARD_PORT on SERVICE to PEER's echo service,
# once the peer's service shows up in the network map.
nat_forward_up() { # SERVICE PEER
    local service="$1" peer="$2" deadline=$((SECONDS + 60))
    until udp_cli "$service" peers 2>/dev/null | python3 -c '
import json, sys
peer, port = sys.argv[1], int(sys.argv[2])
sys.exit(not any(
    entry["name"] == peer and {"proto": "udp", "port": port} in entry["services"]
    for entry in json.load(sys.stdin)["peers"]
))
' "$peer" "$NAT_ECHO_PORT" 2>/dev/null; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "$service did not discover the echo service of $peer" >&2
            return 1
        fi
        sleep 0.5
    done
    NAT_T0="$(date +%s.%N)"
    udp_cli "$service" forward add "$NAT_FORWARD_PORT" "$peer:$NAT_ECHO_PORT" --udp >/dev/null
}

# Run the probe on SERVICE in the foreground, logging to LOG inside the
# container. Extra arguments go to path_probe.py. SECONDS_LIMIT bounds the run.
nat_probe() { # SERVICE PEER LOG SECONDS_LIMIT [probe args...]
    local service="$1" peer="$2" log="$3" limit="$4"
    shift 4
    lab_compose_timeout $((limit + 30)) exec -T "$service" python3 /lab/path_probe.py \
        --cli "$LATCHET" --state "$UDP_STATE" --peer "$peer" --log "$log" \
        --send "$NAT_FORWARD_PORT" --max-seconds "$limit" --t0 "$NAT_T0" "$@"
}

# Same as nat_probe but only logs the path, detached; stop it with nat_watch_stop.
nat_watch_start() { # SERVICE PEER LOG SECONDS_LIMIT
    lab_exec_detached "$1" python3 /lab/path_probe.py \
        --cli "$LATCHET" --state "$UDP_STATE" --peer "$2" --log "$3" --max-seconds "$4"
}

nat_watch_stop() { # SERVICE
    lab_compose exec -T "$1" sh -c "pkill -f '[p]ath_probe.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

# Copy a file out of SERVICE.
nat_fetch() { # SERVICE FILE DEST
    lab_compose exec -T "$1" cat "$2" >"$3"
}

# Stop the daemon, echo service and probes on SERVICE and clear its state, so
# the next measurement starts from a node without an identity.
nat_node_clean() { # SERVICE
    udp_cli "$1" down >/dev/null 2>&1 || true
    lab_compose exec -T "$1" sh -c "
        pkill -9 -f '[p]ath_probe.py' >/dev/null 2>&1
        pkill -9 -f '[u]dp_datagrams.py' >/dev/null 2>&1
        pkill -9 -f '[l]atchet --name' >/dev/null 2>&1
        pkill -9 -f '[l]atchet up' >/dev/null 2>&1
        rm -rf $UDP_STATE $UDP_STATE.log /tmp/nat-echo.log /tmp/nat-*.log
        true
    " >/dev/null 2>&1 || true
}

nat_clean_all() {
    local service
    for service in $NAT_ALL_NODES; do
        nat_node_clean "$service"
    done
    lab_stop_helpers node_wan
}

# Start a fresh control plane and relay on the WAN host.
nat_control_fresh() {
    lab_network_init || return 1
    lab_server_start || return 1
}

# Print the path SERVICE currently reports for PEER ("direct", "relay:<id>",
# "relay-tcp:<id>"), or nothing when there is no path yet.
nat_path_of() { # SERVICE PEER
    udp_cli "$1" peers 2>/dev/null | python3 -c '
import json, sys
for peer in json.load(sys.stdin)["peers"]:
    if peer["name"] == sys.argv[1]:
        print(peer.get("path") or "")
' "$2" 2>/dev/null
}
