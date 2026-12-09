# shellcheck shell=bash
# Shared setup for UDP forwarding scenarios. Source after lab/lib.sh.
LATCHET="$(lab_binary latchet)"
UDP_STATE="/tmp/$SCENARIO"

udp_cli() {
    local service="$1"
    shift
    lab_compose_timeout 15 exec -T "$service" "$LATCHET" --json --state-dir "$UDP_STATE" "$@"
}

udp_node_start() {
    local service="$1" name="$2" deadline=$((SECONDS + 30))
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

udp_expose() {
    udp_cli "$1" expose add "$2" --udp --target "127.0.0.1:$3" >/dev/null
}

udp_forward() {
    local service="$1" local_port="$2" peer="$3" published_port="$4" deadline=$((SECONDS + 20))
    until udp_cli "$service" peers 2>/dev/null | python3 -c '
import json, sys
peer, port = sys.argv[1], int(sys.argv[2])
sys.exit(not any(
    entry["name"] == peer and {"proto": "udp", "port": port} in entry["services"]
    for entry in json.load(sys.stdin)["peers"]
))
' "$peer" "$published_port" 2>/dev/null; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "$service did not discover $peer's UDP port $published_port" >&2
            return 1
        fi
        sleep 0.5
    done
    udp_cli "$service" forward add "$local_port" "$peer:$published_port" --udp >/dev/null
}

udp_nodes_stop() {
    local service
    for service in "$@"; do
        udp_cli "$service" down >/dev/null 2>&1 || true
    done
    lab_stop_helpers node_wan
}
