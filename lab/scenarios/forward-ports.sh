#!/usr/bin/env bash
# forward-ports: one expose and one forward command per protocol carry several
# ports.
#
# node_a publishes three TCP ports (a list) and three UDP ports (a range) in
# two commands. node_a2 forwards them with one TCP and one UDP forward on the
# same local ports, then with one more TCP and one more UDP forward that map
# other local ports onto the remote ones. Every port sends and receives once.
# A forward whose list holds a port that is already in use must fail, name that
# port, and leave none of its other ports listening.
#
# Usage: lab/scenarios/forward-ports.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=forward-ports
source "$LAB_DIR/lib/udp-scenarios.sh"

tcp_ports=(18601 18602 18603)
udp_first=18611
udp_last=18613
mapped_tcp=(28601 28602 28603)
mapped_udp_first=28611
busy_port=18622
step=topology
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
    fi
    lab_stop_helpers node_a
    lab_stop_helpers node_a2
    udp_nodes_stop node_a node_a2
}
trap cleanup EXIT

# One TCP round trip of a fixed payload through 127.0.0.1:PORT on SERVICE.
tcp_roundtrip() {
    lab_compose_timeout 15 exec -T "$1" python3 -c '
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5) as sock:
    payload = b"forward-ports " + sys.argv[1].encode()
    sock.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = sock.recv(4096)
        if not chunk:
            break
        got += chunk
    sys.exit(0 if got == payload else "port " + sys.argv[1] + ": got " + repr(got))
' "$2"
}

# True when nothing listens on TCP 127.0.0.1:PORT on SERVICE.
tcp_closed() {
    ! lab_compose_timeout 15 exec -T "$1" python3 -c '
import socket, sys
socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2).close()
' "$2" >/dev/null 2>&1
}

wait_for_ports() { # CLIENT PEER PROTO PORT...
    local client="$1" peer="$2" proto="$3" deadline=$((SECONDS + 30))
    shift 3
    until udp_cli "$client" peers 2>/dev/null | python3 -c '
import json, sys
peer, proto, ports = sys.argv[1], sys.argv[2], [int(p) for p in sys.argv[3:]]
sys.exit(not any(
    entry["name"] == peer
    and all({"proto": proto, "port": port} in entry["services"] for port in ports)
    for entry in json.load(sys.stdin)["peers"]
))
' "$peer" "$proto" "$@" 2>/dev/null; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "$client did not discover $peer's $proto ports $*" >&2
            return 1
        fi
        sleep 0.5
    done
}

# Prints the number of entries in the JSON array on stdin.
array_length() {
    python3 -c 'import json, sys; print(len(json.load(sys.stdin)))'
}

lab_reset
lab_network_init --no-relay
lab_server_start

step=nodes
udp_node_start node_a fp-host
udp_node_start node_a2 fp-client

step=services
for port in "${tcp_ports[@]}"; do
    lab_exec_detached node_a sh -c 'exec python3 /lab/tcp_echo.py server "$1" >/dev/null 2>&1' sh "$port"
done
for port in $(seq "$udp_first" "$udp_last"); do
    lab_exec_detached node_a sh -c 'exec python3 /lab/udp_datagrams.py echo "$1" >/tmp/udp-echo-$1.log 2>&1' sh "$port"
    lab_wait_for_text node_a "/tmp/udp-echo-$port.log" listening 10
done

step=expose
tcp_list="$(IFS=,; echo "${tcp_ports[*]}")"
published="$(udp_cli node_a expose add "$tcp_list")"
[ "$(array_length <<<"$published")" = 3 ]
published="$(udp_cli node_a expose add "$udp_first-$udp_last" --udp)"
[ "$(array_length <<<"$published")" = 3 ]
wait_for_ports node_a2 fp-host tcp "${tcp_ports[@]}"
wait_for_ports node_a2 fp-host udp "$udp_first" 18612 "$udp_last"

step=forward-same-ports
forwarded="$(udp_cli node_a2 forward add "$tcp_list" fp-host)"
[ "$(array_length <<<"$forwarded")" = 3 ]
forwarded="$(udp_cli node_a2 forward add "$udp_first-$udp_last" fp-host --udp)"
[ "$(array_length <<<"$forwarded")" = 3 ]
for port in "${tcp_ports[@]}"; do
    step="tcp $port"
    tcp_roundtrip node_a2 "$port"
done
for port in $(seq "$udp_first" "$udp_last"); do
    step="udp $port"
    lab_compose_timeout 15 exec -T node_a2 python3 /lab/udp_datagrams.py probe "$port" 1200 1 >/dev/null
done

step=forward-mapped-ports
mapped_list="$(IFS=,; echo "${mapped_tcp[*]}")"
forwarded="$(udp_cli node_a2 forward add "$mapped_list" "fp-host:$tcp_list")"
[ "$(array_length <<<"$forwarded")" = 3 ]
mapped_udp_last=$((mapped_udp_first + 2))
forwarded="$(udp_cli node_a2 forward add "$mapped_udp_first-$mapped_udp_last" "fp-host:$udp_first-$udp_last" --udp)"
[ "$(array_length <<<"$forwarded")" = 3 ]
for port in "${mapped_tcp[@]}"; do
    step="mapped tcp $port"
    tcp_roundtrip node_a2 "$port"
done
for port in $(seq "$mapped_udp_first" "$mapped_udp_last"); do
    step="mapped udp $port"
    lab_compose_timeout 15 exec -T node_a2 python3 /lab/udp_datagrams.py probe "$port" 1200 1 >/dev/null
done

step=all-or-nothing
# A local service already holds the middle port of the list: the command fails,
# names that port, and leaves the port before it closed.
lab_exec_detached node_a2 sh -c 'exec python3 /lab/tcp_echo.py server "$1" >/dev/null 2>&1' sh "$busy_port"
sleep 1
if refused="$(udp_cli node_a2 forward add "18620,$busy_port,18621" "fp-host:$tcp_list" 2>&1)"; then
    echo "a forward over a busy port succeeded: $refused" >&2
    exit 1
fi
if ! grep -q "Port $busy_port failed" <<<"$refused"; then
    echo "the error did not name port $busy_port: $refused" >&2
    exit 1
fi
tcp_closed node_a2 18620
tcp_closed node_a2 18621

lab_result "$SCENARIO" true "3 TCP ports and a 3-port UDP range forwarded on the same ports and on mapped ports, every port echoed once; a busy port failed the whole forward and left the others closed"
