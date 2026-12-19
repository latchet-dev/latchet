#!/usr/bin/env bash
# state-rc1: what release 0.1.1 wrote is still read by this build, with no new
# join, and the network keeps working.
#
# A 0.1.1 control plane and two 0.1.1 nodes form a network. Everything stops,
# then this build's control plane starts on the same data directory and this
# build's CLI on the same two state directories, without a join key. Both nodes
# come back with the identity they had, state.json no longer carries the
# address and range 0.1.1 wrote, and one node reaches the other over TCP and
# over UDP. Then a state file of a format older than any this build reads is
# refused as `state_old`, and broken JSON as `state_corrupt`.
#
# The 0.1.1 CLI is the published release (downloaded once, see
# lab_old_node_binary in lab/lib.sh; OLD_NODE_BINARY overrides it). The release
# archives hold no control plane, so OLD_SERVER_BINARY must name a 0.1.1
# latchet-server built from the last 0.1.1 commit:
#   git clone https://github.com/latchet-dev/latchet-server DIR && git -C DIR checkout 21d03fd &&
#     (cd DIR && cargo build --release -p latchet-server)
#
# Usage: OLD_SERVER_BINARY=DIR/target/release/latchet-server lab/scenarios/state-rc1.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=state-rc1
LATCHET="$(lab_binary latchet)"
OLD_SERVER_BINARY="${OLD_SERVER_BINARY:?set OLD_SERVER_BINARY to a 0.1.1 latchet-server binary}"
OLD_NODE_BINARY="$(lab_old_node_binary)"
STATE=/tmp/state-rc1
OLD_CLI=/tmp/latchet-0.1.1
OLD_SERVER_DIR=/tmp/old-server
NEW_SERVER_DIR="$LAB_SERVER_BIN_DIR"
step=topology
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
    fi
    for node in node_a node_a2; do
        lab_compose exec -T "$node" sh -c "pkill -f 'latchet.* up .*$STATE' || true" >/dev/null 2>&1 || true
        lab_stop_helpers "$node"
    done
    lab_stop_helpers node_wan
}
trap cleanup EXIT

# Status of the node in SERVICE as read by BINARY: prints "node name" once registered.
status_of() { # BINARY SERVICE
    lab_compose_timeout 15 exec -T "$2" "$1" --json --state-dir "$STATE" status 2>/dev/null | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["control"]["state"] == "registered"
print(s["node"], s["name"])'
}

wait_status() { # BINARY SERVICE
    local deadline=$((SECONDS + 40))
    until status_of "$1" "$2" 2>/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || { lab_compose exec -T "$2" tail -20 "$STATE.log" >&2 || true; return 1; }
        sleep 0.5
    done
}

start_old() { # SERVICE NAME
    lab_exec_detached "$1" sh -c 'export LATCHET_JOIN="$(cat /lab-secrets/join.token)"; exec "$1" up --name "$2" --state-dir "$3" >"$3.log" 2>&1' sh "$OLD_CLI" "$2" "$STATE"
}

start_new() { # SERVICE
    lab_exec_detached "$1" sh -c 'unset LATCHET_JOIN; exec "$1" up --state-dir "$2" >"$2.log" 2>&1' sh "$LATCHET" "$STATE"
}

stop_node() { # BINARY SERVICE
    lab_compose exec -T "$2" "$1" --state-dir "$STATE" down >/dev/null
}

# What state.json holds: prints "yes" or "no" for the address and for the range.
state_layout() { # SERVICE
    lab_compose exec -T "$1" python3 -c '
import json, sys
state = json.load(open(sys.argv[1] + "/state.json"))
print("yes" if "ip" in state else "no", "yes" if "range" in state["network"] else "no")' "$STATE"
}

cli() { # SERVICE args...
    local service="$1"
    shift
    lab_compose_timeout 15 exec -T "$service" "$LATCHET" --json --state-dir "$STATE" "$@"
}

lab_reset
lab_compose exec -T node_wan mkdir -p "$OLD_SERVER_DIR"
docker cp "$OLD_SERVER_BINARY" "${LATCHET_LAB_PROJECT}-node-wan:$OLD_SERVER_DIR/latchet-server"
lab_compose exec -T node_wan chmod 0755 "$OLD_SERVER_DIR/latchet-server"
for node in node_a node_a2; do
    lab_compose exec -T "$node" rm -rf "$STATE" "$STATE.log"
    docker cp "$OLD_NODE_BINARY" "${LATCHET_LAB_PROJECT}-${node//_/-}:$OLD_CLI"
    lab_compose exec -T "$node" chmod 0755 "$OLD_CLI"
done

step=old-network
LAB_SERVER_BIN_DIR="$OLD_SERVER_DIR"
lab_network_init --no-relay
lab_server_start
start_old node_a up-host
start_old node_a2 up-client
host_before="$(wait_status "$OLD_CLI" node_a)"
client_before="$(wait_status "$OLD_CLI" node_a2)"
[ "$(state_layout node_a)" = "yes yes" ]
stop_node "$OLD_CLI" node_a
stop_node "$OLD_CLI" node_a2
lab_stop_helpers node_wan
lab_compose exec -T node_wan rm -f "$LATCHET_LAB_DATA/admin.sock"
sleep 2

step=upgrade
LAB_SERVER_BIN_DIR="$NEW_SERVER_DIR"
lab_server_start
start_new node_a
start_new node_a2
# No join key: the identity comes from the state directory alone.
[ "$(wait_status "$LATCHET" node_a)" = "$host_before" ]
[ "$(wait_status "$LATCHET" node_a2)" = "$client_before" ]
[ "$(state_layout node_a)" = "no no" ]

step=services
lab_exec_detached node_a sh -c 'exec python3 /lab/tcp_echo.py server 18701 >/dev/null 2>&1'
lab_exec_detached node_a sh -c 'exec python3 /lab/udp_datagrams.py echo 18711 >/tmp/state-rc1-udp.log 2>&1'
lab_wait_for_text node_a /tmp/state-rc1-udp.log listening 10
cli node_a expose add 18701 >/dev/null
cli node_a expose add 18711 --udp >/dev/null
deadline=$((SECONDS + 30))
until cli node_a2 peers 2>/dev/null | python3 -c '
import json, sys
sys.exit(not any(
    entry["name"] == "up-host"
    and {"proto": "tcp", "port": 18701} in entry["services"]
    and {"proto": "udp", "port": 18711} in entry["services"]
    for entry in json.load(sys.stdin)["peers"]
))' 2>/dev/null; do
    [ "$SECONDS" -lt "$deadline" ] || { echo "up-client did not discover up-host's ports" >&2; exit 1; }
    sleep 0.5
done
cli node_a2 forward add 18701 up-host:18701 >/dev/null
cli node_a2 forward add 18711 up-host:18711 --udp >/dev/null

step=tcp-round-trip
lab_compose_timeout 15 exec -T node_a2 python3 -c '
import socket
with socket.create_connection(("127.0.0.1", 18701), timeout=5) as sock:
    payload = b"state-rc1 tcp"
    sock.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = sock.recv(4096)
        if not chunk:
            break
        got += chunk
    raise SystemExit(0 if got == payload else "got " + repr(got))'
step=udp-round-trip
lab_compose_timeout 15 exec -T node_a2 python3 /lab/udp_datagrams.py probe 18711 1200 1 >/dev/null
stop_node "$LATCHET" node_a
stop_node "$LATCHET" node_a2
sleep 2

step=older-format
# A format older than the first this build reads.
lab_compose exec -T node_a python3 -c '
import json, sys
path = sys.argv[1] + "/state.json"
state = json.load(open(path))
state["version"] = 0
json.dump(state, open(path, "w"))
' "$STATE"
result=0
output="$(lab_compose exec -T node_a "$LATCHET" --json up --state-dir "$STATE" 2>&1)" || result=$?
[ "$result" -eq 78 ]
printf '%s' "$output" | python3 -c '
import json, sys
error = json.loads(sys.stdin.read().strip().splitlines()[-1])
assert error["code"] == "state_old", error
assert "written by an older Latchet" in error["message"], error
assert "format" not in error["message"] and "missing field" not in error["message"], error
'
lab_compose exec -T node_a sh -c 'printf "{ not json" > "$1/state.json"' sh "$STATE"
result=0
output="$(lab_compose exec -T node_a "$LATCHET" --json up --state-dir "$STATE" 2>&1)" || result=$?
[ "$result" -eq 78 ]
printf '%s' "$output" | python3 -c '
import json, sys
error = json.loads(sys.stdin.read().strip().splitlines()[-1])
assert error["code"] == "state_corrupt", error
'

step=finish
lab_result "$SCENARIO" true "a 0.1.1 control plane directory and two 0.1.1 node directories came back under this build without a new join, dropped the address and range, and exchanged one TCP and one UDP round trip; an older format is state_old; broken JSON is state_corrupt"
