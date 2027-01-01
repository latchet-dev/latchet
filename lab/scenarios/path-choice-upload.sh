#!/usr/bin/env bash
# lab: dedicated
# An upload begins over a peer relay whose link drops what is above its rate.
# The losses of its first seconds do not end the use of the relay, and the
# direct path, which carries less, is only tried for a moment.
# Usage: lab/scenarios/path-choice-upload.sh
# shellcheck disable=SC2034 # SCENARIO and step are read by pc_finish
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"
source "$LAB_DIR/path-choice-lib.sh"
SCENARIO=path-choice-upload
MIN_MBIT=13
step=setup
trap 'pc_finish' EXIT
pc_setup 120ms 30ms
lab_exec node_a sh -ec "
    tc filter del dev eth0 parent 1:
    tc filter add dev eth0 protocol ip parent 1: prio 1 u32 match ip dst $LAB_NET_WAN.21/32 police rate 20mbit burst 256k mtu 64kb drop flowid 1:2
    tc filter add dev eth0 protocol ip parent 1: prio 2 u32 match ip dst $LAB_NET_WAN.13/32 police rate 5mbit burst 256k mtu 64kb drop flowid 1:3
"
lab_exec node_d sh -c 'cat > /tmp/pc-sink.py' <<'PY'
import socket
listener = socket.create_server(("127.0.0.1", 8081))
while True:
    connection, _ = listener.accept()
    total = 0
    while data := connection.recv(1 << 18):
        total += len(data)
    connection.sendall(b"%d" % total)
    connection.close()
PY
lab_exec_detached node_d python3 /tmp/pc-sink.py
lab_exec node_d "$LATCHET" expose add 8001 --target 127.0.0.1:8081 --state-dir /tmp/target >/dev/null
pc_caller forward add 18081 target:8001 >/dev/null

step=to-relay
pc_wait peer-relay 90
# Past the time in which the change is on trial.
sleep 30

step=upload
lab_exec node_a sh -c 'cat > /tmp/pc-upload.py' <<'PY'
import socket, time
connection = socket.create_connection(("127.0.0.1", 18081))
block = bytes(1 << 16)
start = time.monotonic()
while time.monotonic() - start < 60:
    connection.sendall(block)
connection.shutdown(socket.SHUT_WR)
total = int(connection.recv(64))
print("%.1f" % (total * 8 / 1e6 / (time.monotonic() - start)))
PY
lab_exec_detached node_a sh -c 'python3 /tmp/pc-upload.py > /tmp/pc-upload.out 2>&1'
sleep 8
early=$(pc_moves)
step="upload early-moves=$early"
[[ $early == 1 ]]
for _ in $(seq 90); do
    mbit=$(lab_exec node_a cat /tmp/pc-upload.out)
    [[ -n $mbit ]] && break
    sleep 1
done
moves=$(pc_moves)
pc_traffic_stop
step="mbit=$mbit min=$MIN_MBIT moves=$moves $(pc_requests)"
[[ $moves -le 3 ]] && awk -v got="$mbit" -v min="$MIN_MBIT" 'BEGIN { exit !(got >= min) }'
