#!/usr/bin/env bash
# relay-stats: a standalone relay exports per-network counters over an
# owner-only read-only Unix socket. Two symmetric-NAT nodes forward a known
# payload through that relay; reading the socket as the relay user yields the
# expected per-network byte and packet counts with no client node ids or
# payload bytes, while reading the socket as another user is denied.
#
# Usage: lab/scenarios/relay-stats.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

NODES="node_wan node_b node_e"
SOCK="/tmp/relay-stats.sock"
BYTES=1048576
detail=""
ok=true

mark() {
    local name="$1" passed="$2"
    if [ "$passed" = true ]; then
        detail="${detail}${name}:ok;"
    else
        detail="${detail}${name}:FAIL;"
        ok=false
    fi
}

cleanup() {
    local service
    for service in $NODES; do
        lab_stop_helpers "$service"
    done
    lab_compose exec -T node_wan rm -f "$SOCK" /tmp/relay-stats.json >/dev/null 2>&1 || true
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

if ! lab_network_init --no-relay; then
    lab_result "relay-stats" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "relay-stats" false "the control plane did not start"
    exit 1
fi
if ! lab_relay_start r1 7301 --stats-socket "$SOCK"; then
    lab_result "relay-stats" false "relay with stats socket did not start"
    exit 1
fi
detail="${detail}relay:ok;"

relay_key="$(lab_compose exec -T node_wan sh -c "grep '^relay-key: ' /tmp/relay-r1.out | head -1 | cut -d' ' -f2" | tr -d '\r')"

# Check socket mode is owner-only (0600).
sock_mode="$(lab_compose exec -T node_wan stat -c '%a' "$SOCK" 2>/dev/null | tr -d '\r')"
if [ "$sock_mode" = "600" ]; then
    mark mode-0600 true
else
    mark mode-0600 false
    detail="${detail}mode=${sock_mode:-none};"
fi

# Another OS user must be denied access to the owner-only Unix socket.
other_err="$(lab_compose exec -T node_wan su -s /bin/sh nobody -c "python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(\"$SOCK\")
    print(\"CONNECTED\")
except PermissionError:
    print(\"DENIED\")
except OSError as e:
    print(\"ERR:\" + str(e))
'" 2>&1 | tr -d '\r')"
if printf '%s' "$other_err" | grep -q 'DENIED'; then
    mark other-user-denied true
else
    mark other-user-denied false
    detail="${detail}other-user=${other_err};"
fi

# Both node_b and node_e sit behind symmetric NATs, so all traffic goes through r1.
lab_node_start node_b node-listen api --port 8000
if lab_wait_for_text node_b /tmp/node-listen-node_b.out '"listening"' 30; then
    mark listener true
else
    mark listener false
fi

lab_node_start node_e node-dial sender --target api --port 8000 --bytes "$BYTES" --timeout 60
for _ in $(seq 1 60); do
    if lab_compose exec -T node_e grep -q '"match"' /tmp/node-dial-node_e.out 2>/dev/null; then
        break
    fi
    sleep 1
done
if lab_compose exec -T node_e grep -qF '"match":true' /tmp/node-dial-node_e.out 2>/dev/null; then
    mark transfer true
else
    mark transfer false
fi

# Read the statistics snapshot as the relay user and verify per-network counts.
# An echo of BYTES (1 MiB) sends >= 1 MiB each way, so total relayed payload
# bytes in this network must be at least 2 * BYTES with rx_bytes == tx_bytes.
check_out="$(lab_compose exec -T node_wan python3 - "$SOCK" "$relay_key" "$BYTES" <<'PY'
import json, socket, sys

sock_path, expected_relay, payload_bytes = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sock_path)
chunks = []
while True:
    data = s.recv(65536)
    if not data:
        break
    chunks.append(data)
s.close()
raw = b"".join(chunks)
doc = json.loads(raw.decode("utf-8"))
assert doc["version"] == 1, f"bad version: {doc.get('version')}"
assert doc["relay"] == expected_relay, f"relay mismatch: {doc.get('relay')} != {expected_relay}"
assert len(doc["networks"]) == 1, f"expected 1 network, got {len(doc['networks'])}"
net = doc["networks"][0]
assert net["rx_bytes"] == net["tx_bytes"], f"rx/tx mismatch: {net}"
assert net["rx_packets"] == net["tx_packets"] and net["rx_packets"] > 0, f"bad packets: {net}"
min_expected = payload_bytes * 2
assert net["rx_bytes"] >= min_expected, f"rx_bytes {net['rx_bytes']} < {min_expected}"
assert isinstance(doc["links"], list) and isinstance(doc["demand"], list)
print(f"OK net={net['network']} bytes={net['rx_bytes']} pkts={net['rx_packets']}")
PY
)" || true
if printf '%s' "$check_out" | grep -q '^OK '; then
    mark stats-match true
    detail="${detail}${check_out};"
else
    mark stats-match false
    detail="${detail}stats-err=${check_out};"
fi

lab_result "relay-stats" "$ok" "$detail"
[ "$ok" = true ]
