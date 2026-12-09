#!/usr/bin/env bash
# A large network map is delivered in parts and applied by a real node.
#
# Usage: lab/netmap-parts.sh
#        NETMAP_PARTS_NODES=5000 lab/netmap-parts.sh
#
# Self-contained: one disposable container (latchet-lab-parts), no host ports and
# no lab lock, so it can run next to the lab and the soaks. Nodes are registered
# the way lab/server-memory.sh does it: each joins once through the control
# channel and leaves, so it stays registered without holding a connection. An
# allow-all policy is applied first, so every node sees every peer.
#
# Then one real node-wait process joins and its status must list every peer,
# which is only possible if the map arrived in parts and was reassembled. The
# control plane's push statistics must show the map was delivered in more than
# one frame.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${LATCHET_LAB_IMAGE:-latchet-lab:local}"
NAME="latchet-lab-parts"
NODES="${NETMAP_PARTS_NODES:-5000}"
PARALLEL="${NETMAP_PARTS_PARALLEL:-25}"
BIN=/latchet-target/x86_64-unknown-linux-gnu/release
DATA=/tmp/srv
# Under an allow-all policy the map of one node is several frames wide at this
# size, so a correctly sharded delivery uses at least two parts.
EXPECTED_MIN_PARTS=2

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --label latchet.project=latchet-parts \
    -v "$ROOT/target:/latchet-target:ro" "$IMAGE" sleep infinity >/dev/null ||
    { echo "the measurement container did not start" >&2; exit 1; }
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
in_box() { docker exec "$NAME" sh -c "$1"; }

init_json="$(in_box "$BIN/latchet-server --json --data $DATA init --listen 127.0.0.1:7300 --relay 127.0.0.1:7301 --advertise 127.0.0.1" 2>&1)"
token="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
[ -n "$token" ] || { echo "server init failed: $init_json" >&2; exit 1; }
printf '%s' "$token" | docker exec -i "$NAME" sh -c 'umask 077; cat > /tmp/join.token'
# One source address registers every node, so the per-address limits that
# protect a production server are raised for the measurement.
docker exec -d "$NAME" sh -c "$BIN/latchet-server --data $DATA run --registration-attempts-per-minute 1000000 --max-unregistered 100000 >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    in_box "test -S $DATA/admin.sock" && break
    sleep 0.5
done
in_box "test -S $DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }

# An allow-all policy before any node joins: every node must see every peer, so
# one node's map is the widest map this network produces.
docker exec -i "$NAME" sh -c 'cat > /tmp/policy.json' <<'JSON'
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": []}
JSON
proposal_id="$(in_box "$BIN/latchet-server --json --data $DATA admin policy propose /tmp/policy.json" 2>/dev/null |
    python3 -c 'import json,sys
text = sys.stdin.read()
print(json.loads(text[text.find("{"):]).get("id", ""))' 2>/dev/null)"
[ -n "$proposal_id" ] && in_box "$BIN/latchet-server --data $DATA admin policy apply $proposal_id --yes-i-reviewed $proposal_id" >/dev/null 2>&1

# Register the nodes: each joins once and leaves, so it stays registered.
in_box "seq 1 $NODES | xargs -P $PARALLEL -I{} sh -c 'LATCHET_JOIN=\$(cat /tmp/join.token) timeout 30 $BIN/node-wait --name p{} --once --interval-ms 200 >/dev/null 2>&1'"
registered="$(docker exec -i "$NAME" python3 - <<'PY'
import json
try:
    with open("/tmp/srv/server.json") as handle:
        print(len(json.load(handle).get("nodes", [])))
except (OSError, ValueError):
    print(0)
PY
)"
if [ "$registered" != "$NODES" ]; then
    echo "only $registered of $NODES nodes registered" >&2
    exit 1
fi

# One real node joins and keeps watching. Its status lists the peers of the map
# it applied, so the count is the proof that reassembly completed.
docker exec -d "$NAME" sh -c "LATCHET_JOIN=\$(cat /tmp/join.token) $BIN/node-wait --name real-node --interval-ms 5000 --seconds 240 >/tmp/real-node.log 2>&1"
deadline=$((SECONDS + 300))
peers=-1
map_version=0
while [ "$SECONDS" -lt "$deadline" ]; do
    read -r peers map_version < <(docker exec -i "$NAME" python3 - <<'PY'
import json
peers = -1
version = 0
try:
    with open("/tmp/real-node.log") as handle:
        for line in handle:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("event") == "status":
                peers = len(row.get("peers", []))
                version = row.get("map_version", 0)
except OSError:
    pass
print(peers, version)
PY
)
    [ "$peers" = "$NODES" ] && break
    # A map that lists fewer peers is one built from a lagging compile; the
    # server retries it and pushes the complete map, so keep polling.
    sleep 2
done

status_json="$(in_box "$BIN/latchet-server --json --data $DATA admin status" 2>/dev/null)"
python3 - "$NODES" "$peers" "$map_version" "$status_json" "$EXPECTED_MIN_PARTS" <<'PY'
import json
import sys

nodes = int(sys.argv[1])
peers = int(sys.argv[2])
map_version = int(sys.argv[3])
try:
    status = json.loads(sys.argv[4])
except (ValueError, IndexError):
    status = {}
minimum = int(sys.argv[5])
pushes = status.get("pushes", {})
parts = int(pushes.get("parts", 0))
max_parts = int(pushes.get("max_map_parts", 0))
ok = peers == nodes and max_parts >= minimum and parts >= 1
print(json.dumps({
    "event": "netmap-parts",
    "nodes": nodes,
    "peer_count_on_real_node": peers,
    "map_version_on_real_node": map_version,
    "max_single_frame_map_bytes": status.get("max_map_bytes", 0),
    "parts_pushes": parts,
    "max_map_parts": max_parts,
    "control_connections": status.get("control_connections", 0),
    "ok": ok,
}, separators=(",", ":")))
sys.exit(0 if ok else 1)
PY
