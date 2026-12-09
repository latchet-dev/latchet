#!/usr/bin/env bash
# How many bytes one network map push costs when a node joins a large network,
# measured on a quiet control plane.
#
# Usage: lab/netmap-delta-registered.sh
#        NETMAP_DELTA_NODES=2000 NETMAP_DELTA_WATCHERS=5 lab/netmap-delta-registered.sh
#
# The 2000-node cold start does not fit a host that is already running the soaks
# and the full lab (the convergence gate records the same limit), so a network
# of that size cannot be kept in a steady state with one connection per node.
# The push a node receives does not depend on how many nodes are online, though:
# the map is built per receiver and every online node gets the same delta for
# the same change. This script therefore registers NETMAP_DELTA_NODES nodes the
# way lab/server-memory.sh does (each joins once and leaves), starts a handful
# of real watching nodes, and measures the delta each of them receives when one
# more node joins. It is the same 2000-node map and the same change; only the
# number of simultaneous receivers is smaller.
#
# Prints one JSON line: the whole-map bytes on the quiet network, the number of
# deltas the join produced, their size histogram and the median upper bound
# against the 2 KB gate.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${LATCHET_LAB_IMAGE:-latchet-lab:local}"
NAME="latchet-lab-delta"
NODES="${NETMAP_DELTA_NODES:-2000}"
WATCHERS="${NETMAP_DELTA_WATCHERS:-5}"
PARALLEL="${NETMAP_DELTA_PARALLEL:-25}"
BIN=/latchet-target/x86_64-unknown-linux-gnu/release
DATA=/tmp/srv
MEDIAN_LIMIT_BYTES=2048

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --label latchet.project=latchet-delta \
    -v "$ROOT/target:/latchet-target:ro" "$IMAGE" sleep infinity >/dev/null ||
    { echo "the measurement container did not start" >&2; exit 1; }
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
in_box() { docker exec "$NAME" sh -c "$1"; }
admin_status() { in_box "$BIN/latchet-server --json --data $DATA admin status 2>/dev/null"; }

init_json="$(in_box "$BIN/latchet-server --json --data $DATA init --listen 127.0.0.1:7300 --relay 127.0.0.1:7301 --advertise 127.0.0.1" 2>&1)"
token="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
[ -n "$token" ] || { echo "server init failed: $init_json" >&2; exit 1; }
printf '%s' "$token" | docker exec -i "$NAME" sh -c 'umask 077; cat > /tmp/join.token'
docker exec -d "$NAME" sh -c "$BIN/latchet-server --data $DATA run --registration-attempts-per-minute 1000000 --max-unregistered 100000 >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    in_box "test -S $DATA/admin.sock" && break
    sleep 0.5
done
in_box "test -S $DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }

docker exec -i "$NAME" sh -c 'cat > /tmp/policy.json' <<'JSON'
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": []}
JSON
proposal_id="$(in_box "$BIN/latchet-server --json --data $DATA admin policy propose /tmp/policy.json" 2>/dev/null |
    python3 -c 'import json,sys
text = sys.stdin.read()
print(json.loads(text[text.find("{"):]).get("id", ""))' 2>/dev/null)"
[ -n "$proposal_id" ] && in_box "$BIN/latchet-server --data $DATA admin policy apply $proposal_id --yes-i-reviewed $proposal_id" >/dev/null 2>&1

# Register the network: every node joins once and leaves, so it stays registered
# without holding a connection.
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
# The logouts of the one-shot joins keep moving the generation for a moment.
sleep 15

# A handful of real watchers. They hold the map and receive the push.
for index in $(seq 1 "$WATCHERS"); do
    docker exec -d "$NAME" sh -c "LATCHET_JOIN=\$(cat /tmp/join.token) $BIN/node-wait --name watcher$index --interval-ms 5000 --seconds 240 >/tmp/watcher$index.log 2>&1"
done
deadline=$((SECONDS + 240))
while [ "$SECONDS" -lt "$deadline" ]; do
    complete="$(docker exec -i "$NAME" python3 - "$NODES" "$WATCHERS" <<'PY'
import json
import sys

nodes = int(sys.argv[1])
watchers = int(sys.argv[2])
complete = 0
for index in range(1, watchers + 1):
    peers = -1
    try:
        with open("/tmp/watcher%d.log" % index) as handle:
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
    except OSError:
        pass
    if peers >= nodes:
        complete += 1
print(complete)
PY
)"
    [ "$complete" = "$WATCHERS" ] && break
    sleep 2
done
# Let the first whole maps land and the generation settle.
sleep 10

before="$(admin_status || true)"
before_delta="$(python3 -c 'import json,sys
try:
    print(json.loads(sys.argv[1])["pushes"]["delta"])
except Exception:
    print(0)' "$before")"
before_buckets="$(python3 -c 'import json,sys
try:
    value = json.loads(sys.argv[1])["pushes"]["delta_bytes"]
    print(json.dumps(value if isinstance(value, dict) else {}))
except Exception:
    print("{}")' "$before")"
before_full="$(python3 -c 'import json,sys
try:
    print(json.loads(sys.argv[1])["pushes"]["full"])
except Exception:
    print(0)' "$before")"

# One more node joins the quiet network; its registration is the only change.
joined=0
for _ in 1 2 3; do
    in_box "LATCHET_JOIN=\$(cat /tmp/join.token) timeout 120 $BIN/node-wait --name measured-join --once --interval-ms 100 >/tmp/measured-join.out 2>&1" >/dev/null 2>&1 || true
    if in_box "grep -q '\"event\":\"joined\"' /tmp/measured-join.out 2>/dev/null"; then
        joined=1
        break
    fi
    sleep 5
done
# The join and the logout it causes are two version steps; both waves must land.
sleep 10

after="$(admin_status || true)"
after_delta="$(python3 -c 'import json,sys
try:
    print(json.loads(sys.argv[1])["pushes"]["delta"])
except Exception:
    print(0)' "$after")"
after_buckets="$(python3 -c 'import json,sys
try:
    value = json.loads(sys.argv[1])["pushes"]["delta_bytes"]
    print(json.dumps(value if isinstance(value, dict) else {}))
except Exception:
    print("{}")' "$after")"
after_full="$(python3 -c 'import json,sys
try:
    print(json.loads(sys.argv[1])["pushes"]["full"])
except Exception:
    print(0)' "$after")"

python3 - "$NODES" "$WATCHERS" "$joined" "$before_delta" "$after_delta" "$before_full" "$after_full" "$before_buckets" "$after_buckets" "$MEDIAN_LIMIT_BYTES" <<'PY'
import json
import sys

nodes = int(sys.argv[1])
watchers = int(sys.argv[2])
joined = int(sys.argv[3]) == 1
before_delta = int(sys.argv[4])
after_delta = int(sys.argv[5])
before_full = int(sys.argv[6])
after_full = int(sys.argv[7])
before_buckets = json.loads(sys.argv[8])
after_buckets = json.loads(sys.argv[9])
limit = int(sys.argv[10])

names = [
    "up_to_256",
    "up_to_1024",
    "up_to_4096",
    "up_to_16384",
    "up_to_65536",
    "up_to_262144",
    "above_262144",
]
bounds = [256, 1024, 4096, 16384, 65536, 262144, None]
delta_buckets = {}
for name in names:
    delta_buckets[name] = max(0, after_buckets.get(name, 0) - before_buckets.get(name, 0))
total = sum(delta_buckets.values())
median_upper = None
seen = 0
for name, bound in zip(names, bounds):
    seen += delta_buckets[name]
    if seen * 2 >= total and total > 0:
        median_upper = bound
        break
ok = (
    joined
    and total >= watchers
    and median_upper is not None
    and median_upper <= limit
)
print(json.dumps({
    "event": "netmap-delta-registered",
    "nodes": nodes,
    "watchers": watchers,
    "extra_node_joined": joined,
    "deltas_in_window": max(0, after_delta - before_delta),
    "delta_histogram": delta_buckets,
    "whole_maps_in_window": max(0, after_full - before_full),
    "delta_median_upper_bound_bytes": median_upper,
    "median_limit_bytes": limit,
    "ok": ok,
}, separators=(",", ":")))
sys.exit(0 if ok else 1)
PY
