#!/usr/bin/env bash
# Control plane memory against the number of registered nodes.
#
# Usage: lab/server-memory.sh                      (steps 100 500 1000 5000)
#        SERVER_MEMORY_STEPS="100 2000" lab/server-memory.sh
#
# Starts one server and registers nodes in steps; every node joins once and
# leaves, so it stays registered while offline, which is what a long-lived
# network accumulates. After each step the server's resident memory is sampled
# after a settle period and again after ten policy changes, which recompile the
# policy over every registered node. Prints one JSON line per step.
#
# Self-contained: uses its own container (`latchet-lab-memory`), without host
# ports, the shared lab, or the lab lock, so it can run alongside them.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${LATCHET_LAB_IMAGE:-latchet-lab:local}"
NAME="latchet-lab-memory"
STEPS="${SERVER_MEMORY_STEPS:-100 500 1000 5000}"
PARALLEL="${SERVER_MEMORY_PARALLEL:-25}"
BIN=/latchet-target/x86_64-unknown-linux-gnu/release
DATA=/tmp/srv

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --label latchet.project=latchet-memory \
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
in_box "cat > /tmp/policy-a.json <<'JSON'
{\"rules\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"ports\": [\"*\"]}], \"tests\": [], \"endpoints\": []}
JSON
cat > /tmp/policy-b.json <<'JSON'
{\"rules\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"ports\": [\"tcp:1-65535\", \"udp:1-65535\"]}], \"tests\": [], \"endpoints\": []}
JSON"

rss_kb() {
    in_box "awk '/VmRSS/ {print \$2}' /proc/\$(pgrep -f '^$BIN/latchet-server --data' | head -1)/status" | tr -d '\r'
}
node_count() {
    # The admin socket caps one response at the admin frame limit, which a few
    # thousand node records exceed; the state file is the same source of truth
    # without that ceiling.
    in_box "python3 -c 'import json
data = json.load(open(\"/tmp/srv/server.json\"))
print(len(data.get(\"nodes\", [])))'"
}

apply_policy() {
    local id
    id="$(in_box "$BIN/latchet-server --json --data $DATA admin policy propose /tmp/$1" 2>/dev/null |
        python3 -c 'import json,sys
text = sys.stdin.read()
print(json.loads(text[text.find("{"):]).get("id", ""))' 2>/dev/null)"
    [ -n "$id" ] && in_box "$BIN/latchet-server --data $DATA admin policy apply $id --yes-i-reviewed $id" >/dev/null 2>&1
}

registered=0
echo "{\"event\":\"server-memory\",\"nodes\":0,\"rss_kb\":$(rss_kb)}"
for target in $STEPS; do
    if [ "$target" -gt "$registered" ]; then
        in_box "seq $((registered + 1)) $target | xargs -P $PARALLEL -I{} sh -c 'LATCHET_JOIN=\$(cat /tmp/join.token) timeout 30 $BIN/node-wait --name m{} --once --interval-ms 200 >/dev/null 2>&1'"
        registered=$target
    fi
    sleep 20
    settled="$(rss_kb)"
    for round in $(seq 1 10); do
        if [ $((round % 2)) -eq 1 ]; then apply_policy policy-b.json; else apply_policy policy-a.json; fi
    done
    sleep 5
    echo "{\"event\":\"server-memory\",\"nodes\":$(node_count),\"rss_kb\":$settled,\"rss_after_policy_kb\":$(rss_kb),\"state_bytes\":$(in_box "stat -c %s $DATA/server.json" | tr -d '\r')}"
done
