#!/usr/bin/env bash
# Control plane restart with nodes online: start a network, let N nodes come up,
# restart the server, and measure the time until every node's map lists all of
# its peers again.
#
# Usage: lab/server-restart.sh
#        SERVER_RESTART_NODES=1000 lab/server-restart.sh
#
# Env: SERVER_RESTART_NODES (default 1000), SERVER_RESTART_WARMUP_SECS (default
# 60, time for the cold start to settle before the restart),
# SERVER_RESTART_GRACE_SECS (default 120, time allowed for reconvergence).
#
# Prints one JSON line: {"event":"server_restart",...} with the fraction of
# nodes that received a map again and the seconds from the server being up
# again to the last node's complete map. Exits 1 when the fraction is below
# 99 % or the time exceeds 60 seconds.
#
# Self-contained: uses its own container (`latchet-lab-restart`), without host
# ports, the shared lab, or the lab lock, so it can run alongside them.
#
# The nodes are started by ten driver processes, each owning a slice of them, so
# the status JSON of a thousand nodes is parsed by ten Python processes instead
# of one. Each status line lists every peer, which at a thousand nodes is about
# a hundred kilobytes; one reader would be the bottleneck, not the server.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${LATCHET_LAB_IMAGE:-latchet-lab:local}"
NAME="latchet-lab-restart"
NODES="${SERVER_RESTART_NODES:-1000}"
DRIVERS="${SERVER_RESTART_DRIVERS:-10}"
WARMUP="${SERVER_RESTART_WARMUP_SECS:-60}"
GRACE="${SERVER_RESTART_GRACE_SECS:-120}"
BIN=/latchet-target/x86_64-unknown-linux-gnu/release
DATA=/tmp/srv
HOLD=$((WARMUP + GRACE + 30))
SECRETS="$ROOT/target/lab-work/lab"

cleanup() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir -p "$SECRETS"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --label latchet.project=latchet-restart \
    --ulimit nofile=65535:65535 \
    -v "$ROOT/target:/latchet-target:ro" \
    -v "$SECRETS:/lab-secrets" "$IMAGE" sleep infinity >/dev/null ||
    { echo "the measurement container did not start" >&2; exit 1; }
in_box() { docker exec "$NAME" sh -c "$1"; }
in_box_quiet() { docker exec "$NAME" sh -c "$1" >/dev/null 2>&1; }

# No relay: this run measures the control plane, and a restarted relay listener
# would only add a way for the restart to fail on a port that is bound again.
init_json="$(in_box "$BIN/latchet-server --json --data $DATA init --listen 127.0.0.1:7300 --no-relay --advertise 127.0.0.1" 2>&1)"
token="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
[ -n "$token" ] || { echo "server init failed: $init_json" >&2; exit 1; }
printf '%s' "$token" | docker exec -i "$NAME" sh -c 'umask 077; cat > /tmp/join.token'
start_server() {
    # One source address registers every node, so the per-address limits that
    # protect a production server are raised for the measurement.
    docker exec -d "$NAME" sh -c "ulimit -n 65535; $BIN/latchet-server --data $DATA run --registration-attempts-per-minute 1000000 --max-unregistered 4096 >>/tmp/server.log 2>&1"
    local deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        in_box_quiet "test -S $DATA/admin.sock" && return 0
        sleep 0.2
    done
    in_box "tail -20 /tmp/server.log" >&2 || true
    return 1
}
start_server || { echo "the server did not start" >&2; exit 1; }

# The per-node driver runs inside the container: it starts the nodes at a shared
# instant, records every node's map version, and reports when a node received a
# map newer than anything it had before the restart that lists every peer.
docker exec -i "$NAME" sh -c 'cat > /tmp/restart-driver.py' <<'PY'
import argparse
import json
import os
import subprocess
import threading
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--peers", type=int, required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--start-at-ms", type=int, required=True)
    parser.add_argument("--restart-at-ms", type=int, required=True)
    parser.add_argument("--hold-seconds", type=int, required=True)
    parser.add_argument("--interval-ms", type=int, default=1000)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    with open(args.token_file) as handle:
        token = handle.read().strip()
    environment = dict(os.environ)
    environment["LATCHET_JOIN"] = token

    delay = args.start_at_ms / 1000.0 - time.time()
    if delay > 0:
        time.sleep(delay)

    peers = args.peers
    processes = []
    names = []
    joined = set()
    errors = {}
    max_version = {}
    ready_before = {}
    ready_after = {}

    def reader(index, pipe):
        for raw in pipe:
            try:
                row = json.loads(raw)
            except ValueError:
                continue
            if row.get("event") == "joined":
                joined.add(index)
                continue
            if row.get("event") != "status":
                continue
            now = time.time() * 1000.0
            version = int(row.get("map_version") or 0)
            online = sum(1 for peer in row.get("peers", []) if peer.get("online"))
            if now < args.restart_at_ms:
                if online >= peers and index not in ready_before:
                    ready_before[index] = now
                if version > max_version.get(index, 0):
                    max_version[index] = version
                continue
            # A row after the restart only proves reconvergence when it carries
            # a map newer than every map the node had before the restart and
            # that map lists all peers: the old map is still on screen while
            # the control client reconnects.
            if version > max_version.get(index, 0) and online >= peers:
                if index not in ready_after:
                    ready_after[index] = now
            if version > max_version.get(index, 0):
                max_version[index] = version

    def error_reader(index, pipe):
        for raw in pipe:
            errors.setdefault(index, raw.strip()[:200])
            break

    for index in range(args.count):
        name = "%s%04d" % (args.prefix, args.offset + index)
        names.append(name)
        process = subprocess.Popen(
            [args.binary, "--name", name, "--interval-ms", str(args.interval_ms),
             "--seconds", str(args.hold_seconds)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            text=True,
        )
        processes.append(process)
        threading.Thread(target=reader, args=(index, process.stdout), daemon=True).start()
        threading.Thread(target=error_reader, args=(index, process.stderr), daemon=True).start()

    release_at = args.start_at_ms / 1000.0 + args.hold_seconds
    while time.time() < release_at:
        time.sleep(0.2)
    for process in processes:
        process.kill()
    for process in processes:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    document = {
        "nodes": args.count,
        "offset": args.offset,
        "initial_ready": len(ready_before),
        "ready_after": {
            str(args.offset + index): value
            for index, value in ready_after.items()
        },
        "joined": len(joined),
        "not_joined": [names[index] for index in range(args.count) if index not in joined][:20],
        "errors": {names[index]: message for index, message in list(errors.items())[:10]},
    }
    with open(args.out, "w") as handle:
        handle.write(json.dumps(document) + "\n")


if __name__ == "__main__":
    main()
PY

start_at_ms=$(( $(date +%s%3N) + 5000 ))
restart_at_ms=$(( start_at_ms + WARMUP * 1000 ))
rm -f "$SECRETS"/restart-*.json
slice=$(( (NODES + DRIVERS - 1) / DRIVERS ))
offset=0
while [ "$offset" -lt "$NODES" ]; do
    count=$(( NODES - offset ))
    [ "$count" -gt "$slice" ] && count=$slice
    docker exec -d "$NAME" python3 /tmp/restart-driver.py \
        --binary "$BIN/node-wait" \
        --count "$count" \
        --offset "$offset" \
        --peers $((NODES - 1)) \
        --prefix "r" \
        --start-at-ms "$start_at_ms" \
        --restart-at-ms "$restart_at_ms" \
        --hold-seconds "$HOLD" \
        --interval-ms 1000 \
        --token-file /tmp/join.token \
        --out "/lab-secrets/restart-$offset.json"
    offset=$((offset + count))
done

# Wait for the scheduled restart instant, then restart the server. The kill is
# graceful so the state file is written before the process exits, which is what
# an operator restart does.
while [ "$(date +%s%3N)" -lt "$restart_at_ms" ]; do sleep 0.2; done
in_box "pkill -TERM -f '[l]atchet-server --data'" >/dev/null 2>&1 || true
for _ in $(seq 1 300); do
    in_box_quiet "pgrep -f '[l]atchet-server --data'" || break
    sleep 0.1
done
if in_box_quiet "pgrep -f '[l]atchet-server --data'"; then
    in_box "pkill -KILL -f '[l]atchet-server --data'" >/dev/null 2>&1 || true
fi
in_box "rm -f $DATA/admin.sock"
start_server || { echo "the server did not come back" >&2; exit 1; }
server_up_ms=$(date +%s%3N)

deadline=$((SECONDS + GRACE + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
    found=$(find "$SECRETS" -maxdepth 1 -name 'restart-*.json' | wc -l)
    [ "$found" -ge "$DRIVERS" ] && break
    sleep 1
done
found=$(find "$SECRETS" -maxdepth 1 -name 'restart-*.json' | wc -l)
[ "$found" -ge "$DRIVERS" ] || { echo "only $found of $DRIVERS node drivers finished" >&2; exit 1; }

python3 - "$SECRETS" "$restart_at_ms" "$server_up_ms" "$NODES" <<'PY'
import glob
import json
import os
import sys

secrets, restart_at_ms, server_up_ms, nodes = (
    sys.argv[1],
    int(sys.argv[2]),
    int(sys.argv[3]),
    int(sys.argv[4]),
)
ready = []
joined = 0
initial_ready = 0
errors = {}
for path in sorted(glob.glob(os.path.join(secrets, "restart-*.json"))):
    with open(path) as handle:
        driver = json.load(handle)
    joined += driver.get("joined", 0)
    initial_ready += driver.get("initial_ready", 0)
    ready.extend(value for value in driver.get("ready_after", {}).values() if value)
    errors.update(driver.get("errors", {}))
ready.sort()
seconds_to_all = (max(ready) - server_up_ms) / 1000.0 if ready else None
p50 = None
if ready:
    per_node = sorted((value - server_up_ms) / 1000.0 for value in ready)
    p50 = round(per_node[len(per_node) // 2], 2)
fraction = len(ready) / nodes if nodes else 0.0
document = {
    "event": "server_restart",
    "nodes": nodes,
    "joined": joined,
    "nodes_ready_again": len(ready),
    "ready_fraction": round(fraction, 4),
    "seconds_to_all_maps": round(seconds_to_all, 2) if seconds_to_all is not None else None,
    "per_node_p50_seconds": p50,
    "initial_ready": initial_ready,
    "restarted_at_ms": restart_at_ms,
    "server_up_at_ms": server_up_ms,
    "errors": errors,
}
print(json.dumps(document, separators=(",", ":")))
ok = fraction >= 0.99 and seconds_to_all is not None and seconds_to_all <= 60.0
sys.exit(0 if ok else 1)
PY
