#!/usr/bin/env bash
# 2000 node convergence: start 2000 nodes at once and measure the time until every
# node's network map lists all of its peers.
#
# Usage: lab/convergence.sh
#        CONVERGENCE_NODES=500 lab/convergence.sh
#
# Prints one JSON line: {"event":"convergence",...} with the wall time from the
# shared start instant to the last node seeing all peers, plus per node numbers.
# The nodes are spread over the ten lab containers. CONVERGENCE_NODES (default
# 2000) sets the network size; CONVERGENCE_REGISTRATION_PER_MINUTE and
# CONVERGENCE_MAX_UNREGISTERED raise the control plane limits that exist to stop
# one source address from filling a production network, because a lab run starts
# many nodes behind the same addresses. LAB_SERVER_BIN_DIR selects a separate
# release build for profiling. CONVERGENCE_START_FILE gives an external sampler
# the shared start time in Unix milliseconds. CONVERGENCE_ADMIN_STATS=1 saves
# timed admin stats calls and their counters to admin-stats.jsonl.
#
# The run is a gate: every node has to be ready within CONVERGENCE_LIMIT_SECS of
# the shared start (27.29 s for 1000 nodes, 60 s otherwise). A missed gate
# writes "gate":"fail" with the reason and exits non-zero.
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

SERVER="$(lab_binary latchet-server)"
WAITNODE="$(lab_binary node-wait)"
DRIVER="/lab/convergence_driver.py"
DATA="/tmp/srv"
NODES="${CONVERGENCE_NODES:-2000}"
if [ "$NODES" = "1000" ]; then
    LIMIT_SECS="${CONVERGENCE_LIMIT_SECS:-27.29}"
else
    LIMIT_SECS="${CONVERGENCE_LIMIT_SECS:-60}"
fi
# How often every node prints its status. The driver parses one line per node
# per interval, and a line lists every visible peer: at two thousand nodes an
# interval of 250 ms moves about 1.5 GB/s of status JSON, which makes the driver,
# not the server, the bottleneck. The default keeps the historical interval; a
# run at that size raises it so the reader keeps up and a ready time is accurate
# to the interval.
INTERVAL_MS="${CONVERGENCE_INTERVAL_MS:-250}"
CONTAINERS=(node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f)
PER_CONTAINER=$(( (NODES + ${#CONTAINERS[@]} - 1) / ${#CONTAINERS[@]} ))
REGISTRATION_PER_MINUTE="${CONVERGENCE_REGISTRATION_PER_MINUTE:-100000}"
MAX_UNREGISTERED="${CONVERGENCE_MAX_UNREGISTERED:-4096}"
SECRETS="$LAB_SECRETS_DIR"

# Server resource sampler: one sample line every half second, so the report can
# show that a cold start uses more than one core and that the file descriptor
# count does not swing (a reconnect storm shows up as both).
SAMPLER="$SECRETS/server-samples.jsonl"
cleanup() {
    local service
    lab_compose exec -T node_wan touch /tmp/server-sampler.stop >/dev/null 2>&1 || true
    for service in "${CONTAINERS[@]}"; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[n]ode-wait' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

if [ "${LAB_SKIP_RESET:-}" != "1" ]; then
    lab/down.sh >/dev/null 2>&1 || true
    lab/up.sh --no-check >/dev/null 2>&1 || { echo "the lab topology did not come up" >&2; exit 1; }
fi
mkdir -p "$SECRETS"
rm -f "$SECRETS"/conv-*.json
for service in "${CONTAINERS[@]}"; do
    lab_stop_helpers "$service"
done

lab_compose exec -T node_wan rm -rf "$DATA" /tmp/server.log >/dev/null 2>&1 || true
init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
if [ -z "$TOKEN" ]; then
    echo "server init failed" >&2
    exit 1
fi
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
lab_exec_detached node_wan sh -c "ulimit -n 65535; RUST_LOG=${LAB_SERVER_LOG:-info} $SERVER --data $DATA run --registration-attempts-per-minute $REGISTRATION_PER_MINUTE --max-unregistered $MAX_UNREGISTERED >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    lab_check node_wan test -S "$DATA/admin.sock" && break
    sleep 0.5
done
lab_check node_wan test -S "$DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 >/dev/null || { echo "the embedded relay did not start" >&2; exit 1; }

# A server needs about one descriptor per node. The launch above raises the
# limit, but an image or an operator default can still cap it, so check it
# instead of measuring a run that cannot connect every node.
server_pid="$(lab_compose exec -T node_wan pgrep -x latchet-server | tr -d '\r' | head -1)"
if [ -n "$server_pid" ]; then
    fd_limit="$(lab_compose exec -T node_wan sh -c "awk '/Max open files/{print \$4}' /proc/$server_pid/limits" | tr -d '\r')"
    if [ -n "$fd_limit" ] && [ "$fd_limit" -lt $((NODES + 256)) ]; then
        echo "the server's open-file limit is $fd_limit, too low for $NODES nodes" >&2
        echo "raise it (for example 'ulimit -n 65535' before the server starts)" >&2
        exit 1
    fi
fi

# Sample the server's CPU, resident memory and open file descriptors while the
# nodes come up. The samples land in the shared secrets directory, which is the
# same directory on the host, so the aggregation below reads them without a copy.
rm -f "$SAMPLER" "$SECRETS/admin-stats.jsonl"
lab_compose exec -T node_wan sh -c 'cat > /tmp/server-sampler.py' <<'PY'
import json
import os
import subprocess
import sys
import threading
import time

stop = "/tmp/server-sampler.stop"
log_path = "/lab-secrets/server-samples.jsonl"
try:
    os.unlink(stop)
except OSError:
    pass

pid = None
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    try:
        with open("/proc/%s/cmdline" % entry, "rb") as handle:
            command = handle.read().split(b"\0")
    except OSError:
        continue
    # The wrapper shell's command line also mentions the server; only the
    # process whose executable is latchet-server is the one to sample.
    if not command or os.path.basename(command[0]) != b"latchet-server":
        continue
    if b"--data" in command:
        pid = int(entry)
        break
if pid is None:
    raise SystemExit("the sampler found no server process")

def sample_admin(server, data):
    with open("/lab-secrets/admin-stats.jsonl", "w") as out:
        while not os.path.exists(stop):
            started = time.monotonic()
            row = {"ms": int(time.time() * 1000)}
            try:
                result = subprocess.run(
                    [server, "--json", "--data", data, "admin", "stats"],
                    capture_output=True, check=True, timeout=1,
                )
                row["stats"] = json.loads(result.stdout)
            except subprocess.TimeoutExpired:
                row["error"] = "timeout"
            except (subprocess.CalledProcessError, ValueError):
                row["error"] = "stats unavailable"
            row["latency_ms"] = round((time.monotonic() - started) * 1000, 3)
            out.write(json.dumps(row) + "\n")
            out.flush()
            time.sleep(max(0, 1 - (time.monotonic() - started)))

if len(sys.argv) == 3:
    threading.Thread(target=sample_admin, args=sys.argv[1:], daemon=True).start()

clock = os.sysconf("SC_CLK_TCK")
with open(log_path, "w") as out:
    while not os.path.exists(stop):
        try:
            with open("/proc/%d/stat" % pid) as handle:
                fields = handle.read().rsplit(")", 1)[1].split()
            ticks = int(fields[11]) + int(fields[12])
            fds = len(os.listdir("/proc/%d/fd" % pid))
            rss_kb = 0
            with open("/proc/%d/status" % pid) as handle:
                for line in handle:
                    if line.startswith("VmRSS:"):
                        rss_kb = int(line.split()[1])
                        break
        except OSError:
            break
        out.write(json.dumps({
            "ms": int(time.time() * 1000),
            "ticks": ticks,
            "fds": fds,
            "rss_kb": rss_kb,
            "clock": clock,
        }) + "\n")
        out.flush()
        time.sleep(0.5)
PY
if [ "${CONVERGENCE_ADMIN_STATS:-0}" = "1" ]; then
    lab_exec_detached node_wan python3 /tmp/server-sampler.py "$SERVER" "$DATA"
else
    lab_exec_detached node_wan python3 /tmp/server-sampler.py
fi

# How long every node stays up after the shared start. A big network needs
# the window to cover its own map pushes: two thousand nodes are pushed
# whole maps at a coalescing window that grows with the connection count.
HOLD_SECONDS="${CONVERGENCE_HOLD_SECS:-$((NODES / 4 + 30))}"

# One shared start instant, three seconds from now, so every driver begins at
# the same moment instead of whenever its docker exec happens to run.
start_at_ms=$(( $(date +%s%3N) + 3000 ))
if [ -n "${CONVERGENCE_START_FILE:-}" ]; then
    printf '%s\n' "$start_at_ms" > "$CONVERGENCE_START_FILE" || exit 1
fi
index=0
for service in "${CONTAINERS[@]}"; do
    lab_compose exec -T -d -e "CONVERGENCE_NODE_LOG=${LAB_NODE_LOG:-}" "$service" python3 "$DRIVER" \
        --binary "$WAITNODE" \
        --count "$PER_CONTAINER" \
        --prefix "c${index}" \
        --start-at-ms "$start_at_ms" \
        --peers $((NODES - 1)) \
        --hold-seconds "$HOLD_SECONDS" \
        --interval-ms "$INTERVAL_MS" \
        --token-file /lab-secrets/join.token \
        --out "/lab-secrets/conv-${index}.json"
    index=$((index + 1))
done

# Every driver writes its file when the run is over; wait for all of them.
# Two thousand nodes take far longer to register than fifty; the window scales
# with the node count and stays overridable.
CONVERGENCE_WAIT_SECS="${CONVERGENCE_WAIT_SECS:-$((NODES * 3 / 10 + 180))}"
deadline=$((SECONDS + CONVERGENCE_WAIT_SECS))
while [ "$SECONDS" -lt "$deadline" ]; do
    found=$(find "$SECRETS" -maxdepth 1 -name 'conv-*.json' | wc -l)
    [ "$found" -ge "${#CONTAINERS[@]}" ] && break
    sleep 1
done

# Stop the sampler before reading its file.
lab_compose exec -T node_wan touch /tmp/server-sampler.stop >/dev/null 2>&1 || true
sleep 1

python3 - "$SECRETS" "$start_at_ms" "$NODES" "$LIMIT_SECS" "${#CONTAINERS[@]}" <<'PY'
import glob
import json
import os
import sys

secrets, start_at_ms, nodes = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
limit_secs = float(sys.argv[4])
containers = int(sys.argv[5])
files = sorted(glob.glob(os.path.join(secrets, "conv-*.json")))
results = []
ready_at = []
ready_nodes = 0
joined_nodes = 0
errors = {}
for path in files:
    try:
        row = json.load(open(path))
    except ValueError:
        continue
    results.append({
        "container": row.get("container"),
        "nodes": row.get("nodes"),
        "joined": row.get("joined"),
        "ready": row.get("ready"),
        "spawn_seconds": round(row.get("spawn_seconds", 0), 3),
    })
    joined_nodes += row.get("joined", 0)
    ready_nodes += row.get("ready", 0)
    ready_at.extend(value for value in row.get("ready_at_ms", []) if value)
    if len(errors) < 5:
        for name, message in list(row.get("errors", {}).items())[: 5 - len(errors)]:
            errors[name] = message
ready_at.sort()
seconds_to_converge = (max(ready_at) - start_at_ms) / 1000.0 if ready_at else None
p50 = None
if ready_at:
    # A node's time from the shared start to its first complete map.
    per_node = sorted((value - start_at_ms) / 1000.0 for value in ready_at)
    p50 = round(per_node[len(per_node) // 2], 2)

# The server sample series covers the cold start. The CPU figure is the time
# the process spent on all cores over the wall clock, so one fully busy core is
# 100 %. The file descriptor count is sampled to show that the count stays put
# instead of swinging between two values as a reconnect storm opens and closes
# connections.
window_end = start_at_ms + int((seconds_to_converge or 0) * 1000) + 10000
samples = []
samples_path = os.path.join(secrets, "server-samples.jsonl")
try:
    with open(samples_path) as handle:
        for line in handle:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if start_at_ms <= row.get("ms", 0) <= window_end:
                samples.append(row)
except OSError:
    pass
cpu = []
for previous, current in zip(samples, samples[1:]):
    seconds = (current["ms"] - previous["ms"]) / 1000.0
    if seconds <= 0:
        continue
    ticks = current["ticks"] - previous["ticks"]
    cpu.append(ticks / current.get("clock", 100) / seconds * 100.0)
cpu.sort()
cap = {"samples": len(samples)}
if cpu:
    active = [value for value in cpu if value >= 5.0]
    active.sort()
    cap = {
        "samples": len(samples),
        "cpu_percent_max": round(cpu[-1], 1),
        "cpu_percent_p50": round(cpu[len(cpu) // 2], 1),
        "cpu_percent_p50_active": round(active[len(active) // 2], 1) if active else None,
        "cpu_percent_mean_active": round(sum(active) / len(active), 1) if active else None,
    }
    fds = [row["fds"] for row in samples]
    cap["fds_min"] = min(fds)
    cap["fds_max"] = max(fds)
    cap["fds_swing"] = max(fds) - min(fds)
    rss = [row["rss_kb"] for row in samples]
    cap["rss_max_kb"] = max(rss)
admin = {}
try:
    with open(os.path.join(secrets, "admin-stats.jsonl")) as handle:
        rows = [json.loads(line) for line in handle if line.strip()]
    window = [row for row in rows if start_at_ms <= row.get("ms", 0) <= window_end]
    if window:
        admin = {
            "calls": len(window),
            "latency_ms_max": max(row.get("latency_ms", 0) for row in window),
            "over_1s": sum(1 for row in window if row.get("error") or row.get("latency_ms", 0) > 1000),
        }
except (OSError, ValueError):
    pass
reasons = []
if ready_nodes < nodes:
    reasons.append("%d of %d nodes ready" % (ready_nodes, nodes))
if len(results) < containers:
    reasons.append("%d of %d driver results missing" % (containers - len(results), containers))
if seconds_to_converge is None or seconds_to_converge > limit_secs:
    reasons.append("converged in %s s, the limit is %s s" % (
        round(seconds_to_converge, 2) if seconds_to_converge is not None else "never", limit_secs))
document = {
    "event": "convergence",
    "gate": "fail" if reasons else "pass",
    "gate_reason": "; ".join(reasons) if reasons else None,
    "limit_seconds": limit_secs,
    "nodes": nodes,
    "containers": len(results),
    "nodes_joined": joined_nodes,
    "nodes_ready": ready_nodes,
    "seconds_to_converge": round(seconds_to_converge, 2) if seconds_to_converge is not None else None,
    "per_node_p50_seconds": p50,
    "errors": errors,
    "server": cap,
    "admin_stats": admin,
    "containers_detail": results,
}
print(json.dumps(document, separators=(",", ":")))
sys.exit(1 if reasons else 0)
PY
