#!/usr/bin/env bash
# Check acknowledged registration across SIGKILL and measure a 2,000-node cold start.
# From the checkout root, with the lab image and release binaries built:
#   bash lab/lock.sh bash -c 'bash lab/preflight.sh && bash lab/scenarios/crash-commit.sh'
# The result JSON (also retained by run-all) has burst_wall_ms and state_writes:
#   jq 'select(.scenario == "crash-commit" and .ok) | {burst_wall_ms, state_writes}'
# The interval starts at the first launch and ends at the last observed join reply.
# The Linux counter counts atomic replacements of server.json during the burst,
# including any batched runtime updates and excluding setup and shutdown.
# To compare another server build, set LAB_SERVER_BIN_DIR to its release binary
# directory under /latchet-target and pass --burst-only to this script.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

if [ "${LAB_LOCK_HELD:-0}" != 1 ]; then
    exec bash "$LAB_DIR/lock.sh" bash "$0" "$@"
fi

mode=full
case "${1:-}" in
    '') ;;
    --burst-only) mode=burst-only ;;
    *) lab_result crash-commit false 'usage: crash-commit.sh [--burst-only]'; exit 2 ;;
esac

# A fresh container gives both phases private state, ports and process lifetimes.
container="latchet-lab-crash-commit-$$-$RANDOM"
trap 'timeout 10s docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
result=$(timeout --kill-after=10s 300s docker run --rm -i --name "$container" \
    --network none --pids-limit 8192 --ulimit nofile=65536:65536 \
    -e LATCHET_DATA_PLANE_THREAD=0 -v "$ROOT_DIR/target:/latchet-target:ro" \
    "$LATCHET_LAB_IMAGE" python3 - "$(lab_binary latchet-server)" "$(lab_binary node-wait)" "$mode" <<'PY'
import ctypes
import json
import os
from pathlib import Path
import selectors
import signal
import struct
import subprocess
import sys
import time

SERVER, NODE, MODE = sys.argv[1:]
DATA = Path("/tmp/crash-commit")
NODE_COUNT = 2000
DISCARD = subprocess.DEVNULL


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def server_json(*args, timeout=15):
    result = subprocess.run([SERVER, "--data", DATA, "--json", *args],
                            stdout=subprocess.PIPE, stderr=DISCARD, timeout=timeout)
    require(result.returncode == 0, f"server command {args[0]} failed (exit {result.returncode})")
    return json.loads(result.stdout)


def init():
    return server_json("init", "--listen", "127.0.0.1:7300", "--advertise", "127.0.0.1",
                       "--no-relay")["join_token"]


def start_server():
    server = subprocess.Popen([SERVER, "--data", DATA, "run", "--max-unregistered", "4096",
                               "--registration-attempts-per-minute", "100000"],
                              stdout=DISCARD, stderr=DISCARD)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        require(server.poll() is None, f"server exited before readiness (exit {server.returncode})")
        if (DATA / "admin.sock").is_socket():
            try:
                server_json("admin", "status", timeout=1)
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
            else:
                return server
        time.sleep(0.1)
    raise RuntimeError("server admin socket did not answer within 20 seconds")


def node(token, name, *args):
    return subprocess.Popen([NODE, "--name", name, *args], env={**os.environ, "LATCHET_JOIN": token},
                            stdout=subprocess.PIPE, stderr=DISCARD)


def node_once(token, name):
    process = node(token, name, "--once")
    out, _ = process.communicate(timeout=30)
    return process.returncode, [json.loads(line) for line in out.splitlines()]


def crash_checks(result):
    token = init()
    server = start_server()
    single_use = server_json("admin", "key", "create")["token"]
    first = node(single_use, "crash-first", "--interval-ms", "600000")
    with selectors.DefaultSelector() as ready:
        ready.register(first.stdout, selectors.EVENT_READ)
        require(ready.select(30), "first node did not register within 30 seconds")
        row = first.stdout.readline()
        require(row, "first node exited without a registration reply")
        joined = json.loads(row)
        require(joined.get("event") == "joined", "first node did not receive a registration reply")
        server.kill()
    require(server.wait(timeout=10) == -signal.SIGKILL, "server did not exit from SIGKILL")
    # Keep recovery from succeeding by letting the original node register again.
    first.kill()
    first.wait(timeout=10)
    first.stdout.close()

    restarted = start_server()
    nodes = server_json("admin", "node", "list")["nodes"]
    require(any(row["name"] == "crash-first" and row["key"] == joined["node_id"] for row in nodes),
            "the acknowledged node record did not survive restart")
    result["record_survived"] = True

    status, rows = node_once(single_use, "crash-reuse")
    require(status == 1 and len(rows) == 1 and rows[0].get("event") == "error"
            and rows[0].get("code") == "join_secret_exhausted",
            "a fresh identity did not receive join_secret_exhausted after restart")
    result["key_stayed_consumed"] = True

    status, rows = node_once(token, "crash-second")
    require(status == 0 and any(row.get("event") == "status"
            and any(peer["name"] == "crash-first" for peer in row["peers"]) for row in rows),
            "the second node's network map did not contain the first")
    result["peer_visible_after_restart"] = True
    restarted.terminate()
    restarted.wait(timeout=15)


# Watch both halves of each rename. The alternating event types keep
# consecutive replacements from coalescing in the inotify queue.
IN_MOVED_FROM = 0x40
IN_MOVED_TO = 0x80
IN_Q_OVERFLOW = 0x4000


def watch_state_writes():
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0 or libc.inotify_add_watch(fd, os.fsencode(DATA), IN_MOVED_FROM | IN_MOVED_TO) < 0:
        raise OSError(ctypes.get_errno(), "could not watch state file replacements")
    return fd


def state_writes(fd):
    event = struct.Struct("iIII")
    count = 0
    while True:
        try:
            events = os.read(fd, 65536)
        except BlockingIOError:
            return count
        offset = 0
        while offset < len(events):
            _, mask, _, length = event.unpack_from(events, offset)
            offset += event.size
            require(not (mask & IN_Q_OVERFLOW), "the state write counter overflowed")
            if mask & IN_MOVED_TO and events[offset:offset + length].rstrip(b"\0") == b"server.json":
                count += 1
            offset += length


def burst(result):
    token = init()
    start_server()
    # Keep map fan-out out of the measurement so it measures registration.
    policy = DATA / "burst-policy.json"
    policy.write_text(json.dumps({"rules": [], "tests": [], "endpoints": [], "routes": []}))
    proposal_id = str(server_json("admin", "policy", "propose", policy)["id"])
    server_json("admin", "policy", "apply", proposal_id, "--yes-i-reviewed", proposal_id)

    write_fd = watch_state_writes()
    # Keep the nodes and their output pipes alive until the counter is read.
    clients = []
    with selectors.DefaultSelector() as replies:
        started = time.monotonic_ns()
        deadline = time.monotonic() + 180
        for index in range(NODE_COUNT):
            require(time.monotonic() < deadline, f"burst timed out launching node {index + 1}")
            name = f"burst-{index:04}"
            process = node(token, name, "--interval-ms", "600000")
            clients.append(process)
            replies.register(process.stdout, selectors.EVENT_READ, (name, process))

        joined = 0
        while joined < NODE_COUNT:
            remaining = deadline - time.monotonic()
            require(remaining > 0, f"burst timed out after {joined}/{NODE_COUNT} join replies")
            for key, _ in replies.select(remaining):
                name, process = key.data
                row = process.stdout.readline()
                require(row, f"{name} exited without a join reply")
                reply = json.loads(row)
                require(reply.get("event") == "joined" and reply.get("name") == name,
                        f"{name} did not join ({reply.get('code', 'unexpected reply')})")
                replies.unregister(process.stdout)
                joined += 1
        elapsed_ms = (time.monotonic_ns() - started) // 1_000_000
    writes = state_writes(write_fd)
    os.close(write_fd)
    require(writes > 0, "the write counter saw no server.json replacements")
    with (DATA / "server.json").open() as handle:
        require(len(json.load(handle)["nodes"]) == NODE_COUNT,
                "the state file does not contain all 2,000 acknowledged nodes")
    result.update(burst_nodes=joined, burst_wall_ms=elapsed_ms, state_writes=writes)


result = {"scenario": "crash-commit", "ok": False, "detail": "", "mode": MODE}
try:
    if MODE == "full":
        crash_checks(result)
        DATA = DATA.with_name("crash-commit-burst")
    burst(result)
    result.update(ok=True, detail="cold-start measurement complete")
except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
    result["detail"] = str(error)
print(json.dumps(result), flush=True)
sys.exit(0 if result["ok"] else 1)
PY
)
status=$?
if [ -n "$result" ]; then
    printf '%s\n' "$result"
else
    lab_result crash-commit false "the measurement container stopped (exit $status)"
fi
exit "$status"
