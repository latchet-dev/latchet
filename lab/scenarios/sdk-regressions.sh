#!/usr/bin/env bash
# sdk-regressions: cross-binding regression checks for Python, Node.js, Go and
# CLI interoperability against a real control server and real nodes.
#
# Verifies:
#   1. Python wait_closed() returns promptly after close() (async and sync).
#   2. Go, Python and Node listener close/drop with queued un-accepted streams
#      never panics (and stderr carries no Rust panic output).
#   3. Node (fresh and reused), Python and Go clients dial and read full replies
#      across both graceful (SIGTERM) and abrupt (SIGKILL) server restarts.
#   4. Duplicate requested names in an unlocked network assign a -2 suffix across
#      Python, Node and Go.
#   5. CLI status/down/doctor/up against an active SDK state directory report
#      the running SDK process (and PID) clearly without disrupting the SDK node.
#
# Usage: bash lab/lock.sh lab/scenarios/sdk-regressions.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="sdk-regressions"
CONTAINER_PREFIX="${LATCHET_LAB_PROJECT}-sdkreg"
NETWORK="${LATCHET_LAB_PROJECT}_wan"
DEV_IMAGE="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
GO_IMAGE="${LATCHET_GO_IMAGE:-latchet-lab-go:local}"
BIN_DIR="$ROOT_DIR/target/x86_64-unknown-linux-gnu/release"

detail=""
ok=true

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

finish() {
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}

cleanup() {
    docker rm -f "${CONTAINER_PREFIX}-pynode" "${CONTAINER_PREFIX}-go" >/dev/null 2>&1 || true
    lab_stop_helpers node_wan
}
trap cleanup EXIT

if [ ! -x "$BIN_DIR/latchet-server" ] || [ ! -x "$BIN_DIR/latchet" ]; then
    fail_step "binaries" "missing release binaries in $BIN_DIR"
    finish
fi

WHEEL="$(find "$ROOT_DIR/bindings/python/dist" -maxdepth 1 -name 'latchet-*.whl' 2>/dev/null | head -1)"
if [ -z "$WHEEL" ] || [ ! -f "$WHEEL" ]; then
    fail_step "python-wheel" "missing wheel in bindings/python/dist"
    finish
fi

if [ ! -f "$ROOT_DIR/bindings/node/latchet-node.linux-x64-gnu.node" ]; then
    fail_step "node-addon" "missing Node addon in bindings/node"
    finish
fi

if [ ! -f "$ROOT_DIR/bindings/go/lib/linux_amd64/liblatchet_ffi.a" ]; then
    fail_step "go-lib" "missing Go static library in bindings/go/lib/linux_amd64"
    finish
fi

# Start a fresh control server with embedded relay on node_wan.
lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
if ! lab_network_init; then
    fail_step "server-init" "lab_network_init failed"
    finish
fi

lab_exec_detached node_wan sh -c "$(lab_binary latchet-server) --data $LATCHET_LAB_DATA run --registration-attempts-per-minute 10000 --max-unregistered 4096 >/tmp/sdkreg-server.out 2>/tmp/sdkreg-server.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_wan test -S "$LATCHET_LAB_DATA/admin.sock" >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
if ! lab_compose exec -T node_wan test -S "$LATCHET_LAB_DATA/admin.sock" >/dev/null 2>&1; then
    fail_step "server-start" "control plane admin.sock did not appear"
    finish
fi
if ! lab_wait_for_text node_wan /tmp/sdkreg-server.log "embedded relay listening" 60; then
    fail_step "relay-start" "embedded relay did not start"
    finish
fi

JOIN_KEY="$(lab_compose exec -T node_wan "$(lab_binary latchet-server)" --data "$LATCHET_LAB_DATA" admin key create --reusable --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')"
if [ -z "$JOIN_KEY" ]; then
    fail_step "join-key" "failed to mint reusable join key"
    finish
fi
pass_step "control-plane"

# Run beside the admin socket so the same client sees the service move.
if lab_compose exec -T node_wan sh -c 'cat >/tmp/sdk.whl && python3 -m zipfile -e /tmp/sdk.whl /tmp/sdk' <"$WHEEL" &&
    lab_compose exec -T node_wan env PYTHONPATH=/tmp/sdk python3 - "$(lab_binary latchet-server)" "$LATCHET_LAB_DATA" <<'PY'
import asyncio, pathlib, subprocess, sys, latchet

async def move_service():
    join = pathlib.Path("/lab-secrets/join.token").read_text()
    a = await latchet.up(join=join, name="udp-a", ephemeral=True)
    b = await latchet.up(join=join, name="udp-b", ephemeral=True)
    first = await a.bind_udp(8307)
    second = await b.bind_udp(8307)
    def point_to(node):
        subprocess.run([sys.argv[1], "--data", sys.argv[2], "admin", "name", "add",
                        "echo." + a.network["suffix"], "--node", node.name], check=True)
    point_to(a)
    client = await latchet.up(join=join, name="udp-client", ephemeral=True)
    # Flow IDs start at zero on each connection. Use one on A before dialing.
    warm = await client.dial_udp(a.name, 8307)
    sock = await client.dial_udp("echo", 8307)
    assert sock.peer.key == a.node_id
    old_flow = sock.flow_id
    warm.close()
    subprocess.run([sys.argv[1], "--data", sys.argv[2], "admin", "name", "remove",
                    "echo." + a.network["suffix"]], check=True)
    point_to(b)
    first.close()
    await a.shutdown()
    while any(p.peer.name == a.name and p.online for p in client.status().peers):
        await asyncio.sleep(0.05)
    await sock.send(b"after-switch")
    packet = await second.recv_from()
    await second.send_to(packet.peer, packet.data)
    assert await sock.recv() == b"after-switch"
    assert sock.peer.key == b.node_id and sock.flow_id != old_flow, (sock.peer.name, sock.flow_id, old_flow)
    sock.close()
    second.close()
    await client.shutdown()
    await b.shutdown()

asyncio.run(asyncio.wait_for(move_service(), 30))
PY
then
    pass_step "python-udp-reselection"
else
    fail_step "python-udp-reselection" "wrong service peer or flow"
fi

# --- Part 1: Python + Node + CLI regressions in dev image on lab wan ---
PYNODE_LOG="$LAB_WORK_DIR/sdkreg-pynode.log"
mkdir -p "$LAB_WORK_DIR"
if docker run --rm -i --name "${CONTAINER_PREFIX}-pynode" \
    --network "$NETWORK" \
    -e LATCHET_JOIN="$JOIN_KEY" \
    -v "$ROOT_DIR":/work:ro \
    -w /work \
    "$DEV_IMAGE" bash -s >"$PYNODE_LOG" 2>&1 <<'INNER'
set -euo pipefail
TMP="$(mktemp -d)"
trap 'pkill -P $$ 2>/dev/null || true; rm -rf "$TMP"' EXIT

python3 -m venv "$TMP/venv"
WHEEL="$(find /work/bindings/python/dist -maxdepth 1 -name 'latchet-*.whl' | head -1)"
"$TMP/venv/bin/pip" install --no-deps -q "$WHEEL"

echo "CHECK python wait_closed (async + sync), queued-drop, dup-name, sdk-cli"
TMP="$TMP" "$TMP/venv/bin/python" - <<'PY'
import asyncio, fcntl, gc, json, os, subprocess, latchet
from latchet import sync

tmp = os.environ["TMP"]
join = os.environ.pop("LATCHET_JOIN")
cli_bin = "/work/target/x86_64-unknown-linux-gnu/release/latchet"

async def run_async():
    srv = await latchet.up(join=join, name="reg-py-srv", state_dir=f"{tmp}/py-srv")
    cli = await latchet.up(join=join, name="reg-py-cli", state_dir=f"{tmp}/py-cli")
    try:
        # 1. wait_closed after close on both sides
        ln = await srv.listen(8301)
        async def handle():
            c, _ = await ln.accept()
            assert await c.read(1024) == b"PING"
            await c.write(b"PONG")
            await c.close()
            await asyncio.wait_for(c.wait_closed(), 5)
        t = asyncio.create_task(handle())
        c = await cli.dial("reg-py-srv", 8301)
        await c.write(b"PING")
        await c.close()
        await asyncio.wait_for(c.wait_closed(), 5)
        assert await asyncio.wait_for(c.read(-1), 5) == b"PONG"
        await t
        await ln.close()

        # 1b. wait_closed does not hang when the peer stops reading / resets abruptly
        ln_abort = await srv.listen(8305)
        # Queue the payload before dropping the unread peer. Closing during
        # write can fail the flush before the wait_closed check even starts.
        ca_cli = await cli.dial("reg-py-srv", 8305)
        ca, _ = await ln_abort.accept()
        await ca_cli.write(b"x" * 65536)
        await ca.close()
        del ca
        await ca_cli.close()
        try:
            await asyncio.wait_for(ca_cli.wait_closed(), 5)
        except latchet.LatchetError:
            pass
        await ln_abort.close()

        # A peer that stops reading while a write is blocked must fail that write.
        stalled = await srv.listen(8306)
        sender = await cli.dial("reg-py-srv", 8306)
        receiver, _ = await stalled.accept()
        chunk = b"x" * (1024 * 1024)
        for _ in range(16):
            pending = sender.write(chunk)
            done, _ = await asyncio.wait([pending], timeout=0.2)
            if not done:
                break
            await pending
        else:
            raise AssertionError("write did not reach flow control")
        del receiver
        try:
            await asyncio.wait_for(pending, 5)
        except latchet.LatchetError as error:
            assert error.code == "io_error", error
        else:
            raise AssertionError("peer dropped a blocked write but write succeeded")
        await stalled.close()

        # 2. Queued un-accepted connection dropped without Tokio context
        ln2 = await srv.listen(8302)
        c2 = await cli.dial("reg-py-srv", 8302)
        await asyncio.sleep(0.2)
        del ln2
        gc.collect()
        await c2.close()

        # 3. Duplicate name assigns -2
        dup = await latchet.up(join=join, name="reg-py-srv", ephemeral=True)
        try:
            assert dup.name == "reg-py-srv-2", f"expected reg-py-srv-2, got {dup.name!r}"
        finally:
            await dup.shutdown()

        # Take the first ready node and cancel the other joins.
        paths = [f"{tmp}/candidate-{i}" for i in range(6)]
        joins = [asyncio.create_task(latchet.up(join=join, state_dir=path)) for path in paths]
        _, pending = await asyncio.wait(joins, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in joins:
            try:
                node = await task
            except asyncio.CancelledError:
                continue
            await node.shutdown()
        await asyncio.sleep(1)
        for path in paths:
            lock = f"{path}/sdk.lock"
            if os.path.exists(lock):
                with open(lock) as file:
                    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)

        # 4. CLI status / down / doctor / up / logout / login report running SDK process cleanly
        pid = str(os.getpid())
        key_file = f"{tmp}/py-srv/node.key"
        assert os.path.exists(key_file), "expected node.key in py-srv state_dir"
        for subcmd, expected_code, hint_part in [
            ("status", "not_running", "node.status()"),
            ("down", "not_running", "shutdown()"),
            ("doctor", "not_running", "latchet doctor cannot query the live SDK node"),
            ("up", "already_running", "Stop the SDK process"),
            ("logout", "already_running", "before running latchet logout"),
            ("login", "already_running", "before signing in"),
        ]:
            proc = subprocess.run(
                [cli_bin, "--state-dir", f"{tmp}/py-srv", subcmd, "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode != 0, f"{subcmd} unexpectedly succeeded"
            obj = json.loads(proc.stdout.strip())
            assert obj["code"] == expected_code, obj
            assert "SDK process" in obj["message"] and pid in obj["message"], obj
            assert hint_part in obj["hint"], obj
        assert os.path.exists(key_file), "latchet logout deleted live SDK node.key!"

        # Stale unlocked sdk.lock / sdk.pid must not falsely claim an SDK is running
        stale_dir = f"{tmp}/stale-sdk"
        os.makedirs(stale_dir, exist_ok=True)
        open(f"{stale_dir}/sdk.lock", "w").close()
        with open(f"{stale_dir}/sdk.pid", "w") as fh:
            fh.write('{"pid":999999}\n')
        proc = subprocess.run(
            [cli_bin, "--state-dir", stale_dir, "status", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        obj = json.loads(proc.stdout.strip())
        assert obj["code"] == "not_running", obj
        assert "SDK process" not in obj["message"], obj

        # SDK node is still alive and serving after CLI doctor/down ran
        ln3 = await srv.listen(8303)
        async def handle3():
            c3, _ = await ln3.accept()
            await c3.write(b"ALIVE")
            await c3.close()
            await asyncio.wait_for(c3.wait_closed(), 5)
            # Keep the reader alive until the client finishes its empty send side.
            assert await asyncio.wait_for(c3.read(-1), 5) == b""
        t3 = asyncio.create_task(handle3())
        c3 = await cli.dial("reg-py-srv", 8303)
        assert await asyncio.wait_for(c3.read(-1), 5) == b"ALIVE"
        await c3.close()
        await asyncio.wait_for(c3.wait_closed(), 5)
        await t3
        await ln3.close()
    finally:
        await cli.shutdown()
        await srv.shutdown()

asyncio.run(run_async())

# A running CLI daemon owns the same persistent identity as an SDK node.
state = f"{tmp}/py-srv"
command = [cli_bin, "--state-dir", state, "--json"]
with subprocess.Popen(command + ["up"], stdout=subprocess.PIPE, text=True) as daemon:
    assert json.loads(daemon.stdout.readline())["event"] == "started"
    try:
        with sync.up(state_dir=state):
            raise AssertionError("SDK reused the running daemon's identity")
    except latchet.LatchetError as error:
        assert error.code == "already_running", error
    finally:
        subprocess.run(command + ["down"], check=True)
        daemon.communicate()
with sync.up(state_dir=state) as reopened:
    assert reopened.name == "reg-py-srv"

# Sync API wait_closed regression
with sync.up(join=join, name="reg-pysync-srv", ephemeral=True) as s, \
     sync.up(join=join, name="reg-pysync-cli", ephemeral=True) as c:
    ln = s.listen(8304)
    import threading
    err = []
    def serve():
        try:
            conn, _ = ln.accept()
            assert conn.read(16) == b"SYNC"
            conn.write(b"OK")
            conn.close()
            conn.wait_closed()
        except Exception as exc:
            err.append(exc)
    th = threading.Thread(target=serve)
    th.start()
    conn = c.dial("reg-pysync-srv", 8304)
    conn.write(b"SYNC")
    conn.close()
    conn.wait_closed()
    assert conn.read(-1) == b"OK"
    th.join(timeout=10)
    assert not err, err
    ln.close()
print("PYTHON_OK")
PY

echo "CHECK node restart (fresh + reused), queued-drop, dup-name"
cat > "$TMP/nd_srv.mjs" <<'EOF'
import { up } from "/work/bindings/node/index.js";
const node = await up({ name: "reg-nd-srv", stateDir: process.env.SRV_STATE });
const srv = await node.listen(8310);
console.log("READY " + node.name);
srv.on("connection", (s) => {
  s.on("data", () => {});
  s.on("end", () => {
    s.write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    s.end();
  });
});
process.on("SIGTERM", async () => { await node.shutdown(); process.exit(0); });
EOF

cat > "$TMP/nd_cli.mjs" <<'EOF'
import assert from "node:assert/strict";
import { once } from "node:events";
import { up } from "/work/bindings/node/index.js";

async function request(node) {
  const s = await node.dial("reg-nd-srv", 8310);
  let out = "";
  s.on("data", (c) => { out += c.toString(); });
  const ended = once(s, "end");
  s.write("GET / HTTP/1.0\r\n\r\n");
  s.end();
  await s.waitClosed();
  await ended;
  assert.equal(out, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
}

const mode = process.argv[2];
if (mode === "fresh") {
  const node = await up({ name: "reg-nd-fresh", ephemeral: true });
  await request(node);
  await node.shutdown();
} else if (mode === "reused") {
  const { spawn } = await import("node:child_process");
  const srvScript = process.argv[3];
  const srvState = process.argv[4];
  const startServer = () => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [srvScript], {
      env: { ...process.env, SRV_STATE: srvState },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    const onData = (chunk) => {
      out += chunk.toString();
      if (out.includes("READY")) {
        child.stdout.off("data", onData);
        resolve(child);
      }
    };
    child.stdout.on("data", onData);
    child.once("exit", (code) => reject(new Error(`server exited early: ${code}`)));
  });
  const stopServer = (child, sig) => new Promise((resolve) => {
    child.once("exit", () => resolve());
    child.kill(sig);
  });

  const client = await up({ name: "reg-nd-reused", ephemeral: true });
  let srv = await startServer();
  try {
    await request(client);
    await stopServer(srv, "SIGTERM");
    srv = await startServer();
    await request(client);
    await stopServer(srv, "SIGKILL");
    srv = await startServer();
    await request(client);
  } finally {
    await stopServer(srv, "SIGTERM");
    await client.shutdown();
  }
} else if (mode === "extras") {
  const first = await up({ name: "reg-nd-dup", ephemeral: true });
  const second = await up({ name: "reg-nd-dup", ephemeral: true });
  assert.equal(first.name, "reg-nd-dup");
  assert.equal(second.name, "reg-nd-dup-2");
  const srv = await first.listen(8311);
  const conn = await second.dial("reg-nd-dup", 8311);
  await new Promise((r) => setTimeout(r, 200));
  await srv.close();
  conn.destroy();
  await second.shutdown();
  await first.shutdown();
}
EOF

SRV_STATE="$TMP/nd-srv" node "$TMP/nd_srv.mjs" >"$TMP/nd-srv1.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 40); do grep -q READY "$TMP/nd-srv1.log" && break; sleep 0.2; done
node "$TMP/nd_cli.mjs" fresh

# Restart server cleanly (SIGTERM), verify fresh Node client
kill -TERM "$SRV_PID"; wait "$SRV_PID" || true
SRV_STATE="$TMP/nd-srv" node "$TMP/nd_srv.mjs" >"$TMP/nd-srv2.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 40); do grep -q READY "$TMP/nd-srv2.log" && break; sleep 0.2; done
node "$TMP/nd_cli.mjs" fresh

# Restart server abruptly (SIGKILL), verify fresh Node client
kill -9 "$SRV_PID"; wait "$SRV_PID" 2>/dev/null || true
SRV_STATE="$TMP/nd-srv" node "$TMP/nd_srv.mjs" >"$TMP/nd-srv3.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 40); do grep -q READY "$TMP/nd-srv3.log" && break; sleep 0.2; done
node "$TMP/nd_cli.mjs" fresh

node "$TMP/nd_cli.mjs" extras
kill -TERM "$SRV_PID"; wait "$SRV_PID" || true
node "$TMP/nd_cli.mjs" reused "$TMP/nd_srv.mjs" "$TMP/nd-srv"

# Cross-language regression: Node client dialing a Python server across SIGTERM and SIGKILL restarts
cat > "$TMP/py_srv.py" <<'EOF'
import asyncio, os, signal, latchet

async def main():
    node = await latchet.up(name="reg-nd-srv", state_dir=os.environ["SRV_STATE"])
    ln = await node.listen(8310)
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    print("READY " + node.name, flush=True)

    async def serve():
        while not stop.is_set():
            try:
                conn, _ = await ln.accept()
            except Exception:
                break
            async def handle(c):
                try:
                    await c.read(-1)
                    await c.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                    await c.close()
                    await c.wait_closed()
                except Exception:
                    pass
            asyncio.create_task(handle(conn))

    task = asyncio.create_task(serve())
    await stop.wait()
    await ln.close()
    task.cancel()
    await node.shutdown()

asyncio.run(main())
EOF

SRV_STATE="$TMP/nd-srv" "$TMP/venv/bin/python" "$TMP/py_srv.py" >"$TMP/py-srv1.log" 2>&1 &
PY_PID=$!
for _ in $(seq 1 40); do grep -q READY "$TMP/py-srv1.log" && break; sleep 0.2; done
node "$TMP/nd_cli.mjs" fresh
kill -TERM "$PY_PID"; wait "$PY_PID" || true

SRV_STATE="$TMP/nd-srv" "$TMP/venv/bin/python" "$TMP/py_srv.py" >"$TMP/py-srv2.log" 2>&1 &
PY_PID=$!
for _ in $(seq 1 40); do grep -q READY "$TMP/py-srv2.log" && break; sleep 0.2; done
node "$TMP/nd_cli.mjs" fresh
kill -9 "$PY_PID"; wait "$PY_PID" 2>/dev/null || true

SRV_STATE="$TMP/nd-srv" "$TMP/venv/bin/python" "$TMP/py_srv.py" >"$TMP/py-srv3.log" 2>&1 &
PY_PID=$!
for _ in $(seq 1 40); do grep -q READY "$TMP/py-srv3.log" && break; sleep 0.2; done
node "$TMP/nd_cli.mjs" fresh
kill -TERM "$PY_PID"; wait "$PY_PID" || true
echo "NODE_OK"
INNER
then
    if grep -q "panicked at" "$PYNODE_LOG"; then
        fail_step "py-node-panic" "stderr contained Rust panic"
    else
        pass_step "python-node-cli"
    fi
else
    fail_step "python-node-cli" "$(tail -8 "$PYNODE_LOG" | tr '\n' ' ')"
fi

# --- Part 2: Go regressions (queued close zero-panic + waitClosed + dup-name + restart) ---
GO_LOG="$LAB_WORK_DIR/sdkreg-go.log"
if docker run --rm -i --name "${CONTAINER_PREFIX}-go" \
    --network "$NETWORK" \
    -e LATCHET_JOIN="$JOIN_KEY" \
    -v "$ROOT_DIR":/work:ro \
    -v "$LAB_WORK_DIR":/results \
    -w /work \
    "$GO_IMAGE" bash -s >"$GO_LOG" 2>&1 <<'INNER'
set -euo pipefail
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
gcc -Ibindings/go/include bindings/go/lab/c/stream_ack.c bindings/go/lib/linux_amd64/liblatchet_ffi.a \
    -lpthread -lm -ldl -o "$TMP/stream_ack"
"$TMP/stream_ack"
mkdir -p "$TMP/app"
cat > "$TMP/app/go.mod" <<'EOF'
module sdkreggo

go 1.23

require latchet.dev/latchet v0.0.0

replace latchet.dev/latchet => /work/bindings/go
EOF

cat > "$TMP/app/main.go" <<'EOF'
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"latchet.dev/latchet"
)

func main() {
	tmp := os.Getenv("TMP")
	ctx := context.Background()

	if os.Getenv("OFFLINE") != "" {
		_, err := latchet.Up(ctx, latchet.Options{StateDir: tmp, Timeout: 500 * time.Millisecond})
		if e, ok := err.(*latchet.Error); !ok || e.Code != "timeout" { panic("expected offline join timeout") }
		lock, err := os.Open(tmp + "/sdk.lock")
		if err != nil { panic(err) }
		defer lock.Close()
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			panic("timed-out join still owns sdk.lock")
		}
		return
	}

	// 1. Listener.Close and Node.Close with queued un-accepted connection must not panic.
	srv, err := latchet.Up(ctx, latchet.Options{Name: "reg-go-srv", StateDir: tmp + "/srv1"})
	if err != nil { panic(err) }
	_, err = latchet.Up(ctx, latchet.Options{StateDir: tmp + "/srv1"})
	if e, ok := err.(*latchet.Error); !ok || e.Code != "already_running" {
		panic("a second SDK node must not share a running node's state directory")
	}
	ln, err := srv.Listen(8320)
	if err != nil { panic(err) }
	cli, err := latchet.Up(ctx, latchet.Options{Name: "reg-go-cli", Ephemeral: true})
	if err != nil { panic(err) }
	c, err := cli.Dial(ctx, "reg-go-srv", 8320)
	if err != nil { panic(err) }
	time.Sleep(300 * time.Millisecond)
	if err := ln.Close(); err != nil { panic(err) }
	// The unaccepted peer dropped the stream without reading. Finish both
	// directions of the local bridge before asking for the transport result.
	if err := c.(*latchet.Conn).CloseWrite(); err != nil { panic(err) }
	_, _ = io.Copy(io.Discard, c)
	if err := c.(*latchet.Conn).WaitClosed(); err == nil { panic("dropped stream reported as acknowledged") }
	_ = c.Close()

	// 2. Node.Close with a queued connection on an open listener.
	ln2, err := srv.Listen(8321)
	if err != nil { panic(err) }
	c2, err := cli.Dial(ctx, "reg-go-srv", 8321)
	if err != nil { panic(err) }
	time.Sleep(300 * time.Millisecond)
	closed := make(chan error, 2)
	go func() { closed <- srv.Close() }()
	go func() { closed <- srv.Shutdown() }()
	if err := <-closed; err != nil { panic(err) }
	_ = ln2.Close()
	_ = c2.Close()

	// 3. Restart server with same state dir, verify dial + CloseWrite + WaitClosed + read reply.
	srv2, err := latchet.Up(ctx, latchet.Options{Name: "reg-go-srv", StateDir: tmp + "/srv1"})
	if err != nil { panic(err) }
	if err := <-closed; err != nil { panic(err) }
	ln3, err := srv2.Listen(8322)
	if err != nil { panic(err) }
	done := make(chan error, 1)
	go func() {
		conn, err := ln3.Accept()
		if err != nil { done <- err; return }
		defer conn.Close()
		req, err := io.ReadAll(conn)
		if err != nil { done <- err; return }
		if string(req) != "GO-PING" { done <- fmt.Errorf("bad req %q", req); return }
		if _, err := conn.Write([]byte("GO-PONG")); err != nil { done <- err; return }
		lc := conn.(*latchet.Conn)
		if err := lc.CloseWrite(); err != nil { done <- err; return }
		done <- lc.WaitClosed()
	}()
	c3, err := cli.Dial(ctx, "reg-go-srv", 8322)
	if err != nil { panic(err) }
	if _, err := c3.Write([]byte("GO-PING")); err != nil { panic(err) }
	if err := c3.(*latchet.Conn).CloseWrite(); err != nil { panic(err) }
	if err := c3.(*latchet.Conn).WaitClosed(); err != nil { panic(err) }
	reply, err := io.ReadAll(c3)
	if err != nil { panic(err) }
	if string(reply) != "GO-PONG" { panic("bad reply: " + string(reply)) }
	if err := <-done; err != nil { panic(err) }
	_ = c3.Close()
	if err := ln3.Close(); err != nil { panic(err) }

	// 4. Duplicate requested name receives -2 suffix on Name().
	dup, err := latchet.Up(ctx, latchet.Options{Name: "reg-go-srv", Ephemeral: true})
	if err != nil { panic(err) }
	gotName, err := dup.Name()
	if err != nil { panic(err) }
	if gotName != "reg-go-srv-2" {
		panic(fmt.Sprintf("expected reg-go-srv-2, got %q", gotName))
	}
	if err := dup.Close(); err != nil { panic(err) }
	if err := cli.Close(); err != nil { panic(err) }
	if err := srv2.Close(); err != nil { panic(err) }
	fmt.Println("GO_OK")
}
EOF

cd "$TMP/app"
go mod tidy
CGO_ENABLED=1 go build -o /results/sdkreggo .
TMP="$TMP" /results/sdkreggo
INNER
then
    if grep -q "panicked at" "$GO_LOG"; then
        fail_step "go-panic" "stderr contained Rust panic"
    else
        pass_step "go-regressions"
    fi
else
    fail_step "go-regressions" "$(tail -8 "$GO_LOG" | tr '\n' ' ')"
fi

# Docker would create a directory in place of a program that was not built.
if [ -f "$LAB_WORK_DIR/sdkreggo" ] && docker run --rm --name "${CONTAINER_PREFIX}-go" --network none \
    -e LATCHET_JOIN="$JOIN_KEY" -e OFFLINE=1 -e TMP=/tmp/state \
    -v "$LAB_WORK_DIR/sdkreggo":/sdkreggo:ro "$GO_IMAGE" /sdkreggo; then
    pass_step "offline-join"
else
    fail_step "offline-join" "startup did not release the state directory"
fi
rm -f "$LAB_WORK_DIR/sdkreggo"

finish
