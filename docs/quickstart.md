# Quick start

Join two Python processes to your network and reach an HTTP service from one
to the other. You need Python 3.9 or newer and an email address.

## 1. Open your network

1. Open <https://app.latchet.dev> and sign in with your email address.
2. Open the network the panel created for you. Unpublished ports stay
   unreachable; the first network starts with one rule that lets nodes reach
   each other's published ports so this walkthrough works right away (see
   [Policy guide](reference/policy-guide.md) to tighten access later).

## 2. Create two join keys

A join key lets one process join the network. Ask the network administrator to create one for each process. The administrator follows these steps:

1. Open the network and select **Join keys**, then **New key**.
2. Enter a name, leave **Uses** at **One node (single use)**, and select
   **Create key**.
3. Copy the key. The panel shows it once.
4. Repeat for the second key.

In each of two terminals, paste one key when prompted. The key stays out of
files and shell history.

```sh
read -rs LATCHET_JOIN && export LATCHET_JOIN
```

## 3. Install the SDK

```sh
pip install latchet
```

## 4. Serve a service

`server.py` starts an HTTP server on `127.0.0.1:8080` and publishes it on the
network as port 8000 of the node `web`.

```python
import asyncio, threading
from http.server import HTTPServer, SimpleHTTPRequestHandler
import latchet

threading.Thread(target=HTTPServer(("127.0.0.1", 8080), SimpleHTTPRequestHandler).serve_forever, daemon=True).start()

async def main():
    node = await latchet.up(name="web", state_dir="./web-state")  # reads LATCHET_JOIN
    handle = await node.expose(8000, "127.0.0.1:8080")
    print("web is up", flush=True)
    await asyncio.sleep(3600)

asyncio.run(main())
```

The directory `./web-state` keeps the node's key and name. Keep it out of
version control. A single-use key works once, so run `server.py` from the same
folder every time. The node then reconnects from this directory.

Run it in the first terminal:

```sh
python server.py
```

```text
web is up
```

## 5. Reach it from another process

`client.py` joins as `client` and requests `web:8000`.

```python
import asyncio
import latchet

async def main():
    node = await latchet.up(name="client", state_dir="./client-state")  # reads LATCHET_JOIN
    conn = await node.dial("web", 8000)
    await conn.write(b"GET / HTTP/1.0\r\n\r\n")
    print((await conn.read(200)).decode().splitlines()[0])
    await conn.close()
    await node.shutdown()

asyncio.run(main())
```

Run it in the second terminal, with the second key in `LATCHET_JOIN`, and from
the same folder every time:

```sh
python client.py
```

```text
HTTP/1.0 200 OK
```

The first terminal logs the request. Stop `server.py` with Ctrl+C. The next
time you start it, the node comes back as `web`.

The SDK calls are in the [Python reference](reference/api-python.md). Other
languages are in [Installing an SDK](reference/install-sdk.md). To put real
hosts on the network, see [Install a Latchet node](operator/install.md).

## Run the server yourself

This walkthrough runs its own control server on your machine, joins two nodes
to it, and reaches a service published by one from the other. It uses a join
key from that server, not from the hosted service.

Run it in one Bash shell. You need the `latchet` CLI (see
[Install a Latchet node](operator/install.md)), `latchet-server` (from the
`ghcr.io/latchet-dev/latchet-server` container image or built with Rust; see
[Operating the control server](operator/server.md#run-a-server) — the one-line
installer only installs `latchet`), Python 3, and `curl`.

### 1. Prepare a temporary workspace

Create a temporary directory and a cleanup handler for the demo processes.

```sh
DEMO="$(mktemp -d)"
pids=()
cleanup() {
    if (( ${#pids[@]} )); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT
```

### 2. Create a network

Initialize the network and start the control server. The join key goes in
`LATCHET_JOIN`, not in a file. Like the first hosted network, a newly
initialized network starts with one allow-all rule for published ports; tighten
it with `admin policy propose` / `admin policy apply` before production use.

```sh
LATCHET_JOIN="$(latchet-server --json --data "$DEMO/server" init \
    --listen 127.0.0.1:17300 --relay 127.0.0.1:17301 --advertise 127.0.0.1 \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["join_key"])')"
latchet-server --data "$DEMO/server" run > "$DEMO/server.log" 2>&1 &
pids+=("$!")
```

Server logs go to `$DEMO/server.log`.

### 3. Join two nodes

Start `alice` and `bob`, wait until both are online, and ping `bob` from `alice`.

```sh
LATCHET_JOIN="$LATCHET_JOIN" latchet up --state-dir "$DEMO/alice" --name alice > "$DEMO/alice.log" 2>&1 &
pids+=("$!")
LATCHET_JOIN="$LATCHET_JOIN" latchet up --state-dir "$DEMO/bob" --name bob > "$DEMO/bob.log" 2>&1 &
pids+=("$!")
wait_for() {
    local deadline=$((SECONDS + 30))
    until "$@"; do
        if (( SECONDS >= deadline )); then
            printf 'Timed out. Check the logs in %s.\n' "$DEMO" >&2
            return 1
        fi
        sleep 0.2
    done
}
registered() {
    latchet status --json --state-dir "$1" 2>/dev/null | grep '"registered"' >/dev/null
}
wait_for registered "$DEMO/alice"
wait_for registered "$DEMO/bob"
latchet ping bob --json --state-dir "$DEMO/alice"
```

Sample output from `latchet ping bob --json`:

```json
{"node":"<64-hex>","name":"bob","path":"direct","rtt_ms":1,"elapsed_ms":2}
```

### 4. Publish and reach a service

Serve HTTP on `alice` port 18080 and publish it. On `bob`, forward local port 18081 to it, then fetch it.

```sh
mkdir "$DEMO/www"
printf 'hello from Latchet\n' > "$DEMO/www/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$DEMO/www" > "$DEMO/web.log" 2>&1 &
pids+=("$!")
wait_for curl -fs -o /dev/null http://127.0.0.1:18080/
latchet expose add 18080 --target 127.0.0.1:18080 --state-dir "$DEMO/alice"
latchet forward add 18081 alice:18080 --state-dir "$DEMO/bob"
curl -fsS http://127.0.0.1:18081/
```

Sample output:

```text
hello from Latchet
```

### 5. Stop and clean up

```sh
latchet down --state-dir "$DEMO/alice"
latchet down --state-dir "$DEMO/bob"
cleanup
trap - EXIT
unset LATCHET_JOIN
rm -r -- "${DEMO:?}"
```

## Next steps

- Connect real Linux, macOS, or Windows hosts with
  [Install a Latchet node](operator/install.md) (including uninstall commands).
- Limit who can reach what with [policy rules](reference/policy-guide.md)
  before adding more hosts.
- For connection problems, see [Troubleshooting](troubleshooting.md) or run
  `latchet doctor --report`.
