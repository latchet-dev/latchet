# Run a private network on one machine

Create a local network, join two nodes, and reach a service published by one
from the other.

This walkthrough runs its own control server on your machine, so it uses a join
key from that server. To put real hosts on the hosted service instead, see
[Install a Latchet node](operator/install.md); you sign in from the browser and
need no key. To run the walkthrough in one Bash shell, install the `latchet` CLI
(see [Install a Latchet node](operator/install.md)) and `latchet-server` (a
container image, or `cargo build --release -p latchet-server` in
[`latchet-dev/latchet`](https://github.com/latchet-dev/latchet); see
[Operating the control server](operator/server.md#run-a-server)), with Python 3
and `curl` on `PATH`.

## Quick start

### 1. Prepare a temporary workspace

Create a temporary directory and cleanup handler for the local demo processes.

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

Initialize a local network and start its control server. Keep the join key in
`LATCHET_JOIN` instead of a file.

```sh
LATCHET_JOIN="$(latchet-server --json --data "$DEMO/server" init \
    --listen 127.0.0.1:17300 --relay 127.0.0.1:17301 --advertise 127.0.0.1 \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["join_token"])')"
latchet-server --data "$DEMO/server" run > "$DEMO/server.log" 2>&1 &
pids+=("$!")
```

Server logs go to `$DEMO/server.log`.

### 3. Join two nodes

Start `alice` and `bob`, wait for registration, and ping `bob` from `alice`.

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

Serve HTTP on `alice:18080`, publish it, forward `18081` on `bob`, and fetch it.

```sh
mkdir "$DEMO/www"
printf 'hello from Latchet\n' > "$DEMO/www/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$DEMO/www" > "$DEMO/web.log" 2>&1 &
pids+=("$!")
wait_for curl -fsS -o /dev/null http://127.0.0.1:18080/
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
- Replace the permissive demo policy with least-privilege
  [policy rules](reference/policy-guide.md) before adding more hosts.
- For connection problems, see [Troubleshooting](troubleshooting.md) or run
  `latchet doctor --report`.
