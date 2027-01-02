<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Python SDK quick reference

Package: `latchet` (Apache-2.0), Python 3.9 or newer.

Install per [Installing an SDK](install-sdk.md).

The API is asyncio first; `latchet.sync` has the blocking equivalents for code
that processes requests without an event loop.

## Join

```python
import asyncio
import latchet

async def main():
    node = await latchet.up(state_dir="./latchet-state")   # reads LATCHET_JOIN
    # node = await latchet.up(name="api", state_dir="./latchet-state")
    # node = await latchet.up(ephemeral=True)  # key in memory: tests, CI, sandboxes
    print(node.name, node.network)
    ...
    await node.shutdown()

asyncio.run(main())
```

`up()` arguments: `join` (defaults to `LATCHET_JOIN`), `name`, `ephemeral`,
`state_dir`, `router` (defaults to `False`), and `shutdown_timeout` (seconds). A node has to be told where its key
lives: `state_dir` keeps the key and the name across runs, `ephemeral=True` keeps
the key in memory. Passing neither raises `LatchetError` with `invalid_argument`.
A state directory contains `node.key`; never commit it.

`name` is a requested name on the first registration. In an unlocked network, if
another node already holds that name, the control plane assigns a numbered
suffix (such as `api-2`) instead of failing, and logs a warning when
`LATCHET_LOG` is set; check `node.name` for the assigned name. In a locked
network, a collision raises `name_taken`.

An SDK node runs inside your Python process and does not open a CLI daemon
socket (`daemon.sock`), so `latchet status`, `latchet down` and `latchet doctor`
cannot inspect or stop it. Use `node.status()`, `node.peers()` and
`node.shutdown()` from your application.

The blocking flavour:

```python
import latchet
from latchet import sync

node = sync.up(state_dir="./latchet-state")   # starts an event loop thread
handle = node.expose(8000, "127.0.0.1:8000")  # keep the handle alive while serving
...
handle.close()
node.shutdown()
```

## Serve, expose, connect

```python
# Accept streams in the process: conn is an asyncio-style reader/writer pair.
listener = await node.listen(8000)
conn, peer = await listener.accept()
data = await conn.read(1024)
await conn.write(b"ok")

# Or publish an ordinary local service without changing it.
handle = await node.expose(8000, "127.0.0.1:8080")
handle.port       # 8000
handle.close()

# Reach a port another node publishes.
conn = await node.dial("db", 5432)
await conn.write(b"select 1\n")

# Closing only queues the FIN; wait for the peer's acknowledgement.
await conn.close()
await conn.wait_closed()
reply = await conn.read(-1)
```

`conn.close()` (or `conn.writer.close()`) closes the write side and keeps the
read side open. `await conn.wait_closed()` returns once the peer's transport has
acknowledged every byte you wrote, and raises when the peer stopped reading
first. It covers only the write direction: read until `b""` (or `await conn.read(-1)`)
to receive the peer's reply before calling `node.shutdown()`.

## Shut down

`await node.shutdown()` stops accepting new connections and streams, waits up to
the shutdown timeout (two seconds by default, `up(shutdown_timeout=...)`) for the
peers to acknowledge the data already written, and then closes the connections.
A node that never carried data returns immediately. When the deadline expires
with data still unacknowledged, the node's event stream reports
`{"kind": "shutdown_incomplete", "undelivered_bytes": ..., "streams": ...}`
and a warning is logged.

## Bridge, proxy, identity

```python
fwd = await node.forward(15432, "db", 5432)   # 127.0.0.1:15432 -> db:5432
print(fwd.local_addr)

url = await node.proxy()          # HTTP CONNECT URL with a random token
socks = await node.socks5_proxy() # SOCKS5 URL, for plain http:// targets

peer = node.whois(("127.0.0.1", 53122))  # who arrived on an exposed connection
# with both addresses the answer is for exactly this connection
peer = node.whois(("127.0.0.1", 53122), ("127.0.0.1", 8000))
node.peers(); status = node.status(); node.events()
[p.services for p in status.peers]       # PeerStatus.services: ports each peer published
await node.ping("db")                    # session round trip, needs no published port
# The event stream is bounded. An iterator that falls behind loses the oldest
# events and gets {"kind": "lagged", "missed": n}: read node.status() then.
await node.shutdown()
```

## ASGI and httpx adapters

```python
from latchet.asgi import PeerMiddleware

app = PeerMiddleware(app, node)   # request scope gets scope["state"]["latchet_peer"]

from latchet.httpx import httpx_client
async with await httpx_client(node) as client:
    await client.get("http://api:8000/")     # goes through the network
```

`httpx_client` needs the `socks` extra for `httpx`. The peer dictionary is
`{"key", "name", "tags", "ip6", "shared"}` or `None` when the request did not
come through the exposed service. `None` means the caller is unknown: never
treat it as local or trusted. Run uvicorn with `--no-proxy-headers`, or a peer
sending `X-Forwarded-For` replaces the address it is identified by.

## UDP

```python
listener = await node.bind_udp(5353)        # publishes udp:5353
data, peer = await listener.recv_from()
await listener.send_to(peer, b"pong")

socket = await node.dial_udp("dns", 53)
await socket.send(b"ping")
reply = await socket.recv()
```

Payloads above 65,507 bytes raise `LatchetError` with `frame_too_large`.

## Routes

A route, written in the policy and approved by a person, lets this node reach an
off-network target through a node that has agreed to forward. The router must
also have its router role on.

```python
conn = await node.dial_via("connector1", "10.20.0.5", 5432)
socket = await node.dial_udp_via("connector1", "10.20.0.7", 9300)
print(node.routes())     # [{"name", "via", "targets", "ports"}, ...]

node.set_router(True)    # turn the router role on while running (default False)
print(node.is_router())
```

A routed target is an IPv4 address or a host name; a name is resolved by the
router once and the connection uses that address. A target no route covers fails
locally with `policy_denied`; a node whose router role is off refuses the stream.
Turn the role on at startup with `up(..., router=True)`, at runtime with
`node.set_router(True)`, or on a CLI daemon with `latchet set router on` (see
[Settings](cli.md#settings)). With `state_dir`, `router=True` is saved across
restarts: a later start without `router` or with `router=False` keeps the role
on; call `node.set_router(False)` to turn it off.

## Delegation

```python
key = await node.mint_child_key(["agent"], 300, max_uses=1)
if key.key_id is not None:
    await node.revoke_child_key(key.key_id)

# Token-only convenience wrapper (delegates to mint_child_key):
token = await node.mint_join_token(["agent"], 300, max_uses=1)
```

Only a node whose join key carries a delegation scope can mint, and only inside
that scope: the tags must be a non-empty subset, the lifetime is in whole seconds
and may not exceed the scope, and the number of live children is bounded. The
child is ephemeral, cannot delegate further and disappears with this node. The
token is a credential: pass it in the child's environment or a secret store,
never on a command line, in a log or in a commit. `repr(key)` and `str(key)`
redact `token`. Revoking a key blocks further joins and immediately frees its
unused `max_children` slot without disconnecting child nodes that already joined.

## Errors

Failures raise `latchet.LatchetError` (also exported as `latchet.Error`) with the
stable `code`, a `message` and a `hint`:

```python
try:
    conn = await node.dial("db", 5432)
except latchet.LatchetError as error:
    if error.code == "policy_denied":
        ...   # ask for a policy allowance; do not widen anything yourself
```

The failure codes are the same ones the CLI and the Rust SDK use; see
[Handling errors](error-codes.md).

## Size and memory

<!-- sdk-footprint:python -->
Measured footprint on Linux x86_64 (`v0.2.0` sizes, `v0.2.8` memory): **5.2 MiB** native extension (**2.4 MiB** `.whl` archive) and **11.7 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:python -->
