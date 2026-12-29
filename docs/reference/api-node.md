<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Node.js SDK quick reference

Package: `latchet` (Apache-2.0), Node.js 22 or newer. `npm install latchet`
picks the native addon for macOS, Linux x64, arm64 and riscv64, and Windows; on other
platforms build it from source.

Install per [Installing an SDK](install-sdk.md).

## Join

```js
import { up } from 'latchet'

const node = await up({ stateDir: './latchet-state' })   // reads LATCHET_JOIN
// const node = await up({ name: 'api', stateDir: './latchet-state' })
// const node = await up({ ephemeral: true })   // key in memory: tests, CI, sandboxes
// const node = await up({ stateDir: './latchet-state', router: true })   // opt-in router role
```

A node has to be told where its key lives. `stateDir` keeps the key and the
name across runs. `ephemeral: true` keeps the key in memory and writes nothing
to disk. Passing neither rejects with `invalid_argument`. A state
directory contains the node key; never commit it.

`name` is a requested name on the first registration. In an unlocked network, if
another node already holds that name, the control plane assigns a numbered
suffix (such as `api-2`) instead of failing; read `node.name` to see the
assigned name. In a locked network, a collision fails with `name_taken`.

An SDK node runs inside your Node.js process and does not open a CLI daemon
socket (`daemon.sock`), so CLI commands such as `latchet status`, `latchet down`
and `latchet doctor` cannot inspect or stop it. Use `node.status()`,
`node.peers()` and `node.shutdown()` from your application.

The addon runs the node on a thread of its own, so a process whose only work is
the node (a small bridge or a supervisor) has no JavaScript handle left and exits
after `up()` returns. Keep the event loop alive in that case, for example with a
timer that the signal handler clears, and call `shutdown()` on the signal. A
normal service already stays alive because of its own HTTP or TCP listener.

## Publish and dial

```js
// Accept streams in the process.
const server = await node.listen(8000)
server.on('connection', (stream, peer) => {
  console.log(peer.name)
  stream.pipe(stream)                      // echo
})

// Or publish an existing loopback service.
const exposed = await node.expose(8000, '127.0.0.1:8080')
exposed.port                                // 8000
exposed.close()

// Reach a published port: a Duplex stream.
import { once } from 'node:events'

const db = await node.dial('db', 5432)
let reply = ''
db.on('data', (chunk) => { reply += chunk.toString() })
const ended = once(db, 'end')
db.write('select 1\n')
db.end()
await db.waitClosed()   // the peer's transport acknowledged what we wrote
await ended             // wait for the peer's reply to finish before shutdown
```

`end()` only queues the FIN. `await stream.waitClosed()` returns once the peer's
transport has acknowledged every byte you wrote, and rejects when the peer
stopped reading first. It covers only the write direction: to receive the peer's
reply before closing the stream or calling `node.shutdown()`, read the stream to
`'end'` (for example with `once(stream, 'end')` or `for await (const chunk of stream)`).

## Shut down

`await node.shutdown()` stops accepting new connections and streams, waits up to
the shutdown timeout (2000 ms by default, `up({ shutdownTimeoutMs })`) for the
peers to acknowledge the data already written, and then closes the connections.
A node that never carried data returns immediately. When the deadline expires
with data still unacknowledged, the event stream yields
`{ type: 'shutdown_incomplete', undeliveredBytes, streams }` and a warning is
logged.

## Bridge local clients, proxy, identity

```js
const forwarded = await node.forward(15432, 'db', 5432)  // 127.0.0.1:15432
forwarded.local

const proxyUrl = await node.proxy()        // HTTP CONNECT URL with a token
const socksUrl = await node.socks5Proxy()  // SOCKS5 URL on the same loopback port
const agent = await node.httpAgent()       // scoped node:http / node:https Agent
const httpsAgent = await node.httpAgent({ protocol: 'https:' })
const response = await node.fetch('http://llm.latchet.internal:8080/v1/models')

node.whois('127.0.0.1', 53122)           // peer behind an exposed connection
node.peers()                            // PeerInfo[]
node.status()                           // { state, nodeId, name, ip6, network, mapVersion, peers }
for await (const event of node.events()) { /* 'connection', 'path_changed', ... */ }
// The stream is bounded. An iterator that falls behind loses the oldest events
// and gets { type: 'lagged', missed } in their place: read node.status() then.
await node.shutdown()
```

`proxy()`, `socks5Proxy()`, `httpAgent()`, and `fetch()` share one loopback
proxy listener per node until `shutdown()`. `httpAgent()` and `fetch()` ignore
host `HTTP_PROXY`/`HTTPS_PROXY` environment variables, leave global `fetch` and
global agents untouched, map proxy refusals to `LatchetError`, and destroy
pooled sockets on `node.shutdown()`. Pass `node.fetch.bind(node)` to libraries
such as `@ai-sdk/openai` or MCP clients that accept a custom `fetch`.

The event stream is a discriminated union; `event.type` is one of
`netmap_applied`, `netmap_rejected`, `control`, `path_changed`, `connection`,
`udp_drop`, `shutdown_incomplete`, `lagged`, `ingress`. A `connection` event
carries `peer`, `proto`, `port`, `result`.

## UDP

```js
const listener = await node.bindUdp(5353)       // publishes udp:5353
const { data, peer } = await listener.recvFrom()
listener.sendTo(peer, Buffer.from('pong'))

const socket = await node.dialUdp('dns', 53)
socket.send(Buffer.from('ping'))
const reply = await socket.recv()                // Buffer or null
```

Payloads above 65,507 bytes fail with `frame_too_large`.

## Routes

A route, written in the policy and approved by a person, lets this node reach an
off-network target through a node that has agreed to forward. The router must
also have its router role on.

```js
const stream = await node.dialVia('connector1', '10.20.0.5', 5432)
const socket = await node.dialUdpVia('connector1', '10.20.0.7', 9300)
console.log(node.routes())   // [{ name, via, targets, ports }]

node.setRouter(true)         // turn the router role on while running (default false)
console.log(node.isRouter())
```

A routed target is an IPv4 address or a host name, never a member name. A name is
resolved by the router once and the connection uses that address. A target no
route covers fails locally with `policy_denied`; a node whose router role is off
refuses the stream. Turn the role on at startup with `up({ ..., router: true })`,
at runtime with `node.setRouter(true)`, or on a CLI daemon with
`latchet set router on` (see [Settings](cli.md#settings)). With `stateDir`,
`router: true` is saved across restarts: a later start without `router` or with
`router: false` keeps the role on; call `node.setRouter(false)` to turn it off.

## Delegation

```js
const key = await node.mintChildKey(['agent'], 300, 1)
if (key.keyId !== null) {
  await node.revokeChildKey(key.keyId)
}

// Token-only convenience wrapper (delegates to mintChildKey):
const token = await node.mintJoinToken(['agent'], 300, 1)
```

Only a node whose join key carries a delegation scope can mint, and only inside
that scope: the tags must be a non-empty subset, the lifetime is in seconds and
may not exceed the scope, and the number of live children is bounded. The child is
ephemeral, cannot delegate further and disappears with this node. The token is a
credential: pass it in the child's environment or a secret store, never on a
command line, in a log or in a commit. `String(key)` and `util.inspect(key)`
redact `token`. Revoking a key blocks further joins and immediately frees its
unused `max_children` slot without disconnecting child nodes that already joined.

## Errors

Failures throw `LatchetError`, with `code`, `message` (from `Error`) and `hint`:

```js
import { up, LatchetError } from 'latchet'
try {
  const db = await node.dial('db', 5432)
} catch (error) {
  if (error instanceof LatchetError && error.code === 'port_not_published') {
    // the destination node has not published that port
  }
}
```

See [Handling errors](error-codes.md). TUN mode is not part of this SDK.

## Size and memory

<!-- sdk-footprint:node -->
Measured footprint on Linux x64 (`v0.2.0` sizes, `v0.2.7` memory): **5.1 MiB** native `.node` addon (**2.4 MiB** `.tgz` tarball; 4.6 MiB addon on macOS arm64) and **17.0 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:node -->
