# latchet

The Node.js SDK for Latchet: import one package and the process joins a private,
end-to-end encrypted network without a virtual network device, root privileges,
or open public ports.

## Install

```sh
npm install latchet
```

The package ships a native addon, and npm picks the one for your platform.

## Build from source

For a platform without a prebuilt addon, or to try a change, build a local
tarball from the checkout root and install it into your application:

```sh
bindings/node/build.sh --pack
npm install --no-audit --no-fund --offline /path/to/latchet/bindings/node/dist/latchet-*.tgz
```

Cross builds use `--target`; Linux cross-builds for Windows use `scripts/xwin.sh`
(`cargo-xwin`), and macOS builds need a macOS host with the Xcode command line tools.

## Quick start

```js
import { up } from 'latchet'

// Joins the network from the LATCHET_JOIN environment variable. The state
// directory keeps the node key, so the node keeps its identity across runs.
// For a test or a CI job pass { ephemeral: true } instead: the key then lives
// in memory and nothing is written to disk.
const node = await up({ name: 'api', stateDir: './latchet-state' })

// Publish a port. Nothing else on this host is reachable from the network.
const server = await node.listen(8000)
server.on('connection', (stream, peer) => {
  console.log(peer.name, 'connected')
  stream.pipe(stream)
})

// Reach a service another node published.
const db = await node.dial('db', 5432)
db.write('hello')
db.end()

await node.shutdown()
```

A test, a sandbox or a CI job keeps the key in memory instead and gets a new
identity on every run:

```js
const node = await up({ ephemeral: true })
```

`up()` rejects with `invalid_argument` when neither `stateDir` nor
`ephemeral: true` is given.

## Local services

```js
// Publish a local TCP server to the network as port 80 of this node.
const exposed = await node.expose(80, '127.0.0.1:8000')

// The other direction: 127.0.0.1:15432 now reaches db:5432 in the network.
const forwarded = await node.forward(15432, 'db', 5432)

// An HTTP CONNECT / SOCKS5 proxy for clients that only know about proxies.
const proxyUrl = await node.proxy()
const socksUrl = await node.socks5Proxy()

// Scoped fetch and HTTP agent (leaves global fetch and HTTP_PROXY untouched).
const res = await node.fetch('http://llm.latchet.internal:8080/v1/models')
const agent = await node.httpAgent()
```

## UDP

A UDP port is published and dialled explicitly, like a TCP port; the network
policy still applies to a published port.

```js
const listener = await node.bindUdp(5353)
const datagram = await listener.recvFrom() // { data: Buffer, peer }
if (datagram) {
  listener.sendTo(datagram.peer, datagram.data)
}

const socket = await node.dialUdp('db', 5353)
socket.send(Buffer.from('ping'))
const reply = await socket.recv() // Buffer or null
```

Datagrams are unreliable and unordered. The node splits datagrams that do
not fit the path. Read `node.stats()` for UDP drop counters, or watch
`node.events()` for `udp_drop` events. Passing a payload larger than
`maxUdpPayload` (65,507 bytes) raises `LatchetError` with code `frame_too_large`.

## Routing

A route lets a node reach a target outside the network through a router node,
one that switched its router role on. Routes come from the policy and have to be
approved by an administrator; `node.routes()` shows the routes this node may use.

```js
for (const route of node.routes()) {
  console.log(route.name, 'via', route.via, route.targets, route.ports)
}

// Reach the customer's database through the connector node.
const db = await node.dialVia('connector1', '10.20.0.5', 5432)

// The same route over UDP.
const echo = await node.dialUdpVia('connector1', '10.20.0.7', 9300)
```

A routed target is an IPv4 address or a host name, never a node name; the router
resolves a host name once and enforces the same route checks. The call fails
locally with `policy_denied` when no route covers the target and port, and with
`invalid_argument` when the target is neither an address nor a host name.

## Delegation

A node started from a delegable join key can mint a narrower, shorter-lived token
for a child node, such as one sandbox per task:

```js
const token = await node.mintJoinToken(['db'], 600, 1)
// Pass it to the child in an environment variable or a secret store.
```

The tags must be a non-empty subset of the delegation scope, the lifetime may not
exceed the scope and the child count is bounded. A minted token is a credential:
never log it or commit it. A child cannot mint further tokens.

## API

- `up(options)` — join the network. Options: `join`, `name`, `ephemeral`,
  `stateDir`, `shutdownTimeoutMs`. One of `stateDir` and `ephemeral: true` is
  required.
- `node.listen(port)` — publish a port; the returned server emits
  `'connection'` with a `Duplex` and the peer identity.
- `node.dial(target, port)` — open an encrypted `Duplex` stream to a peer.
- `node.expose(overlayPort, local)` and `node.forward(localPort, target,
  targetPort)` — bridge local services.
- `node.proxy()` and `node.socks5Proxy()` — shared loopback HTTP CONNECT and
  SOCKS5 proxy URLs.
- `node.httpAgent(options?)` — scoped `node:http` or `node:https` `Agent`
  tunneling through the node's loopback proxy.
- `node.fetch(input, init?)` — node-scoped `fetch` returning a standard Web
  `Response` without mutating global `fetch`.
- `node.whois(host, port)` — who is behind a local address of an exposed
  connection.
- `node.bindUdp(port)` and `node.dialUdp(target, port)` — UDP datagrams, with
  `recvFrom`/`sendTo` on the listener and `send`/`recv` on the association.
- `node.routes()`, `node.dialVia(router, target, port)` and
  `node.dialUdpVia(router, target, port)` — reach off-network targets through a
  router node.
- `node.mintJoinToken(tags, ttlSeconds, maxUses?)` — mint a narrower token for a
  child node.
- `node.peers()`, `node.status()`, `node.events()` — what the node sees, as
  a snapshot or as an async iterable of events.
- `node.shutdown()` — leave the network.

Every failure is a `LatchetError` with a stable `code` and a `hint`.

## Platforms

Prebuilt addons for Linux x64 (glibc and musl), Linux arm64 and riscv64 (glibc), macOS x64/arm64 and Windows x64/arm64; Node.js 22 or newer. TUN mode
is not part of the Node.js SDK.

## Limits

A stream is a byte stream over an encrypted session; it is not a raw socket.
Half-close is supported in both directions. The event stream is bounded, so a
slow consumer loses the oldest events instead of making the node grow.
