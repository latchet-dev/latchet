<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: an Express or Node.js HTTP service on the network

Goal: the server keeps listening on loopback and one node publishes the port
inside the network.

## 1. Install the SDK

```sh
npm install latchet express
npm pkg set type=module    # server.js below is an ES module
```

Node.js 22 or newer is required; see [Installing an SDK](install-sdk.md) for
offline archives or building from source. Keep the join key in the environment
(`LATCHET_JOIN`), not in the repository. Add `latchet-state/` to `.gitignore`
so the node key is never committed.

## 2. Start the node next to the server

```js
// server.js
import express from 'express'
import { up } from 'latchet'

const app = express()
app.get('/', (req, res) => {
  res.json({ ok: true, caller: caller(req) })
})

// The peer behind a request that came through the exposed port, or null.
function caller(req) {
  try {
    const { remoteAddress, remotePort, localAddress, localPort } = req.socket
    return node.whois(remoteAddress, remotePort, localAddress, localPort).name
  } catch {
    return null
  }
}

// 1. Bind the HTTP server to loopback only.
const server = app.listen(8000, '127.0.0.1')

// 2. Join the network and publish the same port number.
const node = await up({ name: 'api', stateDir: './latchet-state' })           // reads LATCHET_JOIN
const exposed = await node.expose(8000, '127.0.0.1:8000')

// 3. Shut down on SIGINT or SIGTERM.
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, async () => {
    exposed.close()
    await node.shutdown()
    server.close(() => process.exit(0))
  })
}
```

`caller()` asks `node.whois()` with the address and port the request came from
and the ones it arrived on; with both the answer is for exactly this connection.
It knows only connections that arrived through the exposed port and are still
open; for any other request it throws, and `caller()` returns `null`.

## 3. Run it

Create a join key under **Join keys** in the panel (https://app.latchet.dev),
set it as `LATCHET_JOIN` for the service process, then start the server:

```sh
node server.js
```

Run one process with this configuration. If several workers each start a node,
give each worker its own state directory and node name.

## 4. Prove it

Approve a policy rule under **Access** in the panel allowing the calling peer to
reach `api` on `tcp:8000`, then test from that peer:

```sh
latchet doctor --json --connect api:8000
```

Send an HTTP request from the peer and check the response. Confirm the
Express listener uses only `127.0.0.1:8000`.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `policy_denied` or `not_found` on the peer | no policy rule for peer → this node on `tcp:8000` | ask for a rule; do not widen the bind |
| `port_not_published` | `expose` handle was dropped or the process exited | keep the handle for the process lifetime |
| the port is open on the LAN | `app.listen(8000)` without a host | pass `'127.0.0.1'` |
| the process exits before the peer connects | a top-level await or the listener was not awaited | await `up()` and `expose()`, keep the event loop alive |
