// Integration tests for the Node SDK, run inside the lab against a real
// control plane and relay.
//
// The scenario starts the server node (an HTTP service published as an overlay
// port plus an echo port) and a Rust echo node first, then runs this file in a
// fresh node container:
//
//   LATCHET_NODE_PACKAGE=latchet node --test sdk.test.mjs
//
// The environment selects the peers; the defaults match the Node SDK lab scenario.

import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import { after, before, test } from 'node:test'

import {
  getJson,
  httpProxyGet,
  labJoinToken,
  loadSdk,
  parseBody,
  expectRefusal,
  socks5ProxyGet,
  transfer,
  waitForPeer,
} from './harness.mjs'

const config = {
  target: process.env.LATCHET_LAB_TARGET ?? 'nodeserver',
  targetEchoPort: Number(process.env.LATCHET_LAB_TARGET_ECHO_PORT ?? 9102),
  httpPort: Number(process.env.LATCHET_LAB_HTTP_PORT ?? 80),
  rustTarget: process.env.LATCHET_LAB_RUST_TARGET ?? 'rustecho',
  rustPort: Number(process.env.LATCHET_LAB_RUST_PORT ?? 9100),
  forwardPort: Number(process.env.LATCHET_LAB_FORWARD_PORT ?? 15432),
  unpublishedPort: Number(process.env.LATCHET_LAB_UNPUBLISHED_PORT ?? 9999),
  bytes: Number(process.env.LATCHET_LAB_BYTES ?? 1024 * 1024),
}

let node

before(async () => {
  const sdk = await loadSdk()
  node = await sdk.up({
    join: labJoinToken(),
    name: 'nodetest',
    ephemeral: true,
  })
})

after(async () => {
  if (node && !node.closed) {
    await node.shutdown()
  }
})

async function echoOnce(target, port) {
  await waitForPeer(node, target)
  const stream = await node.dial(target, port)
  return transfer(stream, config.bytes)
}

test('joins the network and reports its status', async () => {
  assert.match(node.nodeId, /^[0-9a-f]{64}$/)
  assert.equal(typeof node.name, 'string')
  assert.ok(node.name.length > 0)
  // The map is pushed asynchronously; a peer that registered just before this
  // node joined can arrive in the next push, so wait for both peers instead of
  // assuming the first map already has them.
  await waitForPeer(node, config.target)
  await waitForPeer(node, config.rustTarget)
  const status = node.status()
  assert.equal(status.state, 'registered')
  assert.equal(status.nodeId, node.nodeId)
  assert.match(status.ip6, /:/)
  assert.ok(status.peers.every((entry) => /:/.test(entry.peer.ip6) && !('ip' in entry.peer)))
  const names = status.peers.map((entry) => entry.peer.name)
  assert.ok(names.includes(config.target), `peers: ${names.join(',')}`)
  assert.ok(names.includes(config.rustTarget), `peers: ${names.join(',')}`)
  assert.equal(node.peers().length, status.peers.length)
})

test('dials the Rust node and verifies the echo', async () => {
  const result = await echoOnce(config.rustTarget, config.rustPort)
  assert.equal(result.receivedBytes, config.bytes)
  assert.equal(result.sentHash, result.receivedHash)
})

test('dials a Node node and verifies the echo', async () => {
  const result = await echoOnce(config.target, config.targetEchoPort)
  assert.equal(result.receivedBytes, config.bytes)
  assert.equal(result.sentHash, result.receivedHash)
})

test('forwards a local port and whois names the requesting node', async () => {
  const forward = await node.forward(
    config.forwardPort,
    config.target,
    config.httpPort,
  )
  try {
    assert.equal(forward.port, config.forwardPort)
    const body = await getJson(
      `http://127.0.0.1:${config.forwardPort}/`,
      config.target,
      config.httpPort,
    )
    assert.equal(body.peer.name, node.name)
    assert.equal(body.peer.key, node.nodeId)
    assert.equal(body.peer.ip6, node.status().ip6)
    assert.match(body.peer.ip6, /:/)
    assert.equal(body.peer.has_ip, false)
    assert.equal(body.whois_error, null)
  } finally {
    forward.close()
  }
})

test('reaches the target through the HTTP CONNECT proxy', async () => {
  const proxyUrl = await node.proxy()
  assert.match(proxyUrl, /^http:\/\/[0-9a-f]+:[0-9a-f]+@127\.0\.0\.1:\d+$/)
  const body = parseBody(
    await httpProxyGet(proxyUrl, config.target, config.httpPort, '/'),
  )
  assert.equal(body.peer.name, node.name)
  assert.equal(body.peer.key, node.nodeId)
})

test('reaches the target through the SOCKS5 proxy', async () => {
  const proxyUrl = (await node.proxy()).replace(/^http:/, 'socks5h:')
  const body = parseBody(
    await socks5ProxyGet(proxyUrl, config.target, config.httpPort, '/'),
  )
  assert.equal(body.peer.name, node.name)
  assert.equal(body.peer.key, node.nodeId)
})

test('reports port_not_published for a port the peer does not publish', async () => {
  // The dial-time lookup can lag peers() by one map update; only not_found is
  // retried, and the decision must end as port_not_published.
  const error = await expectRefusal(
    () => node.dial(config.target, config.unpublishedPort),
    ['port_not_published'],
  )
  assert.equal(error.name, 'LatchetError')
  assert.equal(error.code, 'port_not_published')
  assert.ok(error.hint.length > 0)
})

test('waitClosed confirms write delivery while read side finishes independently', async () => {
  await waitForPeer(node, config.target)
  const stream = await node.dial(config.target, config.targetEchoPort)
  const chunks = []
  const ended = new Promise((resolve, reject) => {
    stream.on('data', (chunk) => chunks.push(chunk))
    stream.on('end', resolve)
    stream.on('error', reject)
  })
  stream.write('hello-wait-closed')
  stream.end()
  await stream.waitClosed()
  await ended
  assert.equal(Buffer.concat(chunks).toString(), 'hello-wait-closed')
})

test('closing a listener with a queued connection does not panic', async () => {
  const sdk = await loadSdk()
  const serverNode = await sdk.up({
    join: labJoinToken(),
    name: 'nodeqclsrv',
    ephemeral: true,
  })
  try {
    const server = await serverNode.listen(9198)
    await waitForPeer(node, serverNode.name)
    const conn = await node.dial(serverNode.name, 9198)
    await new Promise((r) => setTimeout(r, 200))
    await server.close()
    conn.destroy()
  } finally {
    await serverNode.shutdown()
  }
})

test('duplicate requested name assigns a numbered suffix', async () => {
  const sdk = await loadSdk()
  const base = `nodedup-${Date.now() % 100000}`
  const first = await sdk.up({ join: labJoinToken(), name: base, ephemeral: true })
  const second = await sdk.up({ join: labJoinToken(), name: base, ephemeral: true })
  try {
    assert.equal(first.name, base)
    assert.equal(second.name, `${base}-2`)
  } finally {
    await second.shutdown()
    await first.shutdown()
  }
})

test('reports PeerStatus.services and pings a reachable peer', async () => {
  await waitForPeer(node, config.target)
  const status = node.status()
  const entry = status.peers.find((p) => p.peer.name === config.target)
  assert.ok(entry, `peer ${config.target} not found in status()`)
  assert.ok(Array.isArray(entry.services))
  assert.ok(
    entry.services.some(
      (svc) => svc.proto === 'tcp' && svc.port === config.targetEchoPort,
    ),
    `expected tcp:${config.targetEchoPort} in ${JSON.stringify(entry.services)}`,
  )

  await node.ping(config.target)

  await assert.rejects(
    node.ping('does-not-exist'),
    (error) => error.name === 'LatchetError' && error.code === 'not_found',
  )
})

// A publication can reach this node's map after the peer itself does.
async function dialPublished(name, port) {
  await waitForPeer(node, name)
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await node.dial(name, port)
    } catch (error) {
      if (attempt === 40 || error.code !== 'port_not_published') {
        throw error
      }
      await new Promise((resolve) => setTimeout(resolve, 250))
    }
  }
}

function readToEnd(stream) {
  return new Promise((resolve, reject) => {
    const chunks = []
    stream.on('data', (chunk) => chunks.push(chunk))
    stream.on('end', () => resolve(Buffer.concat(chunks)))
    stream.on('error', reject)
  })
}

test('reading a broken connection reports peer_unreachable', async () => {
  const sdk = await loadSdk()
  const serverNode = await sdk.up({ join: labJoinToken(), name: 'nodecutsrv', ephemeral: true })
  const local = createServer((socket) => {
    socket.on('error', () => {})
    socket.write('part')
    // Break off only once the reader has the bytes.
    socket.once('data', () => socket.resetAndDestroy())
  })
  try {
    await new Promise((resolve) => local.listen(0, '127.0.0.1', resolve))
    await serverNode.expose(9319, `127.0.0.1:${local.address().port}`)
    const stream = await dialPublished(serverNode.name, 9319)
    stream.once('data', () => stream.write('k'))
    await assert.rejects(
      readToEnd(stream),
      (error) => error.code === 'peer_unreachable' && error.hint.length > 0,
    )
  } finally {
    local.close()
    await serverNode.shutdown()
  }
})

test('data written just before destroy() arrives in full, then a normal end', async () => {
  const sdk = await loadSdk()
  const serverNode = await sdk.up({ join: labJoinToken(), name: 'nodedropsrv', ephemeral: true })
  const payload = Buffer.alloc(config.bytes, 'x')
  try {
    const server = await serverNode.listen(9320)
    server.on('connection', (stream) => {
      stream.write(payload, () => stream.destroy())
    })
    const stream = await dialPublished(serverNode.name, 9320)
    const received = await readToEnd(stream)
    assert.equal(received.length, payload.length)
    assert.ok(received.equals(payload))
    stream.destroy()
    await server.close()
  } finally {
    await serverNode.shutdown()
  }
})

test('shuts down and refuses later calls', async () => {
  assert.equal(node.closed, false)
  await node.shutdown()
  assert.equal(node.closed, true)
  // listen() is asynchronous, so the refusal arrives as a rejected promise.
  await assert.rejects(
    node.listen(8000),
    (error) => error.name === 'LatchetError' && error.code === 'cancelled',
  )
  await node.shutdown()
})
