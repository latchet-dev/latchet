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

async function dialWithRetry(client, target, port, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    try {
      return await client.dial(target, port)
    } catch (error) {
      if (
        Date.now() >= deadline ||
        (error?.code !== 'not_found' && error?.code !== 'port_not_published')
      ) {
        throw error
      }
      await new Promise((resolve) => setTimeout(resolve, 250))
    }
  }
}

function createStreamReader(stream) {
  const chunks = []
  let ended = false
  let failed = null
  let waiter = null

  const wake = () => {
    if (waiter) {
      const resolve = waiter
      waiter = null
      resolve()
    }
  }

  stream.on('data', (chunk) => {
    chunks.push(chunk)
    wake()
  })
  stream.on('end', () => {
    ended = true
    wake()
  })
  stream.on('error', (error) => {
    failed = error
    wake()
  })

  const next = async () => {
    while (chunks.length === 0 && !ended && failed === null) {
      await new Promise((resolve) => {
        waiter = resolve
      })
    }
    if (chunks.length > 0) {
      return chunks.shift()
    }
    if (failed !== null) {
      throw failed
    }
    return null
  }

  return {
    async readExact(count) {
      const out = []
      let total = 0
      while (total < count) {
        const chunk = await next()
        if (chunk === null) {
          throw new Error(`stream ended after ${total} of ${count} bytes`)
        }
        if (total + chunk.length > count) {
          const need = count - total
          out.push(chunk.subarray(0, need))
          chunks.unshift(chunk.subarray(need))
          total += need
        } else {
          out.push(chunk)
          total += chunk.length
        }
      }
      return Buffer.concat(out)
    },
    async readToEnd() {
      const out = []
      for (;;) {
        const chunk = await next()
        if (chunk === null) {
          return Buffer.concat(out)
        }
        out.push(chunk)
      }
    },
  }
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

test('broken connection is not an end', async () => {
  const sdk = await loadSdk()
  const serverNode = await sdk.up({
    join: labJoinToken(),
    name: `nodecut-${Date.now() % 100000}`,
    ephemeral: true,
  })
  const local = createServer((socket) => {
    const reader = createStreamReader(socket)
    ;(async () => {
      try {
        // The node probes a published service without sending a byte.
        const how = await reader.readExact(1)
        socket.write('part')
        // Break off only when the reader has the bytes.
        await reader.readExact(1)
        if (how.toString() === 'b') {
          socket.resetAndDestroy()
        } else {
          socket.end()
        }
      } catch {
        socket.destroy()
      }
    })()
  })
  await new Promise((resolve, reject) => {
    local.once('error', reject)
    local.listen(0, '127.0.0.1', resolve)
  })
  const { port: localPort } = local.address()
  const overlayPort = Number(process.env.LATCHET_CUT_PORT ?? 9319)
  let exposed
  try {
    exposed = await serverNode.expose(overlayPort, `127.0.0.1:${localPort}`)
    await waitForPeer(node, serverNode.name)

    for (const how of ['e', 'b']) {
      const stream = await dialWithRetry(node, serverNode.name, overlayPort)
      const reader = createStreamReader(stream)
      try {
        stream.write(how)
        const got = await reader.readExact(4)
        assert.equal(got.toString(), 'part')
        stream.write('k')
        if (how === 'e') {
          const rest = await reader.readToEnd()
          assert.equal(rest.length, 0)
        } else {
          await assert.rejects(
            reader.readToEnd(),
            (error) =>
              error.name === 'LatchetError' &&
              error.code === 'peer_unreachable' &&
              error.hint.length > 0,
          )
        }
      } finally {
        stream.destroy()
      }
    }
  } finally {
    if (exposed) {
      exposed.close()
    }
    await new Promise((resolve) => local.close(resolve))
    await serverNode.shutdown()
  }
})

test('destroying a stream before end resets it instead of sending EOF', async () => {
  const sdk = await loadSdk()
  const serverNode = await sdk.up({
    join: labJoinToken(),
    name: `noderst-${Date.now() % 100000}`,
    ephemeral: true,
  })
  const overlayPort = Number(process.env.LATCHET_RESET_PORT ?? 9320)
  const listener = await serverNode.listen(overlayPort)
  const handled = []
  listener.on('connection', (stream) => {
    const reader = createStreamReader(stream)
    const work = (async () => {
      const how = await reader.readExact(1)
      stream.write('part')
      await reader.readExact(1)
      if (how.toString() === 'b') {
        stream.destroy()
      } else {
        stream.end()
        await stream.waitClosed()
      }
    })()
    handled.push(work)
  })

  try {
    await waitForPeer(node, serverNode.name)
    for (const how of ['e', 'b']) {
      const stream = await dialWithRetry(node, serverNode.name, overlayPort)
      const reader = createStreamReader(stream)
      try {
        stream.write(how)
        const got = await reader.readExact(4)
        assert.equal(got.toString(), 'part')
        stream.write('k')
        if (how === 'e') {
          const rest = await reader.readToEnd()
          assert.equal(rest.length, 0)
        } else {
          await assert.rejects(
            reader.readToEnd(),
            (error) =>
              error.name === 'LatchetError' &&
              error.code === 'peer_unreachable' &&
              error.hint.length > 0,
          )
        }
      } finally {
        stream.destroy()
      }
    }
    await Promise.all(handled)
  } finally {
    await listener.close()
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
