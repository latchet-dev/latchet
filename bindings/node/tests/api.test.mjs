// Unit tests for the public Node.js API. They need the native addon built
// (bindings/node/build.sh) but no network: everything here fails before the SDK
// connects, so the tests are safe to run anywhere.

import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdtempSync,
  readFileSync,
  rmSync,
} from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import util from 'node:util'
import assert from 'node:assert/strict'
import { test } from 'node:test'

import native from '../native.js'
import { withDeadline } from '../lab/harness.mjs'
import {
  maxUdpPayload,
  up,
  version,
  commit,
  Node,
  Server,
  PeerStream,
  UdpListener,
  UdpSocket,
  LatchetError,
} from '../index.js'

const packageJson = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
)

function withoutJoinEnvironment(run) {
  const saved = process.env.LATCHET_JOIN
  delete process.env.LATCHET_JOIN
  return run().finally(() => {
    if (saved === undefined) {
      delete process.env.LATCHET_JOIN
    } else {
      process.env.LATCHET_JOIN = saved
    }
  })
}

async function rejected(promise) {
  try {
    await promise
  } catch (error) {
    return error
  }
  assert.fail('the call was expected to fail')
}

test('the package exports its public surface', () => {
  assert.equal(typeof up, 'function')
  assert.equal(typeof version, 'string')
  assert.equal(version, packageJson.version)
  assert.equal(typeof commit, 'string')
  assert.ok(commit.length > 0)
  assert.equal(typeof Node, 'function')
  assert.equal(typeof Server, 'function')
  assert.equal(typeof PeerStream, 'function')
  assert.equal(typeof LatchetError, 'function')
  assert.equal(typeof native.NativeNode, 'function')
  assert.equal(native.addonVersion(), packageJson.version)
  assert.equal(native.addonCommit(), commit)
})

test('a node cannot be both ephemeral and keep a state directory', async () => {
  const error = await rejected(
    up({ ephemeral: true, stateDir: '/tmp/latchet-node-test-state' }),
  )
  assert.ok(error instanceof LatchetError)
  assert.equal(error.code, 'invalid_argument')
  assert.match(error.message, /ephemeral/)
  assert.ok(error.hint.length > 0)
})

// A bare up() used to start an ephemeral node, so a service that forgot
// stateDir got a new identity on every restart without being told.
test('a node without a state directory or ephemeral is refused', async () => {
  await withoutJoinEnvironment(async () => {
    for (const options of [undefined, {}, { name: 'api' }]) {
      const error = await rejected(up(options))
      assert.ok(error instanceof LatchetError)
      assert.equal(error.code, 'invalid_argument')
      assert.match(error.message, /state directory/)
      assert.equal(
        error.hint,
        'Pass a state directory, or choose ephemeral explicitly.',
      )
    }
  })
})

test('a non-ephemeral node needs a state directory', async () => {
  await withoutJoinEnvironment(async () => {
    const error = await rejected(up({ ephemeral: false }))
    assert.equal(error.code, 'invalid_argument')
    assert.match(error.message, /state directory|stateDir/)
    assert.ok(error.hint.length > 0)
  })
})

test('a bad node name fails before anything touches the network', async () => {
  await withoutJoinEnvironment(async () => {
    const error = await rejected(up({ ephemeral: true, name: 'Not A Name' }))
    assert.equal(error.code, 'invalid_name')
    assert.ok(error.hint.length > 0)
  })
})

test('a malformed join key has its own code', async () => {
  const error = await rejected(up({ ephemeral: true, join: 'not-a-token' }))
  assert.equal(error.code, 'invalid_join_token')
})

test('up() rejects a non-object argument', async () => {
  const error = await rejected(up('join-token'))
  assert.equal(error.code, 'invalid_argument')
})

test('LatchetError carries the protocol error fields', () => {
  const error = new LatchetError('policy_denied', 'denied', 'ask')
  assert.ok(error instanceof Error)
  assert.equal(error.name, 'LatchetError')
  assert.equal(error.code, 'policy_denied')
  assert.equal(error.message, 'denied')
  assert.equal(error.hint, 'ask')
})

// The node handle keeps the event broadcast alive, so a pending iterator would
// never finish by itself after shutdown. The wrapper has to close the event
// subscriptions first; this fake native object checks that contract without a
// network.
class FakeNativeEvents {
  constructor() {
    this.closed = false
    this.waiters = []
  }

  next() {
    if (this.closed) {
      return Promise.resolve(null)
    }
    return new Promise((resolve) => this.waiters.push(resolve))
  }

  close() {
    this.closed = true
    for (const resolve of this.waiters.splice(0)) {
      resolve(null)
    }
    return Promise.resolve()
  }
}

test('shutdown wakes a pending event iterator', async () => {
  const nativeEvents = new FakeNativeEvents()
  const nativeNode = {
    events: () => nativeEvents,
    shutdown: async () => {},
  }
  const node = new Node(nativeNode)
  const iterator = node.events()[Symbol.asyncIterator]()
  const pending = iterator.next()
  await node.shutdown()
  assert.deepEqual(await pending, { value: undefined, done: true })
  assert.equal(nativeEvents.closed, true)
  assert.equal(node.closed, true)
})

test('a refused call after shutdown is a LatchetError', async () => {
  const node = new Node({ shutdown: async () => {} })
  await node.shutdown()
  await assert.rejects(
    node.dial('db', 5432),
    (error) => error instanceof LatchetError && error.code === 'cancelled',
  )
})

function fakeUdpListener(overrides = {}) {
  const calls = { sendTo: [], close: 0 }
  const listener = {
    port: 5353,
    recvFrom: async () => null,
    sendTo: (peer, data) => calls.sendTo.push({ peer, data }),
    close: async () => {
      calls.close += 1
    },
    ...overrides,
  }
  return { listener, calls }
}

function fakeUdpSocket(overrides = {}) {
  const calls = { send: [], close: 0 }
  const socket = {
    peer: 'ab'.repeat(32),
    flowId: 0,
    send: (data) => calls.send.push(data),
    recv: async () => null,
    close: async () => {
      calls.close += 1
    },
    ...overrides,
  }
  return { socket, calls }
}

test('maxUdpPayload is the protocol datagram limit', () => {
  assert.equal(maxUdpPayload, 65_507)
})

test('bindUdp validates the port', async () => {
  const node = new Node({ bindUdp: async () => assert.fail('unreachable') })
  for (const port of [0, 65536, 1.5, '8000']) {
    await assert.rejects(
      node.bindUdp(port),
      (error) => error instanceof LatchetError && error.code === 'invalid_argument',
    )
  }
})

test('dialUdp validates the target and the port', async () => {
  const node = new Node({ dialUdp: async () => assert.fail('unreachable') })
  await assert.rejects(
    node.dialUdp('', 5353),
    (error) => error.code === 'invalid_argument',
  )
  await assert.rejects(
    node.dialUdp('db', 0),
    (error) => error.code === 'invalid_argument',
  )
})

test('sendTo rejects an oversized datagram before it reaches the network', async () => {
  const { listener: nativeListener, calls } = fakeUdpListener()
  const node = new Node({ bindUdp: async () => nativeListener })
  const listener = await node.bindUdp(5353)
  assert.throws(
    () => listener.sendTo({ key: 'ab' }, Buffer.alloc(maxUdpPayload + 1)),
    (error) => error instanceof LatchetError && error.code === 'frame_too_large',
  )
  assert.equal(calls.sendTo.length, 0)
  listener.sendTo({ key: 'ab' }, Buffer.alloc(maxUdpPayload))
  assert.equal(calls.sendTo.length, 1)
  assert.equal(calls.sendTo[0].peer, 'ab')
  assert.equal(calls.sendTo[0].data.length, maxUdpPayload)
})

test('UdpSocket.send rejects an oversized datagram', async () => {
  const { socket: nativeSocket, calls } = fakeUdpSocket()
  const node = new Node({ dialUdp: async () => nativeSocket })
  const socket = await node.dialUdp('db', 5353)
  assert.equal(socket.peer, nativeSocket.peer)
  assert.equal(socket.flowId, 0)
  assert.throws(
    () => socket.send(Buffer.alloc(maxUdpPayload + 1)),
    (error) => error instanceof LatchetError && error.code === 'frame_too_large',
  )
  assert.equal(calls.send.length, 0)
  socket.send(new Uint8Array([1, 2, 3]))
  assert.equal(calls.send.length, 1)
})

test('recvFrom, recv and close follow the datagram lifecycle', async () => {
  const peer = { key: 'ab'.repeat(32), name: 'db', tags: ['db'], ip6: 'fd81:a0f3:8d5a::7' }
  const { listener: nativeListener, calls: listenerCalls } = fakeUdpListener({
    recvFrom: async () => ({ data: Buffer.from('ping'), peer }),
  })
  const { socket: nativeSocket, calls: socketCalls } = fakeUdpSocket({
    recv: async () => Buffer.from('pong'),
  })
  const node = new Node({
    bindUdp: async () => nativeListener,
    dialUdp: async () => nativeSocket,
    shutdown: async () => {},
  })
  const listener = await node.bindUdp(5353)
  const datagram = await listener.recvFrom()
  assert.equal(datagram.data.toString(), 'ping')
  assert.deepEqual(datagram.peer, peer)
  await listener.close()
  assert.equal(listener.closed, true)
  assert.equal(listenerCalls.close, 1)

  const socket = await node.dialUdp('db', 5353)
  assert.equal((await socket.recv()).toString(), 'pong')
  await socket.close()
  assert.equal(socket.closed, true)
  assert.equal(socketCalls.close, 1)
  assert.throws(
    () => socket.send(Buffer.from('x')),
    (error) => error.code === 'cancelled',
  )
  await node.shutdown()
})

test('shutdown closes the UDP listeners and sockets it handed out', async () => {
  const { listener: nativeListener, calls: listenerCalls } = fakeUdpListener()
  const { socket: nativeSocket, calls: socketCalls } = fakeUdpSocket()
  let shutdowns = 0
  const node = new Node({
    bindUdp: async () => nativeListener,
    dialUdp: async () => nativeSocket,
    shutdown: async () => {
      shutdowns += 1
    },
  })
  await node.bindUdp(5353)
  await node.dialUdp('db', 5353)
  await node.shutdown()
  assert.equal(listenerCalls.close, 1)
  assert.equal(socketCalls.close, 1)
  assert.equal(shutdowns, 1)
})

test('a datagram payload must be a buffer', async () => {
  const { listener: nativeListener } = fakeUdpListener()
  const node = new Node({ bindUdp: async () => nativeListener })
  const listener = await node.bindUdp(5353)
  assert.throws(
    () => listener.sendTo({ key: 'ab' }, 'ping'),
    (error) => error.code === 'invalid_argument',
  )
  assert.throws(
    () => listener.sendTo(42, Buffer.from('ping')),
    (error) => error.code === 'invalid_argument',
  )
})

function fakeRoute() {
  return {
    name: 'crm-db',
    via: 'connector1',
    targets: ['10.20.0.5', '10.20.0.0/24', '*.corp.internal'],
    ports: ['tcp:5432', 'tcp:8080', 'udp:9300'],
  }
}

test('dialVia and dialUdpVia validate the router, target and port', async () => {
  let calls = 0
  const node = new Node({
    dialVia: async () => {
      calls += 1
    },
    dialUdpVia: async () => {
      calls += 1
    },
  })
  await assert.rejects(
    node.dialVia('', '10.20.0.5', 5432),
    (error) => error.code === 'invalid_argument',
  )
  await assert.rejects(
    node.dialVia('connector1', '', 5432),
    (error) => error.code === 'invalid_argument',
  )
  await assert.rejects(
    node.dialVia('connector1', '10.20.0.5', 0),
    (error) => error.code === 'invalid_argument',
  )
  await assert.rejects(
    node.dialUdpVia('', '10.20.0.7', 9300),
    (error) => error.code === 'invalid_argument',
  )
  await assert.rejects(
    node.dialUdpVia('connector1', '', 9300),
    (error) => error.code === 'invalid_argument',
  )
  assert.equal(calls, 0)
})

test('dialVia returns a stream and dialUdpVia a tracked socket', async () => {
  const streamCalls = []
  const { socket: nativeSocket, calls: socketCalls } = fakeUdpSocket()
  let shutdowns = 0
  const node = new Node({
    dialVia: async (router, target, port) => {
      streamCalls.push({ router, target, port })
      return { peer: null }
    },
    dialUdpVia: async (router, target, port) => {
      streamCalls.push({ router, target, port })
      return nativeSocket
    },
    shutdown: async () => {
      shutdowns += 1
    },
  })
  const stream = await node.dialVia('connector1', '10.20.0.5', 5432)
  assert.ok(stream instanceof PeerStream)
  const socket = await node.dialUdpVia('connector1', '10.20.0.7', 9300)
  assert.ok(socket instanceof UdpSocket)
  assert.deepEqual(streamCalls, [
    { router: 'connector1', target: '10.20.0.5', port: 5432 },
    { router: 'connector1', target: '10.20.0.7', port: 9300 },
  ])
  await node.shutdown()
  assert.equal(socketCalls.close, 1)
  assert.equal(shutdowns, 1)
})

test('routes returns the compiled routes of the node', () => {
  const route = fakeRoute()
  let shutdowns = 0
  const node = new Node({
    routes: () => [route],
    shutdown: async () => {
      shutdowns += 1
    },
  })
  const routes = node.routes()
  assert.equal(routes.length, 1)
  assert.equal(routes[0].name, 'crm-db')
  assert.equal(routes[0].via, 'connector1')
  assert.deepEqual(routes[0].ports, ['tcp:5432', 'tcp:8080', 'udp:9300'])
  void shutdowns
})

test('mintJoinToken validates its arguments before minting', async () => {
  const calls = []
  const node = new Node({
    mintChildKey: async (tags, ttlSeconds, maxUses) => {
      calls.push({ tags, ttlSeconds, maxUses })
      return { token: 'latchet1.minted', keyId: 'k1', expiresAt: 1700000000 }
    },
  })
  const token = await node.mintJoinToken(['db'], 60)
  assert.equal(token, 'latchet1.minted')
  assert.deepEqual(calls, [{ tags: ['db'], ttlSeconds: 60, maxUses: 1 }])
  await assert.rejects(
    node.mintJoinToken([], 60),
    (error) => error.code === 'invalid_argument',
  )
  await assert.rejects(
    node.mintJoinToken(['db'], 0),
    (error) => error.code === 'invalid_argument',
  )
  await assert.rejects(
    node.mintJoinToken(['db'], 60, 0),
    (error) => error.code === 'invalid_argument',
  )
  assert.equal(calls.length, 1)
})

test('mintChildKey redacts token and revokeChildKey forwards keyId to native', async () => {
  const mintedCalls = []
  const revokedCalls = []
  const node = new Node({
    mintChildKey: async (tags, ttlSeconds, maxUses) => {
      mintedCalls.push({ tags, ttlSeconds, maxUses })
      return { token: 'latchet1.super-secret', keyId: 'k42', expiresAt: 1700000000 }
    },
    revokeChildKey: async (keyId) => {
      revokedCalls.push(keyId)
    },
  })

  const key = await node.mintChildKey(['agent'], 300)
  assert.equal(key.token, 'latchet1.super-secret')
  assert.equal(key.keyId, 'k42')
  assert.equal(key.expiresAt, 1700000000)
  assert.ok(!String(key).includes('super-secret'))
  assert.ok(String(key).includes('<redacted>'))
  assert.ok(String(key).includes('k42'))

  // mintJoinToken delegates to mintChildKey.
  const token = await node.mintJoinToken(['agent'], 300, 1)
  assert.equal(token, 'latchet1.super-secret')
  assert.equal(mintedCalls.length, 2)

  // String keyId reaches native revokeChildKey (format validated in latchet-core).
  await node.revokeChildKey('k42')
  assert.deepEqual(revokedCalls, ['k42'])

  // Non-string keyId is rejected before native call.
  for (const bad of [null, undefined, 42]) {
    await assert.rejects(
      node.revokeChildKey(bad),
      (error) => error.code === 'invalid_argument',
    )
  }
  assert.deepEqual(revokedCalls, ['k42'])
})

test('withDeadline rejects when a phase stalls and passes a live one', async () => {
  const started = Date.now()
  await assert.rejects(
    withDeadline(new Promise(() => {}), 50, 'shutdown'),
    (error) => error.code === 'timeout' && error.phase === 'shutdown',
  )
  assert.ok(Date.now() - started >= 40, 'the deadline was not honoured')
  assert.equal(
    await withDeadline(Promise.resolve('finished'), 1000, 'dial'),
    'finished',
  )
})

test('the Node dial probe fails instead of hanging', () => {
  const source = readFileSync(
    new URL('../lab/node-lab.mjs', import.meta.url),
    'utf8',
  )
  // The probe's three phases (dial, transfer, shutdown) must carry deadlines;
  // without them a stalled SDK call turns a lab scenario into an 18-minute hang
  // that names no step. The dial phase also retries transient errors, so the
  // call may span several lines.
  const deadlines = source.match(/withDeadline\(/g) ?? []
  assert.ok(
    deadlines.length >= 3,
    `expected a deadline on dial, transfer and shutdown, found ${deadlines.length}`,
  )
  for (const phase of ['dial', 'transfer', 'shutdown']) {
    assert.ok(source.includes(`'${phase}'`), `the ${phase} phase is not named`)
  }
})

test('the loader explains a package without an addon', () => {
  const directory = mkdtempSync(join(tmpdir(), 'latchet-node-loader-'))
  try {
    for (const file of ['index.js', 'index.d.ts', 'native.js', 'package.json']) {
      copyFileSync(
        new URL(`../${file}`, import.meta.url),
        join(directory, file),
      )
    }
    const result = spawnSync(
      process.execPath,
      ['-e', `require(${JSON.stringify(join(directory, 'index.js'))})`],
      { encoding: 'utf8', env: { ...process.env, LATCHET_NODE_ADDON: '' } },
    )
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /native addon .* was not found/)

    const winArm = spawnSync(
      process.execPath,
      [
        '-e',
        `Object.defineProperty(process, 'platform', { value: 'win32' }); Object.defineProperty(process, 'arch', { value: 'arm64' }); require(${JSON.stringify(join(directory, 'index.js'))})`,
      ],
      { encoding: 'utf8', env: { ...process.env, LATCHET_NODE_ADDON: '' } },
    )
    assert.notEqual(winArm.status, 0)
    assert.match(winArm.stderr, /native addon for win32-arm64-msvc was not found/)
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
})

test('the type declarations type nothing as any', () => {
  const text = readFileSync(new URL('../index.d.ts', import.meta.url), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/.*$/gm, '')
  assert.ok(!/\bany\b/.test(text), 'index.d.ts must not use any')
})

test('events map path_changed fallbackReason, udp_drop peer/port, and shutdown_incomplete bytes', async () => {
  const peerKey = 'ab'.repeat(32)
  const queue = [
    { kind: 'path_changed', peer: peerKey, path: 'direct', rttMs: 6, fallbackReason: null },
    { kind: 'path_changed', peer: peerKey, path: 'relay-tcp:r1', rttMs: 28, fallbackReason: 'udp_blocked' },
    { kind: 'udp_drop', reason: 'udp_receive_dropped', peer: peerKey, port: 5353, ts: 1700000001 },
    { kind: 'shutdown_incomplete', undeliveredBytes: 2048, streams: 1 },
  ]
  let idx = 0
  const nativeEvents = {
    next: () => Promise.resolve(idx < queue.length ? queue[idx++] : null),
    close: () => Promise.resolve(),
  }
  const node = new Node({
    events: () => nativeEvents,
    shutdown: async () => {},
  })

  const received = []
  for await (const event of node.events()) {
    received.push(event)
  }

  assert.equal(received.length, 4)
  assert.deepEqual(received[0], {
    type: 'path_changed',
    peer: peerKey,
    path: 'direct',
    rttMs: 6,
  })
  assert.equal('fallbackReason' in received[0], false)

  assert.deepEqual(received[1], {
    type: 'path_changed',
    peer: peerKey,
    path: 'relay-tcp:r1',
    rttMs: 28,
    fallbackReason: 'udp_blocked',
  })

  assert.deepEqual(received[2], {
    type: 'udp_drop',
    reason: 'udp_receive_dropped',
    peer: peerKey,
    port: 5353,
    ts: 1700000001,
  })

  assert.deepEqual(received[3], {
    type: 'shutdown_incomplete',
    undeliveredBytes: 2048,
    streams: 1,
  })
})

test('up() validates router option and Node exposes setRouter/isRouter', async () => {
  const bad = await rejected(up({ ephemeral: true, router: 'yes' }))
  assert.ok(bad instanceof LatchetError)
  assert.equal(bad.code, 'invalid_argument')

  let routerEnabled = false
  const node = new Node({
    isRouter: () => routerEnabled,
    setRouter: (enabled) => {
      routerEnabled = enabled
    },
    shutdown: async () => {},
  })
  assert.equal(node.isRouter(), false)
  node.setRouter(true)
  assert.equal(node.isRouter(), true)
  node.setRouter(false)
  assert.equal(node.isRouter(), false)

  assert.throws(
    () => node.setRouter('true'),
    (error) => error instanceof LatchetError && error.code === 'invalid_argument',
  )

  await node.shutdown()
  assert.throws(
    () => node.setRouter(true),
    (error) => error instanceof LatchetError && error.code === 'cancelled',
  )
})

function startHttpServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler)
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address()
      resolve({
        server,
        port: addr.port,
        close: () =>
          new Promise((done) => {
            server.closeAllConnections?.()
            server.close(() => done())
          }),
      })
    })
  })
}

// Minimal local HTTP CONNECT proxy that mirrors latchet-core's token auth and
// refusal responses, routing virtual hostnames to local test servers.
function startConnectProxy({ token, routes = {}, refusals = {} }) {
  const expectedAuth = `Basic ${Buffer.from(`latchet:${token}`).toString('base64')}`
  const seenConnects = []
  const openSockets = new Set()

  const server = net.createServer((clientSocket) => {
    openSockets.add(clientSocket)
    clientSocket.once('close', () => openSockets.delete(clientSocket))

    let buffer = Buffer.alloc(0)
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk])
      const end = buffer.indexOf('\r\n\r\n')
      if (end < 0) {
        return
      }
      clientSocket.off('data', onData)
      const head = buffer.subarray(0, end).toString('latin1')
      const leftover = buffer.subarray(end + 4)
      const lines = head.split('\r\n')
      const firstLine = lines[0] || ''
      const match = /^CONNECT\s+([^\s]+)\s+HTTP\/1\.[01]$/.exec(firstLine)
      if (!match) {
        clientSocket.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n')
        return
      }
      const target = match[1]
      const authLine = lines.find((line) =>
        line.toLowerCase().startsWith('proxy-authorization:'),
      )
      const authValue = authLine ? authLine.slice(authLine.indexOf(':') + 1).trim() : ''
      if (authValue !== expectedAuth) {
        clientSocket.end(
          'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="latchet"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n',
        )
        return
      }
      seenConnects.push(target)

      if (refusals[target]) {
        const { status, reason, message, hint } = refusals[target]
        const body = `Latchet could not open ${target}.\n${message}\n${hint}\n`
        clientSocket.end(
          `HTTP/1.1 ${status} ${reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
        )
        return
      }

      const mappedPort = routes[target]
      if (!mappedPort) {
        const body = `Latchet could not open ${target}.\n${target} is not a node in this network.\nCheck the name against node.status().\n`
        clientSocket.end(
          `HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
        )
        return
      }

      const upstream = net.connect({ host: '127.0.0.1', port: mappedPort }, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        if (leftover.length > 0) {
          upstream.write(leftover)
        }
        clientSocket.pipe(upstream)
        upstream.pipe(clientSocket)
      })
      openSockets.add(upstream)
      upstream.once('close', () => openSockets.delete(upstream))
      upstream.once('error', () => clientSocket.destroy())
      clientSocket.once('error', () => upstream.destroy())
    }
    clientSocket.on('data', onData)
  })

  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address()
      resolve({
        port,
        httpUrl: `http://latchet:${token}@127.0.0.1:${port}`,
        socks5Url: `socks5h://latchet:${token}@127.0.0.1:${port}`,
        seenConnects,
        close: () =>
          new Promise((done) => {
            for (const s of openSockets) {
              s.destroy()
            }
            server.close(() => done())
          }),
      })
    })
  })
}

function makeFakeProxyNode(proxy) {
  let proxyStarts = 0
  let proxyCloses = 0
  const node = new Node({
    proxy: async () => {
      proxyStarts += 1
      return {
        httpUrl: proxy.httpUrl,
        socks5Url: proxy.socks5Url,
        port: proxy.port,
        close: () => {
          proxyCloses += 1
        },
      }
    },
    shutdown: async () => {},
  })
  return {
    node,
    get proxyStarts() {
      return proxyStarts
    },
    get proxyCloses() {
      return proxyCloses
    },
  }
}

test('socks5Proxy() shares one cached NativeProxy with proxy(), httpAgent(), and fetch()', async () => {
  const token = 'secret-shared-proxy-token-987654'
  const upstream = await startHttpServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: true, path: req.url }))
  })
  const proxy = await startConnectProxy({
    token,
    routes: { 'llm.latchet.internal:8080': upstream.port },
  })
  const harness = makeFakeProxyNode(proxy)
  try {
    // Concurrent calls should only start one NativeProxy.
    const [httpUrl, socks5Url, agent] = await Promise.all([
      harness.node.proxy(),
      harness.node.socks5Proxy(),
      harness.node.httpAgent(),
    ])
    assert.equal(httpUrl, proxy.httpUrl)
    assert.equal(socks5Url, proxy.socks5Url)
    assert.equal(new URL(httpUrl).port, new URL(socks5Url).port)
    assert.equal(harness.proxyStarts, 1)
    assert.ok(agent instanceof http.Agent)

    const response = await harness.node.fetch(
      'http://llm.latchet.internal:8080/v1/models',
    )
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { ok: true, path: '/v1/models' })
    assert.equal(harness.proxyStarts, 1)

    await harness.node.shutdown()
    assert.equal(harness.proxyCloses, 1)
    await assert.rejects(
      harness.node.socks5Proxy(),
      (error) => error instanceof LatchetError && error.code === 'cancelled',
    )
    await assert.rejects(
      harness.node.httpAgent(),
      (error) => error instanceof LatchetError && error.code === 'cancelled',
    )
    await assert.rejects(
      harness.node.fetch('http://llm.latchet.internal:8080/v1/models'),
      (error) => error instanceof LatchetError && error.code === 'cancelled',
    )
  } finally {
    await proxy.close()
    await upstream.close()
  }
})

test('node.fetch() supports string, URL, Request, Headers, streaming bodies, and bound fetch without mutating globals', async () => {
  const token = 'secret-fetch-token-12345'
  const upstream = await startHttpServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) {
      chunks.push(chunk)
    }
    const body = Buffer.concat(chunks).toString('utf8')
    if (req.url === '/stream-out') {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.write('chunk-1:')
      setTimeout(() => {
        res.end('chunk-2')
      }, 10)
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(
      JSON.stringify({
        method: req.method,
        url: req.url,
        custom: req.headers['x-custom'],
        contentType: req.headers['content-type'],
        body,
      }),
    )
  })
  const directServer = await startHttpServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('direct-public-ok')
  })
  const proxy = await startConnectProxy({
    token,
    routes: { 'llm.latchet.internal:8080': upstream.port },
  })
  const { node } = makeFakeProxyNode(proxy)
  const originalGlobalFetch = globalThis.fetch
  const originalHttpGlobalAgent = http.globalAgent
  const originalHttpsGlobalAgent = https.globalAgent

  try {
    // Bound fetch (e.g. createOpenAI({ fetch: node.fetch.bind(node) }))
    const boundFetch = node.fetch.bind(node)
    const r1 = await boundFetch('http://llm.latchet.internal:8080/v1/chat', {
      method: 'POST',
      headers: new Headers({ 'x-custom': 'alpha', 'content-type': 'application/json' }),
      body: JSON.stringify({ prompt: 'hi' }),
    })
    assert.equal(r1.status, 200)
    assert.equal(r1.url, 'http://llm.latchet.internal:8080/v1/chat')
    assert.equal(r1.redirected, false)
    assert.deepEqual(await r1.json(), {
      method: 'POST',
      url: '/v1/chat',
      custom: 'alpha',
      contentType: 'application/json',
      body: '{"prompt":"hi"}',
    })

    // URL input + ReadableStream request body
    const streamBody = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('hello '))
        controller.enqueue(new TextEncoder().encode('stream'))
        controller.close()
      },
    })
    const r2 = await node.fetch(
      new URL('http://llm.latchet.internal:8080/v1/upload'),
      {
        method: 'POST',
        headers: { 'x-custom': 'beta' },
        body: streamBody,
      },
    )
    assert.deepEqual(await r2.json(), {
      method: 'POST',
      url: '/v1/upload',
      custom: 'beta',
      body: 'hello stream',
    })

    // Request input + streaming response body
    const reqObj = new Request('http://llm.latchet.internal:8080/stream-out', {
      headers: { 'x-custom': 'gamma' },
    })
    const r3 = await node.fetch(reqObj)
    assert.equal(await r3.text(), 'chunk-1:chunk-2')

    // Global fetch and global agents are untouched and still reach direct servers.
    assert.equal(globalThis.fetch, originalGlobalFetch)
    assert.equal(http.globalAgent, originalHttpGlobalAgent)
    assert.equal(https.globalAgent, originalHttpsGlobalAgent)
    const directRes = await globalThis.fetch(`http://127.0.0.1:${directServer.port}/`)
    assert.equal(await directRes.text(), 'direct-public-ok')
  } finally {
    await node.shutdown()
    await proxy.close()
    await upstream.close()
    await directServer.close()
  }
})

test('node.fetch() handles redirect modes, strips Authorization/Cookie cross-origin, and refuses non-HTTP schemes', async () => {
  const token = 'secret-redirect-token-54321'
  const originA = await startHttpServer((req, res) => {
    if (req.url === '/to-same') {
      res.writeHead(302, { location: '/landed' })
      res.end()
      return
    }
    if (req.url === '/to-other') {
      res.writeHead(302, { location: 'http://other.latchet.internal:8080/landed' })
      res.end()
      return
    }
    if (req.url === '/to-file') {
      res.writeHead(302, { location: 'file:///etc/passwd' })
      res.end()
      return
    }
    if (req.url === '/post-303') {
      res.writeHead(303, { location: '/landed' })
      res.end()
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(
      JSON.stringify({
        origin: 'a',
        method: req.method,
        authorization: req.headers.authorization ?? null,
        cookie: req.headers.cookie ?? null,
      }),
    )
  })
  const originB = await startHttpServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(
      JSON.stringify({
        origin: 'b',
        method: req.method,
        authorization: req.headers.authorization ?? null,
        cookie: req.headers.cookie ?? null,
      }),
    )
  })
  const proxy = await startConnectProxy({
    token,
    routes: {
      'app.latchet.internal:8080': originA.port,
      'other.latchet.internal:8080': originB.port,
    },
  })
  const { node } = makeFakeProxyNode(proxy)

  try {
    // Non-HTTP schemes are refused before touching the proxy.
    for (const badUrl of ['file:///etc/passwd', 'ftp://example.com/a', 'data:text/plain,hi']) {
      await assert.rejects(
        node.fetch(badUrl),
        (error) => error instanceof LatchetError && error.code === 'invalid_argument',
      )
    }

    // Same-origin redirect preserves Authorization and Cookie.
    const sameRes = await node.fetch('http://app.latchet.internal:8080/to-same', {
      headers: { authorization: 'Bearer tok', cookie: 'sid=1' },
    })
    assert.equal(sameRes.redirected, true)
    assert.equal(sameRes.url, 'http://app.latchet.internal:8080/landed')
    assert.deepEqual(await sameRes.json(), {
      origin: 'a',
      method: 'GET',
      authorization: 'Bearer tok',
      cookie: 'sid=1',
    })

    // Cross-origin redirect strips Authorization and Cookie.
    const crossRes = await node.fetch('http://app.latchet.internal:8080/to-other', {
      headers: { authorization: 'Bearer tok', cookie: 'sid=1' },
    })
    assert.equal(crossRes.redirected, true)
    assert.equal(crossRes.url, 'http://other.latchet.internal:8080/landed')
    assert.deepEqual(await crossRes.json(), {
      origin: 'b',
      method: 'GET',
      authorization: null,
      cookie: null,
    })

    // 303 switches POST to GET.
    const post303 = await node.fetch('http://app.latchet.internal:8080/post-303', {
      method: 'POST',
      body: 'payload',
    })
    assert.equal((await post303.json()).method, 'GET')

    // redirect: 'manual' returns 302 untouched.
    const manualRes = await node.fetch('http://app.latchet.internal:8080/to-other', {
      redirect: 'manual',
    })
    assert.equal(manualRes.status, 302)
    assert.equal(
      manualRes.headers.get('location'),
      'http://other.latchet.internal:8080/landed',
    )

    // redirect: 'error' rejects.
    await assert.rejects(
      node.fetch('http://app.latchet.internal:8080/to-other', { redirect: 'error' }),
      (error) => error instanceof TypeError,
    )

    // Redirect to non-HTTP scheme is refused.
    await assert.rejects(
      node.fetch('http://app.latchet.internal:8080/to-file'),
      (error) => error instanceof LatchetError && error.code === 'invalid_argument',
    )
  } finally {
    await node.shutdown()
    await proxy.close()
    await originA.close()
    await originB.close()
  }
})

test('node.fetch() honours AbortSignal before and during a request', async () => {
  const token = 'secret-abort-token'
  const slowServer = await startHttpServer((req, res) => {
    const timer = setTimeout(() => {
      res.writeHead(200)
      res.end('too-late')
    }, 5000)
    timer.unref()
  })
  const proxy = await startConnectProxy({
    token,
    routes: { 'slow.latchet.internal:8080': slowServer.port },
  })
  const { node } = makeFakeProxyNode(proxy)

  try {
    const preAborted = new AbortController()
    preAborted.abort(new Error('already-aborted'))
    await assert.rejects(
      node.fetch('http://slow.latchet.internal:8080/', { signal: preAborted.signal }),
      (error) => error.message === 'already-aborted',
    )

    const inFlight = new AbortController()
    setTimeout(() => inFlight.abort(new Error('cancelled-in-flight')), 30)
    await assert.rejects(
      node.fetch('http://slow.latchet.internal:8080/', { signal: inFlight.signal }),
      (error) => error.message === 'cancelled-in-flight',
    )
  } finally {
    await node.shutdown()
    await proxy.close()
    await slowServer.close()
  }
})

test('node.httpAgent() and node.fetch() ignore host HTTP_PROXY and HTTPS_PROXY, map proxy refusals, redact tokens, and destroy sockets on shutdown', async () => {
  const token = 'super-secret-proxy-token-never-log'
  const upstream = await startHttpServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('via-latchet-proxy')
  })
  const proxy = await startConnectProxy({
    token,
    routes: { 'api.latchet.internal:8080': upstream.port },
    refusals: {
      'denied.latchet.internal:8080': {
        status: 403,
        reason: 'Forbidden',
        message: 'The policy does not allow this access.',
        hint: 'Ask an administrator to allow this access in the policy.',
      },
      'missing.latchet.internal:8080': {
        status: 404,
        reason: 'Not Found',
        message: 'missing.latchet.internal is not a node in this network.',
        hint: 'Check the name against node.status().',
      },
      'closedport.latchet.internal:8080': {
        status: 502,
        reason: 'Port Not Published',
        message: 'The destination does not publish that port.',
        hint: 'Publish that port on the destination node and retry.',
      },
      'offline.latchet.internal:8080': {
        status: 502,
        reason: 'Peer Unreachable',
        message: 'The peer could not be reached.',
        hint: 'Check that the peer is online and a relay is reachable, then retry.',
      },
      'slowpeer.latchet.internal:8080': {
        status: 504,
        reason: 'Gateway Timeout',
        message: 'The operation timed out.',
        hint: 'Check connectivity and retry with a suitable deadline.',
      },
    },
  })
  const { node } = makeFakeProxyNode(proxy)

  const savedHttpProxy = process.env.HTTP_PROXY
  const savedHttpsProxy = process.env.HTTPS_PROXY
  process.env.HTTP_PROXY = 'http://127.0.0.1:1'
  process.env.HTTPS_PROXY = 'http://127.0.0.1:1'

  try {
    const agent = await node.httpAgent()
    // Token must never appear in util.inspect() or enumerable properties.
    assert.ok(!util.inspect(agent).includes(token))
    assert.ok(!JSON.stringify(Object.keys(agent)).includes(token))

    // Works with node:http.request even when host HTTP_PROXY points to a dead port.
    const body = await new Promise((resolve, reject) => {
      const req = http.request(
        'http://api.latchet.internal:8080/ping',
        { agent },
        (res) => {
          const chunks = []
          res.on('data', (c) => chunks.push(c))
          res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
        },
      )
      req.once('error', reject)
      req.end()
    })
    assert.equal(body, 'via-latchet-proxy')

    const pooledSockets = Object.values(agent.freeSockets).flat()
    assert.ok(pooledSockets.length >= 1, 'expected pooled keep-alive socket on agent')
    const closedAll = Promise.all(
      pooledSockets.map(
        (socket) =>
          socket.closed
            ? Promise.resolve()
            : new Promise((resolve) => socket.once('close', resolve)),
      ),
    )

    // node.fetch() also ignores host HTTP_PROXY.
    const fetchRes = await node.fetch('http://api.latchet.internal:8080/ping')
    assert.equal(await fetchRes.text(), 'via-latchet-proxy')

    // Verify refusal status codes map to structured LatchetError without leaking token.
    const expectedRefusals = [
      ['http://denied.latchet.internal:8080/', 'policy_denied'],
      ['http://missing.latchet.internal:8080/', 'not_found'],
      ['http://closedport.latchet.internal:8080/', 'port_not_published'],
      ['http://offline.latchet.internal:8080/', 'peer_unreachable'],
      ['http://slowpeer.latchet.internal:8080/', 'timeout'],
    ]
    for (const [url, expectedCode] of expectedRefusals) {
      const error = await rejected(node.fetch(url))
      assert.ok(error instanceof LatchetError, `expected LatchetError for ${url}`)
      assert.equal(error.code, expectedCode)
      assert.ok(error.hint.length > 0)
      assert.ok(!error.message.includes(token))
      assert.ok(!error.hint.includes(token))
      assert.ok(!(error.stack || '').includes(token))
    }

    await node.shutdown()
    for (const socket of pooledSockets) {
      assert.equal(socket.destroyed, true, 'shutdown() must destroy pooled sockets')
    }
    await closedAll
    const freeAfter = Object.values(agent.freeSockets).reduce(
      (sum, list) => sum + list.length,
      0,
    )
    assert.equal(freeAfter, 0, 'shutdown() must clear pooled sockets')
  } finally {
    if (savedHttpProxy === undefined) {
      delete process.env.HTTP_PROXY
    } else {
      process.env.HTTP_PROXY = savedHttpProxy
    }
    if (savedHttpsProxy === undefined) {
      delete process.env.HTTPS_PROXY
    } else {
      process.env.HTTPS_PROXY = savedHttpsProxy
    }
    await node.shutdown()
    await proxy.close()
    await upstream.close()
  }
})

test('node.httpAgent({ protocol: "https:" }) tunnels TLS over HTTP CONNECT for node:https.request', async () => {
  // Generate a self-signed certificate using openssl so we test a real TLS handshake over CONNECT.
  const dir = mkdtempSync(join(tmpdir(), 'latchet-node-tls-'))
  const keyPath = join(dir, 'key.pem')
  const certPath = join(dir, 'cert.pem')
  const openssl = spawnSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=tls.latchet.internal',
      '-addext',
      'subjectAltName=DNS:tls.latchet.internal',
    ],
    { encoding: 'utf8' },
  )
  assert.equal(openssl.status, 0, `openssl failed: ${openssl.stderr}`)
  const key = readFileSync(keyPath)
  const cert = readFileSync(certPath)

  const tlsServer = await new Promise((resolve, reject) => {
    const server = https.createServer({ key, cert }, (req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`tls-ok:${req.url}`)
    })
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        close: () =>
          new Promise((done) => {
            server.closeAllConnections?.()
            server.close(() => done())
          }),
      })
    })
  })

  const token = 'secret-tls-token-777'
  const proxy = await startConnectProxy({
    token,
    routes: {
      'tls.latchet.internal:443': tlsServer.port,
      'tls.latchet.internal:8443': tlsServer.port,
    },
  })
  const { node } = makeFakeProxyNode(proxy)

  try {
    const httpsAgent = await node.httpAgent({ protocol: 'https:', ca: cert })
    assert.ok(httpsAgent instanceof https.Agent)
    assert.ok(!util.inspect(httpsAgent).includes(token))

    const reply443 = await new Promise((resolve, reject) => {
      const req = https.request(
        'https://tls.latchet.internal/hello',
        { agent: httpsAgent },
        (res) => {
          const chunks = []
          res.on('data', (c) => chunks.push(c))
          res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
        },
      )
      req.once('error', reject)
      req.end()
    })
    assert.equal(reply443, 'tls-ok:/hello')
    assert.ok(proxy.seenConnects.includes('tls.latchet.internal:443'))

    // Default agent (no protocol option) also handles https.request with explicit port.
    const defaultAgent = await node.httpAgent({ ca: cert })
    const reply8443 = await new Promise((resolve, reject) => {
      const req = https.request(
        'https://tls.latchet.internal:8443/explicit',
        { agent: defaultAgent },
        (res) => {
          const chunks = []
          res.on('data', (c) => chunks.push(c))
          res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
        },
      )
      req.once('error', reject)
      req.end()
    })
    assert.equal(reply8443, 'tls-ok:/explicit')
  } finally {
    await node.shutdown()
    await proxy.close()
    await tlsServer.close()
    rmSync(dir, { recursive: true, force: true })
  }
})
