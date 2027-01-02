// Unit tests for the public Node.js API. They need the native addon built
// (bindings/node/build.sh) but no network: everything here fails before the SDK
// connects, so the tests are safe to run anywhere.

import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { setFlagsFromString } from 'node:v8'
import { runInNewContext } from 'node:vm'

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

    const addon = join(directory, 'node_modules', 'latchet-windows-x64')
    mkdirSync(addon, { recursive: true })
    writeFileSync(join(addon, 'index.js'), "module.exports = 'windows x64'")
    const win = spawnSync(
      process.execPath,
      [
        '-e',
        `Object.defineProperty(process, 'platform', { value: 'win32' }); Object.defineProperty(process, 'arch', { value: 'x64' }); console.log(require(${JSON.stringify(join(directory, 'native.js'))}))`,
      ],
      { encoding: 'utf8', env: { ...process.env, LATCHET_NODE_ADDON: '' } },
    )
    assert.equal(win.stdout.trim(), 'windows x64', win.stderr)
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

test('socks5Proxy() shares one cached NativeProxy with proxy() until shutdown()', async () => {
  const token = 'secret-shared-proxy-token-987654'
  const httpUrl = `http://latchet:${token}@127.0.0.1:41234`
  const socks5Url = `socks5h://latchet:${token}@127.0.0.1:41234`
  let proxyStarts = 0
  let proxyCloses = 0

  const node = new Node({
    proxy: async () => {
      proxyStarts += 1
      return {
        httpUrl,
        socks5Url,
        port: 41234,
        close: () => {
          proxyCloses += 1
        },
      }
    },
    shutdown: async () => {},
  })

  // Concurrent callers deduplicate onto one NativeProxy start.
  const [gotHttp, gotSocks5] = await Promise.all([
    node.proxy(),
    node.socks5Proxy(),
  ])
  assert.equal(gotHttp, httpUrl)
  assert.equal(gotSocks5, socks5Url)
  assert.equal(new URL(gotHttp).port, new URL(gotSocks5).port)
  assert.equal(proxyStarts, 1)

  // Subsequent calls reuse the cached NativeProxy.
  assert.equal(await node.proxy(), httpUrl)
  assert.equal(await node.socks5Proxy(), socks5Url)
  assert.equal(proxyStarts, 1)

  await node.shutdown()
  assert.equal(proxyCloses, 1)
  await assert.rejects(
    node.proxy(),
    (error) => error instanceof LatchetError && error.code === 'cancelled',
  )
  await assert.rejects(
    node.socks5Proxy(),
    (error) => error instanceof LatchetError && error.code === 'cancelled',
  )
})

test('proxy() and socks5Proxy() retry after a failed start and close on shutdown race', async () => {
  let attempts = 0
  let closes = 0
  let resolveSecond = null

  const node = new Node({
    proxy: () => {
      attempts += 1
      if (attempts === 1) {
        return Promise.reject(
          new Error('internal\u001ftransient start failure\u001fRetry.'),
        )
      }
      return new Promise((resolve) => {
        resolveSecond = () =>
          resolve({
            httpUrl: 'http://latchet:tok@127.0.0.1:41235',
            socks5Url: 'socks5h://latchet:tok@127.0.0.1:41235',
            port: 41235,
            close: () => {
              closes += 1
            },
          })
      })
    },
    shutdown: async () => {},
  })

  await assert.rejects(
    node.socks5Proxy(),
    (error) => error instanceof LatchetError && error.code === 'internal',
  )
  assert.equal(attempts, 1)

  // Second call retries; shutting down before it resolves closes the late proxy.
  const pending = node.socks5Proxy()
  assert.equal(attempts, 2)
  const shuttingDown = node.shutdown()
  resolveSecond()

  await assert.rejects(
    pending,
    (error) => error instanceof LatchetError && error.code === 'cancelled',
  )
  await shuttingDown
  assert.equal(closes, 1)
})

test('ping() validates target, delegates to native, and fails after shutdown', async () => {
  const seen = []
  const node = new Node({
    ping: async (target) => {
      seen.push(target)
      if (target === 'missing') {
        throw new Error('not_found\u001fPeer not found.\u001fCheck the peer name.')
      }
    },
    shutdown: async () => {},
  })

  for (const bad of ['', '   ', null, 42]) {
    const error = await rejected(node.ping(bad))
    assert.ok(error instanceof LatchetError)
    assert.equal(error.code, 'invalid_argument')
    assert.ok(error.hint.length > 0)
  }

  await node.ping('db')
  assert.deepEqual(seen, ['db'])

  const missing = await rejected(node.ping('missing'))
  assert.ok(missing instanceof LatchetError)
  assert.equal(missing.code, 'not_found')

  await node.shutdown()
  const afterClose = await rejected(node.ping('db'))
  assert.ok(afterClose instanceof LatchetError)
  assert.equal(afterClose.code, 'cancelled')
})


test('a running node outlives the references the program drops', async () => {
  setFlagsFromString('--expose-gc')
  const gc = runInNewContext('gc')
  const collect = async () => {
    await new Promise((resolve) => setImmediate(resolve))
    gc()
  }
  let node = new Node({
    expose: async () => ({ port: 80, local: '127.0.0.1:80', close() {} }),
    shutdown: async () => {},
  })
  await node.expose(80, '127.0.0.1:80')
  const ref = new WeakRef(node)
  node = null
  await collect()
  assert.ok(ref.deref(), 'collecting the node would unpublish the port')

  await ref.deref().shutdown()
  await collect()
  assert.equal(ref.deref(), undefined, 'a stopped node must not be kept')
})

test('an exception in a connection handler does not close the server', () => {
  const index = JSON.stringify(
    new URL('../index.js', import.meta.url).pathname,
  )
  const script = `
    const { Server } = require(${index})
    let accepted = 0
    const server = new Server({
      port: 5000,
      accept: async () =>
        accepted++ < 2 ? { peer: null } : new Promise(() => {}),
      close: async () => console.log('unpublished'),
    })
    process.on('uncaughtException', (error) => console.log('uncaught', error.message))
    let handled = 0
    server.on('connection', () => {
      console.log('connection', ++handled)
      if (handled === 1) throw new Error('boom')
    })
  `
  const result = spawnSync(process.execPath, ['-e', script], {
    encoding: 'utf8',
  })
  assert.equal(result.status, 0, result.stderr)
  assert.match(result.stdout, /uncaught boom/)
  assert.match(result.stdout, /connection 2/)
  assert.doesNotMatch(result.stdout, /unpublished/)
})
