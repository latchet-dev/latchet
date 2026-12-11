#!/usr/bin/env node
// Lab probes for the Node SDK.
//
// Each mode joins the network from the shared lab secret, does one job and
// prints one JSON line per step, so a scenario script can wait for a step and
// check its fields. Modes exit 0 only when their check passed.
//
//   node-lab.mjs echo --name N --port P [--connections K] [--seconds S]
//   node-lab.mjs dial --name N --target T --port P [--bytes N] [--pattern S]
//   node-lab.mjs server --name N --local-port L --overlay-port O
//                        [--echo-port E] [--seconds S]
//   node-lab.mjs forward --name N --target T --port P [--local-port L]
//   node-lab.mjs proxy --name N --target T --port P
//   node-lab.mjs events --name N [--seconds S]
//   node-lab.mjs udp-echo --name N --port P [--seconds S]
//   node-lab.mjs udp-dial --name N --target T --port P [--count K] [--bytes N]
//                         [--oversize] [--seconds S]
//   node-lab.mjs memory --name N --target T --port P --ctl-dir DIR [--transfers N]
//                        [--connections K] [--bytes N]
//   node-lab.mjs via --name N --router R --target H --port P [--join-file F]
//                    [--udp-target HOST --udp-port PORT]
//
// The server mode also prints every node event it sees, so a scenario can check
// the connection events the destination node records.

import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { join } from 'node:path'
import {
  emit,
  fail,
  getJson,
  httpProxyGet,
  loadSdk,
  parseBody,
  parseArgs,
  passThrough,
  sleep,
  socks5ProxyGet,
  startNode,
  transfer,
  waitForPeer,
  withDeadline,
} from './harness.mjs'

const DEFAULT_BYTES = 1024 * 1024
const DEFAULT_SECONDS = 120
// Deadlines for one dial probe. The lab scenario passes its own through, but the
// defaults keep a probe run by hand from hanging.
const DEFAULT_DIAL_TIMEOUT_MS = 120 * 1000
const DEFAULT_TRANSFER_TIMEOUT_MS = 240 * 1000
const DEFAULT_SHUTDOWN_TIMEOUT_MS = 30 * 1000
const LOCAL_FORWARD_PORT = 15432

async function main() {
  const args = parseArgs(process.argv)
  const mode = args.mode()
  const sdk = await loadSdk()
  switch (mode) {
    case 'echo':
      return runEcho(args, sdk)
    case 'dial':
      return runDial(args, sdk)
    case 'server':
      return runServer(args, sdk)
    case 'forward':
      return runForward(args, sdk)
    case 'proxy':
      return runProxy(args, sdk)
    case 'events':
      return runEvents(args, sdk)
    case 'udp-echo':
      return runUdpEcho(args, sdk)
    case 'udp-dial':
      return runUdpDial(args, sdk)
    case 'via':
      return runVia(args, sdk)
    case 'memory':
      return runMemory(args, sdk)
    default:
      throw new Error(`unknown mode ${String(mode)}`)
  }
}

/** Waits until the scenario creates the named file in the control directory. */
async function waitForFile(path) {
  while (!existsSync(path)) {
    await sleep(100)
  }
}

/**
 * Dials the echo service and proves the stream carries a byte both ways. The
 * first dial can run before the network map lists the service, so it is retried.
 */
async function openEcho(node, target, port) {
  const deadline = Date.now() + DEFAULT_DIAL_TIMEOUT_MS
  for (;;) {
    try {
      const stream = await node.dial(target, port)
      stream.write('x')
      await once(stream, 'data')
      return stream
    } catch (error) {
      if (Date.now() >= deadline) {
        throw error
      }
      await sleep(500)
    }
  }
}

/**
 * Holds connections and moves bytes in steps the scenario releases, so it can
 * read this process's memory between them. Each step starts when the scenario
 * creates the matching file in --ctl-dir.
 */
async function runMemory(args, sdk) {
  const target = args.required('target')
  const port = args.number('port')
  const ctl = args.required('ctl-dir')
  const connections = args.number('connections', 100)
  const total = args.number('bytes', 100 * 1024 * 1024)
  const transfers = args.number('transfers', 1)
  const node = await startNode(args, sdk, 'nodememory')
  emit({ event: 'joined' })
  await waitForFile(join(ctl, 'conns'))
  const held = []
  for (let index = 0; index < connections; index += 1) {
    held.push(await openEcho(node, target, port))
  }
  emit({ event: 'connections-open', count: held.length })
  const chunk = Buffer.alloc(64 * 1024)
  for (let round = 1; round <= transfers; round += 1) {
    await waitForFile(join(ctl, round === 1 ? 'transfer' : `transfer${round}`))
    const stream = await openEcho(node, target, port)
    let received = 0
    const reading = new Promise((resolve, reject) => {
      stream.on('data', (data) => {
        received += data.length
        if (received >= total) {
          resolve()
        }
      })
      stream.on('error', reject)
      stream.on('close', resolve)
    })
    for (let sent = 0; sent < total; sent += chunk.length) {
      const size = Math.min(chunk.length, total - sent)
      if (!stream.write(size === chunk.length ? chunk : chunk.subarray(0, size))) {
        await once(stream, 'drain')
      }
    }
    await withDeadline(reading, DEFAULT_TRANSFER_TIMEOUT_MS, 'transfer')
    stream.destroy()
    if (round === 1) {
      for (const open of held) {
        open.destroy()
      }
      held.length = 0
    }
    emit({ event: round === 1 ? 'closed' : `closed-${round}`, echoed_bytes: received })
  }
  await waitForFile(join(ctl, 'quit'))
  await node.shutdown()
}

/** Publishes a port and echoes every byte back to the sender. */
async function runEcho(args, sdk) {
  const port = args.number('port')
  const connections = args.number('connections', 1)
  const seconds = args.number('seconds', DEFAULT_SECONDS)
  // With a non-zero value the listener is closed (the port stops being
  // published) after the last connection, the node stays up for that long so
  // the dialling side can still read its reply, and only then shuts down.
  const withdrawLingerMs = args.number('withdraw-linger-ms', 0)
  const node = await startNode(args, sdk, 'nodeecho')
  const server = await node.listen(port)
  emit({
    event: 'listening',
    port: server.port,
    name: node.name,
    node_id: node.nodeId,
  })
  let served = 0
  const stop = async (code) => {
    clearTimeout(timer)
    await node.shutdown().catch(() => {})
    emit({ event: 'stopped', exit: code })
    process.exitCode = code
  }
  const timer = setTimeout(() => void stop(1), seconds * 1000)
  server.on('connection', (stream, peer) => {
    const peerName = peer?.name ?? null
    emit({ event: 'accepted', peer: peerName })
    let bytes = 0
    passThrough(stream, (chunk) => {
      bytes += chunk.length
    }).then(
      () => emit({ event: 'echoed', peer: peerName, bytes }),
      () => emit({ event: 'echoed', peer: peerName, bytes }),
    )
    stream.on('close', () => {
      served += 1
      if (served >= connections) {
        if (withdrawLingerMs > 0) {
          void (async () => {
            await server.close().catch(() => {})
            emit({ event: 'withdrawn' })
            await sleep(withdrawLingerMs)
            void stop(0)
          })()
        } else {
          void stop(0)
        }
      }
    })
  })
  server.on('error', (error) => fail(error))
}

/** Dials a peer, sends a deterministic payload and checks the echo. */
async function runDial(args, sdk) {
  const target = args.required('target')
  const port = args.number('port')
  const total = args.number('bytes', DEFAULT_BYTES)
  const pattern = args.value('pattern', undefined)
  const dialMs = args.number('dial-timeout-ms', DEFAULT_DIAL_TIMEOUT_MS)
  const transferMs = args.number(
    'transfer-timeout-ms',
    DEFAULT_TRANSFER_TIMEOUT_MS,
  )
  const shutdownMs = args.number(
    'shutdown-timeout-ms',
    DEFAULT_SHUTDOWN_TIMEOUT_MS,
  )
  const node = await startNode(args, sdk, 'nodedial')
  emit({ event: 'joined', name: node.name, node_id: node.nodeId })
  // The dialer records a connection event for the access decision too, so a
  // scenario can check both sides of one attempted connection.
  const events = (async () => {
    for await (const event of node.events()) {
      if (event.type === 'connection') {
        emit({ event: 'node-event', ...event })
      }
    }
  })()

  // Every phase has a deadline. A stalled call must end the probe with a result
  // line that names the phase; otherwise the scenario's docker exec waits
  // forever and no step is blamed.
  const finish = async (code) => {
    let stalled = false
    try {
      await withDeadline(node.shutdown(), shutdownMs, 'shutdown')
    } catch (error) {
      stalled = true
      emit({
        event: 'timeout',
        phase: 'shutdown',
        milliseconds: shutdownMs,
        message: String(error?.message ?? error),
      })
    }
    if (!stalled) {
      await Promise.race([events.catch(() => {}), sleep(shutdownMs)])
    }
    emit({ event: 'stopped', exit: code })
    if (code !== 0) {
      process.exitCode = code
    }
    if (stalled) {
      // The SDK call is still pending; do not let it keep the process alive.
      setTimeout(() => process.exit(code), 250)
    }
  }

  // The map is pushed asynchronously and the path is established lazily, so on
  // a loaded host the first attempt can fail with not_found (the peer is not in
  // this node's map yet), peer_unreachable or timeout (the path did not come up
  // in time). Those are transient and are retried inside one overall deadline;
  // any other error is a real failure and ends the probe at once.
  const transient = new Set(['not_found', 'peer_unreachable', 'timeout'])
  const dialDeadline = Date.now() + dialMs
  let stream = null
  let lastError = null
  for (let attempt = 1; Date.now() < dialDeadline; attempt += 1) {
    const remaining = dialDeadline - Date.now()
    try {
      await waitForPeer(node, target, remaining)
      stream = await withDeadline(
        node.dial(target, port),
        remaining,
        'dial',
      )
      break
    } catch (error) {
      lastError = error
      if (!transient.has(error.code) || Date.now() >= dialDeadline) {
        break
      }
      const backoff = Math.min(500 * attempt, 3000)
      emit({
        event: 'retry',
        phase: 'dial',
        attempt,
        code: error.code,
        message: error.message,
        backoff_ms: backoff,
      })
      await sleep(backoff)
    }
  }
  if (!stream) {
    // The access decision is recorded locally as a connection event; give the
    // event consumer a moment to print it before the process exits.
    emit({
      event: 'error',
      code: lastError?.code ?? 'internal',
      message: String(lastError?.message ?? lastError ?? 'the dial failed'),
      hint: lastError?.hint ?? '',
    })
    await sleep(1500)
    await finish(1)
    return
  }
  emit({ event: 'connected', target, port })
  const started = Date.now()
  let result
  try {
    result = await withDeadline(
      transfer(stream, total, pattern),
      transferMs,
      'transfer',
    )
  } catch (error) {
    emit({
      event: 'error',
      code: typeof error?.code === 'string' ? error.code : 'timeout',
      message: String(error?.message ?? error),
      hint: 'The transfer phase did not finish in time.',
    })
    await finish(1)
    return
  }
  const match =
    result.receivedBytes === total && result.sentHash === result.receivedHash
  emit({
    event: 'done',
    sent_bytes: result.sentBytes,
    received_bytes: result.receivedBytes,
    sent_sha256: result.sentHash,
    received_sha256: result.receivedHash,
    match,
    elapsed_ms: Date.now() - started,
  })
  await finish(match ? 0 : 1)
}

/**
 * Publishes a local HTTP service as an overlay port, answers with the identity of
 * the requester (from whois) and optionally echoes on a second published port.
 */
async function runServer(args, sdk) {
  const localPort = args.number('local-port')
  const overlayPort = args.number('overlay-port')
  const echoPort = args.number('echo-port', 0)
  const seconds = args.number('seconds', DEFAULT_SECONDS)
  const node = await startNode(args, sdk, 'nodeserver')

  const http = createHttpServer((req, res) => {
    const host = req.socket.remoteAddress?.replace('::ffff:', '') ?? ''
    const remotePort = req.socket.remotePort ?? 0
    let peer = null
    let whoisError = null
    try {
      peer = node.whois(host, remotePort)
    } catch (error) {
      whoisError = { code: error.code, message: error.message }
    }
    const body = JSON.stringify({
      peer: peer ? { name: peer.name, key: peer.key, ip6: peer.ip6, has_ip: 'ip' in peer } : null,
      whois_error: whoisError,
      path: req.url,
    })
    res.writeHead(200, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
    })
    res.end(body)
  })
  await new Promise((resolve, reject) => {
    http.once('error', reject)
    http.listen(localPort, '127.0.0.1', resolve)
  })
  const exposed = await node.expose(overlayPort, `127.0.0.1:${localPort}`)

  let echoServer = null
  if (echoPort !== 0) {
    echoServer = await node.listen(echoPort)
    echoServer.on('connection', (stream, peer) => {
      emit({ event: 'echo-accepted', peer: peer?.name ?? null })
      let bytes = 0
      passThrough(stream, (chunk) => {
        bytes += chunk.length
      }).then(
        () => emit({ event: 'echoed', peer: peer?.name ?? null, bytes }),
        () => emit({ event: 'echoed', peer: peer?.name ?? null, bytes }),
      )
    })
  }

  const events = (async () => {
    emit({ event: 'events-subscribed' })
    for await (const event of node.events()) {
      if (event.type === 'connection' || event.type === 'ingress') {
        emit({ event: 'node-event', ...event })
      }
    }
  })()

  emit({
    event: 'ready',
    name: node.name,
    node_id: node.nodeId,
    overlay: exposed.port,
    local: exposed.local,
    echo_port: echoPort,
  })

  let stopping = false
  const stop = async () => {
    if (stopping) {
      return
    }
    stopping = true
    clearTimeout(timer)
    // Closing the local HTTP server first releases its sockets; a lingering
    // keep-alive connection would otherwise keep the process alive.
    http.close()
    if (typeof http.closeAllConnections === 'function') {
      http.closeAllConnections()
    }
    await node.shutdown().catch(() => {})
    await events.catch(() => {})
    emit({ event: 'stopped', exit: 0 })
    process.exitCode = 0
  }
  const timer = setTimeout(() => void stop(), Number(seconds) * 1000)
  process.on('SIGTERM', () => void stop())
  process.on('SIGINT', () => void stop())
}

/** Forwards a local loopback port and checks the HTTP service behind it. */
async function runForward(args, sdk) {
  const target = args.required('target')
  const port = args.number('port')
  const localPort = args.number('local-port', LOCAL_FORWARD_PORT)
  const node = await startNode(args, sdk, 'nodeforward')
  emit({ event: 'joined', name: node.name, node_id: node.nodeId })
  await waitForPeer(node, target, 30000)
  const forward = await node.forward(localPort, target, port)
  emit({ event: 'forwarding', local: forward.local, target, port })
  const body = await getJson(`http://127.0.0.1:${localPort}/`, target, port)
  const expected = node.name
  const ok = body?.peer?.name === expected && body?.peer?.key === node.nodeId
  emit({
    event: 'done',
    whois_peer: body?.peer?.name ?? null,
    expected_peer: expected,
    match: ok,
  })
  forward.close()
  await node.shutdown()
  emit({ event: 'stopped', exit: ok ? 0 : 1 })
  if (!ok) {
    process.exitCode = 1
  }
}

/** Reads the proxy URLs and reaches the target through HTTP CONNECT and SOCKS5. */
async function runProxy(args, sdk) {
  const target = args.required('target')
  const port = args.number('port')
  const node = await startNode(args, sdk, 'nodeproxy')
  emit({ event: 'joined', name: node.name, node_id: node.nodeId })
  await waitForPeer(node, target, 30000)
  const proxyUrl = await node.proxy()
  emit({ event: 'proxy', http: proxyUrl })
  const header = await httpProxyGet(proxyUrl, target, port, '/')
  const body = parseBody(header)
  const connectOk =
    body?.peer?.name === node.name && body?.peer?.key === node.nodeId
  emit({
    event: 'http-connect',
    whois_peer: body?.peer?.name ?? null,
    match: connectOk,
  })
  const socks = proxyUrl.replace(/^http:/, 'socks5h:')
  const socksHeader = await socks5ProxyGet(socks, target, port, '/')
  const socksBody = parseBody(socksHeader)
  const socksOk =
    socksBody?.peer?.name === node.name && socksBody?.peer?.key === node.nodeId
  emit({
    event: 'socks5',
    whois_peer: socksBody?.peer?.name ?? null,
    match: socksOk,
  })
  await node.shutdown()
  const ok = connectOk && socksOk
  emit({ event: 'stopped', exit: ok ? 0 : 1 })
  if (!ok) {
    process.exitCode = 1
  }
}

/** Prints the connection events this node records for a while. */
async function runEvents(args, sdk) {
  const seconds = args.number('seconds', 5)
  const node = await startNode(args, sdk, 'nodeevents')
  emit({ event: 'joined', name: node.name, node_id: node.nodeId })
  const events = (async () => {
    for await (const event of node.events()) {
      emit({ event: 'node-event', ...event })
    }
  })()
  await sleep(seconds * 1000)
  await node.shutdown()
  await events.catch(() => {})
  emit({ event: 'stopped', exit: 0 })
  process.exitCode = 0
}


/** Publishes a UDP port and echoes every datagram back to its sender. */
async function runUdpEcho(args, sdk) {
  const port = args.number('port')
  const seconds = args.number('seconds', DEFAULT_SECONDS)
  const node = await startNode(args, sdk, 'nodeudp')
  const listener = await node.bindUdp(port)
  emit({
    event: 'udp-listening',
    port: listener.port,
    name: node.name,
    node_id: node.nodeId,
  })
  let stopping = false
  const stop = async () => {
    if (stopping) {
      return
    }
    stopping = true
    clearTimeout(timer)
    await listener.close().catch(() => {})
    await node.shutdown().catch(() => {})
    emit({ event: 'stopped', exit: 0 })
    process.exitCode = 0
  }
  const timer = setTimeout(() => void stop(), seconds * 1000)
  process.on('SIGTERM', () => void stop())
  process.on('SIGINT', () => void stop())
  // Check the send side of the limit once: the reply to the first datagram that
  // arrives is oversized on purpose, which must raise instead of being dropped.
  let oversizeChecked = false
  ;(async () => {
    for (;;) {
      const datagram = await listener.recvFrom()
      if (datagram === null) {
        return
      }
      emit({
        event: 'udp-echoed',
        peer: datagram.peer.name,
        bytes: datagram.data.length,
      })
      listener.sendTo(datagram.peer, datagram.data)
      if (!oversizeChecked) {
        oversizeChecked = true
        try {
          listener.sendTo(datagram.peer, Buffer.alloc(sdk.maxUdpPayload + 1))
          emit({ event: 'udp-oversize-sendto', code: 'none', match: false })
        } catch (error) {
          emit({
            event: 'udp-oversize-sendto',
            code: error.code,
            match: error.code === 'frame_too_large',
          })
        }
      }
    }
  })().catch((error) => {
    emit({ event: 'udp-error', code: error.code, message: error.message })
  })
}

/** Sends a few datagrams to a published UDP port and verifies the echoes. */
async function runUdpDial(args, sdk) {
  const target = args.required('target')
  const port = args.number('port')
  const count = args.number('count', 3)
  const bytes = args.number('bytes', 32)
  const oversize = args.has('oversize')
  const seconds = args.number('seconds', 30)
  const node = await startNode(args, sdk, 'nodeudpclient')
  await waitForPeer(node, target, 30000)
  const socket = await node.dialUdp(target, port)
  emit({
    event: 'udp-connected',
    target,
    port,
    peer: socket.peer,
    flow_id: socket.flowId,
  })

  let oversizeOk = true
  if (oversize) {
    try {
      socket.send(Buffer.alloc(sdk.maxUdpPayload + 1))
      oversizeOk = false
      emit({ event: 'udp-oversize', code: 'none', match: false })
    } catch (error) {
      oversizeOk = error.code === 'frame_too_large'
      emit({ event: 'udp-oversize', code: error.code, match: oversizeOk })
    }
  }

  // The echoes may arrive in any order, so each datagram matches one distinct
  // payload rather than a position.
  const expected = new Map()
  let sent = 0
  for (let index = 0; index < count; index += 1) {
    const payload = Buffer.alloc(bytes, 65 + (index % 26))
    expected.set(payload.toString('hex'), payload)
    socket.send(payload)
    sent += 1
  }
  let received = 0
  const deadline = Date.now() + seconds * 1000
  while (received < count && expected.size > 0) {
    const remaining = deadline - Date.now()
    if (remaining <= 0) {
      break
    }
    const answer = await Promise.race([
      socket.recv().then((data) => (data === null ? 'closed' : data)),
      sleep(remaining).then(() => 'timeout'),
    ])
    if (answer === 'timeout' || answer === 'closed') {
      break
    }
    received += 1
    expected.delete(answer.toString('hex'))
  }
  const match = sent === count && expected.size === 0 && oversizeOk
  await socket.close()
  await node.shutdown()
  emit({ event: 'udp-done', sent, received, match, oversize: oversizeOk })
  emit({ event: 'stopped', exit: match ? 0 : 1 })
  if (!match) {
    process.exitCode = 1
  }
}


/** Reads the first byte of a routed stream, or null on timeout or end. */
function readFirstByte(stream, timeoutMs = 10000) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), timeoutMs)
    stream.once('data', (chunk) => {
      clearTimeout(timer)
      resolve(chunk.length > 0 ? chunk[0] : null)
      stream.destroy()
    })
    stream.once('error', () => {
      clearTimeout(timer)
      resolve(null)
    })
    stream.once('end', () => {
      clearTimeout(timer)
      resolve(null)
    })
  })
}

/** Uses a route: lists it, reaches a TCP target and a UDP target through it. */
async function runVia(args, sdk) {
  const router = args.required('router')
  const target = args.required('target')
  const port = args.number('port')
  const udpTarget = args.value('udp-target', '')
  const udpPort = args.number('udp-port', 0)
  const node = await startNode(args, sdk, 'nodevendor')
  emit({ event: 'joined', name: node.name, node_id: node.nodeId })
  emit({ event: 'routes', routes: node.routes() })
  // A routed dial resolves the router at dial time; that lookup can lag the
  // map by one update, so wait for the router and retry only not_found.
  await waitForPeer(node, router, 30000)
  async function retryNotFound(call, timeoutMs = 30000) {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      try {
        return await call()
      } catch (error) {
        if (error.code !== 'not_found' || Date.now() >= deadline) {
          throw error
        }
        await sleep(500)
      }
    }
  }
  let ok = true

  // The PostgreSQL SSLRequest, answered with one byte: S for TLS, N without.
  let reply = null
  try {
    const stream = await retryNotFound(() => node.dialVia(router, target, port))
    stream.write(Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]))
    reply = await readFirstByte(stream)
  } catch (error) {
    emit({
      event: 'error',
      code: error.code,
      message: error.message,
      hint: error.hint,
    })
    ok = false
  }
  const replyText = reply === null ? '' : String.fromCharCode(reply)
  const tcpMatch = replyText === 'S' || replyText === 'N'
  emit({ event: 'via-tcp', target, port, reply: replyText, match: tcpMatch })
  ok = ok && tcpMatch

  if (udpTarget !== '' && udpPort !== 0) {
    try {
      const socket = await retryNotFound(() =>
        node.dialUdpVia(router, udpTarget, udpPort),
      )
      const payload = Buffer.from('latchet-routed-udp')
      socket.send(payload)
      const answer = await Promise.race([
        socket.recv().then((data) => (data === null ? 'closed' : data)),
        sleep(5000).then(() => 'timeout'),
      ])
      const udpMatch = Buffer.isBuffer(answer) && answer.equals(payload)
      emit({
        event: 'via-udp',
        target: udpTarget,
        port: udpPort,
        match: udpMatch,
      })
      ok = ok && udpMatch
      await socket.close()
    } catch (error) {
      emit({
        event: 'error',
        code: error.code,
        message: error.message,
        hint: error.hint,
      })
      ok = false
    }
  }

  await node.shutdown()
  emit({ event: 'done', match: ok })
  emit({ event: 'stopped', exit: ok ? 0 : 1 })
  if (!ok) {
    process.exitCode = 1
  }
}

main().then(
  () => {},
  (error) => fail(error),
)
