// Shared helpers for the Node SDK lab probes.
//
// The probes run in two places: directly from the repository during development
// (they import ../index.js) and inside a fresh node container with the packed
// package installed (they import latchet). LATCHET_NODE_PACKAGE selects the
// installed package; without it the local source is used.

import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { request } from 'node:http'
import { connect } from 'node:net'
import { once } from 'node:events'

export const DEFAULT_JOIN_FILE = '/lab-secrets/join.token'
export const DEFAULT_PATTERN = 'latchet-lab-pattern'
export const CHUNK = 64 * 1024

/** Loads the SDK from the installed package or from the repository. */
export async function loadSdk() {
  const name = process.env.LATCHET_NODE_PACKAGE
  return name ? import(name) : import('../index.js')
}

/** Parses the mode, --key value pairs and --flag switches. */
export function parseArgs(argv) {
  const values = new Map()
  const flags = new Set()
  let mode = null
  const items = argv.slice(2)
  for (let index = 0; index < items.length; index += 1) {
    const item = items[index]
    if (!item.startsWith('--')) {
      if (mode === null) {
        mode = item
        continue
      }
      throw new Error(`unexpected argument ${item}`)
    }
    const name = item.slice(2)
    const next = items[index + 1]
    if (next === undefined || next.startsWith('--')) {
      flags.add(name)
      continue
    }
    values.set(name, next)
    index += 1
  }
  return {
    values,
    flags,
    has: (name) => values.has(name) || flags.has(name),
    value: (name, fallback) => values.get(name) ?? fallback,
    number: (name, fallback) => {
      const text = values.get(name)
      if (text === undefined) {
        if (fallback === undefined) {
          throw new Error(`--${name} is required`)
        }
        return fallback
      }
      const value = Number(text)
      if (!Number.isInteger(value) || value < 0) {
        throw new Error(`--${name} must be a non-negative integer`)
      }
      return value
    },
    required: (name) => {
      const text = values.get(name)
      if (text === undefined) {
        throw new Error(`--${name} is required`)
      }
      return text
    },
    mode: () => values.get('mode') ?? mode,
  }
}

/** Prints one machine readable result line. */
export function emit(value) {
  console.log(JSON.stringify(value))
}

/** Reports a failure in the error shape the other interfaces use. */
export function fail(error) {
  emit({
    event: 'error',
    code: typeof error?.code === 'string' ? error.code : 'internal',
    message: String(error?.message ?? error),
    hint: typeof error?.hint === 'string' ? error.hint : '',
  })
  process.exitCode = 1
}

/** Reads the join key from the environment or the shared lab secret file. */
export function joinToken(args) {
  if (args.has('join-file')) {
    return readFileSync(args.required('join-file'), 'utf8').trim()
  }
  return labJoinToken()
}

/** The join key a probe or a test uses when it takes no command line options. */
export function labJoinToken() {
  if (process.env.LATCHET_JOIN) {
    return process.env.LATCHET_JOIN.trim()
  }
  const path = process.env.LATCHET_LAB_TOKEN_FILE ?? DEFAULT_JOIN_FILE
  return readFileSync(path, 'utf8').trim()
}

/**
 * Starts an ephemeral node for one probe.
 *
 * The node is ephemeral unless --state-dir is given, so a probe never leaves a
 * key behind in the shared container.
 */
export async function startNode(args, sdk, defaultName) {
  const options = {
    join: joinToken(args),
    name: args.value('name', defaultName),
  }
  if (args.has('state-dir')) {
    options.stateDir = args.required('state-dir')
  } else {
    options.ephemeral = true
  }
  return sdk.up(options)
}

/** Fills a buffer with the deterministic pattern both sides can regenerate. */
export function patternChunk(size, offset, seed = DEFAULT_PATTERN) {
  const bytes = Buffer.from(seed, 'utf8')
  const buffer = Buffer.allocUnsafe(size)
  for (let index = 0; index < size; index += 1) {
    buffer[index] = bytes[(offset + index) % bytes.length]
  }
  return buffer
}

export function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex')
}

/** Writes a deterministic payload and reads the echo back, hashing both. */
export async function transfer(stream, total, seed) {
  const sent = createHash('sha256')
  const received = createHash('sha256')
  let sentBytes = 0
  let receivedBytes = 0

  const reading = new Promise((resolve, reject) => {
    stream.on('data', (chunk) => {
      receivedBytes += chunk.length
      received.update(chunk)
      if (receivedBytes >= total) {
        resolve()
      }
    })
    stream.on('end', () => resolve())
    stream.on('error', (error) => reject(error))
    stream.on('close', () => resolve())
  })

  while (sentBytes < total) {
    const size = Math.min(CHUNK, total - sentBytes)
    const chunk = patternChunk(size, sentBytes, seed)
    sent.update(chunk)
    sentBytes += size
    if (!stream.write(chunk)) {
      await once(stream, 'drain')
    }
  }
  stream.end()
  await reading
  return {
    sentBytes,
    receivedBytes,
    sentHash: sent.digest('hex'),
    receivedHash: received.digest('hex'),
  }
}

/** GETs a JSON body from an HTTP URL, for example through a forward port. */
export function getJson(url, host, port) {
  return new Promise((resolve, reject) => {
    request(url, { headers: { host: `${host}:${port}` } }, (res) => {
      const chunks = []
      res.on('data', (chunk) => chunks.push(chunk))
      res.on('end', () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')))
        } catch (error) {
          reject(error)
        }
      })
    }).once('error', reject).end()
  })
}

/** Parses the JSON body out of a raw HTTP response. */
export function parseBody(response) {
  const index = response.indexOf('\r\n\r\n')
  if (index < 0) {
    return null
  }
  try {
    return JSON.parse(response.slice(index + 4))
  } catch {
    return null
  }
}

/** Issues a plain HTTP/1.1 GET on a connection that already reaches the peer. */
export async function httpGet(socket, host, path) {
  socket.write(
    `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`,
  )
  const chunks = []
  socket.on('data', (chunk) => chunks.push(chunk))
  await once(socket, 'end')
  return Buffer.concat(chunks).toString('utf8')
}

/** GETs a URL through an HTTP CONNECT proxy URL (http://token:token@host:port). */
export async function httpProxyGet(proxyUrl, host, port, path) {
  const url = new URL(proxyUrl)
  const socket = connect(Number(url.port), url.hostname)
  await once(socket, 'connect')
  const token = Buffer.from(
    `${decodeURIComponent(url.username)}:${decodeURIComponent(url.password)}`,
  ).toString('base64')
  socket.write(
    `CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\nProxy-Authorization: Basic ${token}\r\n\r\n`,
  )
  const head = await readHead(socket)
  if (!head.startsWith('HTTP/1.1 200')) {
    throw new Error(`the proxy refused the tunnel: ${head.split('\r\n')[0]}`)
  }
  return httpGet(socket, host, path)
}

/** GETs a URL through the SOCKS5 proxy URL (socks5h://token:token@host:port). */
export async function socks5ProxyGet(proxyUrl, host, port, path) {
  const url = new URL(proxyUrl)
  const socket = connect(Number(url.port), url.hostname)
  await once(socket, 'connect')
  socket.write(Buffer.from([5, 1, 2]))
  let reply = await readBytes(socket, 2)
  if (reply[0] !== 5 || reply[1] !== 2) {
    throw new Error('the proxy did not accept the user name and password method')
  }
  const user = Buffer.from(decodeURIComponent(url.username))
  const password = Buffer.from(decodeURIComponent(url.password))
  socket.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([password.length]), password]))
  reply = await readBytes(socket, 2)
  if (reply[1] !== 0) {
    throw new Error('the proxy rejected the token')
  }
  const name = Buffer.from(host)
  socket.write(
    Buffer.concat([
      Buffer.from([5, 1, 0, 3, name.length]),
      name,
      Buffer.from([port >> 8, port & 0xff]),
    ]),
  )
  const head = await readBytes(socket, 4)
  if (head[1] !== 0) {
    throw new Error(`the proxy refused the tunnel with status ${head[1]}`)
  }
  const addressLength = head[3] === 1 ? 4 : head[3] === 4 ? 16 : head[3] === 3 ? (await readBytes(socket, 1))[0] : 0
  await readBytes(socket, addressLength + 2)
  return httpGet(socket, host, path)
}

async function readBytes(socket, count) {
  const buffer = Buffer.alloc(count)
  let offset = 0
  while (offset < count) {
    const chunk = socket.read(count - offset)
    if (chunk !== null) {
      chunk.copy(buffer, offset)
      offset += chunk.length
      continue
    }
    await once(socket, 'readable')
  }
  return buffer
}

async function readHead(socket) {
  // Reads in paused mode so bytes that arrive after the head are not consumed by
  // a data listener before the caller starts reading the tunnel.
  let text = ''
  for (;;) {
    const chunk = socket.read()
    if (chunk !== null) {
      text += chunk.toString('utf8')
      if (text.includes('\r\n\r\n')) {
        return text
      }
      continue
    }
    await once(socket, 'readable')
  }
}

/**
 * Echoes every chunk a stream receives back to the sender.
 *
 * Writing inside the data handler pauses the stream while the write queue is
 * full, so a large transfer is bounded by the socket, not by memory.
 */
export function passThrough(stream, onChunk) {
  return new Promise((resolve, reject) => {
    stream.on('data', (chunk) => {
      if (onChunk) {
        onChunk(chunk)
      }
      if (!stream.write(chunk)) {
        stream.pause()
      }
    })
    stream.on('drain', () => stream.resume())
    stream.on('end', () => {
      stream.end()
      resolve()
    })
    stream.on('error', reject)
    stream.on('close', () => resolve())
  })
}


/**
 * Rejects with a timeout error unless the promise settles within the deadline.
 *
 * The lab probes run one long job each; without a deadline a stalled SDK call
 * turns into a graph that hangs until the scenario's outer kill, which names no
 * step. The error carries the phase so the scenario can say where it stopped.
 */
export function withDeadline(promise, milliseconds, phase) {
  let timer
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const error = new Error(`the ${phase} did not finish within ${milliseconds} ms`)
      error.code = 'timeout'
      error.phase = phase
      reject(error)
    }, milliseconds)
  })
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer))
}


/**
 * Waits until the network map makes a peer visible.
 *
 * The control plane pushes maps asynchronously (bounded, but not instant), so a
 * node that joined moments ago can see the network before it sees every peer
 * that registered just before it. A bounded wait is the contract, not a retry.
 */
export async function waitForPeer(node, name, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    const peers = node.peers().map((peer) => peer.name)
    if (peers.includes(name)) {
      return
    }
    if (Date.now() >= deadline) {
      const error = new Error(
        `the peer ${name} did not become visible within ${timeoutMs} ms (peers: ${peers.join(',')})`,
      )
      error.code = 'not_found'
      throw error
    }
    await sleep(100)
  }
}

/**
 * Runs a call that must be refused and returns the final error.
 *
 * The SDK's dial-time peer lookup and peers() are not the same snapshot: right
 * after a peer becomes visible a routed dial can still answer not_found. Only
 * that code is retried, inside one strictly bounded window; the final error
 * must have one of `codes`, any other code fails at once, and a call that is
 * not refused fails too.
 */
export async function expectRefusal(call, codes, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs
  let attempts = 0
  let last = 'no attempt'
  while (Date.now() < deadline) {
    attempts += 1
    try {
      await call()
    } catch (error) {
      last = `${error?.code ?? 'internal'}: ${error?.message ?? error}`
      if (error?.code === 'not_found') {
        await sleep(500)
        continue
      }
      if (!codes.includes(error?.code)) {
        throw new Error(`expected one of ${codes.join(', ')}, got ${last}`)
      }
      return error
    }
    throw new Error(`the call was not refused (attempt ${attempts})`)
  }
  throw new Error(
    `the call kept answering not_found after ${attempts} attempts in ${timeoutMs} ms (${last})`,
  )
}

/** Waits until the deadline, then resolves. */
export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

