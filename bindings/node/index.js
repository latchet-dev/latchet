'use strict'

// Public API of latchet, layered on the thin native addon.
//
// The addon exposes one native call per Rust SDK call. This file turns those
// calls into the package's public surface: promises, Node.js Duplex streams, a
// Server that emits 'connection', and an async iterator over node events. It
// also unpacks the structured protocol errors into LatchetError objects.

const { EventEmitter } = require('node:events')
const http = require('node:http')
const https = require('node:https')
const net = require('node:net')
const { Duplex, Readable } = require('node:stream')
const tls = require('node:tls')
const util = require('node:util')
const { version } = require('./package.json')
const native = require('./native.js')
const commit = native.addonCommit()

const ERROR_SEPARATOR = '\u001f'
const UNEXPECTED_ERROR_HINT =
  'This is a bug in the Node.js binding, not a network failure. Report it with the stack trace.'
const MAX_CONNECT_HEAD_BYTES = 64 * 1024
const MAX_CONNECT_ERROR_BODY_BYTES = 4 * 1024
const CONNECT_ERROR_BODY_TIMEOUT_MS = 250
const MAX_REDIRECTS = 20
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304])
const TLS_OPTION_KEYS = [
  'ALPNProtocols',
  'ca',
  'cert',
  'checkServerIdentity',
  'ciphers',
  'crl',
  'ecdhCurve',
  'honorCipherOrder',
  'key',
  'maxVersion',
  'minVersion',
  'passphrase',
  'pfx',
  'rejectUnauthorized',
  'secureContext',
  'secureOptions',
  'secureProtocol',
  'session',
  'sigalgs',
]

function parseProxyEndpoint(httpUrl) {
  let parsed
  try {
    parsed = new URL(httpUrl)
  } catch {
    throw new LatchetError(
      'internal',
      'The loopback proxy returned an invalid URL.',
      UNEXPECTED_ERROR_HINT,
    )
  }
  const port = Number(parsed.port)
  if (!parsed.hostname || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new LatchetError(
      'internal',
      'The loopback proxy returned an invalid address.',
      UNEXPECTED_ERROR_HINT,
    )
  }
  const username = decodeURIComponent(parsed.username)
  const password = decodeURIComponent(parsed.password)
  const authHeader =
    username.length > 0 || password.length > 0
      ? `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`
      : null
  return { host: parsed.hostname, port, authHeader }
}

function formatAuthority(host, port) {
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
  return bare.includes(':') ? `[${bare}]:${port}` : `${bare}:${port}`
}

function mapProxyRefusal(statusCode, reasonPhrase, bodyText, target) {
  let code
  let defaultMessage
  let defaultHint
  switch (statusCode) {
    case 403:
      code = 'policy_denied'
      defaultMessage = `Latchet could not open ${target}: the access rules do not allow it.`
      defaultHint = 'Ask an administrator to allow this access in the policy.'
      break
    case 404:
      code = 'not_found'
      defaultMessage = `Latchet could not open ${target}: no node this one can see has that name.`
      defaultHint = 'Check the name against node.status().'
      break
    case 502:
      if (/port not published/i.test(reasonPhrase)) {
        code = 'port_not_published'
        defaultMessage = `Latchet could not open ${target}: the destination does not publish that port.`
        defaultHint = 'Publish that port on the destination node and retry.'
      } else {
        code = 'peer_unreachable'
        defaultMessage = `Latchet could not open ${target}: the peer could not be reached.`
        defaultHint =
          'Check that the peer is online and a relay is reachable, then retry.'
      }
      break
    case 504:
      code = 'timeout'
      defaultMessage = `Latchet could not open ${target}: the connection timed out.`
      defaultHint = 'Check connectivity and retry with a suitable deadline.'
      break
    case 400:
      code = 'invalid_argument'
      defaultMessage = `Latchet could not open ${target}: the target is not valid.`
      defaultHint = 'Check the destination host name and port and retry.'
      break
    case 407:
      code = 'unauthorized'
      defaultMessage = 'The loopback proxy rejected authentication.'
      defaultHint = 'Restart the node if its loopback proxy was replaced.'
      break
    default:
      code = 'peer_unreachable'
      defaultMessage = `Latchet could not open ${target}: the loopback proxy refused the connection (${statusCode}).`
      defaultHint = 'Check node.status() and the network policy.'
      break
  }

  let message = defaultMessage
  let hint = defaultHint
  if (typeof bodyText === 'string' && bodyText.trim().length > 0) {
    const lines = bodyText
      .replace(/\r\n/g, '\n')
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
    if (lines.length >= 3 && lines[0].startsWith('Latchet could not open ')) {
      message = lines[1]
      hint = lines[2]
    }
  }
  return new LatchetError(code, message, hint)
}

function openConnectTunnel(proxyConfig, options, isHttps, isNodeClosed, callback) {
  const rawHost = options.host || options.hostname
  const defaultPort = isHttps ? 443 : 80
  const port = Number(options.port || defaultPort)
  if (
    typeof rawHost !== 'string' ||
    rawHost.length === 0 ||
    /[\r\n]/.test(rawHost)
  ) {
    callback(
      new LatchetError(
        'invalid_argument',
        'The target host must be a non-empty host name or IP address.',
        'Pass a valid http:// or https:// URL.',
      ),
    )
    return
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    callback(
      new LatchetError(
        'invalid_argument',
        `The target port must be an integer between 1 and 65535, got ${String(options.port)}.`,
        'Pass a valid port number.',
      ),
    )
    return
  }

  const authority = formatAuthority(rawHost, port)
  const bareHost =
    rawHost.startsWith('[') && rawHost.endsWith(']')
      ? rawHost.slice(1, -1)
      : rawHost
  const socket = net.connect({
    host: proxyConfig.host,
    port: proxyConfig.port,
  })

  let settled = false
  let headChunks = []
  let headBytes = 0
  let readingErrorBody = false
  let errorStatus = 0
  let errorReason = ''
  let errorExpectedLength = null
  let errorBodyChunks = []
  let errorBodyBytes = 0
  let errorBodyTimer = null

  const cleanup = () => {
    if (errorBodyTimer !== null) {
      clearTimeout(errorBodyTimer)
      errorBodyTimer = null
    }
    socket.off('connect', onConnect)
    socket.off('data', onData)
    socket.off('error', onError)
    socket.off('end', onEnd)
    socket.off('close', onClose)
  }

  const fail = (error) => {
    if (settled) {
      return
    }
    settled = true
    cleanup()
    socket.destroy()
    callback(error)
  }

  const finishErrorBody = () => {
    const bodyText = Buffer.concat(errorBodyChunks).toString('utf8')
    fail(mapProxyRefusal(errorStatus, errorReason, bodyText, authority))
  }

  const onConnect = () => {
    const lines = [
      `CONNECT ${authority} HTTP/1.1`,
      `Host: ${authority}`,
    ]
    if (proxyConfig.authHeader !== null) {
      lines.push(`Proxy-Authorization: ${proxyConfig.authHeader}`)
    }
    lines.push('', '')
    socket.write(lines.join('\r\n'))
  }

  const onData = (chunk) => {
    if (readingErrorBody) {
      const remaining = MAX_CONNECT_ERROR_BODY_BYTES - errorBodyBytes
      if (remaining > 0) {
        const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
        errorBodyChunks.push(slice)
        errorBodyBytes += slice.length
      }
      if (
        errorBodyBytes >= MAX_CONNECT_ERROR_BODY_BYTES ||
        (errorExpectedLength !== null && errorBodyBytes >= errorExpectedLength)
      ) {
        finishErrorBody()
      }
      return
    }

    headChunks.push(chunk)
    headBytes += chunk.length
    const combined = Buffer.concat(headChunks)
    const boundary = combined.indexOf('\r\n\r\n')
    if (boundary < 0) {
      if (headBytes > MAX_CONNECT_HEAD_BYTES) {
        fail(
          new LatchetError(
            'peer_unreachable',
            `Latchet could not open ${authority}: the loopback proxy sent an oversized response header.`,
            'Check node.status() and retry.',
          ),
        )
      }
      return
    }

    const headText = combined.subarray(0, boundary).toString('latin1')
    const leftover = combined.subarray(boundary + 4)
    const headerLines = headText.split('\r\n')
    const statusLine = headerLines[0] || ''
    const match = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine)
    if (!match) {
      fail(
        new LatchetError(
          'peer_unreachable',
          `Latchet could not open ${authority}: the loopback proxy sent a malformed response.`,
          'Check node.status() and retry.',
        ),
      )
      return
    }

    const statusCode = Number(match[1])
    const reasonPhrase = (match[2] || '').trim()

    if (statusCode === 200) {
      settled = true
      cleanup()
      if (leftover.length > 0) {
        socket.unshift(leftover)
      }
      if (!isHttps) {
        callback(null, socket)
        socket.resume()
        return
      }
      const tlsOptions = { socket }
      for (const key of TLS_OPTION_KEYS) {
        if (options[key] !== undefined) {
          tlsOptions[key] = options[key]
        }
      }
      const servername =
        typeof options.servername === 'string' && options.servername.length > 0
          ? options.servername
          : net.isIP(bareHost) === 0
            ? bareHost
            : undefined
      if (servername !== undefined) {
        tlsOptions.servername = servername
      }
      const tlsSocket = tls.connect(tlsOptions)
      callback(null, tlsSocket)
      return
    }

    let contentLength = null
    for (let i = 1; i < headerLines.length; i += 1) {
      const colon = headerLines[i].indexOf(':')
      if (colon > 0) {
        const name = headerLines[i].slice(0, colon).trim().toLowerCase()
        if (name === 'content-length') {
          const parsedLength = Number(headerLines[i].slice(colon + 1).trim())
          if (Number.isInteger(parsedLength) && parsedLength >= 0) {
            contentLength = parsedLength
          }
        }
      }
    }

    readingErrorBody = true
    errorStatus = statusCode
    errorReason = reasonPhrase
    errorExpectedLength = contentLength
    if (leftover.length > 0) {
      const slice =
        leftover.length > MAX_CONNECT_ERROR_BODY_BYTES
          ? leftover.subarray(0, MAX_CONNECT_ERROR_BODY_BYTES)
          : leftover
      errorBodyChunks.push(slice)
      errorBodyBytes = slice.length
    }
    if (
      contentLength === 0 ||
      errorBodyBytes >= MAX_CONNECT_ERROR_BODY_BYTES ||
      (contentLength !== null && errorBodyBytes >= contentLength)
    ) {
      finishErrorBody()
      return
    }
    errorBodyTimer = setTimeout(finishErrorBody, CONNECT_ERROR_BODY_TIMEOUT_MS)
    errorBodyTimer.unref()
  }

  const onError = () => {
    if (isNodeClosed()) {
      fail(
        new LatchetError(
          'cancelled',
          'The request failed because the node is shut down.',
          'Call up() to start a new node.',
        ),
      )
      return
    }
    fail(
      new LatchetError(
        'peer_unreachable',
        `Latchet could not open ${authority}: the loopback proxy connection failed.`,
        'Check that the node is still running and retry.',
      ),
    )
  }

  const onEnd = () => {
    if (readingErrorBody) {
      finishErrorBody()
    }
  }

  const onClose = () => {
    if (readingErrorBody) {
      finishErrorBody()
      return
    }
    if (!settled) {
      onError()
    }
  }

  socket.on('connect', onConnect)
  socket.on('data', onData)
  socket.on('error', onError)
  socket.on('end', onEnd)
  socket.on('close', onClose)
}

function createScopedAgent(proxyConfig, options, isNodeClosed, onDestroy) {
  const { protocol, ...agentOptions } = options
  const normalizedOptions = { keepAlive: true, ...agentOptions }

  if (protocol === 'https:') {
    class LatchetHttpsAgent extends https.Agent {
      #proxy
      #isNodeClosed
      #onDestroy

      constructor(opts, proxy, closedCheck, destroyHook) {
        super(opts)
        this.#proxy = proxy
        this.#isNodeClosed = closedCheck
        this.#onDestroy = destroyHook
      }

      createConnection(connectOptions, callback) {
        openConnectTunnel(
          this.#proxy,
          connectOptions,
          true,
          this.#isNodeClosed,
          callback,
        )
      }

      destroy() {
        this.#onDestroy(this)
        super.destroy()
      }

      [util.inspect.custom]() {
        return 'LatchetHttpsAgent { protocol: "https:" }'
      }
    }
    return new LatchetHttpsAgent(
      normalizedOptions,
      proxyConfig,
      isNodeClosed,
      onDestroy,
    )
  }

  class LatchetHttpAgent extends http.Agent {
    #proxy
    #isNodeClosed
    #onDestroy
    #fixedProtocol

    constructor(opts, proxy, closedCheck, destroyHook, fixedProtocol) {
      super(opts)
      this.#proxy = proxy
      this.#isNodeClosed = closedCheck
      this.#onDestroy = destroyHook
      this.#fixedProtocol = fixedProtocol
      if (fixedProtocol === null) {
        this.protocol = null
      }
    }

    getName(nameOptions) {
      const base = super.getName(nameOptions)
      const proto =
        nameOptions.protocol ||
        nameOptions._defaultAgent?.protocol ||
        this.#fixedProtocol ||
        'http:'
      return `${proto}:${base}`
    }

    createConnection(connectOptions, callback) {
      const isHttps =
        connectOptions.protocol === 'https:' ||
        connectOptions._defaultAgent?.protocol === 'https:'
      openConnectTunnel(
        this.#proxy,
        connectOptions,
        isHttps,
        this.#isNodeClosed,
        callback,
      )
    }

    destroy() {
      this.#onDestroy(this)
      super.destroy()
    }

    [util.inspect.custom]() {
      return `LatchetHttpAgent { protocol: ${JSON.stringify(this.#fixedProtocol ?? 'http+https')} }`
    }
  }

  return new LatchetHttpAgent(
    normalizedOptions,
    proxyConfig,
    isNodeClosed,
    onDestroy,
    protocol === 'http:' ? 'http:' : null,
  )
}

function abortErrorFor(signal) {
  if (signal && signal.reason !== undefined) {
    return signal.reason
  }
  return new DOMException('The operation was aborted.', 'AbortError')
}

function parseHttpUrl(raw) {
  let url
  try {
    url = raw instanceof URL ? new URL(raw.href) : new URL(String(raw))
  } catch {
    throw new LatchetError(
      'invalid_argument',
      `Invalid URL: ${String(raw)}.`,
      'Pass an absolute http:// or https:// URL.',
    )
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new LatchetError(
      'invalid_argument',
      `Unsupported URL scheme "${url.protocol}".`,
      'node.fetch() only supports http:// and https:// URLs.',
    )
  }
  return url
}

async function normalizeRequestBody(body, headers) {
  if (body === null || body === undefined) {
    return { kind: 'none', payload: null }
  }
  if (typeof body === 'string') {
    if (!headers.has('content-type')) {
      headers.set('content-type', 'text/plain;charset=UTF-8')
    }
    return { kind: 'buffer', payload: Buffer.from(body, 'utf8') }
  }
  if (Buffer.isBuffer(body)) {
    return { kind: 'buffer', payload: body }
  }
  if (body instanceof ArrayBuffer) {
    return { kind: 'buffer', payload: Buffer.from(body) }
  }
  if (ArrayBuffer.isView(body)) {
    return {
      kind: 'buffer',
      payload: Buffer.from(body.buffer, body.byteOffset, body.byteLength),
    }
  }
  if (body instanceof URLSearchParams) {
    if (!headers.has('content-type')) {
      headers.set(
        'content-type',
        'application/x-www-form-urlencoded;charset=UTF-8',
      )
    }
    return { kind: 'buffer', payload: Buffer.from(body.toString(), 'utf8') }
  }
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    if (!headers.has('content-type') && body.type) {
      headers.set('content-type', body.type)
    }
    return { kind: 'buffer', payload: Buffer.from(await body.arrayBuffer()) }
  }
  if (typeof FormData !== 'undefined' && body instanceof FormData) {
    const serialized = new Response(body)
    const contentType = serialized.headers.get('content-type')
    if (!headers.has('content-type') && contentType) {
      headers.set('content-type', contentType)
    }
    return {
      kind: 'buffer',
      payload: Buffer.from(await serialized.arrayBuffer()),
    }
  }
  if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) {
    return { kind: 'stream', payload: Readable.fromWeb(body) }
  }
  if (body instanceof Readable) {
    return { kind: 'stream', payload: body }
  }
  if (typeof body[Symbol.asyncIterator] === 'function') {
    return { kind: 'stream', payload: Readable.from(body) }
  }
  return { kind: 'buffer', payload: Buffer.from(String(body), 'utf8') }
}

function headersToNodeRecord(headers) {
  const record = Object.create(null)
  for (const [name, value] of headers.entries()) {
    record[name] = value
  }
  return record
}

function rawHeadersToWebHeaders(rawHeaders) {
  const headers = new Headers()
  for (let i = 0; i < rawHeaders.length; i += 2) {
    headers.append(rawHeaders[i], rawHeaders[i + 1])
  }
  return headers
}

function wrapChildKey(raw) {
  const key = {
    token: raw.token,
    keyId: raw.keyId ?? null,
    expiresAt: raw.expiresAt ?? null,
    toString() {
      return `ChildKey { token: '<redacted>', keyId: ${JSON.stringify(this.keyId)}, expiresAt: ${this.expiresAt} }`
    },
    [util.inspect.custom]() {
      return this.toString()
    },
  }
  return Object.freeze(key)
}

function validateMintArgs(tags, ttlSeconds, maxUses) {
  if (!Array.isArray(tags) || tags.length === 0) {
    throw new LatchetError(
      'invalid_argument',
      'The tags must be a non-empty array of tag strings.',
      "Pass a non-empty subset of the tags the node's delegation allows.",
    )
  }
  if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0) {
    throw new LatchetError(
      'invalid_argument',
      'The lifetime must be a whole number of seconds greater than zero.',
      'Pass the lifetime of the child node, for example 600.',
    )
  }
  if (!Number.isInteger(maxUses) || maxUses <= 0) {
    throw new LatchetError(
      'invalid_argument',
      'maxUses must be a whole number greater than zero.',
      'Pass 1 unless the join key should admit several nodes.',
    )
  }
}

/**
 * A failure reported by the SDK.
 *
 * code is the stable protocol error code, for example "policy_denied" or
 * "port_not_published"; hint says what to do next.
 */
class LatchetError extends Error {
  constructor(code, message, hint) {
    super(message)
    this.name = 'LatchetError'
    this.code = code
    this.hint = hint
  }
}

function parseNativeError(error) {
  const text =
    error && typeof error.message === 'string' ? error.message : String(error)
  const fields = text.split(ERROR_SEPARATOR)
  if (fields.length === 3 && fields[0] !== '') {
    return new LatchetError(fields[0], fields[1], fields[2])
  }
  return new LatchetError('internal', text, UNEXPECTED_ERROR_HINT)
}

function call(operation) {
  try {
    return operation()
  } catch (error) {
    // A LatchetError thrown by our own validation is already the public shape.
    if (error instanceof LatchetError) {
      throw error
    }
    throw parseNativeError(error)
  }
}

async function settle(promise) {
  try {
    return await promise
  } catch (error) {
    if (error instanceof LatchetError) {
      throw error
    }
    throw parseNativeError(error)
  }
}

function checkPort(port, name) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new LatchetError(
      'invalid_argument',
      `${name} must be an integer between 1 and 65535, got ${String(port)}.`,
      'Pass the port number the service listens on.',
    )
  }
}

/** The largest UDP payload one datagram can carry. */
const maxUdpPayload = native.maxUdpPayload()

/** Turns a peer key or a peer object into the hexadecimal key the addon wants. */
function peerKeyOf(peer) {
  if (typeof peer === 'string') {
    return peer
  }
  if (peer && typeof peer.key === 'string') {
    return peer.key
  }
  throw new LatchetError(
    'invalid_argument',
    'The peer must be a peer object or a hexadecimal NodeId.',
    'Pass the peer from a received datagram, or its key.',
  )
}

/** Accepts the buffer shapes a caller can reasonably hand to a datagram API. */
function datagramBytes(data) {
  if (Buffer.isBuffer(data)) {
    return data
  }
  if (data instanceof Uint8Array) {
    return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
  }
  throw new LatchetError(
    'invalid_argument',
    'A datagram payload must be a Buffer or a Uint8Array.',
    'Pass a Buffer, for example Buffer.from(...).',
  )
}

function checkDatagramSize(data) {
  if (data.length > maxUdpPayload) {
    throw new LatchetError(
      'frame_too_large',
      `The datagram is ${data.length} bytes, more than the ${maxUdpPayload} byte protocol limit.`,
      `Send at most ${maxUdpPayload} bytes per datagram.`,
    )
  }
}

function checkText(value, name) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new LatchetError(
      'invalid_argument',
      `${name} must be a non-empty string.`,
      'Pass a node name or a NodeId.',
    )
  }
}

/**
 * One accepted or dialled connection.
 *
 * It is a standard Duplex stream: write with write()/pipe(), read with
 * on('data')/read()/pipe(), and half-close the sending direction with end().
 * Destroying the stream closes the network connection.
 */
class PeerStream extends Duplex {
  #native
  #reading

  constructor(nativeStream) {
    super({ allowHalfOpen: true, emitClose: true })
    this.#native = nativeStream
    this.#reading = false
  }

  /** The peer behind an accepted connection, or null for a dialled one. */
  get peer() {
    return this.#native.peer
  }

  _read() {
    if (this.#reading) {
      return
    }
    this.#reading = true
    void this.#pump()
  }

  async #pump() {
    try {
      for (;;) {
        const chunk = await settle(this.#native.read())
        if (chunk === null) {
          this.push(null)
          return
        }
        if (!this.push(chunk)) {
          return
        }
      }
    } catch (error) {
      this.destroy(error)
    } finally {
      this.#reading = false
    }
  }

  _write(chunk, encoding, callback) {
    settle(this.#native.write(chunk)).then(
      () => callback(),
      (error) => callback(error),
    )
  }

  _final(callback) {
    settle(this.#native.shutdownWrite()).then(
      () => callback(),
      (error) => callback(error),
    )
  }

  _destroy(error, callback) {
    // The native close has to run whether or not the stream already failed, and
    // the callback must be called exactly once either way.
    this.#native.close().then(
      () => callback(error),
      () => callback(error),
    )
  }

  /**
   * Waits until the peer has acknowledged everything written on the write side.
   *
   * end() only queues the FIN; this waits for the peer's transport to confirm
   * it received your data. It does not wait for the peer's reply — keep
   * reading until 'end' before destroying the stream or shutting down the node.
   * It rejects when the peer stopped reading first.
   */
  async waitClosed() {
    return settle(this.#native.waitClosed())
  }
}

/**
 * A published UDP port.
 *
 * Datagrams are unreliable and unordered, and the protocol allows loss: a send
 * that hits a full queue is dropped without an error. An application error is
 * still reported: a closed listener, an invalid peer key and a payload larger
 * than maxUdpPayload.
 */
class UdpListener {
  #native
  #closed
  #onClose

  constructor(nativeListener, onClose) {
    this.#native = nativeListener
    this.#closed = false
    this.#onClose = onClose
  }

  /** The published port. */
  get port() {
    return this.#native.port
  }

  get closed() {
    return this.#closed
  }

  /** Waits for the next datagram, or resolves to null once the listener closed. */
  async recvFrom() {
    const datagram = await settle(this.#native.recvFrom())
    if (datagram === null) {
      return null
    }
    return { data: datagram.data, peer: datagram.peer }
  }

  /**
   * Sends one datagram back to a peer that wrote to this port.
   *
   * A datagram that does not fit the association's send queue is dropped
   * silently, which is what UDP allows; a payload larger than maxUdpPayload is
   * reported as a LatchetError instead of being dropped on the wire.
   */
  sendTo(peer, data) {
    if (this.#closed) {
      throw new LatchetError(
        'cancelled',
        'Cannot send: the UDP listener is closed.',
        'Call bindUdp again to publish a port.',
      )
    }
    const bytes = datagramBytes(data)
    checkDatagramSize(bytes)
    const key = peerKeyOf(peer)
    call(() => this.#native.sendTo(key, bytes))
  }

  /** Unpublishes the port and releases every association it carries. */
  async close() {
    if (this.#closed) {
      return
    }
    this.#closed = true
    await settle(this.#native.close())
    if (this.#onClose) {
      this.#onClose()
    }
  }
}

/**
 * A UDP association this node opened to a published port.
 *
 * Datagrams are unreliable and unordered; a payload that does not fit is
 * dropped without an error, except that an oversized payload is reported.
 */
class UdpSocket {
  #native
  #closed
  #onClose

  constructor(nativeSocket, onClose) {
    this.#native = nativeSocket
    this.#closed = false
    this.#onClose = onClose
  }

  /** The peer key behind this association. */
  get peer() {
    return this.#native.peer
  }

  /** The flow id the association uses on the wire, for diagnostics. */
  get flowId() {
    return this.#native.flowId
  }

  get closed() {
    return this.#closed
  }

  /** Sends one datagram on the association. */
  send(data) {
    if (this.#closed) {
      throw new LatchetError(
        'cancelled',
        'Cannot send: the UDP association is closed.',
        'Call dialUdp again to open a new association.',
      )
    }
    const bytes = datagramBytes(data)
    checkDatagramSize(bytes)
    call(() => this.#native.send(bytes))
  }

  /** Waits for the next datagram, or resolves to null once the association ended. */
  async recv() {
    return settle(this.#native.recv())
  }

  /** Releases the association. */
  async close() {
    if (this.#closed) {
      return
    }
    this.#closed = true
    await settle(this.#native.close())
    if (this.#onClose) {
      this.#onClose()
    }
  }
}

/**
 * A published overlay port.
 *
 * The server emits 'connection' with a PeerStream and the PeerInfo of the node
 * that connected. It emits 'close' when close() finishes and 'error' when the
 * accept loop fails for a reason other than the server being closed.
 */
class Server extends EventEmitter {
  #native
  #closed
  #error

  constructor(nativeListener) {
    super()
    this.#native = nativeListener
    this.#closed = false
    this.#error = null
    /** The overlay port this server publishes. */
    this.port = nativeListener.port
    void this.#accept()
  }

  get closed() {
    return this.#closed
  }

  get error() {
    return this.#error
  }

  async #accept() {
    try {
      for (;;) {
        const stream = await settle(this.#native.accept())
        if (stream === null) {
          return
        }
        if (this.#closed) {
          await stream.close()
          return
        }
        this.emit('connection', new PeerStream(stream), stream.peer ?? null)
      }
    } catch (error) {
      if (!this.#closed) {
        this.#error = error
        if (this.listenerCount('error') > 0) {
          this.emit('error', error)
        }
        void this.close().catch(() => {})
      }
    }
  }

  /** Stops publishing the port and closes the accept loop. */
  async close() {
    if (this.#closed) {
      return
    }
    this.#closed = true
    await settle(this.#native.close())
    this.emit('close')
  }
}

/**
 * A running node: the handle every SDK call goes through.
 *
 * Create one with up(). shutdown() leaves the network and stops the node.
 */
class Node {
  #native
  #servers
  #services
  #proxy
  #proxyPromise
  #agents
  #fetchAgents
  #eventStreams
  #udpListeners
  #udpSockets
  #closed
  #shutdownPromise

  constructor(nativeNode) {
    this.#native = nativeNode
    this.#servers = new Set()
    this.#services = new Set()
    this.#proxy = null
    this.#proxyPromise = null
    this.#agents = new Set()
    this.#fetchAgents = { http: null, https: null }
    this.#eventStreams = new Set()
    this.#udpListeners = new Set()
    this.#udpSockets = new Set()
    this.#closed = false
    this.#shutdownPromise = null
  }

  /** This node's NodeId, 64 lowercase hexadecimal characters. */
  get nodeId() {
    return this.#native.nodeId
  }

  /** The name the network assigned, or null until the node is registered. */
  get name() {
    return this.#native.name
  }

  /** The network this node joined, or null before the first registration. */
  get network() {
    return this.#native.network
  }

  get closed() {
    return this.#closed
  }

  #assertOpen(operation) {
    if (this.#closed) {
      throw new LatchetError(
        'cancelled',
        `Cannot ${operation}: the node is already shut down.`,
        'Call up() to start a new node.',
      )
    }
  }

  /**
   * Publishes a TCP port to the network and starts accepting connections on it.
   *
   * A port that is not published here is unreachable from the network, and the
   * network policy still applies to a published port.
   */
  async listen(port) {
    this.#assertOpen('listen')
    checkPort(port, 'The port')
    const listener = await settle(this.#native.listen(port))
    const server = new Server(listener)
    this.#servers.add(server)
    server.once('close', () => this.#servers.delete(server))
    return server
  }

  /**
   * Publishes a UDP port to the network and returns a listener for it.
   *
   * A port that is not published here is unreachable from the network, and the
   * network policy still applies to a published port. Closing the listener
   * unpublishes the port again.
   */
  async bindUdp(port) {
    this.#assertOpen('bind a UDP port')
    checkPort(port, 'The port')
    const nativeListener = await settle(this.#native.bindUdp(port))
    const listener = new UdpListener(nativeListener, () =>
      this.#udpListeners.delete(listener),
    )
    this.#udpListeners.add(listener)
    return listener
  }

  /**
   * Opens a UDP association to a port another node published.
   *
   * The target may be a node name, a name with the network suffix or a
   * NodeId. Datagrams are unreliable and unordered.
   */
  async dialUdp(target, port) {
    this.#assertOpen('open a UDP association')
    if (typeof target !== 'string' || target.length === 0) {
      throw new LatchetError(
        'invalid_argument',
        'The dial target must be a node name or a NodeId.',
        'Pass the name another node registered with.',
      )
    }
    checkPort(port, 'The port')
    const nativeSocket = await settle(this.#native.dialUdp(target, port))
    const socket = new UdpSocket(nativeSocket, () =>
      this.#udpSockets.delete(socket),
    )
    this.#udpSockets.add(socket)
    return socket
  }

  /**
   * Opens a TCP stream to an external target through a router node.
   *
   * Only a route this node's policy compiles may be used: the call fails
   * locally with policy_denied when the route does not cover the target and
   * port, and with invalid_argument when the target is neither an address nor a
   * host name. The router resolves a host name once and enforces the same
   * checks; nothing is sent to the router when the local checks fail.
   */
  async dialVia(router, target, port) {
    this.#assertOpen('open a routed connection')
    this.#checkRouterTarget(router, target)
    checkPort(port, 'The port')
    const stream = await settle(this.#native.dialVia(router, target, port))
    return new PeerStream(stream)
  }

  /**
   * Opens a UDP association to an external target through a router node.
   *
   * The same route checks apply as for dialVia. Datagrams stay unreliable and
   * unordered, and a payload over maxUdpPayload is rejected locally.
   */
  async dialUdpVia(router, target, port) {
    this.#assertOpen('open a routed UDP association')
    this.#checkRouterTarget(router, target)
    checkPort(port, 'The port')
    const nativeSocket = await settle(
      this.#native.dialUdpVia(router, target, port),
    )
    const socket = new UdpSocket(nativeSocket, () =>
      this.#udpSockets.delete(socket),
    )
    this.#udpSockets.add(socket)
    return socket
  }

  /**
   * The routes this node may use, as the network map compiled them.
   *
   * A node that no route names sees an empty list. Each route names the router
   * that carries it, the targets it covers and the ports it allows.
   */
  routes() {
    this.#assertOpen('list routes')
    return this.#native.routes()
  }

  /**
   * Switches the router role on or off while the node runs.
   *
   * This is this node's own opt-in; an administrator-approved route through
   * this node is still required before any traffic is forwarded.
   */
  setRouter(enabled) {
    this.#assertOpen('set router mode')
    if (typeof enabled !== 'boolean') {
      throw new LatchetError(
        'invalid_argument',
        'setRouter() takes a boolean.',
        'Pass true to serve approved subnet routes, or false to stop.',
      )
    }
    call(() => this.#native.setRouter(enabled))
  }

  /** True when this node currently has the router role enabled. */
  isRouter() {
    return this.#native.isRouter()
  }

  #checkRouterTarget(router, target) {
    if (typeof router !== 'string' || router.length === 0) {
      throw new LatchetError(
        'invalid_argument',
        'The router must be a node name or a NodeId.',
        'Pass the name of the router node that carries the route.',
      )
    }
    if (typeof target !== 'string' || target.length === 0) {
      throw new LatchetError(
        'invalid_argument',
        'The routed target must be an IPv4 address or a host name.',
        'Pass the target the route covers, for example 10.20.0.5.',
      )
    }
  }

  /**
   * Opens an encrypted connection to a service another node published.
   *
   * The target may be a node name ("db"), a name with the network suffix
   * ("db.latchet.internal") or a NodeId.
   */
  async dial(target, port) {
    this.#assertOpen('dial')
    if (typeof target !== 'string' || target.length === 0) {
      throw new LatchetError(
        'invalid_argument',
        'The dial target must be a node name or a NodeId.',
        'Pass the name another node registered with.',
      )
    }
    checkPort(port, 'The port')
    const stream = await settle(this.#native.dial(target, port))
    return new PeerStream(stream)
  }

  /**
   * Publishes an overlay port and forwards every connection to a local service.
   *
   * The local service is an ordinary TCP server on this host, so an existing
   * application becomes reachable from the network unchanged. local must be a
   * literal IP:PORT address; a name is not resolved.
   */
  async expose(overlayPort, local) {
    this.#assertOpen('expose')
    checkPort(overlayPort, 'The overlay port')
    if (typeof local !== 'string' || local.length === 0) {
      throw new LatchetError(
        'invalid_argument',
        'The local service address must be a literal IP:PORT string.',
        'Pass the address the local server listens on, for example 127.0.0.1:8000.',
      )
    }
    const handle = await settle(this.#native.expose(overlayPort, local))
    return this.#trackService(handle)
  }

  /**
   * Listens on a local loopback port and forwards every connection into the
   * network.
   *
   * This is the other direction of expose(): a local client that cannot speak
   * the SDK connects to 127.0.0.1:<localPort> and reaches target:targetPort.
   */
  async forward(localPort, target, targetPort) {
    this.#assertOpen('forward')
    checkPort(localPort, 'The local port')
    if (typeof target !== 'string' || target.length === 0) {
      throw new LatchetError(
        'invalid_argument',
        'The forward target must be a node name or a NodeId.',
        'Pass the name another node registered with.',
      )
    }
    checkPort(targetPort, 'The destination port')
    const handle = await settle(
      this.#native.forward(localPort, target, targetPort),
    )
    return this.#trackService(handle)
  }

  #trackService(nativeHandle) {
    const service = {
      port: nativeHandle.port,
      local: nativeHandle.local,
      closed: false,
      close: () => {
        if (service.closed) {
          return
        }
        service.closed = true
        nativeHandle.close()
        this.#services.delete(service)
      },
    }
    this.#services.add(service)
    return service
  }

  /**
   * Mints a narrower, shorter lived join key for a child node and returns its
   * token, optional keyId, and optional expiresAt.
   *
   * Store keyId (for example "k42") to revoke an unused child key with
   * revokeChildKey() if the child fails to boot or is cancelled. The token is
   * a credential: pass it to the child in an environment variable or a secret
   * store, never through a log.
   */
  async mintChildKey(tags, ttlSeconds, maxUses = 1) {
    this.#assertOpen('mint a join key')
    validateMintArgs(tags, ttlSeconds, maxUses)
    const raw = await settle(this.#native.mintChildKey(tags, ttlSeconds, maxUses))
    return wrapChildKey(raw)
  }

  /**
   * Mints a narrower, shorter lived join key for a child node.
   *
   * Prefer mintChildKey() when you need keyId for revocation or expiresAt for
   * lifecycle tracking.
   */
  async mintJoinToken(tags, ttlSeconds, maxUses = 1) {
    const key = await this.mintChildKey(tags, ttlSeconds, maxUses)
    return key.token
  }

  /**
   * Revokes an unused child join key previously minted by this node.
   *
   * Revoking a key blocks further joins with that key and frees its unused
   * delegation slot immediately. Child nodes that already joined remain
   * connected. Calling revokeChildKey() more than once for the same keyId
   * succeeds idempotently.
   */
  async revokeChildKey(keyId) {
    this.#assertOpen('revoke a child key')
    if (typeof keyId !== 'string') {
      throw new LatchetError(
        'invalid_argument',
        'Invalid child key identifier.',
        'Pass the keyId returned by mintChildKey(), for example "k42".',
      )
    }
    return settle(this.#native.revokeChildKey(keyId))
  }

  async #ensureProxy() {
    this.#assertOpen('start the proxy')
    if (this.#proxy !== null) {
      return this.#proxy
    }
    if (this.#proxyPromise === null) {
      const pending = settle(this.#native.proxy()).then(
        (proxy) => {
          if (this.#closed) {
            try {
              proxy.close()
            } catch {
              // Ignore close errors during shutdown race.
            }
            throw new LatchetError(
              'cancelled',
              'Cannot start the proxy: the node is already shut down.',
              'Call up() to start a new node.',
            )
          }
          this.#proxy = proxy
          return proxy
        },
        (error) => {
          if (this.#proxyPromise === pending) {
            this.#proxyPromise = null
          }
          throw error
        },
      )
      this.#proxyPromise = pending
    }
    return this.#proxyPromise
  }

  /**
   * Starts a loopback proxy for network services and returns its HTTP CONNECT URL.
   *
   * The proxy speaks HTTP CONNECT and SOCKS5 on 127.0.0.1, requires the random
   * token carried by the URL, and is reused across calls until shutdown().
   */
  async proxy() {
    const proxy = await this.#ensureProxy()
    const url = proxy.httpUrl
    if (typeof url !== 'string' || url.length === 0) {
      throw new LatchetError(
        'cancelled',
        'Cannot read the proxy URL: the node is already shut down.',
        'Call up() to start a new node.',
      )
    }
    return url
  }

  /**
   * Starts a loopback proxy for network services and returns its SOCKS5 URL.
   *
   * Shares the same loopback listener and token as proxy() until shutdown().
   */
  async socks5Proxy() {
    const proxy = await this.#ensureProxy()
    const url = proxy.socks5Url
    if (typeof url !== 'string' || url.length === 0) {
      throw new LatchetError(
        'cancelled',
        'Cannot read the SOCKS5 proxy URL: the node is already shut down.',
        'Call up() to start a new node.',
      )
    }
    return url
  }

  /**
   * Returns a scoped node:http or node:https Agent that tunnels through this
   * node's loopback HTTP CONNECT proxy and ignores host HTTP_PROXY / HTTPS_PROXY.
   *
   * Pass { protocol: 'https:' } for an https.Agent with default port 443.
   * Every agent created by this node is destroyed on shutdown().
   */
  async httpAgent(options = {}) {
    this.#assertOpen('create an HTTP agent')
    if (options === null || typeof options !== 'object') {
      throw new LatchetError(
        'invalid_argument',
        'httpAgent() takes an options object.',
        'Pass an http.AgentOptions object, optionally with protocol: "http:" or "https:".',
      )
    }
    if (
      options.protocol !== undefined &&
      options.protocol !== 'http:' &&
      options.protocol !== 'https:'
    ) {
      throw new LatchetError(
        'invalid_argument',
        `Unsupported agent protocol "${String(options.protocol)}".`,
        'Pass "http:" or "https:", or omit protocol.',
      )
    }
    const httpUrl = await this.proxy()
    const proxyConfig = parseProxyEndpoint(httpUrl)
    const agent = createScopedAgent(
      proxyConfig,
      options,
      () => this.#closed,
      (destroyed) => {
        this.#agents.delete(destroyed)
      },
    )
    this.#agents.add(agent)
    return agent
  }

  async #fetchAgentFor(protocol) {
    if (protocol === 'https:') {
      if (this.#fetchAgents.https === null) {
        this.#fetchAgents.https = await this.httpAgent({ protocol: 'https:' })
      }
      return this.#fetchAgents.https
    }
    if (this.#fetchAgents.http === null) {
      this.#fetchAgents.http = await this.httpAgent({ protocol: 'http:' })
    }
    return this.#fetchAgents.http
  }

  /**
   * Sends an http:// or https:// request scoped to this node and returns a
   * standard Web Response without mutating global fetch or proxy settings.
   */
  async fetch(input, init = {}) {
    this.#assertOpen('send an HTTP request')
    if (init === null || typeof init !== 'object') {
      throw new LatchetError(
        'invalid_argument',
        'fetch() init must be an object.',
        'Pass a standard RequestInit object or omit the second argument.',
      )
    }

    const isRequest =
      typeof Request !== 'undefined' && input instanceof Request
    if (isRequest && input.bodyUsed && init.body === undefined) {
      throw new TypeError('Body has already been used.')
    }

    let currentUrl = parseHttpUrl(isRequest ? input.url : input)
    let method = String(
      init.method ?? (isRequest ? input.method : 'GET'),
    ).toUpperCase()
    const redirectMode = init.redirect ?? (isRequest ? input.redirect : 'follow')
    if (
      redirectMode !== 'follow' &&
      redirectMode !== 'manual' &&
      redirectMode !== 'error'
    ) {
      throw new LatchetError(
        'invalid_argument',
        `Unsupported redirect mode "${String(redirectMode)}".`,
        'Use "follow", "manual", or "error".',
      )
    }

    const signal =
      init.signal !== undefined
        ? init.signal
        : isRequest
          ? input.signal
          : null
    if (signal?.aborted) {
      throw abortErrorFor(signal)
    }

    const headers = new Headers(
      init.headers !== undefined
        ? init.headers
        : isRequest
          ? input.headers
          : undefined,
    )
    const rawBody =
      init.body !== undefined ? init.body : isRequest ? input.body : null
    if (
      rawBody !== null &&
      rawBody !== undefined &&
      (method === 'GET' || method === 'HEAD')
    ) {
      throw new TypeError('Request with GET/HEAD method cannot have body.')
    }

    let normalizedBody = await normalizeRequestBody(rawBody, headers)
    if (signal?.aborted) {
      throw abortErrorFor(signal)
    }

    let redirectCount = 0
    for (;;) {
      const agent = await this.#fetchAgentFor(currentUrl.protocol)
      if (signal?.aborted) {
        throw abortErrorFor(signal)
      }

      const requestHeaders = headersToNodeRecord(headers)
      if (
        normalizedBody.kind === 'buffer' &&
        !headers.has('content-length') &&
        !headers.has('transfer-encoding')
      ) {
        requestHeaders['content-length'] = String(normalizedBody.payload.length)
      }

      const incoming = await new Promise((resolve, reject) => {
        const transport = currentUrl.protocol === 'https:' ? https : http
        let done = false
        const req = transport.request(currentUrl, {
          method,
          headers: requestHeaders,
          agent,
        })

        const onAbort = () => {
          const error = abortErrorFor(signal)
          req.destroy(error)
          finishReject(error)
        }

        const cleanupListeners = () => {
          if (signal) {
            signal.removeEventListener('abort', onAbort)
          }
        }

        const finishResolve = (res) => {
          if (done) {
            return
          }
          done = true
          cleanupListeners()
          resolve(res)
        }

        const finishReject = (error) => {
          if (done) {
            return
          }
          done = true
          cleanupListeners()
          reject(error)
        }

        if (signal) {
          signal.addEventListener('abort', onAbort, { once: true })
        }

        req.once('response', finishResolve)
        req.once('error', finishReject)

        if (normalizedBody.kind === 'buffer') {
          req.end(normalizedBody.payload)
        } else if (normalizedBody.kind === 'stream') {
          const source = normalizedBody.payload
          source.once('error', (error) => {
            req.destroy(error)
            finishReject(error)
          })
          source.pipe(req)
        } else {
          req.end()
        }
      })

      const status = incoming.statusCode ?? 200
      const responseHeaders = rawHeadersToWebHeaders(incoming.rawHeaders)
      const location = responseHeaders.get('location')

      if (REDIRECT_STATUSES.has(status) && location !== null) {
        if (redirectMode === 'error') {
          incoming.resume()
          incoming.destroy()
          throw new TypeError('Failed to fetch: redirect mode is set to error.')
        }
        if (redirectMode === 'follow') {
          incoming.resume()
          incoming.destroy()
          redirectCount += 1
          if (redirectCount > MAX_REDIRECTS) {
            throw new TypeError('Failed to fetch: redirect count exceeded.')
          }
          let nextUrl
          try {
            nextUrl = new URL(location, currentUrl)
          } catch {
            throw new TypeError('Failed to fetch: invalid redirect location.')
          }
          if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
            throw new LatchetError(
              'invalid_argument',
              `Refused redirect to unsupported URL scheme "${nextUrl.protocol}".`,
              'Redirects inside node.fetch() must target http:// or https:// URLs.',
            )
          }
          if (nextUrl.origin !== currentUrl.origin) {
            headers.delete('authorization')
            headers.delete('cookie')
            headers.delete('proxy-authorization')
          }
          if (
            status === 303 ||
            ((status === 301 || status === 302) && method === 'POST')
          ) {
            method = 'GET'
            normalizedBody = { kind: 'none', payload: null }
            headers.delete('content-length')
            headers.delete('content-type')
            headers.delete('content-encoding')
            headers.delete('content-language')
            headers.delete('content-location')
          } else if (normalizedBody.kind === 'stream') {
            throw new TypeError(
              'Failed to fetch: cannot follow redirect with a streaming request body.',
            )
          }
          currentUrl = nextUrl
          continue
        }
      }

      let bodyStream = null
      if (NULL_BODY_STATUSES.has(status) || method === 'HEAD') {
        incoming.resume()
      } else {
        if (signal) {
          const onStreamAbort = () => {
            incoming.destroy(abortErrorFor(signal))
          }
          if (signal.aborted) {
            incoming.destroy(abortErrorFor(signal))
          } else {
            signal.addEventListener('abort', onStreamAbort, { once: true })
            const detach = () => {
              signal.removeEventListener('abort', onStreamAbort)
            }
            incoming.once('end', detach)
            incoming.once('close', detach)
          }
        }
        bodyStream = Readable.toWeb(incoming)
      }

      const response = new Response(bodyStream, {
        status,
        statusText: incoming.statusMessage ?? '',
        headers: responseHeaders,
      })
      Object.defineProperty(response, 'url', {
        value: currentUrl.href,
        enumerable: true,
        configurable: true,
      })
      Object.defineProperty(response, 'redirected', {
        value: redirectCount > 0,
        enumerable: true,
        configurable: true,
      })
      return response
    }
  }

  /**
   * Maps the local source address of an exposed connection back to its peer.
   *
   * Pass the peer address the local service saw, for example
   * node.whois('127.0.0.1', 53122). whois only knows connections that arrived
   * through an expose() handle and that are still open.
   */
  whois(host, port) {
    this.#assertOpen('look up a peer')
    if (typeof host !== 'string' || host.length === 0) {
      throw new LatchetError(
        'invalid_argument',
        'The address must be a literal IP address string.',
        'Pass the address the local service saw, for example 127.0.0.1.',
      )
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new LatchetError(
        'invalid_argument',
        'The port must be an integer between 1 and 65535.',
        'Pass the port the local service saw.',
      )
    }
    return call(() => this.#native.whois(host, port))
  }

  /** The peers this node can see, in network map order. */
  peers() {
    this.#assertOpen('list peers')
    return this.#native.peers()
  }

  /** A snapshot of the node and the path to each peer. */
  status() {
    return this.#native.status()
  }

  /** UDP drop counters since the node started. */
  stats() {
    return this.#native.stats()
  }

  /**
   * The node's event stream, as an async iterable.
   *
   * The stream is bounded: a consumer that falls behind loses the oldest events
   * instead of making the node grow without bound.
   */
  events() {
    this.#assertOpen('read events')
    const nativeEvents = this.#native.events()
    this.#eventStreams.add(nativeEvents)
    return eventStream(nativeEvents, () => this.#eventStreams.delete(nativeEvents))
  }

  /**
   * Leaves the network and stops the node.
   *
   * The node stops accepting new connections and streams, waits up to the
   * shutdown timeout (2000 ms by default) for the peers to acknowledge data
   * that was already written, and only then closes the connections. A node that
   * never carried data returns immediately.
   */
  async shutdown() {
    if (this.#shutdownPromise) {
      return this.#shutdownPromise
    }
    this.#closed = true
    this.#shutdownPromise = (async () => {
      for (const server of [...this.#servers]) {
        await server.close().catch(() => {})
      }
      for (const service of [...this.#services]) {
        service.close()
      }
      for (const agent of [...this.#agents]) {
        try {
          agent.destroy()
        } catch {
          // Ignore agent destroy errors during shutdown.
        }
      }
      this.#agents.clear()
      this.#fetchAgents = { http: null, https: null }
      if (this.#proxy !== null) {
        try {
          this.#proxy.close()
        } catch {
          // The proxy is already gone; shutdown must still finish.
        }
        this.#proxy = null
      } else if (this.#proxyPromise !== null) {
        await this.#proxyPromise
          .then((proxy) => {
            try {
              proxy.close()
            } catch {
              // Ignore close errors during shutdown.
            }
          })
          .catch(() => {})
      }
      this.#proxyPromise = null
      for (const socket of [...this.#udpSockets]) {
        await socket.close().catch(() => {})
      }
      for (const listener of [...this.#udpListeners]) {
        await listener.close().catch(() => {})
      }
      // The node handle owns the event broadcast, so a pending next() would not
      // resolve by itself after the node stops. Closing the subscriptions first
      // wakes every iterator and lets shutdown finish.
      await Promise.all(
        [...this.#eventStreams].map((events) => events.close().catch(() => {})),
      )
      this.#eventStreams.clear()
      await settle(this.#native.shutdown())
    })()
    return this.#shutdownPromise
  }
}

async function* eventStream(nativeEvents, onDone) {
  try {
    for (;;) {
      const event = await settle(nativeEvents.next())
      if (event === null) {
        return
      }
      yield mapEvent(event)
    }
  } finally {
    onDone()
    await nativeEvents.close().catch(() => {})
  }
}

function mapEvent(event) {
  switch (event.kind) {
    case 'netmap_applied':
      return { type: 'netmap_applied', version: event.version }
    case 'netmap_rejected':
      return {
        type: 'netmap_rejected',
        error: {
          code: event.code,
          message: event.message,
          hint: event.hint,
        },
      }
    case 'control': {
      const mapped = { type: 'control', state: event.state }
      if (event.attempt !== null) {
        mapped.attempt = event.attempt
      }
      if (event.delayMs !== null) {
        mapped.delayMs = event.delayMs
      }
      if (event.code !== null) {
        mapped.code = event.code
      }
      if (event.message !== null) {
        mapped.message = event.message
      }
      if (event.hint !== null) {
        mapped.hint = event.hint
      }
      return mapped
    }
    case 'path_changed': {
      const mapped = {
        type: 'path_changed',
        peer: event.peer,
        path: event.path ?? null,
        rttMs: event.rttMs ?? null,
      }
      if (event.fallbackReason != null) {
        mapped.fallbackReason = event.fallbackReason
      }
      return mapped
    }
    case 'connection':
      return {
        type: 'connection',
        peer: event.peer,
        proto: event.proto,
        port: event.port,
        result: event.result,
        ts: event.ts,
      }
    case 'udp_drop':
      return {
        type: 'udp_drop',
        reason: event.reason,
        peer: event.peer ?? null,
        port: event.port ?? null,
        ts: event.ts,
      }
    case 'shutdown_incomplete':
      return {
        type: 'shutdown_incomplete',
        undeliveredBytes: event.undeliveredBytes,
        streams: event.streams,
      }
    case 'lagged':
      return { type: 'lagged', missed: event.missed }
    case 'ingress':
      return {
        type: 'ingress',
        ingress: event.ingress,
        source: event.source,
        target: event.target,
        port: event.port,
        result: event.result,
        ts: event.ts,
      }
    default:
      throw new LatchetError(
        'internal',
        `Unknown node event type "${String(event.kind)}".`,
        UNEXPECTED_ERROR_HINT,
      )
  }
}

/**
 * Joins a private network and returns the running node.
 *
 * The join key defaults to the LATCHET_JOIN environment variable. The node
 * has to be told where its key lives: pass stateDir to keep the identity across
 * runs, or ephemeral: true to keep the key in memory and write nothing to disk.
 * Passing neither rejects with the invalid_argument code.
 *
 * shutdownTimeoutMs bounds how long shutdown() waits for the peers to
 * acknowledge data that was already written (default 2000).
 */
async function up(options = {}) {
  if (options === null || typeof options !== 'object') {
    throw new LatchetError(
      'invalid_argument',
      'up() takes an options object.',
      'Call up({ join, name, ephemeral, stateDir, shutdownTimeoutMs, router }).',
    )
  }
  if (options.router !== undefined && typeof options.router !== 'boolean') {
    throw new LatchetError(
      'invalid_argument',
      'router must be a boolean.',
      'Pass router: true to opt into serving approved subnet routes, or omit it.',
    )
  }
  const nativeNode = await settle(
    native.NativeNode.start({
      join: options.join ?? undefined,
      name: options.name ?? undefined,
      ephemeral: options.ephemeral ?? undefined,
      stateDir: options.stateDir ?? undefined,
      shutdownTimeoutMs: options.shutdownTimeoutMs ?? undefined,
      router: options.router ?? undefined,
    }),
  )
  return new Node(nativeNode)
}

/** The version of this package. */
module.exports = {
  up,
  version,
  commit,
  maxUdpPayload,
  Node,
  Server,
  PeerStream,
  UdpListener,
  UdpSocket,
  LatchetError,
}
