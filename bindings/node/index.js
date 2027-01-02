'use strict'

// Public API of latchet, layered on the thin native addon.
//
// The addon exposes one native call per Rust SDK call. This file turns those
// calls into the package's public surface: promises, Node.js Duplex streams, a
// Server that emits 'connection', and an async iterator over node events. It
// also unpacks the structured protocol errors into LatchetError objects.

const { EventEmitter } = require('node:events')
const { Duplex } = require('node:stream')
const util = require('node:util')
const { version } = require('./package.json')
const native = require('./native.js')
const commit = native.addonCommit()

const ERROR_SEPARATOR = '\u001f'
const UNEXPECTED_ERROR_HINT =
  'This is a bug in the Node.js binding, not a network failure. Report it with the stack trace.'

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
        try {
          this.emit('connection', new PeerStream(stream), stream.peer ?? null)
        } catch (error) {
          // A bug in the handler is not a failed accept loop: report it as Node
          // does for its own servers, and keep the port published.
          process.nextTick(() => {
            throw error
          })
        }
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

// A program may publish a port and keep no reference to the node or the handle.
// Collecting the node would then silently stop everything it serves.
const runningNodes = new Set()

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
    this.#eventStreams = new Set()
    this.#udpListeners = new Set()
    this.#udpSockets = new Set()
    this.#closed = false
    this.#shutdownPromise = null
    runningNodes.add(this)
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
   * Maps the local source address of an exposed connection back to its peer.
   *
   * Pass the peer address the local service saw, for example
   * node.whois('127.0.0.1', 53122). whois only knows connections that arrived
   * through an expose() handle and that are still open. localHost and localPort
   * are the address the service accepted the connection on; with both addresses
   * the answer is for exactly this connection.
   */
  whois(host, port, localHost, localPort) {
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
    if (localHost !== undefined || localPort !== undefined) {
      if (typeof localHost !== 'string' || localHost.length === 0) {
        throw new LatchetError(
          'invalid_argument',
          'The local address must be a literal IP address string.',
          'Pass both the local address and the local port, or neither.',
        )
      }
      if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535) {
        throw new LatchetError(
          'invalid_argument',
          'The local port must be an integer between 1 and 65535.',
          'Pass both the local address and the local port, or neither.',
        )
      }
    }
    return call(() => this.#native.whois(host, port, localHost, localPort))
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

  /**
   * Round trips a small encrypted message to another member.
   *
   * Opens the session to the peer if there is none, checking the path, the
   * peer identity, and that the peer answers without requiring a published
   * port. target may be a member name, a suffixed name, or a NodeId.
   */
  async ping(target) {
    this.#assertOpen('ping a peer')
    if (typeof target !== 'string' || target.trim().length === 0) {
      throw new LatchetError(
        'invalid_argument',
        'target must not be empty.',
        'Pass a member name, a suffixed name or a node id.',
      )
    }
    await settle(this.#native.ping(target))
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
    })().finally(() => runningNodes.delete(this))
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
