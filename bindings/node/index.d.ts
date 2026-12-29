// Type declarations for latchet.
//
// The public API is strict: every value has a concrete type, no member of this
// file is typed as any, and the node event stream is a discriminated union so a
// consumer can switch on its type and let the compiler check the fields.

import { EventEmitter } from 'node:events'
import type { Agent as HttpAgent } from 'node:http'
import type {
  Agent as HttpsAgent,
  AgentOptions as HttpsAgentOptions,
} from 'node:https'
import { Duplex } from 'node:stream'

/** A network as the control plane describes it. */
export interface NetworkInfo {
  /** Network identifier. */
  readonly id: string
  /** Domain suffix of node names inside the network. */
  readonly suffix: string
}

/** A node as this node sees it. */
export interface PeerInfo {
  /** The peer's node key: 64 lowercase hexadecimal characters. */
  readonly key: string
  /** The peer's name in the network. */
  readonly name: string
  /** Tags the network granted the peer. */
  readonly tags: readonly string[]
  /** The peer's network address (IPv6), for display only. */
  readonly ip6: string
  /**
   * True when the peer is a node of another network that this node is shared
   * with. Check this instead of the name.
   */
  readonly shared: boolean
}

/** State of the control connection. */
export type ConnectionState =
  | 'connecting'
  | 'registered'
  | 'reconnecting'
  | 'paused'
  | 'failed'
  | 'stopped'

/** The path this node uses to reach one peer. */
export interface PeerStatus {
  readonly peer: PeerInfo
  readonly online: boolean
  readonly paused: boolean
  /** "direct", "relay:<id>", "relay-tcp:<id>", "peer-relay:<id>", "peer-relay-chained:<id>", or null while no path exists. */
  readonly path: string | null
  /** Smoothed round trip time of the path in milliseconds, when measured. */
  readonly rttMs: number | null
}

/** One route this node may use. */
export interface RouteInfo {
  /** Route name, unique in the network. */
  readonly name: string
  /**
   * The router that carries the connection: its node name when it is visible in
   * the network map, and its NodeId otherwise.
   */
  readonly via: string
  /** Targets the route covers: addresses, CIDR ranges and host patterns. */
  readonly targets: readonly string[]
  /** Ports the route allows, in the protocol text form ("tcp:5432"). */
  readonly ports: readonly string[]
}

/** A snapshot of the node and its peers. */
export interface NodeStatus {
  readonly state: ConnectionState
  readonly nodeId: string
  readonly name: string | null
  /**
   * The name this node asked for, when the network uses another one: the name
   * was taken, or this node had already joined under another name. Peers reach this node under `name`.
   */
  readonly renamedFrom: string | null
  readonly ip6: string | null
  readonly network: NetworkInfo | null
  /** Version of the network map in force; zero before the first map. */
  readonly mapVersion: number
  readonly peers: readonly PeerStatus[]
}

/** A delegated child join key minted by a parent node. */
export interface ChildKey {
  /** The complete join key for the child node. */
  readonly token: string
  /** Parent-scoped identifier for this child key (for example "k42"), or null if omitted by an older server. */
  readonly keyId: string | null
  /** UNIX timestamp in seconds when the child node expires, or null when it does not expire. */
  readonly expiresAt: number | null
}

/** UDP drop counters since the node started. */
export interface NodeStats {
  readonly udpReassemblyTimeout: number
  readonly udpReassemblyLimit: number
  readonly udpInvalidFragment: number
  readonly udpSendDropped: number
  readonly udpReceiveDropped: number
}

export type UdpDropReason =
  | 'udp_reassembly_timeout'
  | 'udp_reassembly_limit'
  | 'udp_invalid_fragment'
  | 'udp_send_dropped'
  | 'udp_receive_dropped'

/** Why traffic to a peer is using a relay instead of a direct UDP path. */
export type FallbackReason =
  | 'udp_blocked'
  | 'direct_blackhole'
  | 'direct_send_error'
  | 'hole_punch_timeout'
  | 'no_direct_candidates'
  | 'initial_probing'

/** The protocol error object carried by a failure. */
export interface NodeErrorInfo {
  /** Stable error code, for example "policy_denied". */
  readonly code: string
  /** What happened, in one sentence. */
  readonly message: string
  /** What to do about it. */
  readonly hint: string
}

/** An event from the node's event stream. */
export type NodeEvent =
  | {
      /** A validated network map is now in force. */
      readonly type: 'netmap_applied'
      readonly version: number
    }
  | {
      /** A map arrived but was rejected; the previous map stays in force. */
      readonly type: 'netmap_rejected'
      readonly error: NodeErrorInfo
    }
  | {
      /** The control connection state changed. */
      readonly type: 'control'
      readonly state: ConnectionState
      /** Consecutive failed attempts, for state "reconnecting". */
      readonly attempt?: number
      /** Delay before the next attempt in milliseconds, after jitter. */
      readonly delayMs?: number
      /** Error code that ended the previous attempt, when one was reported. */
      readonly code?: string
      readonly message?: string
      readonly hint?: string
    }
  | {
      /** The path to a peer was selected or changed. */
      readonly type: 'path_changed'
      readonly peer: string
      /** Same values as PeerStatus.path, including "peer-relay:r1" and "peer-relay-chained:r1". */
      readonly path: string | null
      readonly rttMs: number | null
      /** Why traffic is using a relay instead of a direct UDP path; omitted when direct or unknown. */
      readonly fallbackReason?: FallbackReason
    }
  | {
      /** A connection attempt this node observed. */
      readonly type: 'connection'
      readonly peer: string
      readonly proto: 'tcp' | 'udp'
      readonly port: number
      readonly result: 'allowed' | 'denied' | 'not_published'
      /** UNIX seconds at the moment of the access decision. */
      readonly ts: number
    }
  | {
      readonly type: 'udp_drop'
      readonly reason: UdpDropReason
      readonly peer: string | null
      readonly port: number | null
      /** UNIX seconds when the drop was observed. */
      readonly ts: number
    }
  | {
      /**
       * The shutdown deadline expired with data the peers never acknowledged.
       *
       * The node closed the connections at that point, so these bytes may not
       * have arrived; a stream that was partly acknowledged counts in full, so
       * the number is an upper bound.
       */
      readonly type: 'shutdown_incomplete'
      readonly undeliveredBytes: number
      readonly streams: number
    }
  | {
      /**
       * The iterator fell behind and the node dropped its oldest events.
       * Read status() to catch up.
       */
      readonly type: 'lagged'
      readonly missed: number
    }
  | {
      /** A public ingress connection this node served or refused as a gateway. */
      readonly type: 'ingress'
      /** Ingress name from the network map. */
      readonly ingress: string
      /** Public source address of the connection. */
      readonly source: string
      /** Node the ingress forwards to. */
      readonly target: string
      readonly port: number
      readonly result:
        | 'allowed'
        | 'denied'
        | 'not_published'
        | 'expired'
        | 'unreachable'
      /** UNIX seconds when the connection was accepted. */
      readonly ts: number
    }

/** Options for up(). */
export interface UpOptions {
  /**
   * Join key. Defaults to the LATCHET_JOIN environment variable, and is only
   * needed the first time a key joins the network.
   */
  readonly join?: string
  /** Node name to request at the first registration. */
  readonly name?: string
  /**
   * Keep the node key in memory and write nothing to disk. An ephemeral node
   * gets a new identity on every run, which suits a sandbox or a CI job. Either
   * this or stateDir must be given.
   */
  readonly ephemeral?: boolean
  /** Directory that keeps the node key and the assigned identity across runs. */
  readonly stateDir?: string
  /**
   * How long shutdown() waits for the peers to acknowledge in-flight data, in
   * milliseconds. Defaults to 2000. A node that never carried data does not pay
   * the deadline.
   */
  readonly shutdownTimeoutMs?: number
  /**
   * Opt this node into serving administrator-approved subnet routes.
   * Defaults to false. With stateDir, turning it on persists across restarts
   * even if a later start omits router or passes false; call
   * node.setRouter(false) to turn it off.
   */
  readonly router?: boolean
}

/** A failure reported by the SDK. */
export declare class LatchetError extends Error {
  /** Stable protocol error code, for example "policy_denied". */
  readonly code: string
  /** What to do about the failure. */
  readonly hint: string
  constructor(code: string, message: string, hint: string)
}

/**
 * One accepted or dialled connection.
 *
 * It is a standard Duplex stream: write with write() or pipe(), read with
 * on('data'), read() or pipe(), and half-close the sending direction with end().
 * destroy() closes the network connection.
 */
export declare class PeerStream extends Duplex {
  /** The peer behind an accepted connection, or null for a dialled one. */
  readonly peer: PeerInfo | null
  /**
   * Waits until the peer has acknowledged everything written on the write side.
   *
   * end() only queues the FIN; this waits for the peer's transport to confirm
   * it received your data. It does not wait for the peer's reply — keep
   * reading until `'end'` before destroying the stream or shutting down the
   * node. It rejects when the peer stopped reading first.
   */
  waitClosed(): Promise<void>
}

/** One datagram received on a published UDP port. */
export interface UdpDatagram {
  /** The payload, at most maxUdpPayload bytes. */
  readonly data: Buffer
  /** The peer that sent it. */
  readonly peer: PeerInfo
}

/**
 * A published UDP port.
 *
 * Datagrams are unreliable and unordered, and the protocol allows loss: a send
 * that hits a full queue is dropped without an error. An application error is
 * still reported: a closed listener, an invalid peer key and a payload larger
 * than maxUdpPayload.
 */
export declare class UdpListener {
  /** The published port. */
  readonly port: number
  readonly closed: boolean
  /** Waits for the next datagram, or resolves to null once the listener closed. */
  recvFrom(): Promise<UdpDatagram | null>
  /**
   * Sends one datagram back to a peer that wrote to this port.
   *
   * A datagram that does not fit the association's send queue is dropped
   * silently, as UDP allows; a payload larger than maxUdpPayload rejects with a
   * LatchetError whose code is "frame_too_large".
   */
  sendTo(peer: PeerInfo | string, data: Buffer | Uint8Array): void
  /** Unpublishes the port and releases every association it carries. */
  close(): Promise<void>
}

/**
 * A UDP association this node opened to a published port.
 *
 * Datagrams are unreliable and unordered; a payload that does not fit is
 * dropped without an error, except that an oversized payload is reported.
 */
export declare class UdpSocket {
  /** The peer key behind this association. */
  readonly peer: string
  /** The flow id the association uses on the wire, for diagnostics. */
  readonly flowId: number
  readonly closed: boolean
  /** Sends one datagram on the association. */
  send(data: Buffer | Uint8Array): void
  /** Waits for the next datagram, or resolves to null once the association ended. */
  recv(): Promise<Buffer | null>
  /** Releases the association. */
  close(): Promise<void>
}

/**
 * A published overlay port.
 *
 * Emits 'connection' with the accepted PeerStream and the PeerInfo of the node
 * that connected, 'close' when close() finishes, and 'error' when the accept
 * loop fails for a reason other than the server being closed.
 */
export declare class Server extends EventEmitter {
  /** The overlay port this server publishes. */
  readonly port: number
  readonly closed: boolean
  /** The last accept-loop failure, or null. */
  readonly error: LatchetError | null
  on(
    event: 'connection',
    listener: (stream: PeerStream, peer: PeerInfo | null) => void,
  ): this
  on(event: 'close', listener: () => void): this
  on(event: 'error', listener: (error: LatchetError) => void): this
  once(
    event: 'connection',
    listener: (stream: PeerStream, peer: PeerInfo | null) => void,
  ): this
  once(event: 'close', listener: () => void): this
  once(event: 'error', listener: (error: LatchetError) => void): this
  off(
    event: 'connection',
    listener: (stream: PeerStream, peer: PeerInfo | null) => void,
  ): this
  off(event: 'close', listener: () => void): this
  off(event: 'error', listener: (error: LatchetError) => void): this
  /** Stops publishing the port and closes the accept loop. */
  close(): Promise<void>
}

/** Options for Node.httpAgent(). */
export interface HttpAgentOptions extends HttpsAgentOptions {
  /**
   * Optional protocol scope for the agent. Pass "https:" to get an https.Agent
   * with default port 443, "http:" for an http.Agent with default port 80, or
   * omit to accept both http: and https: requests.
   */
  readonly protocol?: 'http:' | 'https:'
}

/** A published or forwarded local service. */
export interface ServiceHandle {
  /**
   * For expose(): the overlay port. For forward(): the local port that is
   * forwarded into the network.
   */
  readonly port: number
  /**
   * For expose(): the local service address connections are forwarded to. For
   * forward(): the local address the forward listener bound.
   */
  readonly local: string
  readonly closed: boolean
  /** Stops the service; connections that are already open run to completion. */
  close(): void
}

/**
 * A running node: the handle every SDK call goes through.
 *
 * Create one with up(); shutdown() leaves the network and stops the node.
 */
export declare class Node {
  /** This node's NodeId: 64 lowercase hexadecimal characters. */
  readonly nodeId: string
  /** The name the network assigned, or null before the first registration. */
  readonly name: string | null
  /** The network this node joined, or null before the first registration. */
  readonly network: NetworkInfo | null
  readonly closed: boolean
  /**
   * Publishes a TCP port to the network and accepts connections on it.
   *
   * Nothing else on this host is reachable: a port that is not published is
   * unreachable, and the network policy still applies to a published port.
   */
  listen(port: number): Promise<Server>
  /**
   * Publishes a UDP port to the network and returns a listener for it.
   *
   * A port that is not published here is unreachable, and the network policy
   * still applies to a published port. Closing the listener unpublishes it.
   */
  bindUdp(port: number): Promise<UdpListener>
  /**
   * Opens a UDP association to a port another node published.
   *
   * The target may be a node name, a name with the network suffix or a
   * NodeId. Datagrams are unreliable and unordered.
   */
  dialUdp(target: string, port: number): Promise<UdpSocket>
  /**
   * Opens a TCP stream to an external target through a router node.
   *
   * Only a route this node's policy compiles may be used: it fails locally with
   * policy_denied when the route does not cover the target and port, and with
   * invalid_argument when the target is neither an address nor a host name.
   */
  dialVia(router: string, target: string, port: number): Promise<PeerStream>
  /**
   * Opens a UDP association to an external target through a router node.
   *
   * The same route checks apply as for dialVia. Datagrams stay unreliable, and a
   * payload over maxUdpPayload is rejected locally.
   */
  dialUdpVia(router: string, target: string, port: number): Promise<UdpSocket>
  /**
   * The routes this node may use, as the network map compiled them.
   *
   * A node that no route names sees an empty list.
   */
  routes(): RouteInfo[]
  /**
   * Switches the router role on or off while the node runs.
   *
   * This is this node's own opt-in; an administrator-approved route through
   * this node is still required before any traffic is forwarded.
   */
  setRouter(enabled: boolean): void
  /** True when this node currently has the router role enabled. */
  isRouter(): boolean
  /**
   * Opens an encrypted connection to a service another node published.
   *
   * The target may be a node name ("db"), a name with the network suffix
   * ("db.latchet.internal") or a NodeId.
   */
  dial(target: string, port: number): Promise<PeerStream>
  /**
   * Publishes an overlay port and forwards every connection to a local service.
   *
   * local must be a literal IP:PORT address; a name is not resolved.
   */
  expose(overlayPort: number, local: string): Promise<ServiceHandle>
  /**
   * Listens on a local loopback port and forwards every connection into the
   * network. A local client that cannot speak the SDK connects to
   * 127.0.0.1:<localPort> and reaches target:targetPort.
   */
  forward(
    localPort: number,
    target: string,
    targetPort: number,
  ): Promise<ServiceHandle>
  /**
   * Starts a loopback proxy for network services and returns its HTTP CONNECT URL.
   *
   * The proxy speaks HTTP CONNECT and SOCKS5, requires the random token carried
   * by the URL, and is reused across calls until shutdown().
   */
  proxy(): Promise<string>
  /**
   * Starts a loopback proxy for network services and returns its SOCKS5 URL.
   *
   * Shares the same loopback listener and token as proxy() until shutdown().
   */
  socks5Proxy(): Promise<string>
  /**
   * Returns a scoped node:https Agent that tunnels through this node's loopback
   * HTTP CONNECT proxy and ignores host HTTP_PROXY / HTTPS_PROXY.
   *
   * Destroyed automatically when node.shutdown() runs.
   */
  httpAgent(
    options: HttpAgentOptions & { readonly protocol: 'https:' },
  ): Promise<HttpsAgent>
  /**
   * Returns a scoped node:http Agent that tunnels through this node's loopback
   * HTTP CONNECT proxy and ignores host HTTP_PROXY / HTTPS_PROXY.
   *
   * Destroyed automatically when node.shutdown() runs.
   */
  httpAgent(options?: HttpAgentOptions): Promise<HttpAgent>
  /**
   * Sends an http:// or https:// request scoped to this node and returns a
   * standard Web Response without mutating global fetch or proxy settings.
   */
  fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>
  /**
   * Mints a narrower, shorter lived join key for a child node and returns its
   * token, optional keyId, and optional expiresAt.
   *
   * Store keyId (for example "k42") to revoke an unused child key with
   * revokeChildKey() if the child fails to boot or is cancelled. The token is
   * a credential: keep it out of logs and commits.
   */
  mintChildKey(
    tags: string[],
    ttlSeconds: number,
    maxUses?: number,
  ): Promise<ChildKey>
  /**
   * Mints a narrower, shorter lived join key for a child node.
   *
   * Prefer mintChildKey() when you need keyId for revocation or expiresAt for
   * lifecycle tracking.
   */
  mintJoinToken(
    tags: string[],
    ttlSeconds: number,
    maxUses?: number,
  ): Promise<string>
  /**
   * Revokes an unused child join key previously minted by this node.
   *
   * Revoking a key blocks further joins with that key and frees its unused
   * delegation slot immediately. Child nodes that already joined remain
   * connected. Calling revokeChildKey() more than once for the same keyId
   * succeeds idempotently.
   */
  revokeChildKey(keyId: string): Promise<void>
  /**
   * Maps the local source address of an exposed connection back to its peer.
   *
   * Pass the peer address the local service saw, for example
   * node.whois('127.0.0.1', 53122). whois only knows connections that arrived
   * through an expose() handle and that are still open.
   */
  whois(host: string, port: number): PeerInfo
  /** The peers this node can see, in network map order. */
  peers(): PeerInfo[]
  /** A snapshot of the node and the path to each peer. */
  status(): NodeStatus
  /** UDP drop counters since the node started. */
  stats(): NodeStats
  /**
   * The node's event stream, as an async iterable.
   *
   * The stream is bounded: a consumer that falls behind loses the oldest events
   * instead of making the node grow without bound.
   */
  events(): AsyncIterable<NodeEvent>
  /** Leaves the network and stops the node. */
  shutdown(): Promise<void>
}

/**
 * Joins a private network and returns the running node.
 *
 * The join key defaults to the LATCHET_JOIN environment variable. The node
 * has to be told where its key lives: pass stateDir to keep the identity across
 * runs, or ephemeral: true to keep the key in memory and write nothing to disk.
 * Passing neither rejects with the invalid_argument code.
 */
export declare function up(options?: UpOptions): Promise<Node>

/** The version of this package. */
export declare const version: string

/** The short git commit identifier of this build. */
export declare const commit: string

/**
 * The largest UDP payload one datagram can carry, in bytes.
 *
 * The SDK rejects larger payloads.
 */
export declare const maxUdpPayload: number
