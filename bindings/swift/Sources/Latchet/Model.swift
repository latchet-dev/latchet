import Foundation

/// The identity of another member.
public struct Peer: Hashable, Sendable {
    /// The member's node id: its public key in hexadecimal.
    public var key: String
    public var name: String
    public var tags: [String]
    /// The network address (IPv6).
    public var ip6: String
    /// True when the member belongs to another network that this node is shared
    /// with. Check this instead of the name.
    public var shared: Bool

    public init(key: String = "", name: String = "", tags: [String] = [], ip6: String = "", shared: Bool = false) {
        self.key = key
        self.name = name
        self.tags = tags
        self.ip6 = ip6
        self.shared = shared
    }

    init(json: String?) {
        guard let json, let object = Json.object(json) else {
            self.init()
            return
        }
        self.init(object: object)
    }

    init(object: [String: Any]) {
        self.init(
            key: object.text("key"),
            name: object.text("name"),
            tags: (object["tags"] as? [Any])?.compactMap { $0 as? String } ?? [],
            ip6: object.text("ip6"),
            shared: (object["shared"] as? Bool) ?? false
        )
    }
}

/// The network a node joined.
public struct Network: Hashable, Sendable {
    public let id: String
    public let suffix: String
    /// What people call the network, which can differ from its suffix. Nil when the control plane keeps no such name.
    public let name: String?

    public init(id: String, suffix: String, name: String? = nil) {
        self.id = id
        self.suffix = suffix
        self.name = name
    }
}

/// Whether the app embedding a node is in front of the user; see `Node.setPowerMode`.
public enum PowerMode: Sendable {
    /// The app is in the foreground.
    case foreground
    /// The app is in the background.
    case background
    /// The app is paused cleanly with all timers and network traffic stopped.
    case silent
}

/// A port a peer published to the network.
public struct PeerService: Hashable, Sendable {
    /// Transport protocol (`tcp` or `udp`).
    public let proto: String
    /// Published port number, 1..65535.
    public let port: Int
    /// Whether the peer's local health probe currently reaches the service, when reported.
    public let available: Bool?

    public init(proto: String, port: Int, available: Bool? = nil) {
        self.proto = proto
        self.port = port
        self.available = available
    }

    init(object: [String: Any]) {
        self.proto = object.text("proto")
        self.port = object.int("port")
        self.available = object["available"] as? Bool
    }
}

/// One visible peer with the path and round trip time to it.
public struct PeerStatus: Hashable, Sendable {
    public let peer: Peer
    public let online: Bool
    /// `direct` or `relay` when known.
    public let path: String?
    public let rttMs: Int?
    /// Whether the peer intentionally paused its connections in silent power mode.
    public let paused: Bool
    /// Ports the peer published to the network, in netmap order.
    ///
    /// The list can include ports the policy does not let this node reach, and
    /// leaves out the ports opened with `latchet expose add all`.
    public let services: [PeerService]

    public init(
        peer: Peer,
        online: Bool,
        path: String?,
        rttMs: Int?,
        paused: Bool = false,
        services: [PeerService] = []
    ) {
        self.peer = peer
        self.online = online
        self.path = path
        self.rttMs = rttMs
        self.paused = paused
        self.services = services
    }
}

/// UDP drop counters since the node started.
public struct NodeStats: Hashable, Sendable {
    public let udpReassemblyTimeout: Int
    public let udpReassemblyLimit: Int
    public let udpInvalidFragment: Int
    public let udpSendDropped: Int
    public let udpReceiveDropped: Int
}

/// A snapshot of a node.
public struct Status: Hashable, Sendable {
    /// The control connection state: connecting, registered, reconnecting, paused, failed or stopped.
    public let state: String
    /// This node's public key in hexadecimal.
    public let nodeId: String
    /// The name the network assigned, once registered.
    public let name: String
    /// This node's network address (IPv6); empty before registration.
    public let ip6: String
    public let network: Network?
    public let mapVersion: Int
    public let peers: [PeerStatus]
    public let stats: NodeStats
    /// The reconnect attempt number while `state` is `reconnecting`.
    public let attempt: Int
    public let delayMs: Int
    /// The error code that ended the last attempt, or the node itself when `state` is `failed`.
    public let code: String?

    init(json: String) throws {
        guard let object = Json.object(json) else {
            throw LatchetError(status: 1, code: "unknown", detail: "The node status was not readable.", hint: "Retry; report the version if it persists.")
        }
        let stats = object["stats"] as? [String: Any] ?? [:]
        let network = (object["network"] as? [String: Any]).map { Network(id: $0.text("id"), suffix: $0.text("suffix"), name: $0["name"] as? String) }
        self.state = object.text("state")
        self.nodeId = object.text("node_id")
        self.name = object.text("name")
        self.ip6 = object.text("ip6")
        self.network = network
        self.mapVersion = object.int("map_version")
        self.peers = (object["peers"] as? [[String: Any]] ?? []).map { peer in
            PeerStatus(
                peer: Peer(object: peer),
                online: (peer["online"] as? Bool) ?? false,
                path: peer["path"] as? String,
                rttMs: (peer["rtt_ms"] as? NSNumber)?.intValue,
                paused: (peer["paused"] as? Bool) ?? false,
                services: (peer["services"] as? [[String: Any]] ?? []).map(PeerService.init(object:))
            )
        }
        self.stats = NodeStats(
            udpReassemblyTimeout: stats.int("udp_reassembly_timeout"),
            udpReassemblyLimit: stats.int("udp_reassembly_limit"),
            udpInvalidFragment: stats.int("udp_invalid_fragment"),
            udpSendDropped: stats.int("udp_send_dropped"),
            udpReceiveDropped: stats.int("udp_receive_dropped")
        )
        self.attempt = object.int("attempt")
        self.delayMs = object.int("delay_ms")
        self.code = object["code"] as? String ?? (object["error"] as? [String: Any])?["code"] as? String
    }
}

/// One route advertised by a router member and visible to this node.
public struct RouteInfo: Hashable, Sendable {
    public let name: String
    public let via: String
    public let targets: [String]
    public let ports: [String]
    public let standby: [String]

    public init(name: String, via: String, targets: [String], ports: [String], standby: [String] = []) {
        self.name = name
        self.via = via
        self.targets = targets
        self.ports = ports
        self.standby = standby
    }

    static func parseList(json: String) throws -> [RouteInfo] {
        guard let list = Json.array(json) else {
            throw LatchetError(
                status: 1,
                code: "unknown",
                detail: "The node route list was not readable.",
                hint: "Retry; report the version if it persists."
            )
        }
        return list.map { obj in
            RouteInfo(
                name: obj.text("name"),
                via: obj.text("via"),
                targets: (obj["targets"] as? [Any])?.compactMap { $0 as? String } ?? [],
                ports: (obj["ports"] as? [Any])?.compactMap { $0 as? String } ?? [],
                standby: (obj["standby"] as? [Any])?.compactMap { $0 as? String } ?? []
            )
        }
    }
}

/// What the node reports through `Node.events`.
public enum NodeEvent: Sendable {
    /// The control connection moved to `state` (see `Status.state`); `previous` is nil for the first report.
    case stateChanged(previous: String?, state: String, status: Status)
    /// The node lost its control connection and is trying again.
    case reconnecting(attempt: Int, delayMs: Int)
    /// The node registered again after having been disconnected.
    case reconnected(Status)
    /// The process was suspended for about `pausedMs` milliseconds and has just
    /// resumed, for example an app that came back to the foreground. The node
    /// re-establishes its connections by itself; this only tells the app.
    case resumed(pausedMs: Int)
    /// A member came online or went offline.
    case peerChanged(Peer, online: Bool)
}

/// One live event delivered by `Node.nativeEvents()`.
///
/// `kind` identifies the event variant: `"netmap"`, `"netmap_rejected"`,
/// `"control"`, `"path"`, `"connection"`, `"udp_drop"`, `"ingress"`,
/// `"shutdown_incomplete"`, `"lagged"`, or `"unknown"`. Future releases may
/// introduce additional kinds without breaking callers.
public struct NativeEvent: Hashable, Sendable {
    public let kind: String
    public let version: Int?
    public let state: String?
    public let attempt: Int?
    public let delayMs: Int?
    public let code: String?
    public let message: String?
    public let hint: String?
    public let peer: String?
    public let path: String?
    public let rttMs: Int?
    public let fallbackReason: String?
    public let proto: String?
    public let port: Int?
    public let result: String?
    public let ts: Int64?
    public let reason: String?
    public let ingress: String?
    public let source: String?
    public let target: String?
    public let undeliveredBytes: Int64?
    public let streams: Int?
    public let missed: Int?
    public let rawJSON: String

    public init(
        kind: String,
        version: Int? = nil,
        state: String? = nil,
        attempt: Int? = nil,
        delayMs: Int? = nil,
        code: String? = nil,
        message: String? = nil,
        hint: String? = nil,
        peer: String? = nil,
        path: String? = nil,
        rttMs: Int? = nil,
        fallbackReason: String? = nil,
        proto: String? = nil,
        port: Int? = nil,
        result: String? = nil,
        ts: Int64? = nil,
        reason: String? = nil,
        ingress: String? = nil,
        source: String? = nil,
        target: String? = nil,
        undeliveredBytes: Int64? = nil,
        streams: Int? = nil,
        missed: Int? = nil,
        rawJSON: String = ""
    ) {
        self.kind = kind
        self.version = version
        self.state = state
        self.attempt = attempt
        self.delayMs = delayMs
        self.code = code
        self.message = message
        self.hint = hint
        self.peer = peer
        self.path = path
        self.rttMs = rttMs
        self.fallbackReason = fallbackReason
        self.proto = proto
        self.port = port
        self.result = result
        self.ts = ts
        self.reason = reason
        self.ingress = ingress
        self.source = source
        self.target = target
        self.undeliveredBytes = undeliveredBytes
        self.streams = streams
        self.missed = missed
        self.rawJSON = rawJSON
    }

    static func parse(json: String) throws -> NativeEvent {
        guard let obj = Json.object(json) else {
            throw LatchetError(
                status: 1,
                code: "unknown",
                detail: "The node event was not readable.",
                hint: "Retry; report the version if it persists."
            )
        }
        let kind = obj.text("kind")
        return NativeEvent(
            kind: kind.isEmpty ? "unknown" : kind,
            version: (obj["version"] as? NSNumber)?.intValue,
            state: obj["state"] as? String,
            attempt: (obj["attempt"] as? NSNumber)?.intValue,
            delayMs: (obj["delay_ms"] as? NSNumber)?.intValue,
            code: obj["code"] as? String,
            message: obj["message"] as? String,
            hint: obj["hint"] as? String,
            peer: obj["peer"] as? String,
            path: obj["path"] as? String,
            rttMs: (obj["rtt_ms"] as? NSNumber)?.intValue,
            fallbackReason: obj["fallback_reason"] as? String,
            proto: obj["proto"] as? String,
            port: (obj["port"] as? NSNumber)?.intValue,
            result: obj["result"] as? String,
            ts: (obj["ts"] as? NSNumber)?.int64Value,
            reason: obj["reason"] as? String,
            ingress: obj["ingress"] as? String,
            source: obj["source"] as? String,
            target: obj["target"] as? String,
            undeliveredBytes: (obj["undelivered_bytes"] as? NSNumber)?.int64Value,
            streams: (obj["streams"] as? NSNumber)?.intValue,
            missed: (obj["missed"] as? NSNumber)?.intValue,
            rawJSON: json
        )
    }
}

/// The loopback proxy of a node.
///
/// It speaks HTTP CONNECT and SOCKS5 on `host`:`port` and only accepts callers
/// that present `username` and `password`, so another app on the device cannot
/// use it by accident.
public struct LoopbackProxy: Sendable, CustomStringConvertible {
    /// The HTTP proxy URL with credentials, `http://user:pass@127.0.0.1:port`.
    public let httpURL: String
    /// The SOCKS5 proxy URL with credentials.
    public let socks5URL: String

    /// The loopback address of the proxy.
    public let host: String
    /// The loopback port of the proxy.
    public let port: Int
    /// The credential the proxy requires.
    public let username: String
    /// The credential the proxy requires.
    public let password: String

    init(httpURL: String, socks5URL: String) {
        self.httpURL = httpURL
        self.socks5URL = socks5URL
        let parts = URLComponents(string: httpURL)
        self.host = parts?.host ?? "127.0.0.1"
        self.port = parts?.port ?? 0
        self.username = parts?.user ?? ""
        self.password = parts?.password ?? ""
    }

    /// The `Proxy-Authorization` header value for HTTP clients that ask for it.
    public var authorization: String {
        "Basic " + Data("\(username):\(password)".utf8).base64EncodedString()
    }

    // The URLs are credentials: keep them out of logs.
    public var description: String { "LoopbackProxy(\(host):\(port))" }
}

/// A delegated child join key minted by a parent node.
///
/// `token` is a credential: pass it to the child through an environment
/// variable or a secret store, never through a log. `description` and
/// `debugDescription` redact `token`.
public struct ChildKey: Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The complete join key for the child node.
    public let token: String
    /// Parent-scoped identifier for this child key (for example `"k42"`), or `nil` if omitted by an older server.
    public let keyId: String?
    /// UNIX timestamp in seconds when the child node expires, or `nil` when it does not expire.
    public let expiresAt: UInt64?

    public init(token: String, keyId: String? = nil, expiresAt: UInt64? = nil) {
        self.token = token
        self.keyId = keyId
        self.expiresAt = expiresAt
    }

    init(json: String) throws {
        guard let object = Json.object(json) else {
            throw LatchetError(
                status: 1,
                code: "unknown",
                detail: "The minted child key was not readable.",
                hint: "Retry; report the version if it persists."
            )
        }
        self.token = object.text("token")
        self.keyId = object["key_id"] as? String
        if let raw = object["expires_at"], !(raw is Bool), let number = raw as? NSNumber {
            let value = number.int64Value
            self.expiresAt = value >= 0 ? UInt64(value) : nil
        } else {
            self.expiresAt = nil
        }
    }

    public var description: String {
        let id = keyId.map { "\"\($0)\"" } ?? "nil"
        let exp = expiresAt.map(String.init) ?? "nil"
        return "ChildKey(token: <redacted>, keyId: \(id), expiresAt: \(exp))"
    }

    public var debugDescription: String { description }
}
