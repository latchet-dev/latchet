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

/// One visible peer with the path and round trip time to it.
public struct PeerStatus: Hashable, Sendable {
    public let peer: Peer
    public let online: Bool
    /// `direct` or `relay` when known.
    public let path: String?
    public let rttMs: Int?
    /// Whether the peer intentionally paused its connections in silent power mode.
    public let paused: Bool

    public init(peer: Peer, online: Bool, path: String?, rttMs: Int?, paused: Bool = false) {
        self.peer = peer
        self.online = online
        self.path = path
        self.rttMs = rttMs
        self.paused = paused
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
    /// The error code that ended the last attempt, when there is one.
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
                paused: (peer["paused"] as? Bool) ?? false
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
        self.code = object["code"] as? String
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
    /// A new network map was applied.
    case netmapApplied(version: Int)
    /// A network map was rejected.
    case netmapRejected(code: String, message: String, hint: String)
    /// The control connection changed state.
    case control(state: String, attempt: Int?, delayMs: Int?, code: String?, message: String?)
    /// The active path to `peer` changed (`direct`, `relay`, or nil when disconnected).
    case pathChanged(peer: String, path: String?, rttMs: Int?)
    /// A peer connection attempt completed or was rejected.
    case connection(peer: String, proto: String, port: Int, result: String, ts: Int64)
    /// A UDP datagram was dropped.
    case udpDrop(reason: String, peer: String?, port: Int?, ts: Int64)
    /// A public ingress connection event.
    case ingress(ingress: String, source: String, target: String, port: Int, result: String, ts: Int64)
    /// Shutdown timed out with unacknowledged data remaining.
    case shutdownIncomplete(undeliveredBytes: Int64, streams: Int)
    /// The subscriber fell behind and `missed` older events were dropped.
    case lagged(missed: Int)
    /// An event kind this binding version does not recognise yet.
    case unknown(kind: String, rawJSON: String)

    static func parse(json: String) throws -> NodeEvent {
        guard let obj = Json.object(json) else {
            throw LatchetError(
                status: 1,
                code: "unknown",
                detail: "The node event was not readable.",
                hint: "Retry; report the version if it persists."
            )
        }
        let kind = obj.text("kind")
        switch kind {
        case "netmap":
            return .netmapApplied(version: obj.int("version"))
        case "netmap_rejected":
            return .netmapRejected(
                code: obj.text("code"),
                message: obj.text("message"),
                hint: obj.text("hint")
            )
        case "control":
            return .control(
                state: obj.text("state"),
                attempt: (obj["attempt"] as? NSNumber)?.intValue,
                delayMs: (obj["delay_ms"] as? NSNumber)?.intValue,
                code: obj["code"] as? String,
                message: obj["message"] as? String
            )
        case "path":
            return .pathChanged(
                peer: obj.text("peer"),
                path: obj["path"] as? String,
                rttMs: (obj["rtt_ms"] as? NSNumber)?.intValue
            )
        case "connection":
            return .connection(
                peer: obj.text("peer"),
                proto: obj.text("proto"),
                port: obj.int("port"),
                result: obj.text("result"),
                ts: (obj["ts"] as? NSNumber)?.int64Value ?? 0
            )
        case "udp_drop":
            return .udpDrop(
                reason: obj.text("reason"),
                peer: obj["peer"] as? String,
                port: (obj["port"] as? NSNumber)?.intValue,
                ts: (obj["ts"] as? NSNumber)?.int64Value ?? 0
            )
        case "ingress":
            return .ingress(
                ingress: obj.text("ingress"),
                source: obj.text("source"),
                target: obj.text("target"),
                port: obj.int("port"),
                result: obj.text("result"),
                ts: (obj["ts"] as? NSNumber)?.int64Value ?? 0
            )
        case "shutdown_incomplete":
            return .shutdownIncomplete(
                undeliveredBytes: (obj["undelivered_bytes"] as? NSNumber)?.int64Value ?? 0,
                streams: obj.int("streams")
            )
        case "lagged":
            return .lagged(missed: obj.int("missed"))
        default:
            return .unknown(kind: kind, rawJSON: json)
        }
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
