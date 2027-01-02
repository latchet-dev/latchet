package dev.latchet

/** The identity of another member. */
data class Peer(
    /** The member's node id: its public key in hexadecimal. */
    val key: String = "",
    val name: String = "",
    val tags: List<String> = emptyList(),
    /** The network address (IPv6). */
    val ip6: String = "",
    /**
     * True when the member belongs to another network that this node is shared
     * with. Check this instead of the name.
     */
    val shared: Boolean = false,
) {
    internal companion object {
        fun parse(json: ByteArray?): Peer {
            if (json == null || json.isEmpty()) return Peer()
            return fromObject(Json.parse(String(json, Charsets.UTF_8)).asObject())
        }

        fun fromObject(obj: Map<String, Any?>) = Peer(
            key = obj["key"].asText(),
            name = obj["name"].asText(),
            tags = obj["tags"].asList().map { it.asText() },
            ip6 = obj["ip6"].asText(),
            shared = obj["shared"] == true,
        )
    }
}

/** The network a node joined. */
data class Network(
    val id: String,
    val suffix: String,
    /** What people call the network, which can differ from its suffix. Null when the control plane keeps no such name. */
    val name: String? = null,
)

/** Whether the app embedding a node is in front of the user; see [Node.setPowerMode]. */
enum class PowerMode {
    /** The app is in the foreground. */
    FOREGROUND,

    /** The app is in the background. */
    BACKGROUND,

    /** The app is paused cleanly with all timers and network traffic stopped. */
    SILENT,
}

/** A port a peer published to the network. */
data class PeerService(
    /** Transport protocol (`tcp` or `udp`). */
    val proto: String,
    /** Published port number, 1..65535. */
    val port: Int,
    /** Whether the peer's local health probe currently reaches the service, when reported. */
    val available: Boolean? = null,
) {
    internal companion object {
        fun fromObject(obj: Map<String, Any?>) = PeerService(
            proto = obj["proto"].asText(),
            port = obj["port"].asLong().toInt(),
            available = obj["available"] as? Boolean,
        )
    }
}

/** One visible peer with the path and round trip time to it. */
data class PeerStatus(
    val peer: Peer,
    val online: Boolean,
    /** `direct` or `relay` when known. */
    val path: String?,
    val rttMs: Long?,
    /** Whether the peer intentionally paused its connections in silent power mode. */
    val paused: Boolean = false,
    /**
     * Ports the peer published to the network, in netmap order.
     *
     * The list can include ports the policy does not let this node reach, and
     * leaves out the ports opened with `latchet expose add all`.
     */
    val services: List<PeerService> = emptyList(),
)

/** UDP drop counters since the node started. */
data class NodeStats(
    val udpReassemblyTimeout: Long,
    val udpReassemblyLimit: Long,
    val udpInvalidFragment: Long,
    val udpSendDropped: Long,
    val udpReceiveDropped: Long,
)

/** A snapshot of a node. */
data class Status(
    /** The control connection state: connecting, registered, reconnecting, paused, failed or stopped. */
    val state: String,
    /** This node's public key in hexadecimal. */
    val nodeId: String,
    /** The name the network assigned, once registered. */
    val name: String,
    /** This node's network address (IPv6); empty before registration. */
    val ip6: String,
    val network: Network?,
    val mapVersion: Long,
    val peers: List<PeerStatus>,
    val stats: NodeStats,
    /** The reconnect attempt number while [state] is `reconnecting`. */
    val attempt: Long,
    val delayMs: Long,
    /** The error code that ended the last attempt, or the node itself when [state] is `failed`. */
    val code: String?,
) {
    internal companion object {
        fun parse(json: ByteArray): Status {
            val obj = Json.parse(String(json, Charsets.UTF_8)).asObject()
            val network = obj["network"]?.asObject()?.let { Network(it["id"].asText(), it["suffix"].asText(), it["name"] as? String) }
            val stats = obj["stats"].asObject()
            return Status(
                state = obj["state"].asText(),
                nodeId = obj["node_id"].asText(),
                name = obj["name"].asText(),
                ip6 = obj["ip6"].asText(),
                network = network,
                mapVersion = obj["map_version"].asLong(),
                peers = obj["peers"].asList().map {
                    val peer = it.asObject()
                    PeerStatus(
                        peer = Peer.fromObject(peer),
                        online = peer["online"] == true,
                        path = peer["path"] as? String,
                        rttMs = (peer["rtt_ms"] as? Number)?.toLong(),
                        paused = peer["paused"] == true,
                        services = peer["services"].asList().map { service ->
                            PeerService.fromObject(service.asObject())
                        },
                    )
                },
                stats = NodeStats(
                    udpReassemblyTimeout = stats["udp_reassembly_timeout"].asLong(),
                    udpReassemblyLimit = stats["udp_reassembly_limit"].asLong(),
                    udpInvalidFragment = stats["udp_invalid_fragment"].asLong(),
                    udpSendDropped = stats["udp_send_dropped"].asLong(),
                    udpReceiveDropped = stats["udp_receive_dropped"].asLong(),
                ),
                attempt = obj["attempt"].asLong(),
                delayMs = obj["delay_ms"].asLong(),
                code = (obj["code"] ?: (obj["error"] as? Map<*, *>)?.get("code")) as? String,
            )
        }
    }
}

/** One route advertised by a router member and visible to this node. */
data class RouteInfo(
    val name: String,
    val via: String,
    val targets: List<String>,
    val ports: List<String>,
    val standby: List<String> = emptyList(),
) {
    internal companion object {
        fun parseList(json: ByteArray): List<RouteInfo> =
            Json.parse(String(json, Charsets.UTF_8)).asList().map {
                val obj = it.asObject()
                RouteInfo(
                    name = obj["name"].asText(),
                    via = obj["via"].asText(),
                    targets = obj["targets"].asList().map { target -> target.asText() },
                    ports = obj["ports"].asList().map { port -> port.asText() },
                    standby = obj["standby"].asList().map { router -> router.asText() },
                )
            }
    }
}

/** What the node reports through [Node.events]. */
sealed interface NodeEvent {
    /** The control connection moved to [state] (see [Status.state]); [previous] is null for the first report. */
    data class StateChanged(val previous: String?, val state: String, val status: Status) : NodeEvent

    /** The node lost its control connection and is trying again. */
    data class Reconnecting(val attempt: Long, val delayMs: Long) : NodeEvent

    /** The node registered again after having been disconnected. */
    data class Reconnected(val status: Status) : NodeEvent

    /**
     * The process was suspended for about [pausedMs] milliseconds and has just
     * resumed, for example an app that came back to the foreground. Connections
     * are re-established by the node itself; this only tells the app it
     * happened.
     */
    data class Resumed(val pausedMs: Long) : NodeEvent

    /** A member came online or went offline. */
    data class PeerChanged(val peer: Peer, val online: Boolean) : NodeEvent
}

/**
 * One event from the native event stream ([Node.nativeEvents]).
 *
 * Branch on [kind] (`"netmap"`, `"netmap_rejected"`, `"control"`, `"path"`,
 * `"connection"`, `"udp_drop"`, `"ingress"`, `"shutdown_incomplete"`,
 * `"lagged"`). Unknown future kinds are preserved in [kind] and [rawJson].
 */
data class NativeEvent(
    val kind: String,
    val version: Long? = null,
    val state: String? = null,
    val attempt: Long? = null,
    val delayMs: Long? = null,
    val code: String? = null,
    val message: String? = null,
    val hint: String? = null,
    val peer: String? = null,
    val path: String? = null,
    val rttMs: Long? = null,
    val proto: String? = null,
    val port: Int? = null,
    val result: String? = null,
    val reason: String? = null,
    val ingress: String? = null,
    val source: String? = null,
    val target: String? = null,
    val ts: Long? = null,
    val undeliveredBytes: Long? = null,
    val streams: Int? = null,
    val missed: Long? = null,
    val rawJson: String = "",
    val fallbackReason: String? = null,
) {
    internal companion object {
        fun parse(json: ByteArray): NativeEvent {
            val raw = String(json, Charsets.UTF_8)
            val obj = Json.parse(raw).asObject()
            return NativeEvent(
                kind = obj["kind"].asText(),
                version = (obj["version"] as? Number)?.toLong(),
                state = obj["state"] as? String,
                attempt = (obj["attempt"] as? Number)?.toLong(),
                delayMs = (obj["delay_ms"] as? Number)?.toLong(),
                code = obj["code"] as? String,
                message = obj["message"] as? String,
                hint = obj["hint"] as? String,
                peer = obj["peer"] as? String,
                path = obj["path"] as? String,
                rttMs = (obj["rtt_ms"] as? Number)?.toLong(),
                proto = obj["proto"] as? String,
                port = (obj["port"] as? Number)?.toInt(),
                result = obj["result"] as? String,
                reason = obj["reason"] as? String,
                ingress = obj["ingress"] as? String,
                source = obj["source"] as? String,
                target = obj["target"] as? String,
                ts = (obj["ts"] as? Number)?.toLong(),
                undeliveredBytes = (obj["undelivered_bytes"] as? Number)?.toLong(),
                streams = (obj["streams"] as? Number)?.toInt(),
                missed = (obj["missed"] as? Number)?.toLong(),
                rawJson = raw,
                fallbackReason = obj["fallback_reason"] as? String,
            )
        }
    }
}

/**
 * The loopback proxy of a node.
 *
 * It speaks HTTP CONNECT and SOCKS5 on [host]:[port] and only accepts callers
 * that present [username] and [password], so another app on the device cannot
 * use it by accident.
 */
class LoopbackProxy internal constructor(
    /** The HTTP proxy URL with credentials, `http://user:pass@127.0.0.1:port`. */
    val httpUrl: String,
    /** The SOCKS5 proxy URL with credentials. */
    val socks5Url: String,
) {
    private val parsed = java.net.URI(httpUrl)

    /** The loopback address of the proxy. */
    val host: String get() = parsed.host

    /** The loopback port of the proxy. */
    val port: Int get() = parsed.port

    /** The credential the proxy requires. */
    val username: String get() = parsed.userInfo.substringBefore(':')

    /** The credential the proxy requires. */
    val password: String get() = parsed.userInfo.substringAfter(':')

    /** The address to hand to an HTTP client. */
    val address: java.net.InetSocketAddress get() = java.net.InetSocketAddress(host, port)

    /**
     * The same proxy as a [java.net.Proxy] of type HTTP, for
     * `OkHttpClient.Builder().proxy(...)`. For `https://` URLs only: the proxy
     * accepts CONNECT tunnels, and a client sends none for plain HTTP. Use
     * `Node.forward` for `http://` services.
     */
    val javaProxy: java.net.Proxy get() = java.net.Proxy(java.net.Proxy.Type.HTTP, address)

    /** The `Proxy-Authorization` header value for HTTP clients that ask for it. */
    val authorization: String
        get() = "Basic " + java.util.Base64.getEncoder().encodeToString("$username:$password".toByteArray())

    // The URLs are credentials: keep them out of logs.
    override fun toString() = "LoopbackProxy(127.0.0.1:$port)"
}

/**
 * A delegated child join key minted by a parent node.
 *
 * [token] is a credential: pass it to the child through an environment
 * variable or a secret store, never through a log. [toString] redacts [token].
 */
data class ChildKey(
    /** The complete join key for the child node. */
    val token: String,
    /** Parent-scoped identifier for this child key (for example `"k42"`), or null if omitted by an older server. */
    val keyId: String? = null,
    /** UNIX timestamp in seconds when the child node expires, or null when it does not expire. */
    val expiresAt: Long? = null,
) {
    override fun toString(): String = "ChildKey(token=<redacted>, keyId=$keyId, expiresAt=$expiresAt)"

    internal companion object {
        fun parse(json: ByteArray): ChildKey {
            try {
                val obj = Json.parse(String(json, Charsets.UTF_8)).asObject()
                return ChildKey(
                    token = obj["token"].asText(),
                    keyId = obj["key_id"] as? String,
                    expiresAt = (obj["expires_at"] as? Number)?.toLong(),
                )
            } finally {
                json.fill(0)
            }
        }
    }
}
