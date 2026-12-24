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

/** One visible peer with the path and round trip time to it. */
data class PeerStatus(
    val peer: Peer,
    val online: Boolean,
    /** `direct` or `relay` when known. */
    val path: String?,
    val rttMs: Long?,
    /** Whether the peer intentionally paused its connections in silent power mode. */
    val paused: Boolean = false,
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
    /** The error code that ended the last attempt, when there is one. */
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
                code = obj["code"] as? String,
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

    /** A new network map was applied. */
    data class NetmapApplied(val version: Long) : NodeEvent

    /** A network map was rejected. */
    data class NetmapRejected(val code: String, val message: String, val hint: String) : NodeEvent

    /** The control connection changed state. */
    data class Control(
        val state: String,
        val attempt: Long? = null,
        val delayMs: Long? = null,
        val code: String? = null,
        val message: String? = null,
    ) : NodeEvent

    /** The active path to [peer] changed (`direct`, `relay`, or null when disconnected). */
    data class PathChanged(val peer: String, val path: String?, val rttMs: Long? = null) : NodeEvent

    /** A peer connection attempt completed or was rejected. */
    data class Connection(
        val peer: String,
        val proto: String,
        val port: Int,
        val result: String,
        val ts: Long,
    ) : NodeEvent

    /** A UDP datagram was dropped. */
    data class UdpDrop(
        val reason: String,
        val peer: String?,
        val port: Int?,
        val ts: Long,
    ) : NodeEvent

    /** A public ingress connection event. */
    data class Ingress(
        val ingress: String,
        val source: String,
        val target: String,
        val port: Int,
        val result: String,
        val ts: Long,
    ) : NodeEvent

    /** Shutdown timed out with unacknowledged data remaining. */
    data class ShutdownIncomplete(val undeliveredBytes: Long, val streams: Int) : NodeEvent

    /** The subscriber fell behind and [missed] older events were dropped. */
    data class Lagged(val missed: Long) : NodeEvent

    /** An event kind this binding version does not recognise yet. */
    data class Unknown(val kind: String, val rawJson: String) : NodeEvent

    internal companion object {
        fun parse(json: ByteArray): NodeEvent {
            val raw = String(json, Charsets.UTF_8)
            val obj = Json.parse(raw).asObject()
            return when (val kind = obj["kind"].asText()) {
                "netmap" -> NetmapApplied(version = obj["version"].asLong())
                "netmap_rejected" -> NetmapRejected(
                    code = obj["code"].asText(),
                    message = obj["message"].asText(),
                    hint = obj["hint"].asText(),
                )
                "control" -> Control(
                    state = obj["state"].asText(),
                    attempt = (obj["attempt"] as? Number)?.toLong(),
                    delayMs = (obj["delay_ms"] as? Number)?.toLong(),
                    code = obj["code"] as? String,
                    message = obj["message"] as? String,
                )
                "path" -> PathChanged(
                    peer = obj["peer"].asText(),
                    path = obj["path"] as? String,
                    rttMs = (obj["rtt_ms"] as? Number)?.toLong(),
                )
                "connection" -> Connection(
                    peer = obj["peer"].asText(),
                    proto = obj["proto"].asText(),
                    port = obj["port"].asLong().toInt(),
                    result = obj["result"].asText(),
                    ts = obj["ts"].asLong(),
                )
                "udp_drop" -> UdpDrop(
                    reason = obj["reason"].asText(),
                    peer = obj["peer"] as? String,
                    port = (obj["port"] as? Number)?.toInt(),
                    ts = obj["ts"].asLong(),
                )
                "ingress" -> Ingress(
                    ingress = obj["ingress"].asText(),
                    source = obj["source"].asText(),
                    target = obj["target"].asText(),
                    port = obj["port"].asLong().toInt(),
                    result = obj["result"].asText(),
                    ts = obj["ts"].asLong(),
                )
                "shutdown_incomplete" -> ShutdownIncomplete(
                    undeliveredBytes = obj["undelivered_bytes"].asLong(),
                    streams = obj["streams"].asLong().toInt(),
                )
                "lagged" -> Lagged(missed = obj["missed"].asLong())
                else -> Unknown(kind = kind, rawJson = raw)
            }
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

    /** The same proxy as a [java.net.Proxy] of type HTTP, for `OkHttpClient.Builder().proxy(...)`. */
    val javaProxy: java.net.Proxy get() = java.net.Proxy(java.net.Proxy.Type.HTTP, address)

    /** The `Proxy-Authorization` header value for HTTP clients that ask for it. */
    val authorization: String
        get() = "Basic " + java.util.Base64.getEncoder().encodeToString("$username:$password".toByteArray())

    // The URLs are credentials: keep them out of logs.
    override fun toString() = "LoopbackProxy(127.0.0.1:$port)"
}
