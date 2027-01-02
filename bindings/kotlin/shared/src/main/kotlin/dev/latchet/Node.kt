package dev.latchet

import java.io.Closeable
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

private const val FLAG_EPHEMERAL = 1
private const val FLAG_GATEWAY = 2
private val DEFAULT_TIMEOUT = 30.seconds

/** Entry point of the library. */
object Latchet {
    /** The version of the native library, for diagnostics. */
    val version: String get() = String(Native.version(), Charsets.UTF_8)

    /** The short git commit identifier of this build, for diagnostics. */
    val commit: String get() = String(Native.commit(), Charsets.UTF_8)

    /**
     * Joins a network and returns the running node.
     *
     * A node has to be told where its key lives: pass [stateDir] to keep the key
     * (and with it the node's identity) across runs, or set [ephemeral] to keep
     * it in memory. Neither, or both, fails with `invalid_argument` before
     * anything touches the network. On Android use a directory inside the app's
     * own storage that is left out of backups, for example
     * `File(context.noBackupFilesDir, "latchet")`: a restored copy of the key
     * would make two devices one node.
     *
     * [joinKey] is a credential: keep it out of source code and logs. When it is
     * null the library reads the `LATCHET_JOIN` environment variable.
     *
     * The call suspends until the node is registered and has a network map.
     * Cancelling it releases the node as soon as it does come up, so a cancelled
     * join cannot leave a node running.
     */
    suspend fun up(
        joinKey: String? = null,
        stateDir: String? = null,
        name: String? = null,
        ephemeral: Boolean = false,
        gateway: Boolean = false,
        timeout: Duration = DEFAULT_TIMEOUT,
        shutdownTimeout: Duration = Duration.ZERO,
    ): Node {
        if (shutdownTimeout < Duration.ZERO) {
            throw LatchetException.invalid(
                "shutdownTimeout must not be negative.",
                "Pass how long close may wait for in-flight data, or zero for the default.",
            )
        }
        val flags = (if (ephemeral) FLAG_EPHEMERAL else 0) or (if (gateway) FLAG_GATEWAY else 0)
        val joinBytes = joinKey?.toByteArray()
        val stateBytes = stateDir?.toByteArray()
        val nameBytes = name?.toByteArray()
        val ms = timeoutMillis(timeout, MAX_TIMEOUT_MS)
        val shutdownMs = if (shutdownTimeout == Duration.ZERO) 0 else timeoutMillis(shutdownTimeout, 1)
        val handle = blocking<Long>({ Node.release(it) }) {
            Native.up(joinBytes, stateBytes, nameBytes, flags, ms, shutdownMs)
        }
        return Node(handle, timeout)
    }

    /** Same as [up] with a [File] for the state directory. */
    suspend fun up(
        joinKey: String?,
        stateDir: File,
        name: String? = null,
        gateway: Boolean = false,
        timeout: Duration = DEFAULT_TIMEOUT,
    ): Node = up(joinKey, stateDir.path, name, false, gateway, timeout)
}

/**
 * A running member of a network.
 *
 * A node is safe to use from several coroutines and threads. [close] stops it
 * and releases everything it started: listeners, UDP ports, forwards and the
 * proxy. Sockets it already handed out end when it closes but are still yours
 * to close.
 */
class Node internal constructor(
    private val handle: Long,
    private val defaultTimeout: Duration,
) : Closeable {
    private val closed = AtomicBoolean(false)
    private var closeError: Throwable? = null
    private val services = ServiceHandles()
    private val listeners: MutableSet<Closeable> = ConcurrentHashMap.newKeySet()

    val isClosed: Boolean get() = closed.get()

    private fun open() {
        if (closed.get()) throw LatchetException.closed("node")
    }

    private fun ms(timeout: Duration?): Int = timeoutMillis(timeout ?: defaultTimeout, MAX_TIMEOUT_MS)

    /**
     * Stops the node and everything it started. It waits up to the shutdown
     * timeout (two seconds by default) for the peers to acknowledge data
     * already written, so call it off the main thread or use [shutdown].
     * Concurrent callers wait for the same result.
     */
    @Synchronized
    override fun close() {
        closeError?.let { throw it }
        if (closed.getAndSet(true)) return
        fun record(error: Throwable) {
            if (closeError == null) {
                closeError = error
            } else {
                closeError!!.addSuppressed(error)
            }
        }
        // UDP receives and accepts that are already waiting wake up when their
        // handle is released, so release those before the node.
        // Event streams stay open: the node reports how it stopped, and each
        // stream ends by itself once its last event was read.
        val owned = listeners.filter { it !is EventSubscription }
        listeners.clear()
        for (item in owned) {
            try {
                item.close()
            } catch (error: Throwable) {
                record(error)
            }
        }
        val held = services.takeAll()
        for (service in held) {
            try {
                Native.serviceFree(service)
            } catch (error: Throwable) {
                record(error)
            }
        }
        // The node owns its shutdown: a wait that runs out does not stop it.
        // Always release the node handle (and any state-dir lock) even if an
        // earlier handle close failed.
        try {
            Native.shutdown(handle, 5_000)
        } catch (error: Throwable) {
            record(error)
        } finally {
            try {
                Native.nodeFree(handle)
            } catch (error: Throwable) {
                record(error)
            }
        }
        closeError?.let { throw it }
    }

    /** [close] without blocking the caller's thread. */
    suspend fun shutdown() = blockingCall { close() }

    /**
     * Opens a TCP connection to a port another member published.
     *
     * [target] is a member name, a name with the network suffix or a node id.
     * Cancelling the call closes the connection as soon as it
     * is established, so nothing is left open.
     */
    suspend fun dial(target: String, port: Int, timeout: Duration? = null): LatchetSocket {
        open()
        requireTarget(target)
        requirePort(port, "destination")
        val bytes = target.toByteArray()
        val deadline = ms(timeout)
        val native = blocking<NativeStream>({ LatchetSocket.discard(it) }) { Native.dial(handle, bytes, port, deadline) }
        return LatchetSocket.wrap(native, Peer(name = target), port)
    }

    /** Same as [dial] for an address written `name:port`, for example `api:8000`. */
    suspend fun dial(address: String, timeout: Duration? = null): LatchetSocket {
        val (host, port) = splitAddress(address)
        return dial(host, port, timeout)
    }

    /**
     * Opens a TCP connection to a target outside the network through a router
     * member. The route has to be in this node's route list and the router has
     * to serve it; either failure is reported before a stream is opened.
     */
    suspend fun dialVia(router: String, target: String, port: Int, timeout: Duration? = null): LatchetSocket {
        open()
        if (router.isBlank()) {
            throw LatchetException.invalid("The router must not be empty.", "Pass the name of the member that routes the connection.")
        }
        requireTarget(target)
        requirePort(port, "destination")
        val routerBytes = router.toByteArray()
        val bytes = target.toByteArray()
        val deadline = ms(timeout)
        val native = blocking<NativeStream>({ LatchetSocket.discard(it) }) {
            Native.dialVia(handle, routerBytes, bytes, port, deadline)
        }
        return LatchetSocket.wrap(native, Peer(name = target), port)
    }

    /**
     * Publishes a TCP port to the network. The port is published before this
     * returns and withdrawn when the listener or the node is closed.
     */
    fun listen(port: Int): Listener {
        open()
        requirePort(port, "published")
        val listener = Listener(this, Native.listen(handle, port, MAX_TIMEOUT_MS), port)
        listeners.add(listener)
        if (closed.get()) listener.close()
        return listener
    }

    /**
     * Publishes [overlayPort] and forwards every connection to a local service,
     * given as a literal `IP:PORT` such as `127.0.0.1:8000`. The node owns the
     * service; closing the node stops it.
     */
    fun expose(overlayPort: Int, localAddress: String) {
        open()
        requirePort(overlayPort, "published")
        remember(Native.expose(handle, overlayPort, localAddress.toByteArray(), MAX_TIMEOUT_MS))
    }

    /**
     * Listens on `127.0.0.1:[localPort]` and forwards every connection to
     * [target]:[port] inside the network, so a local tool can reach a member
     * without knowing about Latchet. Pass 0 to let the system choose a port.
     * Returns the port that is listening. The listener is loopback only. The
     * node owns the forward; closing the node stops it.
     */
    fun forward(localPort: Int, target: String, port: Int): Int {
        open()
        if (localPort !in 0..65535) {
            throw LatchetException.invalid("The local port is out of range.", "Pass 0 or a port between 1 and 65535.")
        }
        requireTarget(target)
        requirePort(port, "destination")
        val result = Native.forward(handle, localPort, target.toByteArray(), port, MAX_TIMEOUT_MS)
        remember(result[0])
        return result[1].toInt()
    }

    /** Same as [forward] for a target written `name:port`. */
    fun forward(localPort: Int, address: String): Int {
        val (host, port) = splitAddress(address)
        return forward(localPort, host, port)
    }

    /**
     * Starts the loopback proxy: an HTTP CONNECT and SOCKS5 listener on
     * 127.0.0.1 that sends connections into the network. Hand it to an existing
     * HTTP client, see [LoopbackProxy.javaProxy]. The node owns it.
     */
    fun proxy(): LoopbackProxy {
        open()
        val result = Native.proxy(handle, MAX_TIMEOUT_MS)
        remember(result.service)
        return LoopbackProxy(String(result.url, Charsets.UTF_8), String(result.socks5Url, Charsets.UTF_8))
    }

    /** Publishes a UDP port. A datagram only arrives when this node's policy allows the sender. */
    fun bindUdp(port: Int): UdpListener {
        open()
        requirePort(port, "published")
        val listener = UdpListener(this, Native.bindUdp(handle, port, MAX_TIMEOUT_MS), port)
        listeners.add(listener)
        if (closed.get()) listener.close()
        return listener
    }

    /** Opens a UDP association to a port another member published. */
    suspend fun dialUdp(target: String, port: Int, timeout: Duration? = null): UdpSocket {
        open()
        requireTarget(target)
        requirePort(port, "destination")
        val bytes = target.toByteArray()
        val deadline = ms(timeout)
        val socket = blocking<Long>({ Native.udpSocketFree(it) }) { Native.dialUdp(handle, bytes, port, deadline) }
        val result = UdpSocket(this, socket, Peer(name = target))
        listeners.add(result)
        if (closed.get()) result.close()
        return result
    }

    /**
     * Opens a UDP association to an external target through a router member.
     * The route must be in this node's route list and served by the router.
     */
    suspend fun dialUdpVia(router: String, target: String, port: Int, timeout: Duration? = null): UdpSocket {
        open()
        if (router.isBlank()) {
            throw LatchetException.invalid("The router must not be empty.", "Pass the name of the member that routes the datagrams.")
        }
        requireTarget(target)
        requirePort(port, "destination")
        val routerBytes = router.toByteArray()
        val targetBytes = target.toByteArray()
        val deadline = ms(timeout)
        val socket = blocking<Long>({ Native.udpSocketFree(it) }) {
            Native.dialUdpVia(handle, routerBytes, targetBytes, port, deadline)
        }
        val result = UdpSocket(this, socket, Peer(name = target))
        listeners.add(result)
        if (closed.get()) result.close()
        return result
    }

    /**
     * Finds the member behind a local address (`IP:PORT`) of an exposed connection.
     * [local] is the address the service accepted the connection on; with both
     * addresses the answer is for exactly this connection.
     */
    suspend fun whois(address: String, local: String? = null): Peer {
        open()
        val bytes = (if (local == null) address else "$address $local").toByteArray()
        return Peer.parse(blockingCall { Native.whois(handle, bytes) })
    }

    /**
     * Mints a shorter lived, narrower join key for a child node and returns its
     * token, optional [ChildKey.keyId], and optional [ChildKey.expiresAt].
     *
     * Store [ChildKey.keyId] (for example `"k42"`) to revoke an unused child key
     * with [revokeChildKey] if the child fails to boot or is cancelled. The
     * token is a credential: keep it out of logs.
     */
    suspend fun mintChildKey(tags: List<String>, ttl: Duration, maxUses: Int = 1): ChildKey {
        open()
        if (tags.isEmpty()) throw LatchetException.invalid("At least one tag is required.", "Pass the tags the child node should get.")
        if (ttl <= Duration.ZERO) throw LatchetException.invalid("The lifetime must be positive.", "Pass the lifetime of the child node, for example 10.minutes.")
        if (maxUses < 1) throw LatchetException.invalid("maxUses must be at least 1.", "Pass 1 unless the token should be shared.")
        val json = tags.joinToString(prefix = "[", postfix = "]") { quote(it) }.toByteArray()
        val seconds = ttl.inWholeSeconds.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
        val deadline = timeoutMillis(DEFAULT_TIMEOUT, MAX_TIMEOUT_MS)
        return ChildKey.parse(blockingCall { Native.mintChildKey(handle, json, seconds, maxUses, deadline) })
    }

    /**
     * Mints a shorter lived, narrower join key for a child node.
     *
     * Prefer [mintChildKey] when you need `keyId` for revocation or `expiresAt`
     * for lifecycle tracking.
     */
    suspend fun mintJoinToken(tags: List<String>, ttl: Duration, maxUses: Int = 1): String =
        mintChildKey(tags, ttl, maxUses).token

    /**
     * Revokes an unused child join key previously minted by this node.
     *
     * Revoking a key blocks further joins with that key and immediately frees
     * its unused delegation slot. Child nodes that already joined remain
     * connected. Calling [revokeChildKey] more than once for the same [keyId]
     * succeeds idempotently.
     */
    suspend fun revokeChildKey(keyId: String) {
        open()
        val bytes = keyId.toByteArray()
        val deadline = timeoutMillis(DEFAULT_TIMEOUT, MAX_TIMEOUT_MS)
        blockingCall { Native.revokeChildKey(handle, bytes, deadline) }
    }

    /** A snapshot of the node: control state, identity, visible peers and their paths. */
    suspend fun status(): Status {
        open()
        return Status.parse(blockingCall { Native.statusJson(handle) })
    }

    /** The name the control plane assigned to this node (may carry a numeric suffix if the requested name was taken). */
    suspend fun name(): String? = status().name

    /** The members this node can see. */
    suspend fun peers(): List<PeerStatus> = status().peers

    /** The routes advertised by router members and visible to this node. */
    suspend fun routes(): List<RouteInfo> {
        open()
        return RouteInfo.parseList(blockingCall { Native.routesJson(handle) })
    }

    /**
     * Tells the node whether the app is in the foreground, in the background,
     * or silently suspended. Call it from the app's lifecycle callbacks; on
     * Android, `ProcessLifecycleOwner` reports foreground and background. A node
     * that is never told keeps the desktop behaviour.
     *
     * In [PowerMode.FOREGROUND] and [PowerMode.BACKGROUND] the node stops
     * probing members it has no open connection traffic with and refreshes its
     * relay session only as often as the network's NAT needs, which saves radio
     * wake-ups. In [PowerMode.BACKGROUND] it also closes connections that carry
     * nothing. In [PowerMode.SILENT] it notifies the control plane to mark this
     * node paused, disconnects cleanly, and stops all timers so nothing is
     * sent until [PowerMode.FOREGROUND] or [PowerMode.BACKGROUND] is set again,
     * which reconnects at once without backoff. The call returns immediately.
     */
    fun setPowerMode(mode: PowerMode) {
        open()
        val nativeMode = when (mode) {
            PowerMode.FOREGROUND -> 1
            PowerMode.BACKGROUND -> 2
            PowerMode.SILENT -> 3
        }
        Native.setPowerMode(handle, nativeMode)
    }

    /**
     * Tells the node that the device's network changed. Call it from
     * `ConnectivityManager.NetworkCallback.onAvailable`: Android does not let an
     * app watch for the change in native code, so the node would only notice it
     * some seconds later. The node connects to its relays again and probes
     * members at once. The call returns immediately.
     */
    fun networkChanged() {
        open()
        Native.networkChanged(handle)
    }

    /**
     * Round trips a small encrypted message to another member.
     *
     * This opens the session to the peer if there is none, checking the path,
     * the peer identity and that the peer answers without requiring a published
     * port. [target] is a member name, a suffixed name or a node id.
     */
    suspend fun ping(target: String, timeout: Duration = DEFAULT_TIMEOUT) {
        open()
        requireTarget(target)
        val bytes = target.toByteArray()
        val deadline = timeoutMillis(timeout, MAX_TIMEOUT_MS)
        blockingCall { Native.ping(handle, bytes, deadline) }
    }

    /**
     * Reports lifecycle changes for the node ([NodeEvent.StateChanged],
     * [NodeEvent.Reconnecting], [NodeEvent.Reconnected], [NodeEvent.Resumed],
     * [NodeEvent.PeerChanged]).
     *
     * The flow is cold and backed by the native event stream without periodic
     * [status] polling. A resume is detected as a wall-clock gap exceeding a
     * multiple of [interval] (at least 5 seconds), so an app frozen in the
     * background still receives [NodeEvent.Resumed]. Cancelling collection closes
     * the native event stream; closing the node ends the flow.
     */
    fun events(interval: Duration = 1.seconds): Flow<NodeEvent> = eventFlow(
        intervalMs = interval.inWholeMilliseconds,
        subscribe = { subscribeEvents() },
        next = { subscription, timeoutMs ->
            blockingCall { Native.eventsNext(subscription.handle, timeoutMs) }
        },
        closeStream = { subscription -> subscription.close() },
        fetchStatus = { status() },
        isNodeClosed = { isClosed },
    )

    /**
     * Streams every raw native node event (network map updates, control state
     * changes, path switches, peer connections, UDP drops, ingress events,
     * incomplete shutdown notices, and lag notices).
     *
     * The flow is cold and pull-driven against a bounded native queue; a slow
     * collector receives a [NativeEvent] with `kind == "lagged"`. Cancelling
     * collection closes the stream. When the node closes, the flow delivers the
     * events of its shutdown and then ends.
     */
    fun nativeEvents(): Flow<NativeEvent> = nativeEventFlow(
        subscribe = { subscribeEvents() },
        next = { subscription, timeoutMs ->
            blockingCall { Native.eventsNext(subscription.handle, timeoutMs) }
        },
        closeStream = { subscription -> subscription.close() },
        isNodeClosed = { isClosed },
    )

    private fun subscribeEvents(): EventSubscription {
        open()
        val streamHandle = Native.eventsSubscribe(handle)
        val subscription = EventSubscription(this, streamHandle)
        listeners.add(subscription)
        if (closed.get()) {
            subscription.close()
            throw LatchetException.closed("node")
        }
        return subscription
    }

    internal fun forget(item: Closeable) {
        listeners.remove(item)
    }

    private fun remember(service: Long) {
        if (!services.keep(service)) Native.serviceFree(service)
    }

    private fun requireTarget(target: String) {
        if (target.isBlank()) {
            throw LatchetException.invalid(
                "The target must not be empty.",
                "Pass a member name, a suffixed name or a node id.",
            )
        }
    }

    private fun requirePort(port: Int, what: String) {
        if (port !in 1..65535) {
            throw LatchetException.invalid("Port $port is not a valid $what port.", "Pass a port between 1 and 65535.")
        }
    }

    internal companion object {
        /** Releases a node that nobody is going to use, for example a join that was cancelled. */
        fun release(handle: Long) {
            Native.shutdown(handle, 5_000)
            Native.nodeFree(handle)
        }

        /** Splits `host:port`; the host may be a bracketed IPv6 address. */
        fun splitAddress(address: String): Pair<String, Int> {
            val cut = address.lastIndexOf(':')
            val port = if (cut > 0) address.substring(cut + 1).toIntOrNull() else null
            if (port == null) {
                throw LatchetException.invalid("\"$address\" is not host:port.", "Write the address like api:8000.")
            }
            return address.substring(0, cut).removePrefix("[").removeSuffix("]") to port
        }

        internal fun <S> nativeEventFlow(
            subscribe: suspend () -> S,
            next: suspend (S, Int) -> ByteArray?,
            closeStream: (S) -> Unit,
            isNodeClosed: () -> Boolean,
        ): Flow<NativeEvent> = flow {
            val subscription = try {
                subscribe()
            } catch (e: LatchetException) {
                if (isNodeClosed() || e.code == "closed") return@flow
                throw e
            }
            try {
                while (true) {
                    val bytes = try {
                        next(subscription, MAX_TIMEOUT_MS)
                    } catch (e: LatchetException) {
                        if (isNodeClosed() || e.code == "closed" || e.code == "cancelled") break
                        if (e.isTimeout) continue
                        throw e
                    } ?: break
                    emit(NativeEvent.parse(bytes))
                }
            } finally {
                try {
                    closeStream(subscription)
                } catch (_: Throwable) {
                    // Closing a stream that already ended or was torn down by Node.close is harmless.
                }
            }
        }

        internal fun <S> eventFlow(
            intervalMs: Long = 1_000L,
            subscribe: suspend () -> S,
            next: suspend (S, Int) -> ByteArray?,
            closeStream: (S) -> Unit,
            fetchStatus: suspend () -> Status,
            isNodeClosed: () -> Boolean,
            nowMs: () -> Long = { System.currentTimeMillis() },
        ): Flow<NodeEvent> = flow {
            val subscription = try {
                subscribe()
            } catch (e: LatchetException) {
                if (isNodeClosed() || e.code == "closed") return@flow
                throw e
            }
            val waitMs = intervalMs.coerceIn(100L, MAX_TIMEOUT_MS.toLong()).toInt()
            val gap = maxOf(waitMs.toLong() * 5, 5_000L)
            var previous: Status? = null
            var wasDown = false
            try {
                val initial = try {
                    fetchStatus()
                } catch (e: LatchetException) {
                    if (isNodeClosed() || e.code == "closed") return@flow
                    throw e
                }
                emit(NodeEvent.StateChanged(null, initial.state, initial))
                if (initial.state == "reconnecting") {
                    emit(NodeEvent.Reconnecting(initial.attempt, initial.delayMs))
                }
                previous = initial

                while (!isNodeClosed()) {
                    var timedOut = false
                    val started = nowMs()
                    val bytes = try {
                        next(subscription, waitMs)
                    } catch (e: LatchetException) {
                        if (isNodeClosed() || e.code == "closed" || e.code == "cancelled") break
                        if (e.isTimeout) {
                            timedOut = true
                            null
                        } else {
                            throw e
                        }
                    }

                    val elapsed = nowMs() - started
                    val resumed = elapsed > gap
                    if (resumed) {
                        emit(NodeEvent.Resumed(maxOf(0L, elapsed - waitMs)))
                    }

                    if (timedOut) {
                        if (!resumed) continue
                    } else if (bytes == null) {
                        break
                    }

                    val shouldRefresh = resumed || bytes?.let {
                        val kind = NativeEvent.parse(it).kind
                        kind == "control" || kind == "netmap" || kind == "lagged"
                    } == true

                    if (shouldRefresh) {
                        val current = try {
                            fetchStatus()
                        } catch (e: LatchetException) {
                            if (isNodeClosed() || e.code == "closed") break
                            throw e
                        }
                        val before = previous
                        if (before == null || before.state != current.state) {
                            emit(NodeEvent.StateChanged(before?.state, current.state, current))
                            if (current.state == "reconnecting") {
                                emit(NodeEvent.Reconnecting(current.attempt, current.delayMs))
                            }
                            if (current.state != "registered" && before != null) wasDown = true
                            if (current.state == "registered" && wasDown) {
                                wasDown = false
                                emit(NodeEvent.Reconnected(current))
                            }
                        }
                        if (before != null) {
                            val old = before.peers.associateBy { it.peer.key }
                            for (peer in current.peers) {
                                val was = old[peer.peer.key]?.online
                                if (was != peer.online && (was != null || peer.online)) {
                                    emit(NodeEvent.PeerChanged(peer.peer, peer.online))
                                }
                            }
                        }
                        previous = current
                    }
                }
            } finally {
                try {
                    closeStream(subscription)
                } catch (_: Throwable) {
                    // Closing a stream that already ended or was torn down by Node.close is harmless.
                }
            }
        }

        private fun quote(text: String): String {
            val out = StringBuilder("\"")
            for (c in text) {
                when {
                    c == '"' -> out.append("\\\"")
                    c == '\\' -> out.append("\\\\")
                    c < ' ' -> out.append("\\u%04x".format(c.code))
                    else -> out.append(c)
                }
            }
            return out.append('"').toString()
        }
    }
}

/**
 * A published TCP port that accepts connections from the network.
 */
class Listener internal constructor(
    private val node: Node,
    private val handle: Long,
    /** The published port. */
    val port: Int,
) : Closeable {
    private val closed = AtomicBoolean(false)

    val isClosed: Boolean get() = closed.get()

    /**
     * Waits for the next connection. Throws [LatchetException] with the code
     * `closed` when the listener is closed while waiting. Only one accept may
     * wait on a listener at a time.
     */
    suspend fun accept(): LatchetSocket {
        while (true) {
            if (closed.get()) throw LatchetException.closed("listener")
            val native = try {
                blocking<NativeStream>({ LatchetSocket.discard(it) }) { Native.accept(handle, MAX_TIMEOUT_MS) }
            } catch (e: LatchetException) {
                if (closed.get()) throw LatchetException.closed("listener")
                // A long wait is normal for an idle listener; the library needs a
                // deadline, so wait again instead of reporting it.
                if (e.isTimeout) continue
                throw e
            }
            return LatchetSocket.wrap(native, Peer.parse(native.peerJson), port)
        }
    }

    /** The accepted connections as a flow; it ends when the listener is closed. */
    fun connections(): Flow<LatchetSocket> = flow {
        while (!isClosed) {
            val socket = try {
                accept()
            } catch (e: LatchetException) {
                if (isClosed) break
                throw e
            }
            emit(socket)
        }
    }

    /** Stops publishing the port. Connections already accepted stay open until they are closed. */
    override fun close() {
        if (closed.getAndSet(true)) return
        try {
            Native.listenerFree(handle)
        } finally {
            node.forget(this)
        }
    }
}

// Close takes ownership of the list. Later registrations release their own handle.
internal class ServiceHandles {
    private var handles: MutableList<Long>? = mutableListOf()

    @Synchronized
    fun keep(service: Long): Boolean = handles?.add(service) ?: false

    @Synchronized
    fun takeAll(): List<Long> = handles.orEmpty().also { handles = null }
}

private class EventSubscription(
    private val node: Node,
    val handle: Long,
) : Closeable {
    private val closed = AtomicBoolean(false)

    override fun close() {
        if (closed.getAndSet(true)) return
        try {
            Native.eventsFree(handle)
        } finally {
            node.forget(this)
        }
    }
}
