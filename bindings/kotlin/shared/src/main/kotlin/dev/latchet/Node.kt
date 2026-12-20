package dev.latchet

import java.io.Closeable
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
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
     * own storage, for example `File(context.filesDir, "latchet")`.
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
        val owned = listeners.toList()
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

    /** Finds the member behind a local address (`IP:PORT`) of an exposed connection. */
    suspend fun whois(address: String): Peer {
        open()
        val bytes = address.toByteArray()
        return Peer.parse(blockingCall { Native.whois(handle, bytes) })
    }

    /**
     * Mints a shorter lived, narrower join key for a child node. Only a node
     * whose join key carries a delegation scope can do this, and only inside
     * that scope. The token is a credential: keep it out of logs.
     */
    suspend fun mintJoinToken(tags: List<String>, ttl: Duration, maxUses: Int = 1): String {
        open()
        if (tags.isEmpty()) throw LatchetException.invalid("At least one tag is required.", "Pass the tags the child node should get.")
        if (ttl <= Duration.ZERO) throw LatchetException.invalid("The lifetime must be positive.", "Pass the lifetime of the child node, for example 10.minutes.")
        if (maxUses < 1) throw LatchetException.invalid("maxUses must be at least 1.", "Pass 1 unless the token should be shared.")
        val json = tags.joinToString(prefix = "[", postfix = "]") { quote(it) }.toByteArray()
        val seconds = ttl.inWholeSeconds.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
        val deadline = timeoutMillis(DEFAULT_TIMEOUT, MAX_TIMEOUT_MS)
        return String(blockingCall { Native.mintJoinToken(handle, json, seconds, maxUses, deadline) }, Charsets.UTF_8)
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
     * Reports what happens to the node: the control connection state changing,
     * reconnects, members going online or offline, and the process resuming
     * after it was suspended.
     *
     * The flow is cold and polls the node every [interval]; it ends when the node
     * closes. A resume is detected as a gap in the polling: when the process was
     * frozen (an app in the background) for more than a few intervals, a
     * [NodeEvent.Resumed] comes first, then the state changes the node went
     * through while catching up.
     */
    fun events(interval: Duration = 1.seconds): Flow<NodeEvent> = flow {
        var previous: Status? = null
        var wasDown = false
        var last = System.currentTimeMillis()
        val gap = maxOf(interval.inWholeMilliseconds * 5, 5_000L)
        while (!isClosed) {
            val status = try {
                status()
            } catch (e: LatchetException) {
                if (isClosed) break
                throw e
            }
            val now = System.currentTimeMillis()
            // Wall time keeps running while the process is frozen; a monotonic
            // clock may not.
            if (now - last > gap) emit(NodeEvent.Resumed(now - last - interval.inWholeMilliseconds))
            last = now
            val before = previous
            if (before == null || before.state != status.state) {
                emit(NodeEvent.StateChanged(before?.state, status.state, status))
                if (status.state == "reconnecting") emit(NodeEvent.Reconnecting(status.attempt, status.delayMs))
                if (status.state != "registered" && before != null) wasDown = true
                if (status.state == "registered" && wasDown) {
                    wasDown = false
                    emit(NodeEvent.Reconnected(status))
                }
            }
            if (before != null) {
                val old = before.peers.associateBy { it.peer.key }
                for (peer in status.peers) {
                    val was = old[peer.peer.key]?.online
                    if (was != peer.online && (was != null || peer.online)) emit(NodeEvent.PeerChanged(peer.peer, peer.online))
                }
            }
            previous = status
            delay(interval.inWholeMilliseconds.milliseconds)
        }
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
