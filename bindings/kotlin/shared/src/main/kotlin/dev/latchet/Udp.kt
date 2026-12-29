package dev.latchet

import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Duration

/** The largest payload one datagram may carry, in bytes. */
const val MAX_UDP_PAYLOAD = 65_507

/** A datagram and the member that sent it. */
class Datagram(val data: ByteArray, val peer: Peer)

private fun checkSize(length: Int) {
    if (length > MAX_UDP_PAYLOAD) {
        throw LatchetException(
            STATUS_ERROR,
            "frame_too_large",
            "The datagram is $length bytes, over the $MAX_UDP_PAYLOAD byte protocol limit.",
            "Send at most $MAX_UDP_PAYLOAD bytes per datagram.",
        )
    }
}

private fun timeoutError() = LatchetException(
    STATUS_TIMEOUT, "timeout", "No datagram arrived in time.", "Wait longer, or check that the sender can reach this port.",
)

/**
 * Waits for a result in slices the library accepts, until [timeout] runs out.
 * An infinite timeout waits until the handle is closed.
 */
private suspend fun <T> receiveWithin(timeout: Duration, closed: () -> Boolean, call: (Int) -> T): T {
    val deadline = if (timeout.isFinite()) System.nanoTime() + timeout.inWholeNanoseconds else Long.MAX_VALUE
    while (true) {
        val remainingMs = if (deadline == Long.MAX_VALUE) MAX_TIMEOUT_MS.toLong() else (deadline - System.nanoTime()) / 1_000_000
        if (remainingMs <= 0) throw timeoutError()
        val slice = remainingMs.coerceIn(1L, MAX_TIMEOUT_MS.toLong()).toInt()
        try {
            return blockingCall { call(slice) }
        } catch (e: LatchetException) {
            if (closed() || e.code == "cancelled") throw LatchetException.closed("UDP handle")
            // The library's own slice ran out; the caller's deadline decides.
            if (e.isTimeout) continue
            throw e
        }
    }
}

/**
 * A UDP port published to the network. Datagrams are unreliable and unordered;
 * ones that arrive while nobody receives are dropped once the queue is full.
 */
class UdpListener internal constructor(
    private val node: Node,
    private val handle: Long,
    /** The published port. */
    val port: Int,
) : Closeable {
    private val closed = AtomicBoolean(false)

    /**
     * Waits for the next datagram. With the default infinite [timeout] it waits
     * until one arrives or the listener closes (then it throws a
     * [LatchetException] with the code `closed`); a finite one throws the
     * `timeout` code when it runs out.
     */
    suspend fun recvFrom(timeout: Duration = Duration.INFINITE): Datagram {
        if (closed.get()) throw LatchetException.closed("UDP listener")
        val result = receiveWithin(timeout, { closed.get() }) { Native.udpRecvFrom(handle, it) }
        return Datagram(result.data, Peer.parse(result.peerJson))
    }

    /**
     * Sends one datagram back to a member that has sent to this port. A member
     * that has not is reported as `not_found`; a payload over [MAX_UDP_PAYLOAD]
     * as `frame_too_large`. A datagram lost on the way is not reported.
     */
    fun sendTo(peer: Peer, data: ByteArray) {
        if (closed.get()) throw LatchetException.closed("UDP listener")
        if (peer.key.isEmpty()) {
            throw LatchetException.invalid("The peer has no key.", "Pass the peer a receive returned.")
        }
        checkSize(data.size)
        Native.udpSendTo(handle, peer.key.toByteArray(), data)
    }

    /** Unpublishes the port. A receive that is waiting fails with the code `closed`. */
    override fun close() {
        if (closed.getAndSet(true)) return
        try {
            Native.udpListenerFree(handle)
        } finally {
            node.forget(this)
        }
    }
}

/** A UDP association opened via [Node.dialUdp] or [Node.dialUdpVia]. */
class UdpSocket internal constructor(
    private val node: Node,
    private val handle: Long,
    /** The member the association leads to, as the caller named it. */
    val peer: Peer,
) : Closeable {
    private val closed = AtomicBoolean(false)

    /**
     * Sends one datagram. A payload over [MAX_UDP_PAYLOAD] is refused with
     * `frame_too_large`; one the path cannot carry is dropped without an error,
     * as UDP allows.
     */
    fun send(data: ByteArray) {
        if (closed.get()) throw LatchetException.closed("UDP socket")
        checkSize(data.size)
        Native.udpSend(handle, data)
    }

    /**
     * Waits for the next datagram. Returns null once the association ended or
     * was closed; throws the `timeout` code when a finite [timeout] runs out.
     */
    suspend fun recv(timeout: Duration = Duration.INFINITE): ByteArray? {
        if (closed.get()) return null
        return try {
            receiveWithin(timeout, { closed.get() }) { Native.udpRecv(handle, it) ?: ENDED }
                .takeUnless { it === ENDED }
        } catch (e: LatchetException) {
            if (e.code == "closed") null else throw e
        }
    }

    /** Releases the association. A receive that is waiting returns null. */
    override fun close() {
        if (closed.getAndSet(true)) return
        try {
            Native.udpSocketFree(handle)
        } finally {
            node.forget(this)
        }
    }

    private companion object {
        val ENDED = ByteArray(0)
    }
}
