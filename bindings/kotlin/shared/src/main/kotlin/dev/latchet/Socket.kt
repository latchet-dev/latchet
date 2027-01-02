package dev.latchet

import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import kotlin.time.Duration

/** The two blocking streams over one descriptor, and what closes it. Platform specific. */
internal class FdStreams(
    val input: InputStream,
    val output: OutputStream,
    private val owner: Closeable,
) : Closeable {
    override fun close() = owner.close()
}

/**
 * One network connection.
 *
 * It is a pair of ordinary blocking streams over a local socket the library
 * connects to the encrypted stream: reads and writes are the operating
 * system's, so [inputStream] and [outputStream] work with any code that takes
 * them (`BufferedReader`, `copyTo`, an HTTP server...). Run blocking reads on
 * `Dispatchers.IO`.
 *
 * Ownership: the socket owns its descriptor and its library handle until
 * [close], which releases both exactly once and wakes any thread blocked in a
 * read or write. Close every socket you receive, even after the peer closed.
 */
class LatchetSocket internal constructor(
    private val native: NativeStream,
    /** The member on the other end. Exact for accepted connections; a dialled one carries the target you named. */
    val peer: Peer,
    /** The remote port for a dialled connection, the published port for an accepted one. */
    val port: Int,
    private val streams: FdStreams,
) : Closeable {
    private val lock = Any()
    private var closed = false

    // The descriptor number goes to the next open file once released, so no
    // call may use it after that.
    private var released = false

    /**
     * Reads what the peer sends; end of stream when it half-closes. A read
     * throws [LatchetException] when the connection broke off first.
     */
    val inputStream: InputStream = object : InputStream() {
        override fun read(): Int = streams.input.read().also { if (it < 0) checkEnd() }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int =
            streams.input.read(buffer, offset, length).also { if (it < 0) checkEnd() }

        override fun available(): Int = streams.input.available()

        override fun close() = release()
    }

    /** The descriptor reads end of file also when the connection broke off. */
    private fun checkEnd() {
        // Under the lock, and not after close, which releases the handle.
        synchronized(lock) { if (!closed) Native.streamEnd(native.stream) }
    }

    /** Writes to the peer. Closing either stream closes the connection. */
    val outputStream: OutputStream = object : OutputStream() {
        override fun write(byte: Int) = streams.output.write(byte)

        override fun write(buffer: ByteArray, offset: Int, length: Int) = streams.output.write(buffer, offset, length)

        override fun flush() = streams.output.flush()

        override fun close() = release()
    }

    /** Closes the descriptor once. The library handle stays until [close]. */
    private fun release() {
        synchronized(lock) {
            if (released) return
            released = true
            // Wake blocked readers first: closing a descriptor does not stop a
            // read that is already waiting on it.
            Native.shutdownFd(native.fd, 2)
            streams.close()
        }
    }

    val isClosed: Boolean get() = synchronized(lock) { closed }

    /**
     * Half-closes: the peer reads end of stream, while this side can still read
     * what the peer has left to send.
     */
    fun shutdownOutput() = shutdown(1)

    /** Half-closes the read direction. */
    fun shutdownInput() = shutdown(0)

    private fun shutdown(how: Int) {
        // Under the lock so a concurrent close cannot hand the descriptor
        // number to someone else between the check and the call.
        synchronized(lock) {
            if (closed || released) throw LatchetException.closed("connection")
            val errno = Native.shutdownFd(native.fd, how)
            if (errno != 0) {
                throw LatchetException(STATUS_ERROR, "io", "The connection could not be half-closed (errno $errno).", "Close the connection instead.")
            }
        }
    }

    /**
     * Waits until the peer has acknowledged everything written on the write
     * side. Call [shutdownOutput] first, then this, then [close]: it tells you
     * the peer received your data, not that you have read the peer's reply —
     * keep reading until EOF before closing the socket or shutting down the
     * node. It fails once the socket is closed.
     */
    suspend fun waitClosed(timeout: Duration = Duration.INFINITE) {
        val ms = timeoutMillis(timeout, MAX_TIMEOUT_MS)
        blocking({}) { Native.streamWaitClosed(native.stream, ms) }
    }

    /** Closes both directions and releases the descriptor and the library handle. Safe to repeat. */
    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            try {
                release()
            } finally {
                Native.streamFree(native.stream)
            }
        }
    }

    internal companion object {
        /**
         * Wraps a stream the library handed over. On failure the descriptor and
         * the handle are released, so nothing leaks.
         */
        fun wrap(native: NativeStream, peer: Peer, port: Int): LatchetSocket {
            val streams = try {
                PlatformFd.adopt(native.fd)
            } catch (e: Throwable) {
                Native.closeFd(native.fd)
                runCatching { Native.streamFree(native.stream) }.onFailure { e.addSuppressed(it) }
                throw e
            }
            return LatchetSocket(native, peer, port, streams)
        }

        /** Releases a stream nobody took, for example a dial the caller gave up on. */
        fun discard(native: NativeStream) {
            Native.closeFd(native.fd)
            Native.streamFree(native.stream)
        }
    }
}
