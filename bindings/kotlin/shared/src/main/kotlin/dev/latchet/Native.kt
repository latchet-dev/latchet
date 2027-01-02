package dev.latchet

import java.io.File
import java.io.FileDescriptor
import java.nio.file.Files

/** A connected stream as the native layer returns it. Built from C. */
internal class NativeStream(
    @JvmField val stream: Long,
    @JvmField val fd: Int,
    @JvmField val peerJson: ByteArray?,
)

/** The loopback proxy as the native layer returns it. Built from C. */
internal class NativeProxy(
    @JvmField val service: Long,
    @JvmField val url: ByteArray,
    @JvmField val socks5Url: ByteArray,
)

/** One received datagram and its sender. Built from C. */
internal class NativeDatagram(
    @JvmField val data: ByteArray,
    @JvmField val peerJson: ByteArray,
)

/**
 * The C ABI as JNI methods.
 *
 * Every method is a direct call: strings are UTF-8 byte arrays, a failed call
 * throws [LatchetException], and a handle is a Long that is never reused.
 * The functions block, so callers run them off the main thread.
 */
internal object Native {
    init {
        load()
        val linked = abiVersion()
        val compiled = headerAbiVersion()
        if (linked != compiled) {
            throw UnsatisfiedLinkError(
                "The native library has ABI version $linked but the binding was built for $compiled. " +
                    "Rebuild the library and the binding together.",
            )
        }
    }

    @JvmStatic external fun abiVersion(): Int
    @JvmStatic external fun headerAbiVersion(): Int
    @JvmStatic external fun version(): ByteArray
    @JvmStatic external fun commit(): ByteArray

    @JvmStatic external fun up(
        joinToken: ByteArray?, stateDir: ByteArray?, name: ByteArray?, flags: Int, timeoutMs: Int, shutdownTimeoutMs: Int,
    ): Long

    @JvmStatic external fun shutdown(node: Long, timeoutMs: Int): Int
    @JvmStatic external fun nodeFree(node: Long)

    @JvmStatic external fun listen(node: Long, port: Int, timeoutMs: Int): Long
    @JvmStatic external fun listenerFree(listener: Long)
    @JvmStatic external fun accept(listener: Long, timeoutMs: Int): NativeStream

    @JvmStatic external fun dial(node: Long, target: ByteArray, port: Int, timeoutMs: Int): NativeStream
    @JvmStatic external fun dialVia(node: Long, router: ByteArray, target: ByteArray, port: Int, timeoutMs: Int): NativeStream

    @JvmStatic external fun expose(node: Long, port: Int, localAddr: ByteArray, timeoutMs: Int): Long
    @JvmStatic external fun forward(node: Long, localPort: Int, target: ByteArray, targetPort: Int, timeoutMs: Int): LongArray
    @JvmStatic external fun proxy(node: Long, timeoutMs: Int): NativeProxy
    @JvmStatic external fun serviceFree(service: Long)

    @JvmStatic external fun bindUdp(node: Long, port: Int, timeoutMs: Int): Long
    @JvmStatic external fun udpListenerFree(listener: Long)
    @JvmStatic external fun udpRecvFrom(listener: Long, timeoutMs: Int): NativeDatagram
    @JvmStatic external fun udpSendTo(listener: Long, peer: ByteArray, data: ByteArray)
    @JvmStatic external fun dialUdp(node: Long, target: ByteArray, port: Int, timeoutMs: Int): Long
    @JvmStatic external fun dialUdpVia(node: Long, router: ByteArray, target: ByteArray, port: Int, timeoutMs: Int): Long
    @JvmStatic external fun udpSocketFree(socket: Long)
    @JvmStatic external fun udpSend(socket: Long, data: ByteArray)
    @JvmStatic external fun udpRecv(socket: Long, timeoutMs: Int): ByteArray?

    @JvmStatic external fun whois(node: Long, addr: ByteArray): ByteArray
    @JvmStatic external fun statusJson(node: Long): ByteArray
    @JvmStatic external fun routesJson(node: Long): ByteArray
    @JvmStatic external fun eventsSubscribe(node: Long): Long
    @JvmStatic external fun eventsNext(stream: Long, timeoutMs: Int): ByteArray?
    @JvmStatic external fun eventsFree(stream: Long)
    @JvmStatic external fun setPowerMode(node: Long, mode: Int)
    @JvmStatic external fun networkChanged(node: Long)
    @JvmStatic external fun ping(node: Long, target: ByteArray, timeoutMs: Int)
    @JvmStatic external fun mintChildKey(node: Long, tagsJson: ByteArray, ttlSecs: Int, maxUses: Int, timeoutMs: Int): ByteArray
    @JvmStatic external fun revokeChildKey(node: Long, keyId: ByteArray, timeoutMs: Int)
    @JvmStatic external fun mintJoinToken(node: Long, tagsJson: ByteArray, ttlSecs: Int, maxUses: Int, timeoutMs: Int): ByteArray

    @JvmStatic external fun streamWaitClosed(stream: Long, timeoutMs: Int)
    @JvmStatic external fun streamEnd(stream: Long)
    @JvmStatic external fun streamFree(stream: Long)

    @JvmStatic external fun shutdownFd(fd: Int, how: Int): Int
    @JvmStatic external fun closeFd(fd: Int)

    /** A FileDescriptor that owns [fd]; only the desktop JVM build calls it. */
    @JvmStatic external fun fileDescriptor(fd: Int): FileDescriptor

    private const val LIBRARY = "latchet_jni"

    private fun load() {
        // Android resolves the library from the app's native directory; a
        // desktop JVM can also have it on java.library.path.
        try {
            System.loadLibrary(LIBRARY)
            return
        } catch (_: UnsatisfiedLinkError) {
            // Fall through to the copy packaged in the jar.
        }
        val os = System.getProperty("os.name").orEmpty().lowercase()
        val arch = System.getProperty("os.arch").orEmpty().lowercase()
        val platform = when {
            os.contains("linux") && (arch == "amd64" || arch == "x86_64") -> "linux-x86_64"
            else -> throw UnsatisfiedLinkError(
                "No native Latchet library for $os/$arch. The jar carries Linux x86_64; " +
                    "put lib$LIBRARY.so on java.library.path for another platform.",
            )
        }
        val resource = "/native/$platform/lib$LIBRARY.so"
        val input = Native::class.java.getResourceAsStream(resource)
            ?: throw UnsatisfiedLinkError("The jar does not contain $resource.")
        // A private temporary file: only this user can replace it between the
        // copy and the load.
        val file: File = Files.createTempFile("latchet-jni-", ".so").toFile()
        try {
            input.use { source -> file.outputStream().use { source.copyTo(it) } }
            System.load(file.absolutePath)
        } finally {
            // The mapping stays valid after the file is unlinked.
            file.delete()
        }
    }
}
