@file:JvmName("Control")

package dev.latchet.lab

import java.io.File
import java.net.InetAddress
import java.net.Socket
import kotlin.concurrent.thread
import kotlin.system.exitProcess

// Control for the Kotlin memory probe: the same steps over plain sockets to an
// external echo server on loopback, with no Latchet. The scenario subtracts
// this process's readings from the SDK's, so memory the JVM holds after moving
// data is not charged to the SDK.
//
// Usage: java -cp 'lib/*' dev.latchet.lab.Control CTL_DIR [CONNECTIONS] [BYTES] [PORT]

private fun waitFor(dir: String, name: String) {
    val file = File(dir, name)
    while (!file.exists()) Thread.sleep(100)
}

private fun openEcho(port: Int): Socket {
    val socket = Socket(InetAddress.getLoopbackAddress(), port)
    socket.getOutputStream().write('x'.code)
    socket.getOutputStream().flush()
    check(socket.getInputStream().read() == 'x'.code) { "the echo server did not answer" }
    return socket
}

fun main(args: Array<String>) {
    val ctl = args[0]
    val connections = args.getOrNull(1)?.toInt() ?: 100
    val total = args.getOrNull(2)?.toInt() ?: (100 * 1024 * 1024)
    val port = args.getOrNull(3)?.toInt() ?: 19400

    println("""{"event": "joined"}""")
    System.out.flush()

    waitFor(ctl, "conns")
    val held = ArrayList<Socket>(connections)
    for (n in 1..connections) held += openEcho(port)
    println("""{"event": "connections-open", "count": ${held.size}}""")
    System.out.flush()

    waitFor(ctl, "transfer")
    val socket = openEcho(port)
    val writer = thread {
        try {
            val chunk = ByteArray(64 * 1024)
            var sent = 0
            while (sent < total) {
                val size = minOf(chunk.size, total - sent)
                socket.getOutputStream().write(chunk, 0, size)
                sent += size
            }
            socket.getOutputStream().flush()
        } catch (_: java.io.IOException) {
        }
    }
    val buffer = ByteArray(64 * 1024)
    var received = 0
    while (received < total) {
        val n = socket.getInputStream().read(buffer)
        if (n < 0) break
        received += n
    }
    socket.close()
    writer.join()
    held.forEach { it.close() }
    println("""{"event": "closed", "echoed_bytes": $received}""")
    System.out.flush()
    waitFor(ctl, "quit")
    exitProcess(if (received == total) 0 else 1)
}
