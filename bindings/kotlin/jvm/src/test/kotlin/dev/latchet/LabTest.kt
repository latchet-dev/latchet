package dev.latchet

import java.io.File
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.MethodOrderer
import org.junit.jupiter.api.Order
import org.junit.jupiter.api.TestMethodOrder

/**
 * The network tests: they join the lab network and talk to a real control
 * plane, relay and Rust echo node. They only run when LATCHET_LAB is set, the
 * join key is in LATCHET_JOIN, and the scenario passes the peers' ports.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation::class)
class LabTest {
    companion object {
        private val server: Node by lazy {
            runBlocking { Latchet.up(name = "kotlinsrv", ephemeral = true, timeout = 90.seconds) }
        }
        private val client: Node by lazy {
            runBlocking { Latchet.up(name = "kotlincli", ephemeral = true, timeout = 90.seconds) }
        }

        @JvmStatic
        @AfterAll
        fun closeNodes() {
            runCatching { client.close() }
            runCatching { server.close() }
        }

        private fun env(name: String, fallback: String) = System.getenv(name)?.takeIf { it.isNotEmpty() } ?: fallback
        private fun envInt(name: String, fallback: Int) = env(name, fallback.toString()).toInt()

        val echoTarget get() = env("LATCHET_ECHO_TARGET", "rustecho")
        val echoPort get() = envInt("LATCHET_ECHO_PORT", 9100)
    }

    // A node started moments ago reaches the other node's map asynchronously:
    // until then its name is unknown, then its port is unpublished.
    private val RETRYABLE = setOf("not_found", "port_not_published")

    private fun lab() = assumeTrue(System.getenv("LATCHET_LAB") != null, "set LATCHET_LAB=1 inside the lab to run the network tests")

    private fun serverName(): String = runBlocking { server.status().name }

    /** Dials a port that was published moments ago; the map reaches this node asynchronously. */
    private suspend fun dialWithRetry(node: Node, target: String, port: Int): LatchetSocket {
        val deadline = System.nanoTime() + 20_000_000_000L
        while (true) {
            try {
                return node.dial(target, port, 15.seconds)
            } catch (e: LatchetException) {
                if (e.code !in RETRYABLE || System.nanoTime() > deadline) throw e
                kotlinx.coroutines.delay(300)
            }
        }
    }

    @Test
    fun concurrentShutdownReleasesStateDirectory() = runBlocking {
        lab()
        val directory = kotlin.io.path.createTempDirectory().toFile()
        try {
            val node = Latchet.up(null, directory, name = "kotlinrestart")
            node.dial(echoTarget, echoPort).use {
                val first = async(Dispatchers.IO) { node.close() }
                val second = async(Dispatchers.IO) { node.close() }
                select<Unit> {
                    first.onAwait { }
                    second.onAwait { }
                }
                Latchet.up(null, directory).close()
            }
        } finally {
            directory.deleteRecursively()
        }
    }

    private fun payload(size: Int) = ByteArray(size) { (it * 31).toByte() }

    private fun sha(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data)

    /** Writes the data on its own thread, half-closes, and reads the echo to its end. */
    private fun echoThrough(socket: LatchetSocket, data: ByteArray): ByteArray {
        val writer = thread {
            socket.outputStream.write(data)
            socket.outputStream.flush()
            socket.shutdownOutput()
        }
        val echoed = socket.inputStream.readBytes()
        writer.join()
        return echoed
    }

    /** Accepts connections on a published port and echoes each one until its end of stream. */
    private fun startEchoServer(listener: Listener) = thread(isDaemon = true) {
        runBlocking {
            try {
                while (true) {
                    val socket = listener.accept()
                    launch {
                        socket.use {
                            val data = it.inputStream.readBytes()
                            it.outputStream.write(data)
                            it.shutdownOutput()
                            runCatching { it.waitClosed(10.seconds) }
                        }
                    }
                }
            } catch (_: LatchetException) {
                // The listener was closed.
            }
        }
    }

    @Test
    @Order(1)
    fun join() {
        lab()
        runBlocking {
            val status = withTimeout(2.minutes) { client.status() }
            assertEquals("registered", status.state)
            assertTrue(status.name.isNotEmpty(), "the network assigned a name")
            assertEquals(64, status.nodeId.length)
            assertNotNull(status.network)
            assertTrue(Latchet.version.isNotEmpty())
        }
    }

    @Test
    @Order(2)
    fun tcpRoundTripThroughTheRustEchoNode() {
        lab()
        runBlocking {
            client.dial(echoTarget, echoPort, 1.minutes).use { socket ->
                val data = payload(1024 * 1024)
                val echoed = echoThrough(socket, data)
                assertEquals(data.size, echoed.size)
                assertContentEquals(sha(data), sha(echoed))
                socket.waitClosed(30.seconds)
            }
        }
    }

    @Test
    @Order(3)
    fun dialAcceptsTheNameColonPortForm() {
        lab()
        runBlocking {
            client.dial("$echoTarget:$echoPort").use { socket ->
                val echoed = echoThrough(socket, "hello".toByteArray())
                assertEquals("hello", String(echoed))
            }
        }
    }

    @Test
    @Order(3)
    fun closingAStreamThenItsSocketLeavesOtherConnectionsAlone() {
        lab()
        runBlocking {
            val first = client.dial(echoTarget, echoPort, 1.minutes)
            first.inputStream.close()
            // The next connection gets the descriptor number just released.
            client.dial(echoTarget, echoPort, 1.minutes).use { second ->
                first.close()
                assertEquals("still open", String(echoThrough(second, "still open".toByteArray())))
            }
        }
    }

    @Test
    @Order(4)
    fun unpublishedPortIsRefusedWithItsCode() {
        lab()
        runBlocking {
            val error = assertFailsWith<LatchetException> { client.dial(echoTarget, 9999, 1.minutes) }
            assertEquals("port_not_published", error.code)
            assertTrue(error.hint.isNotEmpty())
        }
    }

    @Test
    @Order(5)
    fun listenerAcceptsAndReportsThePeer() {
        lab()
        runBlocking {
            val port = envInt("LATCHET_LISTENER_PORT", 9414)
            server.listen(port).use { listener ->
                val accepted = async(Dispatchers.IO) {
                    listener.accept().use { socket ->
                        val data = socket.inputStream.readBytes()
                        socket.outputStream.write(data)
                        socket.shutdownOutput()
                        socket.waitClosed(10.seconds)
                        socket.peer
                    }
                }
                val name = serverName()
                dialWithRetry(client, name, port).use { socket ->
                    assertEquals(name, socket.peer.name)
                    assertEquals("listener", String(echoThrough(socket, "listener".toByteArray())))
                }
                val peer = withTimeout(30.seconds) { accepted.await() }
                assertEquals("kotlincli", peer.name.substringBefore('.'))
                assertEquals(64, peer.key.length)
            }
        }
    }

    @Test
    @Order(6)
    fun udpRoundTrip() {
        lab()
        runBlocking {
            val port = envInt("LATCHET_UDP_PORT", 9400)
            server.bindUdp(port).use { listener ->
                assertEquals(port, listener.port)
                val echo = thread(isDaemon = true) {
                    runBlocking {
                        try {
                            while (true) {
                                val datagram = listener.recvFrom()
                                listener.sendTo(datagram.peer, datagram.data)
                            }
                        } catch (_: LatchetException) {
                            // closed
                        }
                    }
                }
                val name = serverName()
                val socket = dialUdpWithRetry(client, name, port)
                socket.use {
                    val data = payload(512)
                    it.send(data)
                    val reply = it.recv(20.seconds)
                    assertNotNull(reply)
                    assertContentEquals(data, reply)

                    assertEquals("frame_too_large", assertFailsWith<LatchetException> { it.send(ByteArray(MAX_UDP_PAYLOAD + 1)) }.code)
                    val absent = Peer(key = "6f2a".repeat(16))
                    assertEquals("not_found", assertFailsWith<LatchetException> { listener.sendTo(absent, "ping".toByteArray()) }.code)
                    assertEquals("port_not_published", assertFailsWith<LatchetException> { client.dialUdp(name, 9999, 20.seconds) }.code)

                    // A finite deadline reports the timeout code instead of waiting forever.
                    assertEquals("timeout", assertFailsWith<LatchetException> { it.recv(300.milliseconds) }.code)
                }
                listener.close()
                echo.join(10_000)
            }
        }
    }

    private suspend fun dialUdpWithRetry(node: Node, target: String, port: Int): UdpSocket {
        val deadline = System.nanoTime() + 20_000_000_000L
        while (true) {
            try {
                return node.dialUdp(target, port, 15.seconds)
            } catch (e: LatchetException) {
                if (e.code !in RETRYABLE || System.nanoTime() > deadline) throw e
                kotlinx.coroutines.delay(300)
            }
        }
    }

    @Test
    @Order(7)
    fun closingAListenerWakesAWaitingAccept() {
        lab()
        runBlocking {
            val listener = server.listen(envInt("LATCHET_LISTENER_PORT", 9414) + 20)
            val waiting = async { runCatching { listener.accept() } }
            kotlinx.coroutines.delay(500)
            listener.close()
            val error = withTimeout(10.seconds) { waiting.await() }.exceptionOrNull()
            assertTrue(error is LatchetException && error.code == "closed", "accept ends with closed, got $error")
        }
    }

    @Test
    @Order(8)
    fun forwardReachesAMemberFromALocalPort() {
        lab()
        runBlocking {
            val overlayPort = envInt("LATCHET_FORWARD_TARGET_PORT", 9413)
            server.listen(overlayPort).use { listener ->
                val echo = startEchoServer(listener)
                val localPort = client.forward(0, serverName(), overlayPort)
                assertTrue(localPort > 0, "the system chose a port")
                // The forward dials per connection, so a connection that arrives
                // before the map has the published port is refused; retrying is
                // what a person would do.
                val deadline = System.nanoTime() + 30_000_000_000L
                var last: Throwable? = null
                var matched = false
                while (!matched && System.nanoTime() < deadline) {
                    try {
                        Socket().use { s ->
                            s.connect(InetSocketAddress("127.0.0.1", localPort), 1000)
                            s.soTimeout = 5000
                            s.getOutputStream().write("forward".toByteArray())
                            s.shutdownOutput()
                            matched = String(s.getInputStream().readBytes()) == "forward"
                        }
                    } catch (e: java.io.IOException) {
                        last = e
                    }
                    if (!matched) kotlinx.coroutines.delay(100)
                }
                assertTrue(matched, "through the forwarded port: $last")
                listener.close()
                echo.join(10_000)
            }
        }
    }

    @Test
    @Order(9)
    fun proxyCarriesAnHttpRequestToAMember() {
        lab()
        runBlocking {
            val port = envInt("LATCHET_HTTP_PORT", 9411)
            server.listen(port).use { listener ->
                val serving = launch(Dispatchers.IO) {
                    try {
                        while (true) {
                            val socket = listener.accept()
                            launch {
                                socket.use {
                                    readHttpHead(it.inputStream)
                                    val body = "kotlin-proxy-ok"
                                    it.outputStream.write(
                                        ("HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body").toByteArray(),
                                    )
                                    it.outputStream.flush()
                                    it.shutdownOutput()
                                    runCatching { it.waitClosed(10.seconds) }
                                }
                            }
                        }
                    } catch (_: LatchetException) {
                        // closed
                    }
                }
                val proxy = client.proxy()
                assertEquals("127.0.0.1", proxy.host)
                val target = "${serverName()}:$port"
                val deadline = System.nanoTime() + 30_000_000_000L
                var body = ""
                var last = ""
                while (body.isEmpty() && System.nanoTime() < deadline) {
                    Socket().use { s ->
                        // CONNECT by hand, so the test shows the credential the proxy wants.
                        s.connect(proxy.address, 5000)
                        s.soTimeout = 15000
                        s.getOutputStream().write(
                            ("CONNECT $target HTTP/1.1\r\nHost: $target\r\nProxy-Authorization: ${proxy.authorization}\r\n\r\n").toByteArray(),
                        )
                        val head = readHttpHead(s.getInputStream())
                        last = head.lineSequence().first()
                        if (!head.startsWith("HTTP/1.1 200") && !head.startsWith("HTTP/1.0 200")) return@use
                        s.getOutputStream().write("GET /hello HTTP/1.1\r\nHost: $target\r\nConnection: close\r\n\r\n".toByteArray())
                        val response = String(s.getInputStream().readBytes())
                        body = response.substringAfter("\r\n\r\n", "")
                    }
                    if (body.isEmpty()) kotlinx.coroutines.delay(300)
                }
                assertEquals("kotlin-proxy-ok", body, "last proxy answer: $last")
                listener.close()
                serving.cancel()
            }
        }
    }

    private fun readHttpHead(input: InputStream): String {
        val head = StringBuilder()
        while (!head.endsWith("\r\n\r\n")) {
            val next = input.read()
            if (next < 0) break
            head.append(next.toChar())
            if (head.length > 16 * 1024) break
        }
        return head.toString()
    }

    @Test
    @Order(10)
    fun exposeAndWhois() {
        lab()
        runBlocking {
            val overlayPort = envInt("LATCHET_EXPOSE_PORT", 9412)
            val seen = java.util.concurrent.atomic.AtomicReference<String>()
            java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1")).use { local ->
                // The node probes a published service by connecting and closing
                // without a byte; only the forwarded client sends data, so the
                // first byte tells the two apart.
                val service = thread(isDaemon = true) {
                    runCatching {
                        while (true) {
                            val s = local.accept()
                            thread(isDaemon = true) {
                                s.use {
                                    val first = it.getInputStream().read()
                                    if (first < 0) return@use
                                    seen.compareAndSet(null, it.remoteSocketAddress.toString().removePrefix("/"))
                                    it.getOutputStream().write(first)
                                    it.getOutputStream().write(it.getInputStream().readBytes())
                                }
                            }
                        }
                    }
                }
                server.expose(overlayPort, "127.0.0.1:${local.localPort}")
                dialWithRetry(client, serverName(), overlayPort).use { socket ->
                    socket.outputStream.write("exposed".toByteArray())
                    // Wait until the local service has accepted so the address is known.
                    val deadline = System.nanoTime() + 10_000_000_000L
                    while (seen.get() == null && System.nanoTime() < deadline) kotlinx.coroutines.delay(50)
                    val address = assertNotNull(seen.get(), "the local service saw the connection")
                    var peer: Peer? = null
                    var last: LatchetException? = null
                    val until = System.nanoTime() + 10_000_000_000L
                    while (peer == null && System.nanoTime() < until) {
                        peer = try {
                            server.whois(address)
                        } catch (e: LatchetException) {
                            if (e.code != "not_found") throw e
                            last = e
                            kotlinx.coroutines.delay(100)
                            null
                        }
                    }
                    val found = assertNotNull(peer, "whois $address: ${last?.message}")
                    assertEquals("kotlincli", found.name.substringBefore('.'))
                    val reported = client.status().ip6
                    assertTrue(reported.contains(':'), "the peer reports an ip6")
                    assertEquals(reported, found.ip6)
                    socket.shutdownOutput()
                    assertEquals("exposed", String(socket.inputStream.readBytes()))
                }
                local.close()
                service.join(10_000)
            }
        }
    }

    /**
     * A published service sends a few bytes and then ends or breaks off. The
     * socket pair reads end of file both times.
     */
    @Test
    @Order(10)
    fun brokenConnectionIsNotAnEnd() {
        lab()
        runBlocking {
            val overlayPort = envInt("LATCHET_CUT_PORT", 9416)
            java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1")).use { local ->
                thread(isDaemon = true) {
                    runCatching {
                        while (true) {
                            val s = local.accept()
                            thread(isDaemon = true) {
                                s.use {
                                    // The node probes a published service without sending a byte.
                                    val how = it.getInputStream().read()
                                    if (how < 0) return@use
                                    it.getOutputStream().write("part".toByteArray())
                                    // Break off only when the reader has the bytes.
                                    it.getInputStream().read()
                                    if (how == 'b'.code) it.setSoLinger(true, 0)
                                }
                            }
                        }
                    }
                }
                server.expose(overlayPort, "127.0.0.1:${local.localPort}")
                for (how in listOf("e", "b")) {
                    dialWithRetry(client, serverName(), overlayPort).use { socket ->
                        socket.outputStream.write(how.toByteArray())
                        val got = ByteArray(4)
                        java.io.DataInputStream(socket.inputStream).readFully(got)
                        assertEquals("part", String(got))
                        socket.outputStream.write("k".toByteArray())
                        if (how == "e") {
                            assertEquals(-1, socket.inputStream.read())
                        } else {
                            repeat(2) {
                                val failure = assertFailsWith<LatchetException> { socket.inputStream.readBytes() }
                                assertEquals("peer_unreachable", failure.code)
                            }
                        }
                    }
                }
            }
        }
    }

    @Test
    @Order(11)
    fun cancelledDialLeavesNothingBehind() {
        lab()
        runBlocking {
            val before = openDescriptors()
            repeat(20) {
                val job = launch(start = CoroutineStart.UNDISPATCHED) {
                    runCatching { client.dial(echoTarget, echoPort, 1.minutes).close() }
                }
                yield()
                job.cancel()
                job.join()
            }
            // The cancelled dials finish in the background and release what they got.
            kotlinx.coroutines.delay(3000)
            assertTrue(openDescriptors() - before <= 8, "descriptors before $before, after ${openDescriptors()}")
        }
    }

    @Test
    @Order(12)
    fun manyConnectionsDoNotLeakDescriptors() {
        lab()
        runBlocking {
            val cycles = envInt("LATCHET_LEAK_CYCLES", 200)
            val before = openDescriptors()
            repeat(cycles) { cycle ->
                client.dial(echoTarget, echoPort, 20.seconds).use { socket ->
                    socket.outputStream.write(byteArrayOf(cycle.toByte()))
                    val one = ByteArray(1)
                    assertEquals(1, socket.inputStream.read(one))
                }
            }
            kotlinx.coroutines.delay(500)
            val after = openDescriptors()
            println("""{"event":"leak-check","cycles":$cycles,"fds_before":$before,"fds_after":$after}""")
            assertTrue(after - before <= 16, "descriptor leak: $before before, $after after")
        }
    }

    @Test
    @Order(13)
    fun closedNodeRefusesFurtherCalls() {
        lab()
        runBlocking {
            val extra = Latchet.up(name = "kotlinextra", ephemeral = true, timeout = 90.seconds)
            val listener = extra.listen(9430)
            val states = async { extra.nativeEvents().mapNotNull { it.state }.toList() }
            kotlinx.coroutines.delay(1_000)
            extra.shutdown()
            assertEquals("stopped", withTimeout(20.seconds) { states.await() }.lastOrNull(), "the last event of a node says that it stopped")
            assertTrue(extra.isClosed)
            assertTrue(listener.isClosed, "closing the node closes its listeners")
            assertEquals("closed", assertFailsWith<LatchetException> { extra.dial(echoTarget, echoPort) }.code)
            extra.close()
            val noState = assertFailsWith<LatchetException> { Latchet.up(timeout = 20.seconds) }
            assertEquals("invalid_argument", noState.code)
        }
    }

    @Test
    @Order(14)
    fun statusEventsStartWithTheCurrentState() {
        lab()
        runBlocking {
            val first = withTimeout(20.seconds) { client.events(500.milliseconds).first() }
            assertTrue(first is NodeEvent.StateChanged && first.state == "registered", "first event: $first")
        }
    }

    @Test
    @Order(15)
    fun aNodeBackFromTheBackgroundStillReachesItsPeers() {
        lab()
        runBlocking {
            client.setPowerMode(PowerMode.BACKGROUND)
            kotlinx.coroutines.delay(2_000)
            client.setPowerMode(PowerMode.FOREGROUND)
            client.dial(echoTarget, echoPort, 1.minutes).use { socket ->
                val echoed = echoThrough(socket, "after the background".toByteArray())
                assertEquals("after the background", String(echoed))
            }
        }
    }

    @Test
    @Order(16)
    fun aSilentNodePausesControlFailsPeersFastAndResumesPromptly() {
        lab()
        runBlocking {
            val silent = Latchet.up(name = "kotlinsilent", ephemeral = true, timeout = 90.seconds)
            val listener = silent.listen(9431)
            val acceptor = launch(Dispatchers.IO) {
                while (true) {
                    val conn = try {
                        listener.accept()
                    } catch (_: Throwable) {
                        break
                    }
                    launch(Dispatchers.IO) {
                        conn.use {
                            val bytes = it.inputStream.readBytes()
                            it.outputStream.write(bytes)
                            it.shutdownOutput()
                        }
                    }
                }
            }
            try {
                val silentStatus = silent.status()
                val silentKey = silentStatus.nodeId
                val silentName = silentStatus.name
                dialWithRetry(client, silentName, 9431).use { socket ->
                    assertEquals("before", String(echoThrough(socket, "before".toByteArray())))
                }

                silent.setPowerMode(PowerMode.SILENT)
                val pausedDeadline = System.nanoTime() + 5_000_000_000L
                while (silent.status().state != "paused") {
                    assertTrue(System.nanoTime() < pausedDeadline, "silent node did not enter paused state")
                    kotlinx.coroutines.delay(50)
                }
                while (client.peers().firstOrNull { it.peer.key == silentKey }?.paused != true) {
                    assertTrue(System.nanoTime() < pausedDeadline, "peer did not observe paused state")
                    kotlinx.coroutines.delay(50)
                }

                val dialStart = System.nanoTime()
                val failure = assertFailsWith<LatchetException> {
                    client.dial(silentName, 9431, 15.seconds)
                }
                val dialElapsedMs = (System.nanoTime() - dialStart) / 1_000_000L
                assertEquals("peer_paused", failure.code)
                assertTrue(failure.hint.isNotEmpty(), "peer_paused carries a hint")
                assertTrue(dialElapsedMs < 2_000L, "dial to paused peer took ${dialElapsedMs}ms")

                val resumeStart = System.nanoTime()
                silent.setPowerMode(PowerMode.FOREGROUND)
                val resumeDeadline = resumeStart + 2_000_000_000L
                while (silent.status().state != "registered") {
                    assertTrue(System.nanoTime() < resumeDeadline, "silent node did not resume within 2s")
                    kotlinx.coroutines.delay(50)
                }
                while (client.peers().firstOrNull { it.peer.key == silentKey }?.let { !it.online || it.paused } != false) {
                    assertTrue(System.nanoTime() < resumeStart + 5_000_000_000L, "peer did not see resumed node online")
                    kotlinx.coroutines.delay(50)
                }

                dialWithRetry(client, silentName, 9431).use { socket ->
                    assertEquals("after silent", String(echoThrough(socket, "after silent".toByteArray())))
                }
            } finally {
                acceptor.cancel()
                runCatching { listener.close() }
                runCatching { silent.shutdown() }
            }
        }
    }

    private fun openDescriptors(): Int = File("/proc/self/fd").list()?.size ?: 0
}
