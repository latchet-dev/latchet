package dev.latchet

import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue

/**
 * Loses the network and freezes the process, the two things a phone does to an
 * app, and checks the node recovers and says so.
 *
 * It cuts the node off from the control plane and relay with the firewall of
 * the test container (LATCHET_NETLOSS_ADDR is their address), so it needs
 * NET_ADMIN and only runs inside the lab scenario.
 */
class ReconnectLabTest {
    private val serverAddr = System.getenv("LATCHET_NETLOSS_ADDR")
    private val echoTarget = System.getenv("LATCHET_ECHO_TARGET") ?: "rustecho"
    private val echoPort = (System.getenv("LATCHET_ECHO_PORT") ?: "9100").toInt()

    private fun run(vararg command: String): Int {
        val process = ProcessBuilder(*command).redirectErrorStream(true).start()
        process.inputStream.readBytes()
        return process.waitFor()
    }

    private fun cutOff() {
        assertEquals(0, run("nft", "add", "table", "inet", "kotlinloss"))
        assertEquals(
            0,
            run(
                "nft", "add", "chain", "inet", "kotlinloss", "out",
                "{ type filter hook output priority 0; policy accept; }",
            ),
        )
        // TCP is reset so the control connection notices at once; the rest is dropped.
        assertEquals(0, run("nft", "add", "rule", "inet", "kotlinloss", "out", "ip", "daddr", serverAddr, "meta", "l4proto", "tcp", "reject", "with", "tcp", "reset"))
        assertEquals(0, run("nft", "add", "rule", "inet", "kotlinloss", "out", "ip", "daddr", serverAddr, "drop"))
    }

    private fun restore() {
        run("nft", "delete", "table", "inet", "kotlinloss")
    }

    private suspend fun echoOnce(node: Node, text: String): String {
        val deadline = System.nanoTime() + 60_000_000_000L
        var last: Throwable? = null
        while (System.nanoTime() < deadline) {
            try {
                return node.dial(echoTarget, echoPort, 10.seconds).use { socket ->
                    withContext(Dispatchers.IO) {
                        socket.outputStream.write(text.toByteArray())
                        socket.shutdownOutput()
                        String(socket.inputStream.readBytes())
                    }
                }
            } catch (e: LatchetException) {
                last = e
                delay(500)
            }
        }
        throw AssertionError("no echo after the network came back: $last")
    }

    @Test
    fun nodeReconnectsAfterNetworkLossAndReportsIt() {
        assumeTrue(System.getenv("LATCHET_LAB") != null && serverAddr != null, "needs the lab scenario")
        runBlocking {
            val node = Latchet.up(name = "kotlinrecon", ephemeral = true, timeout = 90.seconds)
            try {
                assertEquals("registered", withTimeout(20.seconds) { node.status().state })
                assertEquals("before", echoOnce(node, "before"))
                val events = CopyOnWriteArrayList<NodeEvent>()
                val collector = launch { node.events(250.milliseconds).collect { events.add(it) } }
                delay(1500)
                try {
                    cutOff()
                    // The control connection is reset by the firewall rule, but the
                    // node may take a moment to notice; hold the outage until it did.
                    val seen = System.nanoTime() + 60_000_000_000L
                    while (System.nanoTime() < seen && events.none { it is NodeEvent.Reconnecting }) delay(250)
                    delay(2000)
                } finally {
                    restore()
                }
                val deadline = System.nanoTime() + 120_000_000_000L
                while (System.nanoTime() < deadline && events.none { it is NodeEvent.Reconnected }) delay(250)
                collector.cancel()
                val summary = events.joinToString { it::class.simpleName ?: "?" }
                assertTrue(events.any { it is NodeEvent.Reconnecting }, "a reconnecting event; got: $summary")
                assertTrue(events.any { it is NodeEvent.Reconnected }, "a reconnected event; got: $summary")
                assertEquals("registered", node.status().state)
                assertEquals("after", echoOnce(node, "after"))
                println("""{"event":"reconnect","events":"$summary"}""")
            } finally {
                node.close()
            }
        }
    }

    @Test
    fun nodeReportsAResumeAfterTheProcessWasFrozen() {
        assumeTrue(System.getenv("LATCHET_LAB") != null, "needs the lab scenario")
        runBlocking {
            val node = Latchet.up(name = "kotlinfrozen", ephemeral = true, timeout = 90.seconds)
            try {
                val events = CopyOnWriteArrayList<NodeEvent>()
                val collector = launch { node.events(250.milliseconds).collect { events.add(it) } }
                delay(1500)
                // What the system does to an app in the background: stop the whole
                // process for a while, then let it go. A helper process does it,
                // because a frozen process cannot unfreeze itself.
                val pid = ProcessHandle.current().pid()
                withContext(Dispatchers.IO) {
                    ProcessBuilder("sh", "-c", "kill -STOP $pid; sleep 8; kill -CONT $pid").start()
                }
                val deadline = System.nanoTime() + 60_000_000_000L
                while (System.nanoTime() < deadline && events.none { it is NodeEvent.Resumed }) delay(250)
                collector.cancel()
                val resumed = events.filterIsInstance<NodeEvent.Resumed>().firstOrNull()
                assertTrue(resumed != null && resumed.pausedMs >= 5000, "a resumed event after about 8 s; got $events")
                assertEquals("registered", withTimeout(60.seconds) {
                    while (node.status().state != "registered") delay(250)
                    "registered"
                })
                assertEquals("resumed", echoOnce(node, "resumed"))
            } finally {
                node.close()
            }
        }
    }
}
