package dev.latchet

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Runs on a device or emulator that can reach the lab network: joins it with the
 * join key passed as an instrumentation argument and does one TCP round trip
 * with the Rust echo node, through the descriptor path an app uses.
 */
@RunWith(AndroidJUnit4::class)
class AndroidLabTest {
    private val args = InstrumentationRegistry.getArguments()

    @Test
    fun joinsTheLabNetworkAndEchoesOverTcp() {
        val join = args.getString("joinKey")
        assumeTrue("pass -e joinKey <token> to run against the lab", !join.isNullOrEmpty())
        val target = args.getString("echoTarget") ?: "rustecho"
        val port = (args.getString("echoPort") ?: "9100").toInt()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val stateDir = File(context.filesDir, "latchet-test").apply { mkdirs() }

        // Android can finish booting before the emulator routes traffic to
        // the lab. Wait for that route before starting the single timed join.
        args.getString("controlHost")?.let { host ->
            val endpoint = InetSocketAddress(host, 7300)
            val deadline = System.nanoTime() + 30_000_000_000L
            while (true) {
                try {
                    Socket().use { it.connect(endpoint, 2000) }
                    break
                } catch (e: IOException) {
                    if (System.nanoTime() >= deadline) throw e
                    Thread.sleep(500)
                }
            }
        }

        runBlocking {
            val node = Latchet.up(join, stateDir.path, name = "androidtest", timeout = 2.minutes)
            try {
                val status = node.status()
                assertEquals("registered", status.state)
                assertTrue(status.name.isNotEmpty())
                try {
                    Latchet.up(join, stateDir.path).shutdown()
                    throw AssertionError("A second node shared the state directory")
                } catch (error: LatchetException) {
                    assertEquals("already_running", error.code)
                }

                // The port may not have reached this node's map yet; retry that only.
                var socket: LatchetSocket? = null
                val deadline = System.nanoTime() + 30_000_000_000L
                while (socket == null) {
                    try {
                        socket = node.dial(target, port, 1.minutes)
                    } catch (e: LatchetException) {
                        if (e.code != "port_not_published" || System.nanoTime() > deadline) throw e
                        Thread.sleep(300)
                    }
                }
                socket.use {
                    val data = ByteArray(256 * 1024) { i -> (i * 31).toByte() }
                    val writer = Thread {
                        it.outputStream.write(data)
                        it.outputStream.flush()
                        it.shutdownOutput()
                    }
                    writer.start()
                    val echoed = it.inputStream.readBytes()
                    writer.join()
                    assertEquals(data.size, echoed.size)
                    assertTrue(data.contentEquals(echoed))
                }
                println("android-lab: round trip ok on ${android.os.Build.SUPPORTED_ABIS.first()}")
            } finally {
                node.shutdown()
            }
        }
    }
}
