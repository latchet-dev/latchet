package dev.latchet

import android.os.Bundle
import android.os.Process
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The memory the SDK takes inside an app, read the way Android reports it:
 * `dumpsys meminfo <pid>` of this process, TOTAL PSS and TOTAL RSS in KiB.
 *
 * Runs only with `-e memory 1` and a join key. Moments: the test process
 * before the SDK is loaded (what the harness costs), idle five seconds after
 * joining, while 100 connections to the echo service are open, the largest
 * reading taken while 100 MiB go through the echo service, and five and thirty
 * seconds after that transfer once every connection is closed. Each moment is
 * sent as an instrumentation status line `memory=<moment> pss=<KiB> rss=<KiB>`.
 */
@RunWith(AndroidJUnit4::class)
class AndroidMemoryTest {
    private val args = InstrumentationRegistry.getArguments()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private class Reading(val pss: Long, val rss: Long, val summary: String)

    /** Runs dumpsys as the shell user, which may read any process's meminfo. */
    private fun meminfo(): Reading {
        val pid = Process.myPid()
        val pfd = instrumentation.uiAutomation.executeShellCommand("dumpsys meminfo $pid")
        val text = android.os.ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes().decodeToString() }
        val pss = Regex("""TOTAL PSS:\s+(\d+)""").find(text)?.groupValues?.get(1)?.toLong()
        val rss = Regex("""TOTAL RSS:\s+(\d+)""").find(text)?.groupValues?.get(1)?.toLong()
        check(pss != null && rss != null) { "dumpsys meminfo printed no totals" }
        // The App Summary rows say where the memory is: Java and native heap, code, stack.
        val summary = listOf("Java Heap", "Native Heap", "Code", "Stack", "Graphics", "Private Other", "System")
            .mapNotNull { row ->
                Regex("""^\s*${Regex.escape(row)}:\s+(\d+)""", RegexOption.MULTILINE).find(text)?.let {
                    row.replace(" ", "").lowercase() + "=" + it.groupValues[1]
                }
            }
            .joinToString(" ")
        return Reading(pss, rss, summary)
    }

    private fun report(moment: String, reading: Reading) {
        val line = "memory=$moment pss=${reading.pss} rss=${reading.rss} ${reading.summary}"
        instrumentation.sendStatus(0, Bundle().apply { putString("memory", line) })
        println("android-memory: $line")
    }

    private suspend fun open(node: Node, target: String, port: Int): LatchetSocket {
        val deadline = System.nanoTime() + 120_000_000_000L
        while (true) {
            try {
                val socket = node.dial(target, port, 30.seconds)
                socket.outputStream.write('x'.code)
                socket.outputStream.flush()
                if (socket.inputStream.read() >= 0) return socket
                socket.close()
            } catch (e: LatchetException) {
                if (System.nanoTime() > deadline) throw e
            }
            Thread.sleep(500)
        }
    }

    @Test
    fun memoryAtTheFourMoments() {
        assumeTrue("pass -e memory 1 to measure memory", args.getString("memory") == "1")
        val join = args.getString("joinKey")
        assumeTrue("pass -e joinKey <token> to run against the lab", !join.isNullOrEmpty())
        val target = args.getString("echoTarget") ?: "echo"
        val port = (args.getString("echoPort") ?: "9400").toInt()
        val connections = (args.getString("connections") ?: "100").toInt()
        val total = (args.getString("bytes") ?: (100 * 1024 * 1024).toString()).toInt()
        val stateDir = File(instrumentation.targetContext.filesDir, "latchet-memory").apply {
            deleteRecursively()
            mkdirs()
        }

        // Before anything loads the native library.
        Thread.sleep(2_000)
        report("harness", meminfo())

        val node = runBlocking { Latchet.up(join, stateDir.path, name = "androidmemory", timeout = 2.minutes) }
        try {
            Thread.sleep(5_000)
            report("idle", meminfo())

            val held = ArrayList<LatchetSocket>(connections)
            repeat(connections) { held += runBlocking { open(node, target, port) } }
            Thread.sleep(1_000)
            report("connections", meminfo())

            val socket = runBlocking { open(node, target, port) }
            var peakPss = 0L
            var peakRss = 0L
            var peakSummary = ""
            val running = AtomicBoolean(true)
            val sampler = Thread {
                while (running.get()) {
                    val reading = meminfo()
                    if (reading.pss > peakPss) peakSummary = reading.summary
                    peakPss = maxOf(peakPss, reading.pss)
                    peakRss = maxOf(peakRss, reading.rss)
                    Thread.sleep(200)
                }
            }
            sampler.start()
            val started = System.nanoTime()
            val writer = Thread {
                val chunk = ByteArray(64 * 1024)
                var sent = 0
                while (sent < total) {
                    val size = minOf(chunk.size, total - sent)
                    socket.outputStream.write(chunk, 0, size)
                    sent += size
                }
                socket.outputStream.flush()
            }
            writer.start()
            val buffer = ByteArray(64 * 1024)
            var received = 0
            while (received < total) {
                val n = socket.inputStream.read(buffer)
                if (n < 0) break
                received += n
            }
            val seconds = (System.nanoTime() - started) / 1e9
            writer.join()
            running.set(false)
            sampler.join()
            socket.close()
            held.forEach { it.close() }
            assertEquals(total, received)
            report("peak", Reading(peakPss, peakRss, peakSummary))
            instrumentation.sendStatus(0, Bundle().apply {
                putString("memory", "memory=echo seconds=%.2f mbit=%.0f".format(seconds, total * 8 * 2 / seconds / 1e6))
            })

            Thread.sleep(5_000)
            report("after", meminfo())
            Thread.sleep(25_000)
            report("settled", meminfo())
        } finally {
            runBlocking { node.shutdown() }
        }
    }
}
