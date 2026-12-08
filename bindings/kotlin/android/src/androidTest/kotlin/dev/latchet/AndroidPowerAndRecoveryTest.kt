package dev.latchet

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.TrafficStats
import android.os.Build
import android.os.Bundle
import android.os.Process
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Measures background and silent idle packet traffic on Android alongside
 * simulated network loss and control-endpoint switching.
 *
 * Host coordination happens through instrumentation status lines and
 * `adb shell am broadcast -a dev.latchet.test.SYNC --es phase <name>` so
 * synchronization still works while Wi-Fi and cellular data are turned off.
 */
@RunWith(AndroidJUnit4::class)
class AndroidPowerAndRecoveryTest {
    private val args = InstrumentationRegistry.getArguments()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val phases = LinkedBlockingQueue<String>()

    private fun report(line: String) {
        instrumentation.sendStatus(0, Bundle().apply { putString("power", line) })
        println("android-power: $line")
    }

    private fun waitForHost(phase: String, timeoutSeconds: Long = 180): Long {
        report("WAIT:$phase")
        val deadline = System.nanoTime() + timeoutSeconds * 1_000_000_000L
        while (true) {
            val remainingMs = (deadline - System.nanoTime()) / 1_000_000L
            check(remainingMs > 0) { "timed out waiting for host phase $phase" }
            val received = phases.poll(remainingMs, TimeUnit.MILLISECONDS)
                ?: error("timed out waiting for host phase $phase")
            if (received == phase) {
                return System.nanoTime()
            }
        }
    }

    private fun echoOnce(node: Node, target: String, port: Int, text: String, timeoutSeconds: Long = 60): String {
        val deadline = System.nanoTime() + timeoutSeconds * 1_000_000_000L
        var lastError: Throwable? = null
        while (System.nanoTime() < deadline) {
            try {
                runBlocking {
                    val socket = node.dial(target, port, 10.seconds)
                    socket.use { s ->
                        val payload = text.toByteArray()
                        val writer = Thread {
                            s.outputStream.write(payload)
                            s.outputStream.flush()
                            s.shutdownOutput()
                        }
                        writer.start()
                        val echoed = s.inputStream.readBytes().decodeToString()
                        writer.join()
                        check(echoed == text) { "echo mismatch: expected=$text got=$echoed" }
                    }
                }
                return text
            } catch (t: Throwable) {
                lastError = t
                Thread.sleep(250)
            }
        }
        throw IllegalStateException("echo failed before deadline", lastError)
    }

    private fun waitForState(
        node: Node,
        timeoutSeconds: Long,
        predicate: (String) -> Boolean,
    ): String? {
        val deadline = System.nanoTime() + timeoutSeconds * 1_000_000_000L
        var latest = ""
        while (System.nanoTime() < deadline) {
            latest = runBlocking { node.status().state }
            if (predicate(latest)) return latest
            Thread.sleep(100)
        }
        return null
    }

    @Test
    @SuppressLint("UnspecifiedRegisterReceiverFlag")
    fun powerModesAndNetworkRecovery() {
        assumeTrue("pass -e powerRecovery 1 to run power and recovery checks", args.getString("powerRecovery") == "1")
        val join = args.getString("joinKey")
        assumeTrue("pass -e joinKey <token> to run against the lab", !join.isNullOrEmpty())
        val target = args.getString("echoTarget") ?: "rustecho"
        val port = (args.getString("echoPort") ?: "9100").toInt()
        val windowSeconds = (args.getString("windowSeconds") ?: "600").toLong()
        val multiEndpoint = (args.getString("multiEndpoint") ?: "0") == "1"

        val context = instrumentation.targetContext
        report("PKG:${context.packageName}")

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                val phase = intent?.getStringExtra("phase") ?: return
                phases.offer(phase)
            }
        }
        val filter = IntentFilter("dev.latchet.test.SYNC")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        } else {
            context.registerReceiver(receiver, filter)
        }

        val uid = Process.myUid()
        val powerDir = File(context.filesDir, "latchet-power").apply {
            deleteRecursively()
            mkdirs()
        }
        val recoveryDir = File(context.filesDir, "latchet-recovery").apply {
            deleteRecursively()
            mkdirs()
        }

        try {
            val powerNode = runBlocking { Latchet.up(join, powerDir.path, name = "androidpower", timeout = 2.minutes) }
            try {
                assertEquals("warm", echoOnce(powerNode, target, port, "warm"))

                // Move into background and wait past the idle connection close tick before resetting counters.
                powerNode.setPowerMode(PowerMode.BACKGROUND)
                Thread.sleep(20_000)

                waitForHost("bg_start")
                val bgTx0 = TrafficStats.getUidTxPackets(uid)
                val bgRx0 = TrafficStats.getUidRxPackets(uid)
                val bgTxB0 = TrafficStats.getUidTxBytes(uid)
                val bgRxB0 = TrafficStats.getUidRxBytes(uid)
                Thread.sleep(windowSeconds * 1_000L)
                val bgTxPkts = TrafficStats.getUidTxPackets(uid) - bgTx0
                val bgRxPkts = TrafficStats.getUidRxPackets(uid) - bgRx0
                val bgTxBytes = TrafficStats.getUidTxBytes(uid) - bgTxB0
                val bgRxBytes = TrafficStats.getUidRxBytes(uid) - bgRxB0
                report(
                    "METRICS:bg window_s=$windowSeconds uid_tx_pkts=$bgTxPkts uid_rx_pkts=$bgRxPkts " +
                        "uid_tx_bytes=$bgTxBytes uid_rx_bytes=$bgRxBytes"
                )
                waitForHost("bg_end")
                assertEquals("after-bg", echoOnce(powerNode, target, port, "after-bg"))

                Thread.sleep(2_000)
                powerNode.setPowerMode(PowerMode.SILENT)
                check(waitForState(powerNode, 15) { it == "paused" } == "paused") {
                    "node did not enter paused state"
                }
                Thread.sleep(2_000)

                waitForHost("silent_start")
                val siTx0 = TrafficStats.getUidTxPackets(uid)
                val siRx0 = TrafficStats.getUidRxPackets(uid)
                val siTxB0 = TrafficStats.getUidTxBytes(uid)
                val siRxB0 = TrafficStats.getUidRxBytes(uid)
                Thread.sleep(windowSeconds * 1_000L)
                val siTxPkts = TrafficStats.getUidTxPackets(uid) - siTx0
                val siRxPkts = TrafficStats.getUidRxPackets(uid) - siRx0
                val siTxBytes = TrafficStats.getUidTxBytes(uid) - siTxB0
                val siRxBytes = TrafficStats.getUidRxBytes(uid) - siRxB0
                report(
                    "METRICS:silent window_s=$windowSeconds uid_tx_pkts=$siTxPkts uid_rx_pkts=$siRxPkts " +
                        "uid_tx_bytes=$siTxBytes uid_rx_bytes=$siRxBytes"
                )
                waitForHost("silent_end")
                assertEquals(0L, siTxPkts)

                val resumeStart = System.nanoTime()
                powerNode.setPowerMode(PowerMode.FOREGROUND)
                check(waitForState(powerNode, 30) { it == "registered" } == "registered") {
                    "node did not resume from silent mode"
                }
                val controlMs = (System.nanoTime() - resumeStart) / 1_000_000L
                assertEquals("after-silent", echoOnce(powerNode, target, port, "after-silent"))
                val echoMs = (System.nanoTime() - resumeStart) / 1_000_000L
                report("SILENT_RESUME control_ms=$controlMs echo_ms=$echoMs")
            } finally {
                runBlocking { powerNode.shutdown() }
            }

            val recNode = runBlocking { Latchet.up(join, recoveryDir.path, name = "androidrec", timeout = 2.minutes) }
            try {
                assertEquals("before-loss", echoOnce(recNode, target, port, "before-loss"))

                for (round in 1..3) {
                    val cutStart = waitForHost("disc_cut_$round")
                    var via = "svc_wifi_data"
                    var observedDown = waitForState(recNode, 40) { it != "registered" }
                    if (observedDown == null) {
                        via = "svc_plus_proxy_drop"
                        waitForHost("disc_proxy_drop_$round")
                        observedDown = waitForState(recNode, 20) { it != "registered" }
                    }
                    check(observedDown != null) { "disconnect round $round did not leave registered state" }
                    val detectMs = (System.nanoTime() - cutStart) / 1_000_000L
                    Thread.sleep(3_000)

                    val restoreAt = waitForHost("disc_restore_$round")
                    check(waitForState(recNode, 90) { it == "registered" } == "registered") {
                        "disconnect round $round did not re-register"
                    }
                    val controlMs = (System.nanoTime() - restoreAt) / 1_000_000L
                    val marker = "drop-$round"
                    assertEquals(marker, echoOnce(recNode, target, port, marker))
                    val echoMs = (System.nanoTime() - restoreAt) / 1_000_000L
                    report(
                        "DISCONNECT round=$round via=$via detect_ms=$detectMs " +
                            "control_ms=$controlMs echo_ms=$echoMs"
                    )
                }

                val wifiOffAt = waitForHost("net_switch_wifi_off")
                check(waitForState(recNode, 60) { it == "registered" } == "registered") {
                    "node did not stay or return registered after wifi disable"
                }
                val wifiOffCtrlMs = (System.nanoTime() - wifiOffAt) / 1_000_000L
                assertEquals("switch-cell", echoOnce(recNode, target, port, "switch-cell"))
                val wifiOffEchoMs = (System.nanoTime() - wifiOffAt) / 1_000_000L
                report("NET_SWITCH phase=wifi_off control_ms=$wifiOffCtrlMs echo_ms=$wifiOffEchoMs")

                val wifiOnAt = waitForHost("net_switch_wifi_on")
                check(waitForState(recNode, 60) { it == "registered" } == "registered") {
                    "node did not stay or return registered after wifi enable"
                }
                val wifiOnCtrlMs = (System.nanoTime() - wifiOnAt) / 1_000_000L
                assertEquals("switch-wifi", echoOnce(recNode, target, port, "switch-wifi"))
                val wifiOnEchoMs = (System.nanoTime() - wifiOnAt) / 1_000_000L
                report("NET_SWITCH phase=wifi_on control_ms=$wifiOnCtrlMs echo_ms=$wifiOnEchoMs")

                if (multiEndpoint) {
                    val sw1At = waitForHost("ep_cut_primary")
                    Thread.sleep(250)
                    check(waitForState(recNode, 30) { it == "registered" } == "registered") {
                        "failed to fail over to secondary endpoint"
                    }
                    val sw1CtrlMs = (System.nanoTime() - sw1At) / 1_000_000L
                    assertEquals("ep-secondary", echoOnce(recNode, target, port, "ep-secondary"))
                    val sw1EchoMs = (System.nanoTime() - sw1At) / 1_000_000L

                    Thread.sleep(1_000)
                    val sw2At = waitForHost("ep_cut_secondary")
                    Thread.sleep(250)
                    check(waitForState(recNode, 30) { it == "registered" } == "registered") {
                        "failed to switch back to primary endpoint"
                    }
                    val sw2CtrlMs = (System.nanoTime() - sw2At) / 1_000_000L
                    assertEquals("ep-primary", echoOnce(recNode, target, port, "ep-primary"))
                    val sw2EchoMs = (System.nanoTime() - sw2At) / 1_000_000L

                    report(
                        "ENDPOINT_SWITCH to_secondary_control_ms=$sw1CtrlMs to_secondary_echo_ms=$sw1EchoMs " +
                            "to_primary_control_ms=$sw2CtrlMs to_primary_echo_ms=$sw2EchoMs"
                    )
                    waitForHost("ep_pass")
                }
                Thread.sleep(300)
            } finally {
                runBlocking { recNode.shutdown() }
            }
        } finally {
            context.unregisterReceiver(receiver)
        }
    }
}
