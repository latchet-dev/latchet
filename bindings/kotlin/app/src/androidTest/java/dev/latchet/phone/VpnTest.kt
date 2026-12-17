package dev.latchet.phone

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.ByteArrayOutputStream

class VpnTest {
    @Test fun anotherUidCanResolveAndEchoOnlyWhileConnected() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        assertNull(VpnService.prepare(context))
        val file = File(context.noBackupFilesDir, "lab-key")
        Connection.key = file.readText().trim()
        file.delete()
        val service = Intent(context, Tunnel::class.java)
        context.startForegroundService(service)
        try {
            val screen = runBlocking {
                withTimeout(60000) { Connection.screen.first { it.phase == Phase.CONNECTED || it.phase == Phase.ERROR } }
            }
            assertEquals(Phase.CONNECTED, screen.phase)
            val name = "rustecho." + screen.network.trim('.')
            require(name.matches(Regex("[A-Za-z0-9.-]+")))
            // The VPN excludes Latchet's own UID. Shell is an independent client.
            val shell = instrumentation.uiAutomation
            // establish() returns before Android publishes the new DNS server.
            var dns = ""
            runBlocking {
                withTimeout(20000) {
                    while (true) {
                        val fd = shell.executeShellCommand("dumpsys connectivity")
                        val ready = ParcelFileDescriptor.AutoCloseInputStream(fd).bufferedReader().useLines { lines ->
                            lines.firstOrNull { "VPN CONNECTED" in it && "Domains: ${screen.network}" in it }
                        }
                        if (ready != null) {
                            dns = ready.substringAfter("DnsAddresses: [ /").substringBefore(" ")
                            break
                        }
                        delay(250)
                    }
                }
            }
            require(dns.matches(Regex("[0-9.]+")))
            // The VPN carries IPv4 only. Private AAAA queries get an empty answer.
            for ((type, count) in listOf(1 to 1, 28 to 0)) {
                val query = ByteArrayOutputStream().apply {
                    write(byteArrayOf(1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                    for (label in name.split('.')) {
                        write(label.length)
                        write(label.toByteArray())
                    }
                    write(byteArrayOf(0, 0, type.toByte(), 0, 1))
                }.toByteArray()
                val (reply, request) = shell.executeShellCommandRw("timeout 15 nc -w 10 $dns 53")
                DataOutputStream(ParcelFileDescriptor.AutoCloseOutputStream(request)).use { stream ->
                    stream.writeShort(query.size)
                    stream.write(query)
                    stream.flush()
                    DataInputStream(ParcelFileDescriptor.AutoCloseInputStream(reply)).use {
                        val length = it.readUnsignedShort()
                        assertTrue(length >= query.size)
                        assertEquals(258, it.readUnsignedShort())
                        assertEquals(0, it.readUnsignedShort() and 15)
                        assertEquals(1, it.readUnsignedShort())
                        assertEquals(count, it.readUnsignedShort())
                    }
                }
            }
            val (output, input) = shell.executeShellCommandRw("timeout 15 nc -w 10 $name 9100")
            ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write("hello\n".toByteArray()) }
            val echo = ParcelFileDescriptor.AutoCloseInputStream(output).bufferedReader().use { it.readLine() }
            assertEquals("hello", echo)
        } finally {
            context.startService(service.setAction("stop"))
            runBlocking { withTimeout(10000) { Connection.screen.first { it.phase == Phase.OFFLINE } } }
        }
    }
}
