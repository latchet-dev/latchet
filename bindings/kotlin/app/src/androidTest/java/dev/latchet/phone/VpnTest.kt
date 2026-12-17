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
            runBlocking {
                withTimeout(20000) {
                    while (true) {
                        val fd = shell.executeShellCommand("dumpsys connectivity")
                        val ready = ParcelFileDescriptor.AutoCloseInputStream(fd).bufferedReader().useLines { lines ->
                            lines.any { "VPN CONNECTED" in it && "Domains: ${screen.network}" in it }
                        }
                        if (ready) break
                        delay(250)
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
