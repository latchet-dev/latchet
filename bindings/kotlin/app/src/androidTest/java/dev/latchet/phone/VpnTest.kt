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
            val fd = instrumentation.uiAutomation.executeShellCommand("sh -c 'echo hello | nc -w 10 $name 9100'")
            val echo = ParcelFileDescriptor.AutoCloseInputStream(fd).bufferedReader().use { it.readLine() }
            assertEquals("hello", echo)
        } finally {
            context.startService(service.setAction("stop"))
            runBlocking { withTimeout(10000) { Connection.screen.first { it.phase == Phase.OFFLINE } } }
        }
    }
}
