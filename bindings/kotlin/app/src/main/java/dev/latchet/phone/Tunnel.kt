package dev.latchet.phone

import android.app.*
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.Os
import java.io.FileDescriptor
import android.system.OsConstants
import dev.latchet.Latchet
import dev.latchet.Node
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject
import java.io.File
import java.net.InetAddress

internal object Connection {
    val screen = MutableStateFlow(Screen())
    var key: String? = null
    var requestedName: String? = null
}

class Tunnel : VpnService() {
    private var job: Job? = null
    private var wake: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "stop") {
            disconnect()
            return START_NOT_STICKY
        }
        if (job != null) return START_NOT_STICKY
        val channel = NotificationChannel("vpn", "Latchet", NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        startForeground(1, Notification.Builder(this, "vpn").setSmallIcon(R.drawable.icon)
            .setContentTitle("Latchet").setContentText(getString(R.string.vpn))
            .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, Main::class.java),
                PendingIntent.FLAG_IMMUTABLE)).setOngoing(true).build())
        val key = Connection.key
        val name = Connection.requestedName
        Connection.key = null
        Connection.requestedName = null
        val pipe = ParcelFileDescriptor.createPipe()
        wake = pipe[1]
        val ui = Connection.screen
        ui.value = ui.value.copy(phase = Phase.CONNECTING)
        job = CoroutineScope(Dispatchers.IO).launch(start = CoroutineStart.UNDISPATCHED) {
            var end = Phase.OFFLINE
            try {
                withContext(Dispatchers.IO) {
                    Latchet.up(key, File(noBackupFilesDir, "node"), name).use { node ->
                        val status = node.status()
                        getSharedPreferences("network", MODE_PRIVATE).edit()
                            .putString("name", status.name)
                            .putString("network", status.network?.suffix).apply()
                        serve(node, pipe[0])
                    }
                }
            } catch (_: Exception) {
                if (isActive) end = Phase.ERROR
            } finally {
                pipe[0].close()
                mainExecutor.execute {
                    wake?.close()
                    wake = null
                    job = null
                    ui.value = ui.value.copy(phase = end)
                    stopSelf()
                }
            }
        }
        return START_NOT_STICKY
    }

    private suspend fun serve(node: Node, stop: ParcelFileDescriptor) {
        val read = FileDescriptor()
        val write = FileDescriptor()
        Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, read, write)
        val pair = try {
            arrayOf(ParcelFileDescriptor.dup(read), ParcelFileDescriptor.dup(write))
        } finally {
            Os.close(read)
            Os.close(write)
        }
        pair[0].use { replies -> pair[1].use { output ->
            val handle = Packet.attach(node, output.fd)
            check(handle != 0L)
            try {
                val config = Packet.config(node)
                val data = JSONObject(config)
                val dns = data.getString("dns")
                val mtu = data.getInt("mtu")
                val builder = Builder().setSession("Latchet").setMtu(mtu)
                    .addAddress(data.getString("address"), 32).addDnsServer(dns)
                    .allowFamily(OsConstants.AF_INET6).addDisallowedApplication(packageName)
                val suffix = data.getString("suffix")
                if (suffix.isNotBlank()) builder.addSearchDomain(suffix)
                val routes = data.getJSONArray("routes")
                for (i in 0 until routes.length()) {
                    val (ip, bits) = routes.getString(i).split('/')
                    val address = InetAddress.getByName(ip)
                    val prefix = bits.toInt()
                    if (i == 0 || privateRoute(address.address, prefix)) builder.addRoute(address, prefix)
                }
                currentCoroutineContext().ensureActive()
                checkNotNull(builder.establish()).use { tun ->
                    coroutineScope {
                        val monitor = launch {
                            var version = -1L
                            while (isActive) {
                                val status = node.status()
                                val next = phase(status.state)
                                check(next != Phase.ERROR)
                                if (version != status.mapVersion) {
                                    check(config == Packet.config(node))
                                    version = status.mapVersion
                                }
                                ensureActive()
                                Connection.screen.value = Screen(next, status.name, suffix)
                                delay(3000)
                            }
                        }
                        monitor.invokeOnCompletion { wake?.close() }
                        pump(tun.fileDescriptor, replies.fileDescriptor, stop.fileDescriptor,
                            handle, InetAddress.getByName(dns).address, mtu)
                        monitor.cancel()
                    }
                }
            } finally {
                Packet.detach(handle)
            }
        } }
    }

    private fun disconnect() {
        Connection.screen.value = Connection.screen.value.copy(phase = Phase.STOPPING)
        job?.cancel()
        wake?.close()
        if (job == null) stopSelf()
    }

    override fun onRevoke() = mainExecutor.execute { disconnect() }
    override fun onDestroy() {
        job?.cancel()
        wake?.close()
        super.onDestroy()
    }
}
