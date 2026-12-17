package dev.latchet.phone

import android.net.DnsResolver
import android.os.ParcelFileDescriptor
import android.system.*
import dev.latchet.Node
import java.io.FileDescriptor
import java.nio.ByteBuffer
import java.util.concurrent.Semaphore

internal object Packet {
    external fun attach(node: Node, fd: Int): Long
    external fun config(node: Node): String
    external fun input(handle: Long, bytes: ByteArray, length: Int)
    external fun detach(handle: Long)
}

// Only the stack's own REFUSED replies may leave the network. Reuse its
// normalized question, never an application's original DNS packet.
internal fun refused(packet: ByteArray, size: Int, resolver: ByteArray): Boolean =
    size >= 40 && packet[0].toInt() == 0x45 && packet[9].toInt() == 17 &&
        resolver.indices.all { packet[12 + it] == resolver[it] } &&
        packet[20].toInt() == 0 && packet[21].toInt() == 53 &&
        packet[30].toInt() and 0x80 != 0 && packet[31].toInt() and 15 == 5

// The stack emits a single question without EDNS. Signal TCP retry instead
// of emitting a fragmented or overlong UDP answer.
internal fun udpAnswer(question: ByteArray, answer: ByteArray): ByteArray {
    if (answer.size <= 512) return answer
    return question.copyOf().apply {
        this[2] = 0x83.toByte() // response, truncated, recursion desired
        this[3] = 0x80.toByte()
    }
}

private class Forwarder(private val tun: FileDescriptor) {
    private val slots = Semaphore(32)
    private var closed = false

    @Synchronized fun close() { closed = true }

    fun resolve(reply: ByteArray) {
        if (!slots.tryAcquire()) return
        val query = reply.copyOfRange(28, reply.size)
        query[2] = 1
        query[3] = 0
        // This app is excluded from the VPN. Android uses the phone's current
        // resolver, including its Private DNS configuration.
        DnsResolver.getInstance().rawQuery(null, query, 0, Runnable::run, null,
            object : DnsResolver.Callback<ByteArray> {
                override fun onError(error: DnsResolver.DnsException) { slots.release() }
                override fun onAnswer(answer: ByteArray, rcode: Int) {
                    slots.release()
                    if (answer.size < 12) return
                    val payload = udpAnswer(query, answer)
                    val out = reply.copyOf(28 + payload.size)
                    payload.copyInto(out, 30, 2)
                    val ip = ByteBuffer.wrap(out)
                    ip.putShort(2, out.size.toShort())
                    ip.putShort(24, (out.size - 20).toShort())
                    ip.putShort(26, 0) // UDP checksum is optional for IPv4.
                    ip.putShort(10, 0)
                    var sum = (0 until 20 step 2).sumOf { ip.getShort(it).toInt() and 65535 }
                    while (sum > 65535) sum = (sum and 65535) + (sum ushr 16)
                    ip.putShort(10, sum.inv().toShort())
                    synchronized(this@Forwarder) {
                        if (!closed) writePacket(tun, out, out.size)
                    }
                }
            })
    }
}

private fun writePacket(fd: FileDescriptor, data: ByteArray, length: Int) {
    try {
        Os.write(fd, data, 0, length)
    } catch (e: ErrnoException) {
        if (e.errno != OsConstants.EAGAIN) throw e
    }
}

internal fun pump(tun: FileDescriptor, replies: FileDescriptor, stop: FileDescriptor,
                  handle: Long, dns: ByteArray, mtu: Int) {
    val poll = arrayOf(tun, replies, stop).map {
        StructPollfd().apply { fd = it; events = OsConstants.POLLIN.toShort() }
    }.toTypedArray()
    val buffer = ByteArray(mtu)
    val forwarder = Forwarder(tun)
    try {
        while (true) {
            Os.poll(poll, -1)
            if (poll[2].revents.toInt() != 0) return
            for (i in 0..1) {
                if (poll[i].revents.toInt() == 0) continue
                val count = Os.read(poll[i].fd, buffer, 0, mtu)
                check(count > 0)
                when {
                    i == 0 -> Packet.input(handle, buffer, count)
                    refused(buffer, count, dns) -> forwarder.resolve(buffer.copyOf(count))
                    else -> writePacket(tun, buffer, count)
                }
            }
        }
    } finally {
        forwarder.close()
    }
}
