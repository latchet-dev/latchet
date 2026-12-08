@file:JvmName("Memory")

package dev.latchet.lab

import dev.latchet.Latchet
import dev.latchet.LatchetException
import dev.latchet.LatchetSocket
import dev.latchet.Node
import java.io.File
import kotlin.concurrent.thread
import kotlin.system.exitProcess
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking

// The Kotlin (JVM) node the sdk-memory scenario measures.
//
// It joins the network from LATCHET_JOIN, then does one job per step and waits
// for the scenario to release the next step by creating a file in the control
// directory, so the scenario can read this process's memory between the steps:
// open the connections to an echo service, echo the bytes over one more stream
// and close every stream. With --transfers above 1 it echoes the bytes again
// over a fresh stream for each further step file transferN, printing closed-N.
//
// Usage: java -cp 'lib/*' dev.latchet.lab.Memory --target echo --port 9400
//        --ctl-dir DIR [--connections 100] [--bytes N] [--transfers 1] [--name N]

private fun emit(line: String) {
    println(line)
    System.out.flush()
}

private fun die(stage: String, error: Throwable): Nothing {
    val text = (error.message ?: error.toString()).replace("\\", "/").replace("\"", "'").replace("\n", " ")
    emit("""{"event": "error", "stage": "$stage", "error": "$text"}""")
    exitProcess(1)
}

private fun waitFor(dir: String, name: String) {
    val file = File(dir, name)
    while (!file.exists()) Thread.sleep(100)
}

// The first dial can run before the network map lists the service, so it is
// retried for a while.
private suspend fun open(node: Node, target: String, port: Int): LatchetSocket {
    val deadline = System.nanoTime() + 120_000_000_000L
    while (true) {
        try {
            val socket = node.dial(target, port, 30.seconds)
            try {
                socket.outputStream.write('x'.code)
                socket.outputStream.flush()
                if (socket.inputStream.read() >= 0) return socket
            } catch (_: java.io.IOException) {
            }
            socket.close()
        } catch (e: LatchetException) {
            if (System.nanoTime() > deadline) throw e
        }
        if (System.nanoTime() > deadline) throw IllegalStateException("the echo service did not answer")
        delay(500)
    }
}

fun main(args: Array<String>) {
    val options = HashMap<String, String>()
    var i = 0
    while (i + 1 < args.size) {
        options[args[i].removePrefix("--")] = args[i + 1]
        i += 2
    }
    val target = options["target"] ?: die("args", IllegalArgumentException("--target is required"))
    val port = options["port"]?.toInt() ?: die("args", IllegalArgumentException("--port is required"))
    val ctl = options["ctl-dir"] ?: die("args", IllegalArgumentException("--ctl-dir is required"))
    val connections = options["connections"]?.toInt() ?: 100
    val total = options["bytes"]?.toInt() ?: (100 * 1024 * 1024)
    val transfers = options["transfers"]?.toInt() ?: 1
    val name = options["name"] ?: "kotlinmemory"

    val node = try {
        runBlocking { Latchet.up(name = name, ephemeral = true, timeout = 2.minutes) }
    } catch (e: Exception) {
        die("up", e)
    }
    emit("""{"event": "joined"}""")

    try {
        waitFor(ctl, "conns")
        val held = ArrayList<LatchetSocket>(connections)
        for (n in 1..connections) held += runBlocking { open(node, target, port) }
        emit("""{"event": "connections-open", "count": ${held.size}}""")

        for (round in 1..transfers) {
            val step = if (round == 1) "transfer" else "transfer$round"
            val event = if (round == 1) "closed" else "closed-$round"
            waitFor(ctl, step)
            val socket = runBlocking { open(node, target, port) }
            val writer = thread {
                try {
                    val chunk = ByteArray(64 * 1024)
                    var sent = 0
                    while (sent < total) {
                        val size = minOf(chunk.size, total - sent)
                        socket.outputStream.write(chunk, 0, size)
                        sent += size
                    }
                    socket.outputStream.flush()
                } catch (_: java.io.IOException) {
                }
            }
            val buffer = ByteArray(64 * 1024)
            var received = 0
            while (received < total) {
                val n = socket.inputStream.read(buffer)
                if (n < 0) break
                received += n
            }
            socket.close()
            writer.join()
            if (round == 1) held.forEach { it.close() }
            if (received != total) die("echo", IllegalStateException("echoed $received of $total bytes"))
            emit("""{"event": "$event", "echoed_bytes": $received}""")
        }
        waitFor(ctl, "quit")
    } catch (e: Exception) {
        die("run", e)
    } finally {
        node.close()
    }
    exitProcess(0)
}
