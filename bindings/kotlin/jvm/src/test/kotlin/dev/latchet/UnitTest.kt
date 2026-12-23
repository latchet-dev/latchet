package dev.latchet

import java.util.concurrent.CyclicBarrier
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Checks that need no network and no native library. */
class UnitTest {
    @Test
    fun concurrentServiceRegistrationAndCloseReleaseEveryHandleOnce() {
        val start = CyclicBarrier(2)
        val ids = 1L..5000L
        val batches = ids.map { ServiceHandles() }
        val returned = mutableListOf<Long>()
        val held = mutableListOf<Long>()
        val registering = thread {
            for ((index, batch) in batches.withIndex()) {
                start.await()
                val id = index + 1L
                if (!batch.keep(id)) returned.add(id)
            }
        }
        for (services in batches) {
            start.await()
            held.addAll(services.takeAll())
        }
        registering.join()
        assertTrue((held + returned).sorted() == ids.toList(), "lost or duplicated service handle")
    }

    @Test
    fun jsonReadsTheShapesTheLibraryReturns() {
        val value = Json.parse(
            """{"state":"registered","map_version":7,"peers":[{"key":"ab","tags":["a","b"],"online":true,"rtt_ms":null}],"x":"q\"é\n"}""",
        ).asObject()
        assertEquals("registered", value["state"])
        assertEquals(7L, value["map_version"].asLong())
        val peer = value["peers"].asList()[0].asObject()
        assertEquals(listOf("a", "b"), peer["tags"].asList())
        assertEquals(true, peer["online"])
        assertEquals("q\"é\n", value["x"])
    }

    @Test
    fun jsonRejectsMalformedText() {
        for (bad in listOf("", "{", "{\"a\":}", "[1,]", "{\"a\":1} x", "\"open")) {
            assertFailsWith<IllegalArgumentException>(bad) { Json.parse(bad) }
        }
        assertFailsWith<IllegalArgumentException> { Json.parse("[".repeat(100) + "]".repeat(100)) }
    }

    @Test
    fun errorsCarryCodeMessageAndHint() {
        val json = """{"code":"port_not_published","message":"The port is not published.","hint":"Ask the owner."}"""
        val error = LatchetException(1, json.toByteArray())
        assertEquals("port_not_published", error.code)
        assertEquals("The port is not published.", error.detail)
        assertEquals("Ask the owner.", error.hint)
        assertFalse(error.isRetryable)
        assertTrue(LatchetException(3, """{"code":"timeout","message":"m","hint":"h"}""".toByteArray()).isTimeout)
        assertEquals("unknown", LatchetException(1, null).code)
        assertEquals("unknown", LatchetException(1, "not json".toByteArray()).code)
    }

    @Test
    fun peerAndStatusParse() {
        val peer = Peer.parse("""{"key":"k","name":"n","tags":["t"],"ip6":"fd81:a0f3:8d5a::2"}""".toByteArray())
        assertEquals(Peer("k", "n", listOf("t"), "fd81:a0f3:8d5a::2"), peer)
        assertEquals(Peer(), Peer.parse(null))
        val status = Status.parse(
            """{"state":"reconnecting","node_id":"id","name":"me","ip6":"fd81:a0f3:8d5a::1","network":{"id":"n1","suffix":"lab-net","name":"lab"},
               "map_version":3,"peers":[{"key":"p","name":"q","tags":[],"ip6":"fd81:a0f3:8d5a::3","online":true,"path":"relay","rtt_ms":12},{"key":"p2","name":"r","shared":true,"tags":[],"ip6":"fd81:a0f3:8d5a::4","online":false,"paused":true,"path":null,"rtt_ms":null}],
               "stats":{"udp_send_dropped":2},"attempt":4,"delay_ms":500,"code":"network"}""".toByteArray(),
        )
        assertEquals("reconnecting", status.state)
        assertEquals(Network("n1", "lab-net", "lab"), status.network)
        assertEquals(12L, status.peers.first().rttMs)
        assertFalse(status.peers.first().paused)
        assertTrue(status.peers[1].paused)
        assertEquals(listOf(false, true), status.peers.map { it.peer.shared })
        assertEquals(2L, status.stats.udpSendDropped)
        assertEquals("network", status.code)
    }

    @Test
    fun addressesSplitAtTheLastColon() {
        assertEquals("api" to 8000, Node.splitAddress("api:8000"))
        assertEquals("fd00::1" to 80, Node.splitAddress("[fd00::1]:80"))
        assertFailsWith<LatchetException> { Node.splitAddress("api") }
        assertFailsWith<LatchetException> { Node.splitAddress("api:http") }
    }

    @Test
    fun proxyUrlGivesAnAddressAndCredentials() {
        val proxy = LoopbackProxy("http://tok:en@127.0.0.1:4321", "socks5://tok:en@127.0.0.1:4322")
        assertEquals(4321, proxy.port)
        assertEquals("tok", proxy.username)
        assertEquals("en", proxy.password)
        assertEquals("Basic " + java.util.Base64.getEncoder().encodeToString("tok:en".toByteArray()), proxy.authorization)
        assertFalse(proxy.toString().contains("tok"))
    }

    @Test
    fun timeoutsAreClampedToWhatTheLibraryTakes() {
        assertEquals(1, timeoutMillis(kotlin.time.Duration.ZERO + kotlin.time.Duration.parse("1ms"), 5))
        assertEquals(MAX_TIMEOUT_MS, timeoutMillis(kotlin.time.Duration.parse("1h"), 5))
        assertEquals(7, timeoutMillis(kotlin.time.Duration.INFINITE, 7))
    }
}
