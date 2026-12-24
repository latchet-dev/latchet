package dev.latchet

import java.util.concurrent.CyclicBarrier
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking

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

    @Test
    fun routesAndNativeEventsParse() {
        val routes = RouteInfo.parseList(
            """[{"name":"corp","via":"aa","targets":["10.0.0.0/8"],"ports":["53","443"],"standby":["bb"]}]""".toByteArray(),
        )
        assertEquals(listOf(RouteInfo("corp", "aa", listOf("10.0.0.0/8"), listOf("53", "443"), standby = listOf("bb"))), routes)

        assertEquals(
            NodeEvent.PathChanged(peer = "aa", path = "direct", rttMs = 12L),
            NodeEvent.parse("""{"kind":"path","peer":"aa","path":"direct","rtt_ms":12}""".toByteArray()),
        )
        assertEquals(
            NodeEvent.Connection(peer = "aa", proto = "tcp", port = 443, result = "allowed", ts = 1700000000L),
            NodeEvent.parse("""{"kind":"connection","peer":"aa","proto":"tcp","port":443,"result":"allowed","ts":1700000000}""".toByteArray()),
        )
        assertEquals(
            NodeEvent.UdpDrop(reason = "receive_queue_full", peer = null, port = 53, ts = 1700000001L),
            NodeEvent.parse("""{"kind":"udp_drop","reason":"receive_queue_full","peer":null,"port":53,"ts":1700000001}""".toByteArray()),
        )
        assertEquals(
            NodeEvent.Lagged(missed = 4L),
            NodeEvent.parse("""{"kind":"lagged","missed":4}""".toByteArray()),
        )
        assertEquals(
            NodeEvent.ShutdownIncomplete(undeliveredBytes = 512L, streams = 1),
            NodeEvent.parse("""{"kind":"shutdown_incomplete","undelivered_bytes":512,"streams":1}""".toByteArray()),
        )
    }

    @Test
    fun eventFlowDeliversNativeEventsWithoutIdleStatusPollingAndClosesOnCancel() = runBlocking {
        val statusCalls = AtomicInteger(0)
        val closed = AtomicBoolean(false)
        val step = AtomicInteger(0)
        val initialStatus = Status(
            state = "registered",
            nodeId = "id",
            name = "me",
            ip6 = "fd00::1",
            network = null,
            mapVersion = 1,
            peers = emptyList(),
            stats = NodeStats(0, 0, 0, 0, 0),
            attempt = 0,
            delayMs = 0,
            code = null,
        )

        val events = Node.eventFlow(
            subscribe = { 1L },
            next = { _, _ ->
                when (step.getAndIncrement()) {
                    0, 1 -> throw LatchetException(STATUS_TIMEOUT, """{"code":"timeout","message":"idle","hint":""}""".toByteArray())
                    2 -> """{"kind":"path","peer":"aa","path":"direct","rtt_ms":9}""".toByteArray()
                    3 -> """{"kind":"udp_drop","reason":"receive_queue_full","peer":"aa","port":53,"ts":1700000002}""".toByteArray()
                    4 -> """{"kind":"lagged","missed":5}""".toByteArray()
                    else -> null
                }
            },
            closeStream = { closed.set(true) },
            fetchStatus = {
                statusCalls.incrementAndGet()
                initialStatus
            },
            isNodeClosed = { false },
        ).take(4).toList()

        assertEquals(1, statusCalls.get(), "idle timeouts and non-control/netmap events must not poll status()")
        assertTrue(closed.get(), "cancelling collection must close the native event stream handle")
        assertTrue(events[0] is NodeEvent.StateChanged)
        assertEquals(NodeEvent.PathChanged("aa", "direct", 9L), events[1])
        assertEquals(NodeEvent.UdpDrop("receive_queue_full", "aa", 53, 1700000002L), events[2])
        assertEquals(NodeEvent.Lagged(5L), events[3])
    }
}
