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
        assertEquals(emptyList(), status.peers.first().services)
        assertEquals(emptyList(), status.peers[1].services)
        assertEquals(2L, status.stats.udpSendDropped)
        assertEquals("network", status.code)
    }

    @Test
    fun peerStatusParsesPublishedServices() {
        val status = Status.parse(
            """{"state":"registered","node_id":"id","name":"me","ip6":"fd81:a0f3:8d5a::1","network":{"id":"n1","suffix":"home-net"},
               "map_version":5,"peers":[
                 {"key":"p1","name":"build-box","tags":["prod"],"ip6":"fd7a:115c:a1e0::2","online":true,"path":"direct","rtt_ms":18,
                  "services":[
                    {"proto":"tcp","port":22,"available":true},
                    {"proto":"tcp","port":443,"available":false},
                    {"proto":"tcp","port":8080},
                    {"proto":"udp","port":5353}
                  ]},
                 {"key":"p2","name":"empty-box","tags":[],"ip6":"fd7a:115c:a1e0::3","online":true,"path":"direct","rtt_ms":9,"services":[]},
                 {"key":"p3","name":"legacy-box","tags":[],"ip6":"fd7a:115c:a1e0::4","online":false,"path":null,"rtt_ms":null}
               ],"stats":{}}""".toByteArray(),
        )
        assertEquals(
            listOf(
                PeerService(proto = "tcp", port = 22, available = true),
                PeerService(proto = "tcp", port = 443, available = false),
                PeerService(proto = "tcp", port = 8080, available = null),
                PeerService(proto = "udp", port = 5353, available = null),
            ),
            status.peers[0].services,
        )
        assertEquals(emptyList(), status.peers[1].services)
        assertEquals(emptyList(), status.peers[2].services)
    }

    @Test
    fun aFailedStatusCarriesTheReason() {
        val status = Status.parse(
            """{"state":"failed","error":{"code":"node_removed","message":"m","hint":"h"},"node_id":"id","name":"me",
               "ip6":"fd81:a0f3:8d5a::1","network":null,"map_version":3,"peers":[],"stats":{}}""".toByteArray(),
        )
        assertEquals("failed", status.state)
        assertEquals("node_removed", status.code)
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
    fun childKeyParsesRedactsAndZeroesSourceBuffer() {
        val raw = """{"token":"latchet1.secret-child-token","key_id":"k42","expires_at":1700000000}""".toByteArray()
        val key = ChildKey.parse(raw)
        assertEquals("latchet1.secret-child-token", key.token)
        assertEquals("k42", key.keyId)
        assertEquals(1700000000L, key.expiresAt)
        assertTrue(raw.all { it == 0.toByte() }, "source buffer should be zeroed")
        assertFalse(key.toString().contains("secret-child-token"))
        assertTrue(key.toString().contains("<redacted>"))
        assertTrue(key.toString().contains("k42"))

        val legacy = ChildKey.parse("""{"token":"latchet1.legacy","key_id":null,"expires_at":null}""".toByteArray())
        assertEquals("latchet1.legacy", legacy.token)
        assertEquals(null, legacy.keyId)
        assertEquals(null, legacy.expiresAt)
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

        val path = NativeEvent.parse("""{"kind":"path","peer":"aa","path":"direct","rtt_ms":12}""".toByteArray())
        assertEquals("path", path.kind)
        assertEquals("aa", path.peer)
        assertEquals("direct", path.path)
        assertEquals(12L, path.rttMs)
        assertEquals(null, path.fallbackReason)

        val relayed = NativeEvent.parse("""{"kind":"path","peer":"aa","path":"relay-tcp:r1","rtt_ms":28,"fallback_reason":"udp_blocked"}""".toByteArray())
        assertEquals("path", relayed.kind)
        assertEquals("aa", relayed.peer)
        assertEquals("relay-tcp:r1", relayed.path)
        assertEquals(28L, relayed.rttMs)
        assertEquals("udp_blocked", relayed.fallbackReason)

        val conn = NativeEvent.parse("""{"kind":"connection","peer":"aa","proto":"tcp","port":443,"result":"allowed","ts":1700000000}""".toByteArray())
        assertEquals("connection", conn.kind)
        assertEquals("tcp", conn.proto)
        assertEquals(443, conn.port)
        assertEquals("allowed", conn.result)
        assertEquals(1700000000L, conn.ts)

        val drop = NativeEvent.parse("""{"kind":"udp_drop","reason":"udp_receive_dropped","peer":null,"port":53,"ts":1700000001}""".toByteArray())
        assertEquals("udp_drop", drop.kind)
        assertEquals("udp_receive_dropped", drop.reason)
        assertEquals(null, drop.peer)
        assertEquals(53, drop.port)

        val dropWithPeer = NativeEvent.parse("""{"kind":"udp_drop","reason":"udp_send_dropped","peer":"aa","port":5353,"ts":1700000002}""".toByteArray())
        assertEquals("udp_drop", dropWithPeer.kind)
        assertEquals("udp_send_dropped", dropWithPeer.reason)
        assertEquals("aa", dropWithPeer.peer)
        assertEquals(5353, dropWithPeer.port)

        val lagged = NativeEvent.parse("""{"kind":"lagged","missed":4}""".toByteArray())
        assertEquals("lagged", lagged.kind)
        assertEquals(4L, lagged.missed)

        val incomplete = NativeEvent.parse("""{"kind":"shutdown_incomplete","undelivered_bytes":512,"streams":1}""".toByteArray())
        assertEquals("shutdown_incomplete", incomplete.kind)
        assertEquals(512L, incomplete.undeliveredBytes)
        assertEquals(1, incomplete.streams)
    }

    @Test
    fun nativeEventFlowDeliversRawEventsAndClosesOnCancel() = runBlocking {
        val closed = AtomicBoolean(false)
        val step = AtomicInteger(0)

        val events = Node.nativeEventFlow(
            subscribe = { 1L },
            next = { _, _ ->
                when (step.getAndIncrement()) {
                    0 -> throw LatchetException(STATUS_TIMEOUT, """{"code":"timeout","message":"idle","hint":""}""".toByteArray())
                    1 -> """{"kind":"path","peer":"aa","path":"direct","rtt_ms":9}""".toByteArray()
                    2 -> """{"kind":"udp_drop","reason":"udp_receive_dropped","peer":"aa","port":53,"ts":1700000002}""".toByteArray()
                    3 -> """{"kind":"lagged","missed":5}""".toByteArray()
                    else -> null
                }
            },
            closeStream = { closed.set(true) },
            isNodeClosed = { false },
        ).take(3).toList()

        assertTrue(closed.get(), "cancelling collection must close the native event stream handle")
        assertEquals(listOf("path", "udp_drop", "lagged"), events.map { it.kind })
        assertEquals(5L, events[2].missed)
    }

    @Test
    fun lifecycleEventFlowDetectsFreezeResumeWithoutIdleStatusPolling() = runBlocking {
        val statusCalls = AtomicInteger(0)
        val closed = AtomicBoolean(false)
        val step = AtomicInteger(0)
        val now = java.util.concurrent.atomic.AtomicLong(1_000L)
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
            intervalMs = 250L,
            subscribe = { 1L },
            next = { _, _ ->
                when (step.getAndIncrement()) {
                    0, 1 -> {
                        now.addAndGet(250L)
                        throw LatchetException(STATUS_TIMEOUT, """{"code":"timeout","message":"idle","hint":""}""".toByteArray())
                    }
                    2 -> {
                        // Simulate process freeze (SIGSTOP for 8 seconds).
                        now.addAndGet(8_000L)
                        throw LatchetException(STATUS_TIMEOUT, """{"code":"timeout","message":"idle","hint":""}""".toByteArray())
                    }
                    else -> null
                }
            },
            closeStream = { closed.set(true) },
            fetchStatus = {
                statusCalls.incrementAndGet()
                initialStatus
            },
            isNodeClosed = { false },
            nowMs = { now.get() },
        ).toList()

        assertEquals(2, statusCalls.get(), "idle timeouts must not poll status(); only initial and post-resume refresh should")
        assertTrue(closed.get(), "ending stream must close the native event stream handle")
        assertTrue(events[0] is NodeEvent.StateChanged)
        val resumed = events.filterIsInstance<NodeEvent.Resumed>().firstOrNull()
        assertTrue(resumed != null && resumed.pausedMs >= 5_000L, "expected Resumed event after 8s freeze, got $events")
        // Verify exhaustive when over NodeEvent compiles without needing an else branch.
        for (event in events) {
            val label = when (event) {
                is NodeEvent.StateChanged -> "state"
                is NodeEvent.Reconnecting -> "reconnecting"
                is NodeEvent.Reconnected -> "reconnected"
                is NodeEvent.Resumed -> "resumed"
                is NodeEvent.PeerChanged -> "peer"
            }
            assertTrue(label.isNotEmpty())
        }
    }

    @Test
    fun lifecycleEventFlowDoesNotEmitResumedOnSlowCollectorBody() = runBlocking {
        val statusCalls = AtomicInteger(0)
        val step = AtomicInteger(0)
        val now = java.util.concurrent.atomic.AtomicLong(1_000L)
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
        val reconnectingStatus = initialStatus.copy(state = "reconnecting", attempt = 1, delayMs = 500, code = "network")

        val collected = mutableListOf<NodeEvent>()
        Node.eventFlow(
            intervalMs = 250L,
            subscribe = { 1L },
            next = { _, _ ->
                when (step.getAndIncrement()) {
                    0 -> {
                        now.addAndGet(10L)
                        """{"kind":"control","state":"reconnecting","attempt":1,"delay_ms":500,"code":"network"}""".toByteArray()
                    }
                    1 -> {
                        now.addAndGet(250L)
                        throw LatchetException(STATUS_TIMEOUT, """{"code":"timeout","message":"idle","hint":""}""".toByteArray())
                    }
                    else -> null
                }
            },
            closeStream = {},
            fetchStatus = {
                if (statusCalls.getAndIncrement() == 0) initialStatus else reconnectingStatus
            },
            isNodeClosed = { false },
            nowMs = { now.get() },
        ).collect { event ->
            collected.add(event)
            // Simulate a slow collector body taking longer than gap (5s).
            now.addAndGet(10_000L)
        }

        assertTrue(
            collected.none { it is NodeEvent.Resumed },
            "a slow collector body must not emit Resumed: $collected",
        )
        assertEquals(3, collected.size)
    }

    @Test
    fun lifecycleEventFlowRefreshesStatusAfterLaggedEvent() = runBlocking {
        val statusCalls = AtomicInteger(0)
        val step = AtomicInteger(0)
        val peer = Peer(key = "p1", name = "api", tags = emptyList(), ip6 = "fd00::2")
        val initialStatus = Status(
            state = "registered",
            nodeId = "id",
            name = "me",
            ip6 = "fd00::1",
            network = null,
            mapVersion = 1,
            peers = listOf(PeerStatus(peer = peer, online = false, path = null, rttMs = null)),
            stats = NodeStats(0, 0, 0, 0, 0),
            attempt = 0,
            delayMs = 0,
            code = null,
        )
        val afterLagStatus = Status(
            state = "reconnecting",
            nodeId = "id",
            name = "me",
            ip6 = "fd00::1",
            network = null,
            mapVersion = 2,
            peers = listOf(PeerStatus(peer = peer, online = true, path = "direct", rttMs = 4)),
            stats = NodeStats(0, 0, 0, 0, 0),
            attempt = 2,
            delayMs = 500,
            code = "network",
        )

        val events = Node.eventFlow(
            intervalMs = 250L,
            subscribe = { 1L },
            next = { _, _ ->
                when (step.getAndIncrement()) {
                    0 -> """{"kind":"lagged","missed":7}""".toByteArray()
                    else -> null
                }
            },
            closeStream = {},
            fetchStatus = {
                if (statusCalls.incrementAndGet() == 1) initialStatus else afterLagStatus
            },
            isNodeClosed = { false },
            nowMs = { 1_000L },
        ).toList()

        assertEquals(2, statusCalls.get(), "lagged event must re-read status()")
        assertEquals(4, events.size, "expected initial state + stateChanged + reconnecting + peerChanged, got $events")
        val stateChanged = events[1] as NodeEvent.StateChanged
        assertEquals("registered", stateChanged.previous)
        assertEquals("reconnecting", stateChanged.state)
        val reconnecting = events[2] as NodeEvent.Reconnecting
        assertEquals(2, reconnecting.attempt)
        assertEquals(500L, reconnecting.delayMs)
        val peerChanged = events[3] as NodeEvent.PeerChanged
        assertEquals("p1", peerChanged.peer.key)
        assertTrue(peerChanged.online)
    }
}
