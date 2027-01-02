package dev.latchet

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.runBlocking

/** Calls the native library without a network: loading, versions and the error path through JNI. */
class NativeTest {
    @Test
    fun theLibraryLoadsAndAgreesOnTheAbiVersion() {
        assertEquals(Native.headerAbiVersion(), Native.abiVersion())
        assertTrue(Latchet.version.isNotEmpty())
        assertTrue(Latchet.commit.isNotEmpty())
    }

    @Test
    fun aNodeNeedsToBeToldWhereItsKeyLives() {
        val neither = assertFailsWith<LatchetException> { runBlocking { Latchet.up(joinKey = "x", timeout = 5.seconds) } }
        assertEquals("invalid_argument", neither.code)
        assertEquals(2, neither.status)
        assertTrue(neither.hint.isNotEmpty(), "every error carries a hint")

        val both = assertFailsWith<LatchetException> {
            runBlocking { Latchet.up(joinKey = "x", stateDir = "/tmp/latchet-unused", ephemeral = true, timeout = 5.seconds) }
        }
        assertEquals("invalid_argument", both.code)
    }

    @Test
    fun aMalformedJoinTokenIsRefusedBeforeTheNetworkIsTouched() {
        val error = assertFailsWith<LatchetException> {
            runBlocking { Latchet.up(joinKey = "not a token", ephemeral = true, timeout = 5.seconds) }
        }
        assertTrue(error.code.isNotEmpty() && error.code != "unknown", "code ${error.code}")
        assertTrue(!error.message.orEmpty().contains("not a token"), "the token stays out of the message")
    }

    @Test
    fun theNativePowerModeCallReportsAnUnknownNode() {
        for (mode in listOf(2, 3)) {
            val error = assertFailsWith<LatchetException> { Native.setPowerMode(0x7fff_fff0L, mode) }
            assertEquals("invalid_argument", error.code)
            assertTrue(error.hint.isNotEmpty(), "every error carries a hint")
        }
    }

    @Test
    fun theNativeNetworkChangedCallReportsAnUnknownNode() {
        val error = assertFailsWith<LatchetException> { Native.networkChanged(0x7fff_fff0L) }
        assertEquals("invalid_argument", error.code)
    }

    @Test
    fun aNegativeShutdownTimeoutIsRefused() {
        val error = assertFailsWith<LatchetException> {
            runBlocking { Latchet.up(joinKey = "x", ephemeral = true, shutdownTimeout = (-1).seconds) }
        }
        assertEquals("invalid_argument", error.code)
    }

    @Test
    fun nativeRoutesEventsAndDialUdpViaReportUnknownHandles() {
        val unknown = 0x7fff_fff0L
        assertEquals("invalid_argument", assertFailsWith<LatchetException> { Native.routesJson(unknown) }.code)
        assertEquals("invalid_argument", assertFailsWith<LatchetException> { Native.eventsSubscribe(unknown) }.code)
        assertEquals("invalid_argument", assertFailsWith<LatchetException> { Native.eventsNext(unknown, 50) }.code)
        // Releasing an unknown event stream handle is a no-op.
        Native.eventsFree(unknown)
        assertEquals(
            "invalid_argument",
            assertFailsWith<LatchetException> {
                Native.dialUdpVia(unknown, "router".toByteArray(), "10.0.0.1".toByteArray(), 53, 50)
            }.code,
        )
    }

    @Test
    fun nativePingReportsUnknownNodeAndInvalidArguments() {
        val unknown = 0x7fff_fff0L
        val error = assertFailsWith<LatchetException> {
            Native.ping(unknown, "db".toByteArray(), 50)
        }
        assertEquals("invalid_argument", error.code)
        assertTrue(error.hint.isNotEmpty(), "every error carries a hint")

        assertEquals(
            "invalid_argument",
            assertFailsWith<LatchetException> {
                Native.ping(unknown, "".toByteArray(), 50)
            }.code,
        )
        assertEquals(
            "invalid_argument",
            assertFailsWith<LatchetException> {
                Native.ping(unknown, "db".toByteArray(), -1)
            }.code,
        )
    }
}
