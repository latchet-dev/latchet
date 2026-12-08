package dev.latchet

import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch

/** The longest deadline the C ABI accepts. */
internal const val MAX_TIMEOUT_MS = 600_000

/**
 * Threads for the library's blocking calls. Dispatchers.IO is capped, and an
 * idle listener holds a thread for as long as it waits, so the binding keeps
 * its own pool that grows with the number of waiting calls.
 */
private val blockingScope: CoroutineScope = run {
    val counter = AtomicInteger()
    val pool = Executors.newCachedThreadPool { task ->
        Thread(task, "latchet-blocking-${counter.incrementAndGet()}").apply { isDaemon = true }
    }
    CoroutineScope(SupervisorJob() + pool.asCoroutineDispatcher())
}

/**
 * Runs a blocking native call without blocking the caller's thread.
 *
 * The native call cannot be interrupted. When the caller is cancelled first the
 * call still finishes, and [release] gets its result so a stream, a node or a
 * handle that arrives late is closed instead of leaked.
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
internal suspend fun <T> blocking(release: (T) -> Unit, call: () -> T): T {
    val outcome = CompletableDeferred<T>()
    blockingScope.launch {
        try {
            outcome.complete(call())
        } catch (e: Throwable) {
            outcome.completeExceptionally(e)
        }
    }
    try {
        return outcome.await()
    } catch (e: CancellationException) {
        // Either the caller was cancelled, or (never here) the call itself was.
        outcome.invokeOnCompletion { cause ->
            if (cause == null) {
                try {
                    release(outcome.getCompleted())
                } catch (_: Throwable) {
                    // Nothing more can be done for a result nobody awaits.
                }
            }
        }
        throw e
    }
}

/** Runs [call] on the blocking pool and returns when it is done. */
internal suspend fun <T> blockingCall(call: () -> T): T = blocking({}, call)

/** A deadline in the milliseconds the C ABI takes: at least 1 and at most ten minutes. */
internal fun timeoutMillis(timeout: Duration, fallbackMs: Int): Int {
    if (!timeout.isFinite()) return fallbackMs.coerceIn(1, MAX_TIMEOUT_MS)
    return timeout.inWholeMilliseconds.coerceIn(1L, MAX_TIMEOUT_MS.toLong()).toInt()
}
