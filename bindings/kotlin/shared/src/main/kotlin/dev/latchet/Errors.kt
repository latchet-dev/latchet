package dev.latchet

import java.io.IOException

/**
 * A failure from the node or the network.
 *
 * [code] is the stable protocol error code to branch on, for example
 * `policy_denied` or `port_not_published`. [detail] says what happened and
 * [hint] says what to do about it. It is an [IOException], so code that already
 * handles network failures catches it without changes.
 */
class LatchetException internal constructor(
    /** The raw status code of the C ABI. */
    val status: Int,
    /** The protocol error code. */
    val code: String,
    /** One sentence about what happened. */
    val detail: String,
    /** One sentence about what to do next; may be empty. */
    val hint: String,
) : IOException(if (hint.isEmpty()) "$code: $detail" else "$code: $detail ($hint)") {

    /** Called from the native layer with the error object the library returned. */
    constructor(status: Int, errorJson: ByteArray?) : this(status, parse(errorJson))

    private constructor(status: Int, fields: Array<String>) : this(status, fields[0], fields[1], fields[2])

    /** True when the operation ran past its deadline. */
    val isTimeout: Boolean get() = code == "timeout"

    /** True when retrying the same operation may succeed. */
    val isRetryable: Boolean get() = code in RETRYABLE

    internal companion object {
        private val RETRYABLE = setOf(
            "timeout", "rate_limited", "peer_unreachable", "relay_unavailable", "control_unavailable", "network",
        )

        private fun parse(json: ByteArray?): Array<String> {
            val unknown = arrayOf(
                "unknown",
                "The library reported a failure it could not describe.",
                "Retry the operation; if it keeps failing, report the version and the operation.",
            )
            if (json == null) return unknown
            return try {
                val obj = Json.parse(String(json, Charsets.UTF_8)).asObject()
                arrayOf(obj["code"].asText(), obj["message"].asText(), obj["hint"].asText())
            } catch (e: IllegalArgumentException) {
                unknown
            }
        }

        fun invalid(message: String, hint: String) =
            LatchetException(STATUS_INVALID_ARGUMENT, "invalid_argument", message, hint)

        fun closed(what: String) =
            LatchetException(STATUS_ERROR, "closed", "The $what is closed.", "Open a new one, or start the node again.")
    }
}

internal const val STATUS_ERROR = 1
internal const val STATUS_INVALID_ARGUMENT = 2
internal const val STATUS_TIMEOUT = 3
