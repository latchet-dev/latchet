package dev.latchet.phone

import android.os.Build
import dev.latchet.Latchet
import kotlinx.coroutines.*
import org.json.JSONObject
import java.net.URL
import javax.net.ssl.HttpsURLConnection

internal const val HOST = "https://app.latchet.dev"

private fun post(path: String, body: JSONObject): Pair<Int, JSONObject> {
    val request = URL("$HOST/api/v1/device/$path").openConnection() as HttpsURLConnection
    try {
        request.instanceFollowRedirects = false
        request.connectTimeout = 10000
        request.readTimeout = 10000
        request.requestMethod = "POST"
        request.setRequestProperty("Content-Type", "application/json")
        request.doOutput = true
        request.outputStream.use { it.write(body.toString().toByteArray()) }
        val status = request.responseCode
        if (status == 429 || status >= 500) return status to JSONObject()
        val stream = if (status == 200) request.inputStream else request.errorStream
        val bytes = ByteArray(65537)
        var size = 0
        stream.use {
            while (true) {
                val count = it.read(bytes, size, bytes.size - size)
                if (count < 0) break
                size += count
                require(size < bytes.size)
            }
        }
        return status to JSONObject(String(bytes, 0, size, Charsets.UTF_8))
    } finally {
        request.disconnect()
    }
}

internal suspend fun login(show: (String) -> Unit): JSONObject = withTimeout(600000L) {
    val (status, auth) = post("authorize", JSONObject().put("hostname", Build.MODEL.take(100))
        .put("os", "android").put("arch", Build.SUPPORTED_ABIS.first()).put("version", Latchet.version))
    check(status == 200)
    val code = auth.getString("user_code")
    require(code.matches(Regex("[0-9A-Z]{4}-[0-9A-Z]{4}")))
    show(code)
    val body = JSONObject().put("device_code", auth.getString("device_code"))
    var wait = auth.optLong("interval", 5).coerceIn(1, 60)
    withTimeout(auth.optLong("expires_in", 600).coerceIn(1, 600) * 1000) {
        var grant: JSONObject? = null
        while (grant == null) {
            delay(wait * 1000)
            val (http, response) = post("token", body)
            when (http) {
                200 -> grant = response
                429, in 500..599 -> wait = (wait + 5).coerceAtMost(60)
                400 -> when (response.getJSONObject("error").getString("code")) {
                    "authorization_pending" -> Unit
                    "slow_down" -> wait = (wait + 5).coerceAtMost(60)
                    else -> error("Denied")
                }
                else -> error("Sign-in failed")
            }
        }
        grant
    }
}
