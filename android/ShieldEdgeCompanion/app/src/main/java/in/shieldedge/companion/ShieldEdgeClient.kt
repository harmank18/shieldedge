package `in`.shieldedge.companion

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Asks the ShieldEdge device on the home Wi-Fi about a message (same API as the family page). */
class ShieldEdgeClient(private val prefs: Prefs) {

    data class Verdict(val verdict: String, val explanation: String, val steps: List<String>)

    /** Returns null when the device cannot be reached (for example away from home). */
    fun check(text: String, sender: String?): Verdict? {
        if (prefs.cookie.isEmpty() && !login()) return null
        var res = post("/api/check", JSONObject().put("text", text).put("lang", prefs.lang)
            .put("sender", sender ?: ""))
        if (res?.first == 401 && login()) {
            res = post("/api/check", JSONObject().put("text", text).put("lang", prefs.lang).put("sender", sender ?: ""))
        }
        val body = res?.second ?: return null
        if (res.first != 200) return null
        val steps = body.optJSONArray("steps")
        return Verdict(body.optString("verdict"), body.optString("explanation"),
            (0 until (steps?.length() ?: 0)).map { steps!!.getString(it) })
    }

    enum class Link { CONNECTED, WRONG_PIN, TOO_MANY_TRIES, NOT_FOUND }

    /** Signs in again and says how it went, for the setup screen. */
    fun connect(): Link {
        prefs.cookie = ""
        return when (loginCode()) {
            200 -> Link.CONNECTED
            401, 403 -> Link.WRONG_PIN
            429 -> Link.TOO_MANY_TRIES
            else -> Link.NOT_FOUND
        }
    }

    private fun login() = loginCode() == 200

    /** The HTTP status of a sign-in, or null when there is no answer or no session. */
    private fun loginCode(): Int? {
        val conn = open("/api/login") ?: return null
        return try {
            conn.outputStream.use { it.write(JSONObject().put("pin", prefs.pin).toString().toByteArray()) }
            if (conn.responseCode != 200) return conn.responseCode
            val cookie = conn.headerFields["Set-Cookie"]?.firstOrNull()?.substringBefore(';') ?: return null
            prefs.cookie = cookie
            200
        } catch (e: Exception) { null } finally { conn.disconnect() }
    }

    private fun post(path: String, json: JSONObject): Pair<Int, JSONObject?>? {
        val conn = open(path) ?: return null
        return try {
            if (prefs.cookie.isNotEmpty()) conn.setRequestProperty("Cookie", prefs.cookie)
            conn.outputStream.use { it.write(json.toString().toByteArray()) }
            val code = conn.responseCode
            val text = (if (code < 400) conn.inputStream else conn.errorStream)?.bufferedReader()?.readText() ?: "{}"
            if (code == 401) prefs.cookie = ""
            Pair(code, JSONObject(text))
        } catch (e: Exception) { null } finally { conn.disconnect() }
    }

    private fun open(path: String): HttpURLConnection? = try {
        (URL(prefs.address + path).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"; doOutput = true; connectTimeout = 2500; readTimeout = 4000
            setRequestProperty("Content-Type", "application/json")
        }
    } catch (e: Exception) { null }
}
