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

    private fun login(): Boolean {
        val conn = open("/api/login") ?: return false
        return try {
            conn.outputStream.use { it.write(JSONObject().put("pin", prefs.pin).toString().toByteArray()) }
            if (conn.responseCode != 200) return false
            val cookie = conn.headerFields["Set-Cookie"]?.firstOrNull()?.substringBefore(';') ?: return false
            prefs.cookie = cookie
            true
        } catch (e: Exception) { false } finally { conn.disconnect() }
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
