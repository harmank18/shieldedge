package `in`.shieldedge.companion

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Asks the ShieldEdge device on the home Wi-Fi about a message (same API as the family page). */
class ShieldEdgeClient(private val prefs: Prefs) {

    data class Verdict(val verdict: String, val explanation: String, val steps: List<String>)

    /**
     * Returns null when the home device cannot be reached (for example away from home), or when whatever answers at
     * its address cannot prove that it is the home device. Nothing about the message is sent before that proof.
     */
    fun check(text: String, sender: String?): Verdict? {
        if (!isHome()) return null
        val question = JSONObject().put("text", text).put("lang", prefs.lang).put("sender", sender ?: "")
        var res = call("/api/check", question)
        if (res?.code == 401 && login() == 200) res = call("/api/check", question)
        if (res?.code != 200) return null
        val steps = res.body.optJSONArray("steps")
        return Verdict(res.body.optString("verdict"), res.body.optString("explanation"),
            (0 until (steps?.length() ?: 0)).map { steps!!.getString(it) })
    }

    enum class Link { CONNECTED, WRONG_PIN, TOO_MANY_TRIES, NOT_FOUND, NOT_HOME_ADDRESS }

    /** Signs in with the PIN and learns the home device's key. Only the setup screen does this. */
    fun connect(): Link {
        prefs.cookie = ""
        prefs.homeKey = ""
        if (!isPrivate(prefs.address)) return Link.NOT_HOME_ADDRESS
        return when (login()) {
            200 -> Link.CONNECTED
            401, 403 -> Link.WRONG_PIN
            429 -> Link.TOO_MANY_TRIES
            else -> Link.NOT_FOUND
        }
    }

    /** Asks for HMAC(home key, random number), which only the household's device can answer. */
    private fun isHome(): Boolean {
        if (prefs.homeKey.isEmpty()) return false
        val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }.hex()
        val proof = call("/api/hello?nonce=$nonce", null)?.body?.optString("proof") ?: return false
        return MessageDigest.isEqual(proof.toByteArray(), proof(prefs.homeKey, nonce).toByteArray())
    }

    private fun login(): Int? {
        val res = call("/api/login", JSONObject().put("pin", prefs.pin)) ?: return null
        if (res.code != 200) return res.code
        prefs.cookie = res.cookie ?: return null
        prefs.homeKey = res.body.optString("app_key")
        return 200
    }

    private class Reply(val code: Int, val body: JSONObject, val cookie: String?)

    /** POSTs [json], or GETs when it is null (without the session cookie: the other side is not proven yet). */
    private fun call(path: String, json: JSONObject?): Reply? {
        if (!isPrivate(prefs.address)) return null
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(prefs.address + path).openConnection() as HttpURLConnection).apply {
                connectTimeout = 2500; readTimeout = 4000
                instanceFollowRedirects = false
            }
            if (json != null) {
                conn.requestMethod = "POST"; conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                if (prefs.cookie.isNotEmpty()) conn.setRequestProperty("Cookie", prefs.cookie)
                conn.outputStream.use { it.write(json.toString().toByteArray()) }
            }
            val code = conn.responseCode
            val text = (if (code < 400) conn.inputStream else conn.errorStream)?.bufferedReader()?.readText() ?: "{}"
            Reply(code, JSONObject(text), conn.headerFields["Set-Cookie"]?.firstOrNull()?.substringBefore(';'))
        } catch (e: Exception) { null } finally { conn?.disconnect() }
    }

    companion object {
        /** Home network addresses only, so no link or typing mistake can point the app at a server on the internet. */
        fun isPrivate(address: String): Boolean {
            val uri = try { URI(address) } catch (e: Exception) { return false }
            val host = uri.host ?: return false
            if (uri.scheme != "http" && uri.scheme != "https" || uri.userInfo != null) return false
            val n = host.split(".").map { it.toIntOrNull() ?: return host.endsWith(".local") }
            return n.size == 4 && n.all { it in 0..255 } &&
                (n[0] == 10 || n[0] == 192 && n[1] == 168 || n[0] == 172 && n[1] in 16..31)
        }

        fun proof(key: String, nonce: String): String {
            val bytes = key.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            return Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(bytes, "HmacSHA256")) }.doFinal(nonce.toByteArray()).hex()
        }

        private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
    }
}
