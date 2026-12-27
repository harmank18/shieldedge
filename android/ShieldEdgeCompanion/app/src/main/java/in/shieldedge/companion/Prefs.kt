package `in`.shieldedge.companion

import android.content.Context

/** Settings: ShieldEdge device address, household PIN, language. Stored only on this phone. */
class Prefs(context: Context) {
    private val p = context.getSharedPreferences("shieldedge", Context.MODE_PRIVATE)
    var address: String
        get() = p.getString("address", "http://192.168.1.50:8090") ?: ""
        set(v) = p.edit().putString("address", v.trim().trimEnd('/')).apply()
    var pin: String
        get() = p.getString("pin", "") ?: ""
        set(v) = p.edit().putString("pin", v.trim()).apply()
    /** Proves that a device is the household's own (from the first sign-in); empty until the app is connected once. */
    var homeKey: String
        get() = p.getString("homeKey", "") ?: ""
        set(v) = p.edit().putString("homeKey", v).apply()
    var lang: String
        get() = p.getString("lang", "hi") ?: "hi"
        set(v) = p.edit().putString("lang", v).apply()
    var cookie: String
        get() = p.getString("cookie", "") ?: ""
        set(v) = p.edit().putString("cookie", v).apply()
}
