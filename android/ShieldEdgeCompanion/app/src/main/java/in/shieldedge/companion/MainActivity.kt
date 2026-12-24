package `in`.shieldedge.companion

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView

/** One screen: where the ShieldEdge device is, the household PIN, language, and notification access. */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = Prefs(this)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
        fun label(t: String) = TextView(this).apply { text = t; textSize = 18f }
        val address = EditText(this).apply { setText(prefs.address) }
        val pin = EditText(this).apply { setText(prefs.pin); inputType = android.text.InputType.TYPE_CLASS_NUMBER }
        val lang = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, LANGUAGES.map { it.second })
            setSelection(LANGUAGES.indexOfFirst { it.first == prefs.lang }.coerceAtLeast(0))
        }
        val status = label("")
        layout.addView(label("ShieldEdge warns you the moment a scam SMS or WhatsApp message arrives."))
        layout.addView(label("ShieldEdge device address (shown when it starts):")); layout.addView(address)
        layout.addView(label("Household PIN:")); layout.addView(pin)
        layout.addView(label("भाषा / Language:")); layout.addView(lang)
        layout.addView(Button(this).apply {
            text = "Save"
            setOnClickListener {
                prefs.address = address.text.toString(); prefs.pin = pin.text.toString()
                prefs.lang = LANGUAGES[lang.selectedItemPosition].first; prefs.cookie = ""
                status.text = "Saved."
            }
        })
        layout.addView(Button(this).apply {
            text = "Allow notification access"
            setOnClickListener { startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
        })
        layout.addView(Button(this).apply {
            text = "Self-test (on-phone model)"
            setOnClickListener {
                status.text = "Testing…"
                Thread {
                    val msg = try {
                        val model = ScamListener.model(this@MainActivity) ?: throw IllegalStateException("model files missing")
                        val cases = org.json.JSONArray(assets.open("sms_model/selftest.json").bufferedReader().readText())
                        var worst = 0.0
                        for (i in 0 until cases.length()) {
                            val c = cases.getJSONObject(i)
                            worst = maxOf(worst, kotlin.math.abs(model.probability(c.getString("text")) - c.getDouble("probability")))
                        }
                        if (worst < 1e-4) "Self-test passed (largest difference %.1e)".format(worst)
                        else "Self-test FAILED: largest difference %.4f".format(worst)
                    } catch (e: Exception) { "Self-test could not run: ${e.message}" }
                    runOnUiThread { status.text = msg }
                }.start()
            }
        })
        layout.addView(status)
        // Android 15 draws apps behind the title and status bars; fitsSystemWindows keeps the form clear of them
        setContentView(ScrollView(this).apply { fitsSystemWindows = true; addView(layout) })
        if (android.os.Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 1)
    }

    private companion object {
        val LANGUAGES = listOf("hi" to "हिंदी", "hinglish" to "Hinglish", "en" to "English")
    }
}
