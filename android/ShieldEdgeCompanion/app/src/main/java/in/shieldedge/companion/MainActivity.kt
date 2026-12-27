package `in`.shieldedge.companion

import android.app.Activity
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import org.json.JSONArray
import kotlin.math.abs

/** One screen: is protection on, where the ShieldEdge device is, the household PIN and the language. */
class MainActivity : Activity() {
    private lateinit var prefs: Prefs
    private lateinit var protection: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = Prefs(this)
        Explainer.folder(this)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val form = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
        fun label(t: String) = TextView(this).apply { text = t; textSize = 18f }.also(form::addView)
        fun button(t: String, action: () -> Unit) =
            Button(this).apply { text = t; textSize = 18f; isAllCaps = false; setOnClickListener { action() } }.also(form::addView)

        protection = label("").apply { textSize = 22f; setTextColor(Color.WHITE); setPadding(pad, pad, pad, pad) }
        button(say("संदेश देखने की अनुमति दें", "Message dekhne ki permission dein", "Allow ShieldEdge to see new messages")) {
            startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        }
        button(say("चेतावनी कैसी दिखेगी, देखें", "Warning kaisi dikhegi, dekhein", "Show me a sample warning")) {
            Warnings.show(this, SAMPLE_ID, true, Detector.Lure.LINK, say("यह सिर्फ़ एक नमूना है। असली चेतावनी ऐसी दिखेगी।",
                "Yeh sirf ek sample hai. Asli warning aisi dikhegi.", "This is only a sample. A real warning looks like this."), null)
        }

        label("भाषा / Language:")
        form.addView(Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, LANGUAGES.map { it.second })
            setSelection(LANGUAGES.indexOfFirst { it.first == prefs.lang }.coerceAtLeast(0))
            onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                    if (LANGUAGES[position].first != prefs.lang) { prefs.lang = LANGUAGES[position].first; recreate() }
                }
                override fun onNothingSelected(parent: AdapterView<*>?) = Unit
            }
        })
        label(say("घर के ShieldEdge डिवाइस का पता:", "Ghar ke ShieldEdge device ka address:", "Address of the ShieldEdge device at home:"))
        // "Connect the app" on the family page fills in the address; nothing changes until the person presses Save
        val offered = intent?.data?.getQueryParameter("address")?.takeIf(ShieldEdgeClient::isPrivate)
        val address = EditText(this).apply {
            setText(offered ?: prefs.address); inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        }.also(form::addView)
        label(say("घर का PIN:", "Ghar ka PIN:", "Household PIN:"))
        val pin = EditText(this).apply { setText(prefs.pin); inputType = InputType.TYPE_CLASS_NUMBER }.also(form::addView)
        lateinit var status: TextView
        button(say("सेव करें और जोड़ें", "Save karein aur jodein", "Save and connect")) {
            prefs.address = address.text.toString(); prefs.pin = pin.text.toString()
            inBackground(status) { linkText(ShieldEdgeClient(prefs).connect()) }
        }
        button(say("फ़ोन की जाँच करें", "Phone ki jaanch karein", "Self-test")) { inBackground(status) { selfTest() } }
        status = label("")

        // Android 15 draws apps behind the title and status bars; fitsSystemWindows keeps the form clear of them
        setContentView(ScrollView(this).apply { fitsSystemWindows = true; addView(form) })
        if (android.os.Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 1)
    }

    override fun onResume() { super.onResume(); showProtection() }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) = showProtection()

    private fun showProtection() {
        val canRead = Settings.Secure.getString(contentResolver, "enabled_notification_listeners").orEmpty().split(":")
            .any { ComponentName.unflattenFromString(it)?.packageName == packageName }
        val canWarn = getSystemService(NotificationManager::class.java).areNotificationsEnabled()
        protection.setBackgroundColor(Color.parseColor(if (canRead && canWarn) "#1B7F3B" else "#B3261E"))
        protection.text = when {
            !canRead -> say("सुरक्षा बंद है। नीचे अनुमति दें।", "Suraksha band hai. Neeche permission dein.", "Protection is off. Allow access below.")
            !canWarn -> say("सुरक्षा बंद है: फ़ोन की सेटिंग में ShieldEdge के नोटिफ़िकेशन चालू करें।",
                "Suraksha band hai: phone settings mein ShieldEdge ke notifications on karein.",
                "Protection is off: turn on notifications for ShieldEdge in the phone's settings.")
            else -> say("सुरक्षा चालू है", "Suraksha chalu hai", "Protection is on")
        }
    }

    private fun linkText(link: ShieldEdgeClient.Link) = when (link) {
        ShieldEdgeClient.Link.CONNECTED -> say("घर का डिवाइस जुड़ गया।", "Ghar ka device jud gaya.", "Connected to the home device.")
        ShieldEdgeClient.Link.WRONG_PIN -> say("PIN गलत है।", "PIN galat hai.", "The PIN is wrong.")
        ShieldEdgeClient.Link.TOO_MANY_TRIES -> say("कई बार गलत PIN डाला गया। थोड़ी देर बाद कोशिश करें।",
            "Kai baar galat PIN dala gaya. Thodi der baad koshish karein.", "Too many wrong PINs. Try again later.")
        ShieldEdgeClient.Link.NOT_HOME_ADDRESS -> say("यह घर के नेटवर्क का पता नहीं है। पता 192.168 या 10 से शुरू होता है।",
            "Yeh ghar ke network ka address nahi hai. Address 192.168 ya 10 se shuru hota hai.",
            "This is not a home network address. It usually starts with 192.168 or 10.")
        ShieldEdgeClient.Link.NOT_FOUND -> say("घर का डिवाइस नहीं मिला। पता और घर का Wi-Fi देखें। तब तक फ़ोन खुद जाँच करेगा।",
            "Ghar ka device nahi mila. Address aur ghar ka Wi-Fi dekhein. Tab tak phone khud jaanch karega.",
            "The home device was not found. Check the address and the home Wi-Fi. Until then the phone checks messages itself.")
    }

    /** Scores the golden messages; the phone must give the same answers as the trained model. */
    private fun selfTest(): String = try {
        val model = MobileModel.read { assets.open("sms_model/$it") }
        val cases = JSONArray(assets.open("sms_model/selftest.json").use { it.readBytes().toString(Charsets.UTF_8) })
        val worst = (0 until cases.length()).map { cases.getJSONObject(it) }
            .maxOf { abs(model.probability(it.getString("text")) - it.getDouble("probability")) }
        if (worst < 1e-4) say("जाँच ठीक रही।", "Jaanch theek rahi.", "Self-test passed.")
        else say("जाँच विफल", "Jaanch fail", "Self-test failed") + " (%.4f)".format(worst)
    } catch (e: Exception) { say("जाँच नहीं हो पाई", "Jaanch nahi ho payi", "Self-test could not run") + ": ${e.message}" }

    private fun inBackground(out: TextView, work: () -> String) {
        out.text = "…"
        Thread { val result = work(); runOnUiThread { out.text = result } }.start()
    }

    private fun say(hi: String, hinglish: String, en: String) = when (prefs.lang) { "hi" -> hi; "hinglish" -> hinglish; else -> en }

    private companion object {
        const val SAMPLE_ID = 1
        val LANGUAGES = listOf("hi" to "हिंदी", "hinglish" to "Hinglish", "en" to "English")
    }
}
