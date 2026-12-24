package `in`.shieldedge.companion

/**
 * Offline fallback for when the phone is away from the home ShieldEdge device.
 * Only a few clear-cut signs, so it stays quiet on ordinary messages; the home device does the full check.
 */
object LocalRules {
    private val apk = Regex("""[\w\-%]+\.apk\b""", RegexOption.IGNORE_CASE)
    private val cheapTld = Regex("""\b[a-z0-9\-]+\.(xyz|top|shop|online|site|click|icu|vip|cyou|sbs|cfd|win|link)\b""",
        RegexOption.IGNORE_CASE)
    private val pressure = Regex("""\b(blocked|suspended|kyc|verify|update|expire|disconnected|tonight|immediately|urgent|turant|band ho jayega)\b""",
        RegexOption.IGNORE_CASE)
    private val arrest = Regex("""\b(digital arrest|video call)\b.*\b(police|cbi|ed|customs|arrest)\b|\b(police|cbi|customs)\b.*\bvideo call\b""",
        RegexOption.IGNORE_CASE)
    private val screenShare = Regex("""\b(anydesk|teamviewer|quick ?support|rustdesk)\b""", RegexOption.IGNORE_CASE)
    private val receiveQr = Regex("""\b(scan|qr)\b.*\b(receive|refund|cashback|prize)\b""", RegexOption.IGNORE_CASE)
    // Safety advice ("police never arrest anyone on a video call, call 1930") must not be flagged
    private val advisory = Regex("""\b(never|nahi)\b.{0,60}\b(arrest|ask|call you)""", RegexOption.IGNORE_CASE)

    /** A short reason in English if the message is a clear scam, else null. */
    fun reason(text: String): String? = when {
        apk.containsMatchIn(text) -> "asks you to install an app file (.apk)"
        screenShare.containsMatchIn(text) -> "asks you to install a screen-sharing app"
        arrest.containsMatchIn(text) && !advisory.containsMatchIn(text) -> "threatens arrest over a video call"
        cheapTld.containsMatchIn(text) && pressure.containsMatchIn(text) -> "pushes you to a cheap scam-style link"
        receiveQr.containsMatchIn(text) -> "says scanning a QR will give you money"
        else -> null
    }

    private const val MODEL = "reads like a known scam"

    /** Fixed, reviewed wording per language, like shieldedge/i18n.py: (Hindi, Hinglish). */
    internal val TRANSLATED = mapOf(
        "asks you to install an app file (.apk)" to
            Pair("यह संदेश आपसे ऐप फ़ाइल (.apk) इंस्टॉल करवाना चाहता है।", "Yeh message aapse app file (.apk) install karwana chahta hai."),
        "asks you to install a screen-sharing app" to
            Pair("यह संदेश आपसे स्क्रीन दिखाने वाला ऐप इंस्टॉल करवाना चाहता है।", "Yeh message aapse screen-sharing app install karwana chahta hai."),
        "threatens arrest over a video call" to
            Pair("यह संदेश वीडियो कॉल पर गिरफ़्तारी की धमकी देता है। पुलिस ऐसा नहीं करती।", "Yeh message video call par arrest ki dhamki deta hai. Police aisa nahi karti."),
        "pushes you to a cheap scam-style link" to
            Pair("यह संदेश जल्दबाज़ी में एक संदिग्ध लिंक खुलवाना चाहता है।", "Yeh message jaldbaazi mein ek suspicious link khulwana chahta hai."),
        "says scanning a QR will give you money" to
            Pair("यह संदेश कहता है कि QR स्कैन करने से पैसे मिलेंगे। QR स्कैन करने से पैसे कटते हैं।", "Yeh message kehta hai ki QR scan karne se paise milenge. QR scan karne se paise kat-te hain."),
        MODEL to
            Pair("यह संदेश जाने-पहचाने धोखाधड़ी वाले संदेशों जैसा है।", "Yeh message jaane-pehchaane scam messages jaisa hai."),
    )

    /** The warning shown away from home. [reason] comes from reason(), or is null when the phone's SMS model decided. */
    fun explain(reason: String?, lang: String): String {
        val r = reason ?: MODEL
        return when (lang) {
            "hi" -> TRANSLATED.getValue(r).first
            "hinglish" -> TRANSLATED.getValue(r).second
            else -> "This message $r."
        }
    }

    fun firstStep(lang: String): String = when (lang) {
        "hi" -> "लिंक पर क्लिक न करें, दिए गए नंबर पर कॉल न करें और जवाब न दें।"
        "hinglish" -> "Link par click na karein, diye gaye number par call na karein aur reply na karein."
        else -> "Do not click the link, call the number or reply."
    }
}
