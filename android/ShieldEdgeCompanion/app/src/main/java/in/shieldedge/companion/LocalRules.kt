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
}
