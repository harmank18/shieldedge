package `in`.shieldedge.companion

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.InputStream

/**
 * The home device's SMS detector on the phone: the trained model plus the rule layer of shieldedge/sms_detector.py.
 * Word lists, patterns, domains and translations come from rules.json (models/export_sms_mobile.py), and the parity
 * tests compare every verdict and reason with Python. One difference: the trained link model stays on the home device.
 */
class Detector private constructor(private val model: MobileModel, private val rules: JSONObject) {

    enum class Level { SCAM, CAREFUL, QUIET }

    /** [signals] are the reasons in English; say() puts them in the family's language. */
    data class Result(val verdict: String, val score: Double, val signals: List<String>, val unread: Boolean = false) {
        /** Red needs a reason the person can see. Care: the model is sure without one, or there is one in a script it cannot read. */
        val level get() = when {
            verdict == "SCAM" -> Level.SCAM
            verdict == "SUSPICIOUS" && (unread || UNEXPLAINED in signals) -> Level.CAREFUL
            else -> Level.QUIET
        }
    }

    internal fun words(key: String) = rules.getJSONArray(key).strings()
    private fun regex(a: JSONArray) = py(a.getString(0), a.getBoolean(1))
    private val patterns = rules.getJSONObject("patterns").let { o -> o.keys().asSequence().associateWith { regex(o.getJSONArray(it)) } }
    internal fun rx(name: String) = patterns.getValue(name)
    internal fun text(key: String): String = rules.getString(key)
    internal fun lists(key: String) = rules.getJSONObject(key).let { o -> o.keys().asSequence().associateWith { o.getJSONArray(it).strings() } }
    internal fun pairs(key: String) = rules.getJSONArray(key).let { a -> (0 until a.length()).map { a.getJSONArray(it).run { getString(0) to getString(1) } } }
    private val transactional = rules.getJSONArray("transactional").let { a -> (0 until a.length()).map { regex(a.getJSONArray(it)) } }
    private val urgency = words("urgency")
    private val reward = words("reward")
    private val hindi = words("hindi")
    private val authority = words("authority").map { it to if (it.trim().length <= 4 && it.trim().all { c -> c.code < 128 })
        Regex("(?<![a-z])" + Regex.escape(it.trim()) + "(?![a-z])") else null }
    private val devanagariRequest = words("devanagari_request")
    private val official = rules.getJSONArray("official").let { a -> (0 until a.length()).map { i ->
        a.getJSONArray(i).let { it.getString(0) to it.getJSONArray(1).strings() } } }
    private val restrictedEndings = words("restricted_endings")
    private val openPlatforms = words("open_platforms").toSet()
    private val allOfficial = words("all_official").toSet()
    private val sharedHosting = words("shared_hosting")
    private val shorteners = words("shorteners").toSet()
    private val suspiciousTlds = words("suspicious_tlds").toSet()
    private val multiPartTlds = words("multi_part_tlds").toSet()
    private val glueWords = words("glue_words").toSet()
    private val translations by lazy { rules.getJSONArray("translations").let { a -> (0 until a.length()).map { i ->
        a.getJSONArray(i).let { Triple(py(it.getString(0)), it.getString(1), it.getString(2)) } } } }

    fun check(raw: String, sender: String?): Result {
        val text = MobileModel.cleanText(raw)
        val view = MobileModel.unlookalike(text)
        val lower = view.lowercase()
        val urgencyHits = urgency.filter { it in lower }.map { it.trim() }
        val rewardHits = reward.filter { it in lower }.map { it.trim() }
        val hindiHits = hindi.filter { it in lower }
        val orgs = authority.filter { (word, whole) -> whole?.containsMatchIn(lower) ?: (word in lower) }.map { it.first.trim() }.distinct().sorted()
        val links = links(text)
        val upi = rx("UPI_PATTERN").containsMatchIn(text)
        val anyPhone = rx("PHONE_PATTERN").find(rx("ACCOUNT_NUMBER").replace(text, " "))?.value
        val phone = anyPhone.takeIf { links.isEmpty() }
        val request = rx("REQUEST_PATTERNS").containsMatchIn(view) || devanagariRequest.any { it in view }
        val paymentAsk = rx("PAYMENT_ASK").containsMatchIn(view) || rx("DEVANAGARI_PAYMENT_ASK").containsMatchIn(view)
        val arrest = rx("VIDEO_CALL").containsMatchIn(view) && rx("LAW_THREAT").containsMatchIn(view)
        val secrecy = rx("SECRECY").containsMatchIn(view)
        val advice = rx("ADVISORY").containsMatchIn(view) && rx("ADVISORY_SOURCE").containsMatchIn(lower) || rx("RECEIVE_DENIED").containsMatchIn(view)
        val receiveTrick = rx("RECEIVE_TRICK").containsMatchIn(view) && !rx("RECEIVE_DENIED").containsMatchIn(view)
        val apk = rx("APK_PATTERN").containsMatchIn(text)
        val remoteApp = rx("REMOTE_ACCESS_APPS").find(view)?.groupValues?.get(1)?.takeIf { rx("INSTALL_WORDS").containsMatchIn(view) }
        // An unknown but clean-looking domain is only risky next to a money lure
        val lure = rewardHits.isNotEmpty() || paymentAsk || upi
        val risky = links.filter { it.reason != null && !it.weak } + if (lure) links.filter { it.weak } else emptyList()

        var signals = mutableListOf<String>()
        if (urgencyHits.isNotEmpty()) signals += "Pressure or threat words: " + urgencyHits.take(3).joinToString(", ")
        if (rewardHits.isNotEmpty()) signals += "Promises money, prizes or easy income: " + rewardHits.take(3).joinToString(", ")
        if (hindiHits.isNotEmpty()) signals += "Hindi/Hinglish pressure phrases: " + hindiHits.take(3).joinToString(", ")
        if (orgs.isNotEmpty()) signals += TRUSTED_NAME + orgs.take(3).joinToString(", ") { it.uppercase() }
        for (l in risky.take(2)) signals += "Contains a link to ${l.host}, which ${l.reason}"
        if (upi) signals += "Asks for money to a UPI ID" else if (paymentAsk) signals += "Asks you to send or pay money"
        if (phone != null) signals += "Asks you to contact a private mobile number (XXXXXX${phone.takeLast(4)})"
        val devanagari = text.any { it in '\u0900'..'\u097F' && it !in "।॥" }
        if (devanagari) signals += DEVANAGARI
        if (arrest && !advice) signals.add(0, "Threatens arrest by 'police' or 'CBI' over a video call; real officers never do this (digital arrest scam)")
        if (secrecy) signals += "Tells you to keep it secret from family, a classic pressure trick"
        if (apk) signals.add(0, "Asks you to install an app file (.apk) from outside the Play Store; it can read your OTPs and take over your phone")
        if (receiveTrick) signals.add(0, "Says to scan a QR code or enter your UPI PIN to receive money; that only ever takes money out of your account")
        if (remoteApp != null) signals.add(0, "Asks you to install a screen-sharing app (${titled(remoteApp)}); scammers use it to watch and control your phone")

        // Rule layer, in the order of SMSDetector.predict
        val tScam = model.thresholdScam
        val tSusp = model.thresholdSuspicious
        var p = model.probability(raw)
        val rest = rx("URL_PATTERN").replace(text, " ")
        val unread = rx("UNREAD_SCRIPT").findAll(rest).count() > rx("READ_SCRIPT").findAll(rest).count()
        if (unread) {  // the model cannot read it
            p = if (risky.isNotEmpty() || phone != null && orgs.isNotEmpty()) tSusp else minOf(p, tSusp - 0.01)
        }
        val pressure = urgencyHits.isNotEmpty() || rewardHits.isNotEmpty() || hindiHits.isNotEmpty()
        val signs = pressure || orgs.isNotEmpty() || request || paymentAsk || upi || links.isNotEmpty()
        if (!signs && (devanagari || anyPhone == null && !rx("MASKED").containsMatchIn(raw) &&
                text.split(SPACES).count { it.isNotEmpty() } <= rules.getInt("short_chat_words"))) p = minOf(p, tSusp - 0.01)
        val neverGenuine = apk || remoteApp != null || receiveTrick
        if (neverGenuine) p = maxOf(p, tScam)
        if (arrest && !advice) p = maxOf(p, tScam)
        else if (secrecy && (pressure || orgs.isNotEmpty())) p = maxOf(p, tSusp)
        if (advice && !(risky.isNotEmpty() || paymentAsk || upi || neverGenuine || phone != null)) {
            p = minOf(p, tSusp - 0.01)
            signals = mutableListOf()
        }
        if (risky.isNotEmpty() && (pressure || orgs.isNotEmpty() || request)) p = maxOf(p, tScam)
        else if ((risky.isNotEmpty() || upi || phone != null) && pressure && (orgs.isNotEmpty() || request || paymentAsk)) p = maxOf(p, tScam)
        else if (paymentAsk && pressure) p = maxOf(p, tSusp)
        if (transactional.any { it.containsMatchIn(view) } && risky.isEmpty() && !paymentAsk && !(anyPhone != null && pressure) && !neverGenuine) {
            p = minOf(p, tSusp - 0.01)
            signals.removeAll { it.startsWith(TRUSTED_NAME) }
        }

        val officialLinks = links.isNotEmpty() && links.all { it.official && officialBrand(it.host) !in openPlatforms } &&
            rx("URL_PATTERN").findAll(text).none { '@' in it.value }
        if (officialLinks && !(upi || anyPhone != null || neverGenuine || arrest || secrecy || rx("SECRET_CODE").containsMatchIn(view))) {
            p = minOf(p, tSusp - 0.01)  // the only way to act on it is the organisation's own website
        }

        val (kind, header) = classifySender(sender)
        val wants = pressure || request || paymentAsk || risky.isNotEmpty() || upi || phone != null || neverGenuine
        val notSenders = if (kind == "header" || !wants) words("not_senders") else emptyList()
        val named = orgs.filter { o -> o !in notSenders && o.all { it in 'a'..'z' } && o.length >= 3 && o != "kyc" && o != "pan" }
        if (named.isNotEmpty()) {
            val names = named.take(2).joinToString(", ") { it.uppercase() }
            if (kind == "mobile") {
                p = maxOf(p, if (wants) tScam else tSusp)
                signals.add(0, "Sent from a personal number but names $names; banks and offices use registered sender IDs")
            } else if (kind == "header") {
                if (named.none { it.take(4) in header.lowercase() }) {
                    p = maxOf(p, tSusp)
                    signals.add(0, "The sender ID $header does not match $names, the name used in the message")
                } else if (!(risky.isNotEmpty() || paymentAsk || neverGenuine || arrest)) {
                    p = minOf(p, tSusp - 0.01)
                    signals.removeAll { it.startsWith(TRUSTED_NAME) }
                }
            }
        }

        if (p >= tScam && signals.none { it != DEVANAGARI }) {
            p = tScam - 1e-3
            signals.add(0, UNEXPLAINED)
        }
        val verdict = if (p >= tScam) "SCAM" else if (p >= tSusp) "SUSPICIOUS" else "SAFE"
        if (verdict == "SAFE") signals.retainAll { it.startsWith("Contains a link") }
        return Result(verdict, p, signals, unread)
    }

    /** Whether the message carries a one-time code. */
    fun hasCode(raw: String): Boolean {
        val text = MobileModel.cleanText(raw)
        return rx("OTP_WORDS").containsMatchIn(text) && rx("OTP_DIGITS").containsMatchIn(text)
    }

    /** What the message wants the person to do, for the warning's title. */
    enum class Lure { APP, LINK, CONTACT }

    fun lure(raw: String): Lure {
        val text = MobileModel.cleanText(raw)
        val view = MobileModel.unlookalike(text)
        return when {
            rx("APK_PATTERN").containsMatchIn(text) ||
                rx("REMOTE_ACCESS_APPS").containsMatchIn(view) && rx("INSTALL_WORDS").containsMatchIn(view) -> Lure.APP
            links(text).isNotEmpty() -> Lure.LINK
            else -> Lure.CONTACT
        }
    }

    /** One reason in the family's language ("hi", "hinglish" or "en"). */
    fun say(signal: String, lang: String): String {
        if (lang == "en") return signal
        for ((pattern, hi, hinglish) in translations) {
            val m = pattern.matchEntire(signal) ?: continue
            return m.groupValues.drop(1).foldIndexed(if (lang == "hi") hi else hinglish) { i, t, g -> t.replace("{${i + 1}}", g) }
        }
        return signal
    }

    /** What to do first, in the family's language. */
    fun firstStep(r: Result, lang: String): String = rules.getJSONObject("steps").getJSONArray(lang).getString(when {
        r.signals.any { it.startsWith("Asks you to install") } -> 2
        r.verdict == "SUSPICIOUS" -> 1
        else -> 0
    })

    // ---------------------------------------------------------------- senders and links

    /** ("header", core) for a registered sender ID such as VM-SBIINB, ("mobile", "") for a personal number, else ("", ""). */
    private fun classifySender(sender: String?): Pair<String, String> {
        val s = sender.orEmpty().trim().uppercase()
        val core = rx("SENDER_HEADER").find(s)?.groupValues?.get(1)
        return when {
            core != null && core.any { it in 'A'..'Z' } -> "header" to core
            rx("SENDER_MOBILE").containsMatchIn(s) -> "mobile" to ""
            else -> "" to ""
        }
    }

    private class Link(val host: String, val reason: String?, val weak: Boolean = false) { val official get() = reason == null }

    private fun links(text: String): List<Link> = rx("URL_PATTERN").findAll(text).mapNotNull { m ->
        val token = m.value.trimEnd('.', ',', ')')
        val host = host(token)
        if ('@' in token || '.' !in host) return@mapNotNull null
        val bare = host.removePrefix("www.")
        val brand = impersonated(host)
        when {
            isOfficial(host) -> Link(host, null)
            brand != null -> Link(host, "pretends to be ${brand.uppercase()} but is not an official ${brand.uppercase()} website")
            host in shorteners || host.startsWith("t.me") -> Link(host, "is a shortened or chat-group link that hides where it goes")
            registered(bare).second in suspiciousTlds || bare.substringAfterLast('.') in suspiciousTlds ->
                Link(host, "uses a cheap domain ending common in scams")
            isShared(bare) -> Link(host, "is hosted on a free website platform")
            Regex("[0-9]{1,3}(\\.[0-9]{1,3}){3}").matches(bare) -> Link(host, "is a raw IP address")
            else -> Link(host, "is not a known official website", weak = true)
        }
    }.toList()

    /** The host name of a link, like sanitize.safe_host. */
    private fun host(token: String): String {
        val rest = if ("://" in token) token.substringAfter("://") else token
        val netloc = rest.takeWhile { it != '/' && it != '?' && it != '#' }
        return netloc.substringBefore(':').lowercase().filter { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }.take(60)
    }

    /** (registered domain, its ending): "a.b.co.in" -> ("b.co.in", "co.in"). */
    private fun registered(host: String): Pair<String, String> {
        val labels = host.split(".").filter { it.isNotEmpty() }
        if (labels.size < 2) return host to labels.lastOrNull().orEmpty()
        val two = labels.takeLast(2).joinToString(".")
        return if (labels.size >= 3 && two in multiPartTlds) labels.takeLast(3).joinToString(".") to two else two to labels.last()
    }

    private fun under(host: String, domain: String) = host == domain || host.endsWith(".$domain")
    private fun isShared(host: String) = sharedHosting.any { under(host, it) }
    private fun officialBrand(host: String): String? = if (isShared(host)) null else
        official.firstOrNull { (_, domains) -> domains.any { under(host, it) } }?.first ?: restrictedEndings.firstOrNull { host.endsWith(it) }
    private fun isOfficial(host: String) = officialBrand(host) != null

    private fun impersonated(host: String): String? {
        if (isOfficial(host) || registered(host).first in allOfficial) return null
        val tokens = Regex("[a-z]+").findAll(host).map { it.value }.toList()
        val joined = tokens.joinToString("")
        return official.firstOrNull { (brand, _) ->
            if (brand.length <= 4) tokens.any { it == brand || it.startsWith(brand) && it.substring(brand.length) in glueWords } else brand in joined
        }?.first
    }

    /** Python's str.title() without spaces: "any desk" -> "AnyDesk". */
    private fun titled(s: String) = s.split(" ").joinToString("") { w -> w.lowercase().replaceFirstChar { it.uppercase() } }

    companion object {
        private val SPACES = Regex("[\\s\\u0085\\u00a0\\u2000-\\u200a\\u2028\\u2029\\u3000]+")
        const val UNEXPLAINED = "The wording resembles known scam messages, but no specific warning sign was found"
        private const val DEVANAGARI = "Written in Devanagari script"
        private const val TRUSTED_NAME = "Uses the name of a trusted organisation: "
        @Volatile private var cached: Detector? = null

        /** The detector from the app's files, loaded once (takes a few seconds); null if the files are missing. */
        fun get(ctx: Context): Detector? = cached ?: synchronized(this) {
            cached ?: try { read { ctx.assets.open("sms_model/$it") } } catch (e: Exception) { null }.also { cached = it }
        }

        /** Builds the detector from its exported files; [open] returns the file with the given name. */
        fun read(open: (String) -> InputStream) = Detector(MobileModel.read(open),
            JSONObject(open("rules.json").use { it.readBytes().toString(Charsets.UTF_8) }))

        private fun JSONArray.strings() = (0 until length()).map { getString(it) }
    }
}
