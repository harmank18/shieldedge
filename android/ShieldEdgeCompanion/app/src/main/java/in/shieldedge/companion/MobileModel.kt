package `in`.shieldedge.companion

import android.content.Context
import org.json.JSONObject
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.Normalizer
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sqrt

/**
 * The full ShieldEdge SMS model on the phone, for when the home device is out of reach.
 * A line-by-line port of shieldedge/mobile_sms.py (tested equal to the trained scikit-learn model) and of the
 * text preparation in shieldedge/sms_detector.py. Files come from models/export_sms_mobile.py (assets/sms_model).
 * \w, \b, \s and \d mean different things in Python, desktop Java and Android (which also rejects Java's (?U) flag),
 * so patterns are written as in Python and py() spells those classes out.
 */
class MobileModel private constructor(
    private val meta: JSONObject,
    private val word: HashMap<String, Pair<Int, Float>>,
    private val char: HashMap<String, Pair<Int, Float>>,
    private val coef: Array<FloatArray>,
) {
    val thresholdScam = meta.getDouble("threshold_scam")
    private val maskLinks = meta.getBoolean("mask_links")
    private val nWord = meta.getInt("n_word")
    private val tokenRe = py(meta.getString("token_pattern").removePrefix("(?u)"))
    private val wordN = meta.getJSONArray("word_ngram").let { it.getInt(0)..it.getInt(1) }
    private val charN = meta.getJSONArray("char_ngram").let { it.getInt(0)..it.getInt(1) }

    /** Scam probability for raw SMS text, same as SMSDetector's model score. */
    fun probability(text: String): Double {
        val doc = preprocess(unlookalike(cleanText(text)), maskLinks)
        val x = HashMap<Int, Double>()
        x.putAll(tfidf(wordGrams(doc), word, 0))
        x.putAll(tfidf(charGrams(doc), char, nWord))
        val folds = meta.getJSONArray("folds")
        var sum = 0.0
        for (k in coef.indices) {
            val f = folds.getJSONObject(k)
            var d = f.getDouble("intercept")
            for ((i, v) in x) d += coef[k][i] * v
            sum += 1.0 / (1.0 + exp(f.getDouble("a") * d + f.getDouble("b")))
        }
        return sum / coef.size
    }

    private fun tfidf(counts: Map<String, Int>, vocab: HashMap<String, Pair<Int, Float>>, offset: Int): Map<Int, Double> {
        val feats = HashMap<Int, Double>()
        for ((term, tf) in counts) vocab[term]?.let { feats[offset + it.first] = (1.0 + ln(tf.toDouble())) * it.second }
        val norm = sqrt(feats.values.sumOf { it * it }).takeIf { it > 0 } ?: 1.0
        return feats.mapValues { it.value / norm }
    }

    private fun wordGrams(doc: String): Map<String, Int> {
        val tokens = tokenRe.findAll(doc.lowercase()).map { it.value }.toList()
        val grams = HashMap<String, Int>()
        for (n in wordN) for (i in 0..tokens.size - n) grams.merge(tokens.subList(i, i + n).joinToString(" "), 1, Int::plus)
        return grams
    }

    private fun charGrams(doc: String): Map<String, Int> {
        val grams = HashMap<String, Int>()
        for (raw in doc.lowercase().split(SPACES).filter { it.isNotEmpty() }) {
            val w = " $raw "
            for (n in charN) {
                var offset = 0
                grams.merge(w.substring(offset, minOf(offset + n, w.length)), 1, Int::plus)
                while (offset + n < w.length) {
                    offset += 1
                    grams.merge(w.substring(offset, minOf(offset + n, w.length)), 1, Int::plus)
                }
                if (offset == 0) break
            }
        }
        return grams
    }

    companion object {
        fun load(context: Context): MobileModel? =
            try { read { context.assets.open("sms_model/$it") } } catch (e: Exception) { null }

        /** Builds the model from its exported files; [open] returns the file with the given name. */
        fun read(open: (String) -> InputStream): MobileModel {
            fun json(name: String) = JSONObject(open(name).use { it.readBytes().toString(Charsets.UTF_8) })
            val meta = json("meta.json")
            val vocab = json("vocab.json")
            fun table(o: JSONObject) = HashMap<String, Pair<Int, Float>>(o.length() * 2).apply {
                for (k in o.keys()) { val v = o.getJSONArray(k); put(k, Pair(v.getInt(0), v.getDouble(1).toFloat())) }
            }
            val n = meta.getInt("n_word") + meta.getInt("n_char")
            val bytes = open("coef.f32").use { it.readBytes() }
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer()
            val folds = meta.getJSONArray("folds").length()
            val coef = Array(folds) { FloatArray(n).also { buf.get(it) } }
            return MobileModel(meta, table(vocab.getJSONObject("word")), table(vocab.getJSONObject("char")), coef)
        }

        // Python's character classes (str.isalnum plus "_", str.isspace, str.isdecimal)
        private const val W = "\\p{L}\\p{N}_"
        private const val S = "\\x09-\\x0D\\x1C-\\x20\\x85\\xA0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000"

        /** Compiles a Python pattern so that \w \s \S \d \b match exactly what they match in Python. */
        private fun py(pattern: String, vararg options: RegexOption): Regex {
            val out = StringBuilder()
            var inClass = false
            var i = 0
            while (i < pattern.length) {
                val c = pattern[i]
                if (c == '\\') {
                    val e = pattern[i + 1]
                    out.append(when (e) {
                        'w' -> if (inClass) W else "[$W]"
                        's' -> if (inClass) S else "[$S]"
                        'd' -> "\\p{Nd}"
                        'S' -> { require(!inClass); "[^$S]" }
                        'b' -> { require(!inClass); "(?:(?<![$W])(?=[$W])|(?<=[$W])(?![$W]))" }
                        else -> "\\$e"
                    })
                    i += 2
                    continue
                }
                if (c == '[') inClass = true else if (c == ']') inClass = false
                out.append(c)
                i++
            }
            return Regex(out.toString(), options.toSet())
        }

        // ---------------------------------------------------------------- text preparation (sms_detector.py)
        private val INVISIBLE = Regex("[\u00ad\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
        private val JOINER = Regex("(?<![\u0900-\u097F])[\u200c\u200d]|[\u200c\u200d](?![\u0900-\u097F])")
        private val SPACES = py("""\s+""")
        private val WA_MARK = py("""(?<![\w*_~])[*_~]+(?=[^\s*_~])|(?<=[^\s*_~])[*_~]+(?![\w*_~])""")
        // (?<![^\n]) and (?![^\n]) are Python's multi-line ^ and $: Java also stops at \r and \u0085
        private val FORWARDED = py("""(?<![^\n])\s*forwarded( many times)?\s*(?![^\n])""", RegexOption.IGNORE_CASE)
        private val SKIP_TOKEN = py("""://|www\.|@[\w\-]+\.[a-z]|\.[a-z]{2,}\b|^[Xx*]+\d+(?=\n?\z)""", RegexOption.IGNORE_CASE)
        private val UPI = py("""[\w.\-]+@(ok[a-z]+|upi|ybl|axl|paytm|ibl|apl|icici|sbi|hdfcbank|pthdfc|ptaxis|ptsbi|ptyes)\b""",
            RegexOption.IGNORE_CASE)
        private val M_EMAIL = py("""\b[\w.\-]+@[\w\-]+\.[\w.]+\b""")
        private val M_URL = py("""(https?://\S+|www\.\S+|\b[a-z0-9\-]+(\.[a-z0-9\-]+)*\.(com|in|net|org|xyz|top|co|uk|info|ly|me|io|biz|online|site|shop|click|link)(/\S*)?)""",
            RegexOption.IGNORE_CASE)
        private val M_PHONE = py("""\+?\d[\d\s\-]{8,}\d""")
        private val M_NUM = py("""\b\d{5,}\b""")
        private val NOT_KEPT = py("""[^\w\s?!₹.,\-:/@ऀ-ॿ]""")
        private val PLAIN_TOKEN = Regex("[A-Za-z0-9@\\$]+")
        private val MASK_TOKENS = mapOf("<URL>" to " xurlx ", "<PHONE_NUMBER>" to " xphonex ",
            "<EMAIL_ADDRESS>" to " xemailx ", "<NUMBER>" to " xnumx ")
        private val LOOKALIKE = mapOf('0' to 'o', '1' to 'i', '3' to 'e', '4' to 'a', '5' to 's', '7' to 't', '@' to 'a', '$' to 's')

        fun cleanText(text: String): String {
            var t = Normalizer.normalize(text, Normalizer.Form.NFKC)
            t = JOINER.replace(INVISIBLE.replace(t, ""), "")
            val sb = StringBuilder()
            var i = 0
            while (i < t.length) {  // drop emoji / pictographs (Unicode "So"), keep currency signs
                val cp = t.codePointAt(i)
                if (cp != 0xfe0e && cp != 0xfe0f) sb.append(if (Character.getType(cp) == Character.OTHER_SYMBOL.toInt()) " " else String(Character.toChars(cp)))
                i += Character.charCount(cp)
            }
            t = FORWARDED.replace(WA_MARK.replace(sb.toString(), ""), "")
            return Regex("[ \t]{2,}").replace(t, " ").trim()
        }

        fun unlookalike(text: String): String = text.split(" ").joinToString(" ") { tok ->
            if (SKIP_TOKEN.containsMatchIn(tok) || UPI.containsMatchIn(tok)) return@joinToString tok
            val core = tok.trim { it in ".,!?;:()\"'" }
            if (!PLAIN_TOKEN.matches(core.ifEmpty { "-" })) return@joinToString tok
            val letters = core.count { it.isLetter() }
            val odd = core.count { it in "013457@$" }
            if (letters < 2 || odd == 0 || odd >= letters || core.any { it.isDigit() && it !in "013457" }) tok
            else tok.replace(core, core.map { LOOKALIKE[it] ?: it }.joinToString(""))
        }

        fun preprocess(text: String, mask: Boolean): String {
            var t = text
            if (mask) {
                for ((k, v) in MASK_TOKENS) t = t.replace(k, v)
                t = M_EMAIL.replace(t, " xemailx ")
                t = M_URL.replace(t, " xurlx ")
                t = M_PHONE.replace(t, " xphonex ")
                t = M_NUM.replace(t, " xnumx ")
            }
            t = t.lowercase()
            t = NOT_KEPT.replace(t, " ")
            return t.trim()
        }
    }
}
