package `in`.shieldedge.companion

import android.content.Context
import org.json.JSONObject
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
 * Python's \w, \b, \s, \d are Unicode-aware, so every pattern here uses (?U).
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
    private val tokenRe = Regex(meta.getString("token_pattern").replace("(?u)", "(?U)"))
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
        for (raw in Regex("(?U)\\s\\s+").replace(doc.lowercase(), " ").split(Regex("(?U)\\s+")).filter { it.isNotEmpty() }) {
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
        fun load(context: Context): MobileModel? = try {
            val a = context.assets
            val meta = JSONObject(a.open("sms_model/meta.json").bufferedReader().readText())
            val vocab = JSONObject(a.open("sms_model/vocab.json").bufferedReader(Charsets.UTF_8).readText())
            fun table(o: JSONObject) = HashMap<String, Pair<Int, Float>>(o.length() * 2).apply {
                for (k in o.keys()) { val v = o.getJSONArray(k); put(k, Pair(v.getInt(0), v.getDouble(1).toFloat())) }
            }
            val n = meta.getInt("n_word") + meta.getInt("n_char")
            val bytes = a.open("sms_model/coef.f32").readBytes()
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer()
            val folds = meta.getJSONArray("folds").length()
            val coef = Array(folds) { FloatArray(n).also { buf.get(it) } }
            MobileModel(meta, table(vocab.getJSONObject("word")), table(vocab.getJSONObject("char")), coef)
        } catch (e: Exception) { null }

        // ---------------------------------------------------------------- text preparation (sms_detector.py)
        private val INVISIBLE = Regex("[\u00ad\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
        private val JOINER = Regex("(?<![\u0900-\u097F])[\u200c\u200d]|[\u200c\u200d](?![\u0900-\u097F])")
        private val WA_MARK = Regex("(?U)(?<![\\w*_~])[*_~]+(?=[^\\s*_~])|(?<=[^\\s*_~])[*_~]+(?![\\w*_~])")
        private val FORWARDED = Regex("(?im)^\\s*forwarded( many times)?\\s*$")
        private val SKIP_TOKEN = Regex("(?iU)://|www\\.|@[\\w\\-]+\\.[a-z]|\\.[a-z]{2,}\\b|^[Xx*]+\\d+$")
        private val UPI = Regex("(?iU)[\\w.\\-]+@(ok[a-z]+|upi|ybl|axl|paytm|ibl|apl|icici|sbi|hdfcbank|pthdfc|ptaxis|ptsbi|ptyes)\\b")
        private val M_EMAIL = Regex("(?U)\\b[\\w.\\-]+@[\\w\\-]+\\.[\\w.]+\\b")
        private val M_URL = Regex("(?iU)(https?://\\S+|www\\.\\S+|\\b[a-z0-9\\-]+(\\.[a-z0-9\\-]+)*\\.(com|in|net|org|xyz|top|co|uk|info|ly|me|io|biz|online|site|shop|click|link)(/\\S*)?)")
        private val M_PHONE = Regex("(?U)\\+?\\d[\\d\\s\\-]{8,}\\d")
        private val M_NUM = Regex("(?U)\\b\\d{5,}\\b")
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
            if (!Regex("[A-Za-z0-9@$]+").matches(core.ifEmpty { "-" })) return@joinToString tok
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
            t = Regex("(?U)[^\\w\\s?!₹.,\\-:/@ऀ-ॿ]").replace(t, " ")
            return t.trim()
        }
    }
}
