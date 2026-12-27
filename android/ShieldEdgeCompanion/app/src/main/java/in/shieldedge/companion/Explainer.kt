package `in`.shieldedge.companion

import android.app.ActivityManager
import android.content.Context
import org.json.JSONObject
import org.pytorch.executorch.extension.llm.LlmCallback
import org.pytorch.executorch.extension.llm.LlmGenerationConfig
import org.pytorch.executorch.extension.llm.LlmModule
import java.io.File

/**
 * Llama 3.2 1B explains a warning in plain English on the phone itself, through ExecuTorch. The same rules as on the
 * home device: it never sees the message, only the detector's reasons; it never decides; and an answer that adds a
 * link, a number or an organisation is thrown away. English only: this model cannot write safe Hindi (measured).
 */
class Explainer(private val detector: Detector) {

    /** [text] is null when Llama's answer failed the checks; [stats] is ExecuTorch's own timing (JSON). */
    data class Answer(val text: String?, val reply: String, val stats: String)

    private val reword by lazy { detector.pairs("llm_reword").map { (pattern, words) -> py(pattern) to words } }

    private fun prefix(r: Detector.Result) = detector.text(if (r.verdict == "SUSPICIOUS") "llm_unsure_prefix" else "llm_prefix")

    /** shieldedge/prompt_constructor.py; the parity tests compare every prompt. */
    fun prompt(r: Detector.Result): String {
        fun chat(role: String, text: String) = "<|start_header_id|>$role<|end_header_id|>\n\n$text"
        val signs = r.signals.map(::safe).map(::plain).filter { it.isNotEmpty() }.take(4).ifEmpty { listOf("Looks unusual compared with normal ones") }
        return "<|begin_of_text|>" + chat("system", detector.text("llm_system")) + "<|eot_id|>" +
            chat("user", "Warning signs:\n" + detector.text("llm_example_signs")) + "<|eot_id|>" + chat("assistant", detector.text("llm_example_answer")) + "<|eot_id|>" +
            chat("user", "Warning signs:\n" + signs.joinToString("\n") { "- $it" }) + "<|eot_id|>" + chat("assistant", prefix(r))
    }

    /** clean_llm_text() */
    fun clean(reply: String, prefix: String): String {
        val t = (prefix + reply).substringBefore("<|eot_id|>").replace(Regex("<\\|[^|]*\\|>"), " ").replace(Regex("[*#`_]+"), "")
            .replace(py("^\\s*(explanation|\\[explanation\\])\\s*:?\\s*", true), "").replace(py("\\s+"), " ").trim()
        val sentences = t.split(py("(?<=[.!?])\\s+"))
        return (if (t.isNotEmpty() && t.last() in ".!?") sentences else sentences.dropLast(1)).take(4).joinToString(" ").trim()
    }

    private fun stem(word: String) = if (word.length > 3) word.replace(STEM, "") else word
    private fun words(text: String) = detector.rx("LLM_WORD_RE").findAll(text.lowercase()).map { stem(it.value) }.toSet()

    /** unsupported_words(): Llama may use plain words and the detector's own, nothing else, so it cannot invent a fact. */
    private fun invents(text: String, signals: List<String>): Boolean {
        // A web address may be quoted whole, but its parts are the scammer's own words
        val host = detector.rx("LLM_HOST_RE")
        val supplied = (signals + signals.map(::plain)).joinToString(" ").lowercase()
        val hosts = host.findAll(supplied).map { it.value }.toSet()
        val found = words(host.replace(supplied, " "))
        val same = detector.lists("llm_same_as").filterKeys { stem(it) in found }.values.flatten()
        return !(found + detector.words("llm_plain_words").map(::stem) + same.map(::stem)).containsAll(words(host.replace(text.lowercase()) { if (it.value in hosts) " " else it.value }))
    }

    /** reword() */
    private fun plain(signal: String) = reword.firstNotNullOfOrNull { (pattern, words) -> pattern.matchEntire(signal)?.let { m ->
        m.groupValues.drop(1).foldIndexed(words) { i, w, group -> w.replace("{${i + 1}}", group) } } } ?: signal

    /** validate_explanation() */
    fun acceptable(text: String, signals: List<String>): Boolean {
        fun rx(name: String) = detector.rx("LLM_${name}_RE")
        val supplied = signals.joinToString(" ", " ").lowercase()
        val lower = text.lowercase()
        return text.length >= 25 && !invents(text, signals) && !rx("EMAIL").containsMatchIn(text) && !rx("META").containsMatchIn(text) &&
            rx("PHONE").findAll(text).all { it.value in supplied } && rx("URL").findAll(text).all { it.value.lowercase() in supplied } &&
            rx("ORG").findAll(lower).all { it.groupValues[1] in supplied || (it.groupValues[1] == "state bank" && "sbi" in supplied) } &&
            rx("CONTRADICT").findAll(lower).all { rx("HEDGE").containsMatchIn(lower.substring(maxOf(0, it.range.first - 40), it.range.first).split(py("[.!?]\\s")).last()) }
    }

    /** Takes seconds and about 1 GB of memory, so the model is loaded for one answer and closed again. */
    fun explain(ctx: Context, r: Detector.Result): Answer {
        val reply = StringBuilder()
        var pieces = 0
        var stats = ""
        var error: String? = null
        LlmModule(model(ctx).path, tokenizer(ctx).path, 0f).use { llm ->
            llm.load()
            llm.generate(prompt(r), LlmGenerationConfig.create().echo(false).maxNewTokens(MAX_TOKENS).temperature(0f).build(), object : LlmCallback {
                override fun onResult(result: String) { 
                    reply.append(result)
                    if (++pieces >= MAX_TOKENS || "<|eot_id|>" in reply) llm.stop()  // 1.7.0 does not keep to maxNewTokens
                }
                override fun onStats(stats_: String) { stats = stats_ }
                override fun onError(errorCode: Int, message: String) { error = "$errorCode: $message" }
            })
        }
        error?.let { throw IllegalStateException(it) }
        val text = clean(reply.toString(), prefix(r))
        return Answer(text.takeIf { acceptable(it, r.signals.map(::safe)) }, reply.toString(), stats)
    }

    companion object {
        private const val MAX_TOKENS = 96
        private val STEM = Regex("(ing|ed|es|s|e)$")
        /** Made by the app: Android does not let it read a folder that the cable tool made. */
        fun folder(ctx: Context) = File(ctx.getExternalFilesDir(null), "llama").apply { mkdirs() }
        private fun model(ctx: Context) = File(folder(ctx), "llama3_2_1b_int4.pte")
        private fun tokenizer(ctx: Context) = File(folder(ctx), "tokenizer.model")

        /** The model is copied on by cable (scripts/install_llama_usb.sh); phones under about 4 GB cannot hold it. */
        fun available(ctx: Context): Boolean {
            if (runCatching { Class.forName("org.pytorch.executorch.extension.llm.LlmModule", false, javaClass.classLoader) }.isFailure) return false  // normal app
            val memory = ActivityManager.MemoryInfo().also(ctx.getSystemService(ActivityManager::class.java)::getMemoryInfo)
            return memory.totalMem > 3_300_000_000 && model(ctx).canRead() && tokenizer(ctx).canRead()
        }

        /** safe_signal(): nothing in a reason may look like markup or a new line to the model. */
        private fun safe(signal: String) = signal.filterNot { Character.getType(it).toByte() in HIDDEN && it != ' ' }
            .replace(py("[^\\w\\s.,:;()%/+\\-@'&\u0900-\u097F]"), " ").replace(py("\\s+"), " ").trim().take(120)
        private val HIDDEN = setOf(Character.CONTROL, Character.FORMAT, Character.SURROGATE, Character.PRIVATE_USE, Character.UNASSIGNED,
            Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.SPACE_SEPARATOR)

        /** Tokens per second and times from ExecuTorch's own statistics. */
        fun speed(stats: String): String = runCatching {
            JSONObject(stats).run { "%.1f tok/s, first word %.1f s, total %.1f s".format(getDouble("decode_token_per_sec"),
                (getLong("first_token_ms") - getLong("inference_start_ms")) / 1000.0, (getLong("inference_end_ms") - getLong("inference_start_ms")) / 1000.0) }
        }.getOrDefault("")
    }
}
