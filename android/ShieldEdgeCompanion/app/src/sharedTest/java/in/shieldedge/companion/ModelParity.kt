package `in`.shieldedge.companion

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import java.io.InputStream
import kotlin.math.abs

/** Checks the phone's detector against the text, scores, verdicts and reasons the Python detector produced (parity.json). */
object ModelParity {
    fun check(open: (String) -> InputStream, cases: InputStream, replies: InputStream) {
        val model = MobileModel.read(open)
        val detector = Detector.read(open)
        val explainer = Explainer(detector)
        val all = JSONArray(cases.use { it.readBytes().toString(Charsets.UTF_8) })
        assertTrue("only ${all.length()} cases", all.length() > 700)
        val wrong = mutableListOf<String>()
        for (i in 0 until all.length()) {
            val c = all.getJSONObject(i)
            val text = c.getString("text")
            fun same(what: String, expected: Any?, actual: Any?) { if (expected != actual) wrong += "$what of <$text>\n  $expected\n  $actual" }
            same("prepared text", c.getString("doc"), MobileModel.preprocess(MobileModel.unlookalike(MobileModel.cleanText(text)), true))
            val diff = abs(c.getDouble("probability") - model.probability(text))
            if (diff >= 1e-6) wrong += "score of <$text> is off by $diff"
            val r = detector.check(text, if (c.isNull("sender")) null else c.getString("sender"))
            same("verdict", c.getString("verdict"), r.verdict)
            same("unread", c.getBoolean("unread"), r.unread)
            if (abs(c.getDouble("score") - r.score) > 1e-4) wrong += "final score of <$text>: ${c.getDouble("score")} ${r.score}"
            if (!c.isNull("prompt")) same("Llama prompt", c.getString("prompt"), explainer.prompt(r))
            for (lang in listOf("en", "hi", "hinglish")) {
                val signals = c.getJSONObject("signals").getJSONArray(lang)
                same("reasons ($lang)", (0 until signals.length()).map { signals.getString(it) }, r.signals.map { detector.say(it, lang) })
            }
        }
        val answers = JSONArray(replies.use { it.readBytes().toString(Charsets.UTF_8) })
        for (i in 0 until answers.length()) answers.getJSONObject(i).run {
            val signals = getJSONArray("signals").let { a -> (0 until a.length()).map { a.getString(it) } }
            val text = explainer.clean(getString("reply"), detector.text("llm_prefix"))
            if (text != getString("clean") || explainer.acceptable(text, signals) != getBoolean("ok")) wrong += "Llama answer <${getString("reply")}>: <$text>"
        }
        assertEquals("${wrong.size} differences:\n" + wrong.take(8).joinToString("\n"), 0, wrong.size)
    }
}
