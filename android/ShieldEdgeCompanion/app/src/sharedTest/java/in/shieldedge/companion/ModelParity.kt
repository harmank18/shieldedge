package `in`.shieldedge.companion

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import java.io.InputStream
import kotlin.math.abs

/** Checks the Kotlin model against the text and scores the trained Python model produced (parity.json). */
object ModelParity {
    fun check(model: MobileModel, cases: InputStream) {
        val all = JSONArray(cases.use { it.readBytes().toString(Charsets.UTF_8) })
        assertTrue("only ${all.length()} cases", all.length() > 400)
        for (i in 0 until all.length()) {
            val c = all.getJSONObject(i)
            val text = c.getString("text")
            assertEquals("prepared text of: $text", c.getString("doc"),
                MobileModel.preprocess(MobileModel.unlookalike(MobileModel.cleanText(text)), true))
            val diff = abs(c.getDouble("probability") - model.probability(text))
            assertTrue("score is off by $diff for: $text", diff < 1e-6)
        }
    }
}
