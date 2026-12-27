package `in`.shieldedge.companion

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Opened by "Explain" on a warning: the reasons at once, then Llama's explanation when it is ready and has passed the checks. */
class ExplainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val lang = Prefs(this).lang
        fun say(hi: String, hinglish: String, en: String) = when (lang) { "hi" -> hi; "hinglish" -> hinglish; else -> en }
        val pad = (20 * resources.displayMetrics.density).toInt()
        val page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
        fun line(t: String, size: Float) = TextView(this).apply { text = t; textSize = size; setTextColor(0xFF1B1B1F.toInt()); setPadding(0, 0, 0, pad); setTextIsSelectable(true) }.also(page::addView)
        title = say("यह चेतावनी क्यों?", "Yeh warning kyun?", "Why this warning?")
        setContentView(ScrollView(this).apply { fitsSystemWindows = true; addView(page) })

        val r = Detector.Result(intent.getStringExtra("verdict") ?: return finish(), intent.getDoubleExtra("score", 0.0),
            intent.getStringArrayListExtra("signals") ?: return finish())
        val reasons = line("…", 20f)
        val answer = line(say("Llama इसी फ़ोन पर सोच रहा है। इसमें थोड़ा समय लगता है।", "Llama isi phone par soch raha hai. Isme thoda time lagta hai.",
            "Llama is thinking on this phone. This takes a moment."), 20f)
        val note = line("", 14f)
        Thread {
            val detector = Detector.get(this) ?: return@Thread
            val shown = r.signals.joinToString("\n") { "• " + detector.say(it, lang) } + "\n\n" + detector.firstStep(r, lang)
            runOnUiThread { reasons.text = shown }
            // One at a time: two copies of the model would not fit in memory
            val a = synchronized(ExplainActivity::class.java) {
                if (isDestroyed) return@Thread
                try { Explainer(detector).explain(applicationContext, r) } catch (e: Throwable) { Log.w("ShieldEdge", "Llama did not run", e); null }
            }
            runOnUiThread {
                answer.text = a?.text ?: say("Llama अभी कुछ भरोसेमंद नहीं बता पाया। ऊपर दिए कारण सही हैं।",
                    "Llama abhi kuch bharosemand nahi bata paya. Upar diye kaaran sahi hain.", "Llama had nothing reliable to add. The reasons above still hold.")
                if (a?.text != null) note.text = say("Llama 3.2 1B ने इसी फ़ोन पर अंग्रेज़ी में लिखा", "Llama 3.2 1B ne isi phone par English mein likha",
                    "Written by Llama 3.2 1B on this phone") + "\n" + Explainer.speed(a.stats)
            }
        }.start()
    }

    companion object {
        /** Carries the detector's reasons, never the message. */
        fun intent(ctx: Context, r: Detector.Result): Intent = Intent(ctx, ExplainActivity::class.java)
            .putExtra("verdict", r.verdict).putExtra("score", r.score).putStringArrayListExtra("signals", ArrayList(r.signals))
    }
}
