package `in`.shieldedge.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context

/** Shows and withdraws the scam warnings. */
object Warnings {
    private const val CHANNEL = "scam_warnings"
    private const val CODE_ID = 1930

    /** [sure] is a clear scam (red); otherwise the message only asks for care (amber). */
    fun show(ctx: Context, id: Int, sure: Boolean, lure: Detector.Lure, text: String, step: String?, why: Detector.Result? = null) {
        val title = when (Prefs(ctx).lang) {
            "hi" -> if (sure) "⚠ धोखाधड़ी: " + when (lure) {
                Detector.Lure.APP -> "ऐप इंस्टॉल न करें"
                Detector.Lure.LINK -> "लिंक न खोलें"
                Detector.Lure.CONTACT -> "कॉल या जवाब न करें"
            } else "सावधान: यह संदेश धोखाधड़ी हो सकता है"
            "hinglish" -> if (sure) "⚠ Scam: " + when (lure) {
                Detector.Lure.APP -> "app install na karein"
                Detector.Lure.LINK -> "link na kholein"
                Detector.Lure.CONTACT -> "call ya reply na karein"
            } else "Saavdhaan: yeh message scam ho sakta hai"
            else -> if (sure) "⚠ Scam: " + when (lure) {
                Detector.Lure.APP -> "do not install the app"
                Detector.Lure.LINK -> "do not open the link"
                Detector.Lure.CONTACT -> "do not call or reply"
            } else "Be careful: this message may be a scam"
        }
        // One line while folded: say what to do
        post(ctx, id, sure, title, step ?: text, listOfNotNull(text, step, "1930").joinToString("\n"), why)
    }

    /** A one-time code arrived while the person is on a call: the moment when callers ask for it. */
    fun codeDuringCall(ctx: Context) {
        val (title, text) = when (Prefs(ctx).lang) {
            "hi" -> "⚠ यह कोड कॉल पर किसी को न बताएँ" to
                "बैंक, पुलिस या कंपनी का कोई भी असली व्यक्ति कोड (OTP) नहीं माँगता। अगर कॉल करने वाला माँगे, तो फ़ोन काट दें।"
            "hinglish" -> "⚠ Yeh code call par kisi ko na batayein" to
                "Bank, police ya company ka koi bhi asli vyakti code (OTP) nahi maangta. Caller maange to phone kaat dein."
            else -> "⚠ Do not tell this code to the caller" to
                "No real bank, police or company employee asks for a code (OTP). If the caller asks for it, hang up."
        }
        post(ctx, CODE_ID, true, title, text, text + "\n1930")
    }

    private fun post(ctx: Context, id: Int, sure: Boolean, title: String, line: String, full: String, why: Detector.Result? = null) {
        val nm = manager(ctx)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.channel_name),
            NotificationManager.IMPORTANCE_HIGH))
        nm.notify(id, Notification.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setColor(if (sure) 0xFFB3261E.toInt() else 0xFFB26A00.toInt())
            .setContentTitle(title)
            .setContentText(line)
            .setStyle(Notification.BigTextStyle().bigText(full))
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .apply {
                if (why == null || why.signals.isEmpty() || !Explainer.available(ctx)) return@apply
                val open = PendingIntent.getActivity(ctx, id, ExplainActivity.intent(ctx, why), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                val label = when (Prefs(ctx).lang) { "hi" -> "समझाएँ"; "hinglish" -> "Samjhao"; else -> "Explain" }
                addAction(Notification.Action.Builder(null, label, open).build())
            }
            .build())
    }

    fun withdraw(ctx: Context, id: Int) = manager(ctx).cancel(id)

    private fun manager(ctx: Context) = ctx.getSystemService(NotificationManager::class.java)
}
