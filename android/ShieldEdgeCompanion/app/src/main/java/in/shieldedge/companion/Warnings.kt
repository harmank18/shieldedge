package `in`.shieldedge.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context

/** Shows and withdraws the scam warnings. */
object Warnings {
    private const val CHANNEL = "scam_warnings"

    /** [sure] is a clear scam (red); otherwise the message only asks for care (amber). */
    fun show(ctx: Context, id: Int, sure: Boolean, lure: Detector.Lure, text: String, step: String?) {
        val nm = manager(ctx)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.channel_name),
            NotificationManager.IMPORTANCE_HIGH))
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
        nm.notify(id, Notification.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setColor(if (sure) 0xFFB3261E.toInt() else 0xFFB26A00.toInt())
            .setContentTitle(title)
            .setContentText(step ?: text)  // one line while folded: say what to do
            .setStyle(Notification.BigTextStyle().bigText(listOfNotNull(text, step, "1930").joinToString("\n")))
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .build())
    }

    fun withdraw(ctx: Context, id: Int) = manager(ctx).cancel(id)

    private fun manager(ctx: Context) = ctx.getSystemService(NotificationManager::class.java)
}
