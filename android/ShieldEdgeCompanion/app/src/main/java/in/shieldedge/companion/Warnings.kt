package `in`.shieldedge.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context

/** Shows and withdraws the scam warnings. */
object Warnings {
    private const val CHANNEL = "scam_warnings"

    /** [sure] is a clear scam (red); otherwise the message only asks for care (amber). */
    fun show(ctx: Context, id: Int, sure: Boolean, text: String, step: String?) {
        val nm = manager(ctx)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.channel_name),
            NotificationManager.IMPORTANCE_HIGH))
        val title = when (Prefs(ctx).lang) {
            "hi" -> if (sure) "⚠ धोखाधड़ी: लिंक न खोलें" else "सावधान: यह संदेश धोखाधड़ी हो सकता है"
            "hinglish" -> if (sure) "⚠ Scam: link na kholein" else "Saavdhaan: yeh message scam ho sakta hai"
            else -> if (sure) "⚠ Scam: do not open the link" else "Be careful: this message may be a scam"
        }
        nm.notify(id, Notification.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setColor(if (sure) 0xFFB3261E.toInt() else 0xFFB26A00.toInt())
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(listOfNotNull(text, step, "1930").joinToString("\n")))
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .build())
    }

    fun withdraw(ctx: Context, id: Int) = manager(ctx).cancel(id)

    private fun manager(ctx: Context) = ctx.getSystemService(NotificationManager::class.java)
}
