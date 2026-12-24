package `in`.shieldedge.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context

/** Shows and withdraws the scam warnings. */
object Warnings {
    private const val CHANNEL = "scam_warnings"

    fun show(ctx: Context, id: Int, text: String, step: String?) {
        val nm = manager(ctx)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.channel_name),
            NotificationManager.IMPORTANCE_HIGH))
        val title = when (Prefs(ctx).lang) {
            "hi" -> "⚠ धोखाधड़ी: लिंक न खोलें"
            "hinglish" -> "⚠ Scam: link na kholein"
            else -> "⚠ Scam: do not open the link"
        }
        nm.notify(id, Notification.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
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
