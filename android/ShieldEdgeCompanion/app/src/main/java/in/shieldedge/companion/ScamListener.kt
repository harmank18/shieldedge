package `in`.shieldedge.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.pm.ApplicationInfo
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.util.concurrent.Executors

/**
 * Checks every new SMS / WhatsApp notification and warns at once when it is a scam,
 * before the person opens the message or taps its link.
 */
class ScamListener : NotificationListenerService() {

    private val worker = Executors.newSingleThreadExecutor()
    private val seen = LinkedHashSet<Int>()

    /** Loading the model takes a few seconds; do it now so the first warning is not late. */
    override fun onListenerConnected() { worker.execute { model(this) } }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        // Debug builds also check notifications posted with "adb shell cmd notification post", for testing
        val fromAdb = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 && sbn.packageName == "com.android.shell"
        if (sbn.packageName !in WATCHED && !fromAdb) return
        val extras = sbn.notification.extras
        val text = (extras.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: extras.getCharSequence(Notification.EXTRA_TEXT))
            ?.toString()?.trim().orEmpty()
        val sender = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
        if (text.length < 8 || !seen.add(text.hashCode())) return
        if (seen.size > 200) seen.remove(seen.first())
        worker.execute { check(text, sender) }
    }

    /** The phone's own check takes milliseconds, so it warns first; the home device's fuller answer then replaces it. */
    private fun check(text: String, sender: String?) {
        val prefs = Prefs(this)
        val id = text.hashCode()
        val rule = LocalRules.reason(text)
        val scamHere = rule != null || model(this)?.let { it.probability(text) >= it.thresholdScam } == true
        if (scamHere) warn(id, title(prefs.lang), LocalRules.explain(rule, prefs.lang), LocalRules.firstStep(prefs.lang))
        val v = ShieldEdgeClient(prefs).check(text, sender) ?: return  // away from home
        if (v.verdict == "SCAM" || v.verdict == "PHISHING") warn(id, title(prefs.lang), v.explanation, v.steps.firstOrNull())
        else if (scamHere) getSystemService(NotificationManager::class.java).cancel(id)
    }

    private fun title(lang: String) = when (lang) {
        "hi" -> "⚠ धोखाधड़ी: लिंक न खोलें"
        "hinglish" -> "⚠ Scam: link na kholein"
        else -> "⚠ Scam: do not open the link"
    }

    private fun warn(id: Int, title: String, text: String, step: String?) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.channel_name),
            NotificationManager.IMPORTANCE_HIGH))
        val body = listOfNotNull(text, step, "1930").joinToString("\n")
        val n = Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .build()
        nm.notify(id, n)
    }

    companion object {
        const val CHANNEL = "scam_warnings"
        @Volatile private var cached: MobileModel? = null
        fun model(ctx: android.content.Context): MobileModel? =
            cached ?: synchronized(this) { cached ?: MobileModel.load(ctx.applicationContext).also { cached = it } }
        val WATCHED = setOf(
            "com.google.android.apps.messaging",   // Google Messages
            "com.samsung.android.messaging",        // Samsung Messages
            "com.android.messaging",                // stock Android
            "com.android.mms", "com.miui.smsextra", // older stock / Xiaomi
            "com.whatsapp", "com.whatsapp.w4b",     // WhatsApp, WhatsApp Business
            "org.telegram.messenger",
        )
    }
}
