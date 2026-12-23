package `in`.shieldedge.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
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

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        if (sbn.packageName !in WATCHED) return
        val extras = sbn.notification.extras
        val text = (extras.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: extras.getCharSequence(Notification.EXTRA_TEXT))
            ?.toString()?.trim().orEmpty()
        val sender = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
        if (text.length < 8 || !seen.add(text.hashCode())) return
        if (seen.size > 200) seen.remove(seen.first())
        worker.execute { check(text, sender) }
    }

    private fun check(text: String, sender: String?) {
        val prefs = Prefs(this)
        val v = ShieldEdgeClient(prefs).check(text, sender)
        when {
            v != null && (v.verdict == "SCAM" || v.verdict == "PHISHING") ->
                warn(title(prefs.lang), v.explanation, v.steps.firstOrNull())
            v == null -> {  // away from home: the full SMS model on the phone, plus the clear-cut rules
                val rule = LocalRules.reason(text)
                val model = model(this)
                when {
                    rule != null -> warn(title(prefs.lang), "Possible scam: it $rule.", null)
                    model != null && model.probability(text) >= model.thresholdScam ->
                        warn(title(prefs.lang), "This message reads like a known scam (checked on this phone).", null)
                }
            }
        }
    }

    private fun title(lang: String) = when (lang) {
        "hi" -> "⚠ धोखाधड़ी: लिंक न खोलें"
        "hinglish" -> "⚠ Scam: link na kholein"
        else -> "⚠ Scam: do not open the link"
    }

    private fun warn(title: String, text: String, step: String?) {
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
            .build()
        nm.notify(text.hashCode(), n)
    }

    companion object {
        const val CHANNEL = "scam_warnings"
        @Volatile private var cached: MobileModel? = null
        fun model(ctx: android.content.Context): MobileModel? =
            cached ?: synchronized(this) { cached ?: MobileModel.load(ctx.applicationContext).also { cached = it } }
        val WATCHED = setOf(
            "com.google.android.apps.messaging",   // Google Messages
            "com.samsung.android.messaging",        // Samsung Messages
            "com.android.mms", "com.miui.smsextra", // stock / Xiaomi
            "com.whatsapp", "com.whatsapp.w4b",     // WhatsApp, WhatsApp Business
            "org.telegram.messenger",
        )
    }
}
