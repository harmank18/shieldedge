package `in`.shieldedge.companion

import android.content.pm.ApplicationInfo
import android.content.res.Resources
import android.media.AudioManager
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.util.concurrent.Executors

/**
 * Checks every new SMS / WhatsApp notification and warns at once when it is a scam,
 * before the person opens the message or taps its link.
 */
class ScamListener : NotificationListenerService() {

    private val worker = Executors.newSingleThreadExecutor()
    /**
     * Android 15 and later show apps like this one a fixed sentence in place of any message with a one-time code.
     * So a hidden message means a code arrived; its text, and any scam in it, cannot be checked.
     */
    private val hidden by lazy {
        Resources.getSystem().run {
            getIdentifier("redacted_notification_message", "string", "android").takeIf { it != 0 }?.let(::getString)
        }
    }
    private val seen = LinkedHashSet<Int>()

    /** Loading the model takes a few seconds; do it now so the first warning is not late. */
    override fun onListenerConnected() { worker.execute { Detector.get(this) } }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        // Debug builds also check notifications posted with "adb shell cmd notification post", for testing
        val fromAdb = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 && sbn.packageName == "com.android.shell"
        if (sbn.packageName !in SMS_APPS && sbn.packageName !in CHAT_APPS && !fromAdb) return
        for (m in Incoming.from(sbn.notification)) {
            if (!seen.add(31 * m.text.hashCode() + m.time.hashCode())) continue
            if (seen.size > 200) seen.remove(seen.first())
            // Personal numbers are normal in chat apps, so only SMS senders say something about a message
            val sender = m.sender.takeIf { sbn.packageName !in CHAT_APPS }
            worker.execute { check(m.text, sender) }
        }
    }

    /** The phone's own check takes milliseconds, so it warns first; the home device's fuller answer then replaces it. */
    private fun check(text: String, sender: String?) {
        val prefs = Prefs(this)
        val lang = prefs.lang
        val id = text.hashCode()
        val detector = Detector.get(this)
        if ((text == hidden || detector?.hasCode(text) == true) && onCall()) Warnings.codeDuringCall(this)
        if (text == hidden) return
        val lure = detector?.lure(text) ?: Detector.Lure.LINK
        val found = detector?.check(text, sender)
        val here = detector?.let { d ->
            found!!.also { r ->
                if (r.level != Detector.Level.QUIET) Warnings.show(this, id, r.level == Detector.Level.SCAM, lure,
                    r.signals.take(2).joinToString("\n") { d.say(it, lang) }, d.firstStep(r, lang), r)
            }.level
        } ?: Detector.Level.QUIET
        val home = ShieldEdgeClient(prefs).check(text, sender) ?: return  // away from home
        when (home.verdict) {
            "SCAM", "PHISHING" -> Warnings.show(this, id, true, lure, home.explanation, home.steps.firstOrNull(), found)
            // Unsure: keep it amber if the phone also saw something, otherwise stay quiet as on the family page
            "SUSPICIOUS" -> if (here != Detector.Level.QUIET) Warnings.show(this, id, false, lure, home.explanation, home.steps.firstOrNull(), found)
            "SAFE" -> if (here != Detector.Level.QUIET) Warnings.withdraw(this, id)
        }
    }

    /** During a phone call, or an internet call (WhatsApp, video). Needs no permission and says nothing about who calls. */
    private fun onCall() = getSystemService(AudioManager::class.java).mode.let {
        it == AudioManager.MODE_IN_CALL || it == AudioManager.MODE_IN_COMMUNICATION
    }

    private companion object {
        val SMS_APPS = setOf(
            "com.google.android.apps.messaging",    // Google Messages
            "com.samsung.android.messaging",        // Samsung Messages
            "com.android.messaging",                // stock Android
            "com.android.mms", "com.miui.smsextra", // older stock / Xiaomi
            "com.oneplus.mms", "com.truecaller",    // OnePlus; Truecaller is the SMS app on many Indian phones
        )
        val CHAT_APPS = setOf("com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger")
    }
}
