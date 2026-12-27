package `in`.shieldedge.companion

import android.app.Notification
import android.os.Bundle

/** One message inside a notification. [time] tells a scam sent again later from an update of the same notification. */
data class Incoming(val text: String, val sender: String?, val time: Long) {
    companion object {
        private const val MIN_LENGTH = 8

        /**
         * Every message a notification carries. Chat apps (MessagingStyle) keep the unread messages of a conversation
         * in one notification, and its plain text is only the newest of them.
         */
        fun from(n: Notification): List<Incoming> {
            val title = n.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
            @Suppress("DEPRECATION")  // the typed getter needs Android 13
            val chat = n.extras.getParcelableArray(Notification.EXTRA_MESSAGES).orEmpty().filterIsInstance<Bundle>()
                .map { Incoming(it.getCharSequence("text").clean(), it.getCharSequence("sender")?.toString() ?: title, it.getLong("time")) }
            val lines = n.extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES).orEmpty()
                .map { Incoming(it.clean(), title, n.`when`) }
            val plain = Incoming((n.extras.getCharSequence(Notification.EXTRA_BIG_TEXT)
                ?: n.extras.getCharSequence(Notification.EXTRA_TEXT)).clean(), title, n.`when`)
            return chat.ifEmpty { lines.ifEmpty { listOf(plain) } }.filter { it.text.length >= MIN_LENGTH }
        }

        private fun CharSequence?.clean() = this?.toString()?.trim().orEmpty()
    }
}
