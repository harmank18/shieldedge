package `in`.shieldedge.companion

import android.app.Notification
import android.app.Person
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Test

class IncomingTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext
    private val scam = "Your KYC is blocked, verify at sbi-kyc.xyz"
    private fun builder() = Notification.Builder(ctx, "test").setContentTitle("Family group").setWhen(5)

    @Test fun readsEveryMessageOfAChat() {
        val me = Person.Builder().setName("Me").build()
        val stranger = Person.Builder().setName("+91 98230 12938").build()
        val n = builder().setStyle(Notification.MessagingStyle(me)
            .addMessage(scam, 10, stranger).addMessage("ok", 20, stranger).addMessage("Please hurry up", 30, stranger)).build()
        assertEquals(listOf(Incoming(scam, "+91 98230 12938", 10), Incoming("Please hurry up", "+91 98230 12938", 30)), Incoming.from(n))
    }

    @Test fun readsInboxLines() =
        assertEquals(listOf(scam), Incoming.from(builder().setStyle(Notification.InboxStyle().addLine("Hi").addLine(scam)).build()).map { it.text })

    @Test fun prefersTheLongText() {
        val n = builder().setContentText("Your KYC is…").setStyle(Notification.BigTextStyle().bigText(scam)).build()
        assertEquals(listOf(Incoming(scam, "Family group", 5)), Incoming.from(n))
    }

    @Test fun ignoresEmptyNotifications() = assertEquals(emptyList<Incoming>(), Incoming.from(builder().build()))
}
