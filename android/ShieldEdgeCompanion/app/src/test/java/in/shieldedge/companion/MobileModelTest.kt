package `in`.shieldedge.companion

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class MobileModelTest {
    @Test fun matchesPython() = ModelParity.check({ File("src/main/assets/sms_model", it).inputStream() },
        File("src/sharedTest/assets/parity.json").inputStream(), File("src/sharedTest/assets/replies.json").inputStream())

    @Test fun oneTimeCodes() {
        val d = Detector.read { File("src/main/assets/sms_model", it).inputStream() }
        for (text in listOf("123456 is your OTP for SBI transaction of Rs.5,000", "Your WhatsApp code: 123-456", "आपका ओटीपी 482913 है",
            "Use verification code 4821 to log in"))
            assertEquals(text, true, d.hasCode(text))
        for (text in listOf("Never share your OTP with anyone", "Rs 2,500.00 debited from A/c XX4521", "Kal 5 baje aana", "OTP help: call 9823012938"))
            assertEquals(text, false, d.hasCode(text))
    }

    /** The warning's title says what not to do, so it must fit the scam. */
    @Test fun lureFitsTheScam() {
        val d = Detector.read { File("src/main/assets/sms_model", it).inputStream() }
        for ((text, lure) in mapOf(
            "Your electricity will be disconnected tonight. Call electricity officer 9823012938" to Detector.Lure.CONTACT,
            "SBI KYC expired, update at http://sbi-kyc.top" to Detector.Lure.LINK,
            "Shaadi ka card bheja hai! Wedding_Invitation_Card.apk" to Detector.Lure.APP,
            "Refund ke liye AnyDesk app download karein" to Detector.Lure.APP,
        )) assertEquals(text, lure, d.lure(text))
    }
}
