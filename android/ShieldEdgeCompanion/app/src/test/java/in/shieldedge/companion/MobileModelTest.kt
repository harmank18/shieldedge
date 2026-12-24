package `in`.shieldedge.companion

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class MobileModelTest {
    @Test fun matchesPython() = ModelParity.check({ File("src/main/assets/sms_model", it).inputStream() },
        File("src/sharedTest/assets/parity.json").inputStream())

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
