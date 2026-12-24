package `in`.shieldedge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalRulesTest {
    private val examples = listOf(
        "Shaadi ka card: Wedding_Invitation_Card.apk",
        "Install AnyDesk to get your refund",
        "You are under digital arrest, CBI officer will call",
        "Your KYC is blocked, verify at sbi-kyc.xyz",
        "Scan this QR to receive your cashback",
    )

    @Test fun everyReasonIsExplainedInHindiAndHinglish() {
        val reasons = examples.map { LocalRules.reason(it).also { r -> assertNotNull(it, r) }!! }
        assertEquals("one example per rule", reasons.size, reasons.toSet().size)
        assertEquals("a translation for each rule and for the model", reasons.size + 1, LocalRules.TRANSLATED.size)
        for (r in reasons + null) {
            assertTrue(LocalRules.explain(r, "hi").any { it in '\u0900'..'\u097F' })
            assertTrue(LocalRules.explain(r, "hinglish").startsWith("Yeh message"))
        }
    }
}
