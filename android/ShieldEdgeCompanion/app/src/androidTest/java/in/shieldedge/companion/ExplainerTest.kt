package `in`.shieldedge.companion

import android.os.Debug
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Runs the real Llama model. Skipped unless scripts/install_llama_usb.sh has copied it to the phone. */
class ExplainerTest {
    @Test fun explainsRealScams() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        assumeTrue(Explainer.available(ctx))
        val detector = Detector.get(ctx)!!
        var accepted = 0
        for (text in listOf("Your SBI account will be blocked today. Update KYC at http://sbi-kyc-help.xyz",
            "Your electricity will be disconnected tonight. Call electricity officer 9823012938 immediately",
            "Shaadi ka card bheja hai! Wedding_Invitation_Card.apk",
            "This is CBI officer Sharma. A parcel in your name has drugs. Stay on video call and do not tell anyone.",
            "Your refund of Rs 4,999 is ready. Scan the QR and enter UPI PIN to receive the money: refund.desk@ybl",
            "Congratulations! Your number won Rs 25,00,000 in KBC lucky draw. WhatsApp 7019283746 to claim.",
            "Part time job! Like YouTube videos and earn Rs 3000 daily. Join Telegram t.me/earn-daily-91 now",
            "Refund ke liye AnyDesk app download karein aur 9 digit code batayein")) {
            val a = Explainer(detector).explain(ctx, detector.check(text, null))
            Log.i("ShieldEdgeLlama", "${Explainer.speed(a.stats)} | ${Debug.getPss() / 1024} MB after | ${a.stats} | accepted=${a.text != null} | ${a.reply}")
            assertTrue(a.stats, a.reply.length > 25 && a.stats.isNotEmpty())
            if (a.text != null) accepted++
        }
        assertTrue("only $accepted of 8 answers passed the checks", accepted >= 3)
    }
}
