package `in`.shieldedge.companion

import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test

class MobileModelDeviceTest {
    @Test fun matchesPython() {
        val inst = InstrumentationRegistry.getInstrumentation()
        ModelParity.check({ inst.targetContext.assets.open("sms_model/$it") }, inst.context.assets.open("parity.json"), inst.context.assets.open("replies.json"))
    }
}
