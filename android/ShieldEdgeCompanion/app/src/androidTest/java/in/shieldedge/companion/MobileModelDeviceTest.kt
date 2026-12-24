package `in`.shieldedge.companion

import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test

class MobileModelDeviceTest {
    @Test fun matchesTrainedModel() {
        val inst = InstrumentationRegistry.getInstrumentation()
        ModelParity.check(MobileModel.load(inst.targetContext)!!, inst.context.assets.open("parity.json"))
    }
}
