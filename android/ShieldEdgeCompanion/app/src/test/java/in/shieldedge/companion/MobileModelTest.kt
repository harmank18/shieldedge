package `in`.shieldedge.companion

import org.junit.Test
import java.io.File

class MobileModelTest {
    @Test fun matchesTrainedModel() =
        ModelParity.check(MobileModel.read { File("src/main/assets/sms_model", it).inputStream() },
            File("src/sharedTest/assets/parity.json").inputStream())
}
