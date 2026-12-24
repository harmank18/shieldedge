package `in`.shieldedge.companion

import org.junit.Assert.assertEquals
import org.junit.Test

class ShieldEdgeClientTest {
    @Test fun onlyHomeAddresses() {
        for (a in listOf("http://192.168.1.50:8090", "https://10.0.2.2", "http://172.16.0.9:80", "http://shieldedge.local:8090"))
            assertEquals(a, true, ShieldEdgeClient.isPrivate(a))
        for (a in listOf("http://8.8.8.8", "http://evil.com", "http://192.168.1.50.evil.com", "http://192.168.1.50@evil.com", "http://172.32.0.1",
            "http://192.168.1", "ftp://192.168.1.50", "192.168.1.50", "", "http://999.1.1.1", "http://10.0.0.evil"))
            assertEquals(a, false, ShieldEdgeClient.isPrivate(a))
    }

    /** Computed with Python's hmac, as shieldedge/family.py does. */
    @Test fun proofMatchesTheServer() = assertEquals("dba23fcd1f8529369c583ac8165bc0abb8abf22206df6e75a0163bd61395a719",
        ShieldEdgeClient.proof("00ff".repeat(16), "0123456789abcdef0123456789abcdef"))
}
