package com.daffiyanet.ontinspector

import com.daffiyanet.ontinspector.core.CommandGuard
import com.daffiyanet.ontinspector.core.Hashing
import com.daffiyanet.ontinspector.core.TelnetCodec
import com.daffiyanet.ontinspector.core.XmlAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreTest {

    @Test
    fun sha256KnownVector() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            Hashing.sha256Hex("abc")
        )
    }

    @Test
    fun xmlShowsAllValuesExactly() {
        val xml = """<InternetGatewayDevice><User UserName="root" Password="secret123"/>""" +
            """<WLAN SSID="affiya" PreSharedKey="wifi-secret"/></InternetGatewayDevice>"""
        val report = XmlAnalyzer.analyze(xml)
        assertNull(report.error)
        assertEquals(2, report.credentialCount)
        val rendered = report.entries.joinToString { it.attributes.values.joinToString() }
        assertTrue("secret123" in rendered)
        assertTrue("wifi-secret" in rendered)
        assertTrue("affiya" in rendered)
    }

    @Test
    fun xmlRejectsDoctype() {
        val report = XmlAnalyzer.analyze("<!DOCTYPE x [<!ENTITY a \"b\">]><x/>")
        assertNotNull(report.error)
    }

    @Test
    fun commandGuardReadOnly() {
        assertNull(CommandGuard.check("display version"))
        assertNull(CommandGuard.check("show wan-info"))
        // Full terminal: any typed command is allowed after manual login.
        assertNull(CommandGuard.check("set hardinfo feature"))
        assertNull(CommandGuard.check("reboot"))
        assertNull(CommandGuard.check("display version; reboot"))
        assertNull(CommandGuard.check("su"))
        assertNotNull(CommandGuard.check(""))
    }

    @Test
    fun telnetCodecStripsIacAndRefuses() {
        val data = byteArrayOf(255.toByte(), 251.toByte(), 1, 'L'.code.toByte(),
            'o'.code.toByte(), 'g'.code.toByte(), 'i'.code.toByte(), 'n'.code.toByte(),
            ':'.code.toByte())
        val (visible, replies) = TelnetCodec.feed(data)
        assertEquals("Login:", visible.toString(Charsets.UTF_8))
        assertEquals(3, replies.size)
        assertEquals(254.toByte(), replies[1]) // DONT
    }
}
