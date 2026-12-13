package com.daffiyanet.ontinspector

import com.daffiyanet.ontinspector.core.AccountStore
import com.daffiyanet.ontinspector.core.CommandCatalog
import com.daffiyanet.ontinspector.core.fromHex
import com.daffiyanet.ontinspector.core.toHex
import com.daffiyanet.ontinspector.core.CommandGuard
import com.daffiyanet.ontinspector.core.ConfigReader
import com.daffiyanet.ontinspector.core.Hashing
import com.daffiyanet.ontinspector.core.LanDevices
import com.daffiyanet.ontinspector.core.TelnetCodec
import com.daffiyanet.ontinspector.core.Updater
import com.daffiyanet.ontinspector.core.XmlAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreTest {

    @Test
    fun sessionTokenHashVector() {
        // Only the hash is stored in SQLite; raw token never persisted there.
        assertEquals(
            "229dfca6c2b1fe88bae75f2bddc51a853aa9f699ad6341286e148afb0d4901d1",
            AccountStore.tokenHash("token-uji")
        )
    }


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
    fun configReaderPlainXmlAndFiberHomeAndZte() {
        val xml = "<Root><User UserName=\"telecomadmin\" Password=\"$2secret\"/></Root>"
        val plain = ConfigReader.read(xml.toByteArray(), "huawei")
        assertTrue("telecomadmin" in plain.text)
        assertTrue("$2secret" in plain.text)

        // FiberHome usrconfig: XOR 0x27 -> gzip -> tar(usrconfig_conf)
        val uci = "option password 'pppoe-secret'\n".toByteArray()
        val tar = ByteArray(1024)
        "usrconfig_conf".toByteArray().copyInto(tar)
        uci.size.toString(8).padStart(11, '0').toByteArray()
            .copyInto(tar, 124)
        uci.copyInto(tar, 512)
        val gz = java.io.ByteArrayOutputStream().also { out ->
            java.util.zip.GZIPOutputStream(out).use { it.write(tar) }
        }.toByteArray()
        val xored = ByteArray(gz.size) { i ->
            ((gz[i].toInt() and 0xFF) xor ((0x27 + i) and 0xFF)).toByte()
        }
        val fh = ConfigReader.read(xored, "fiberhome")
        assertEquals("FiberHome", fh.brand)
        assertTrue("pppoe-secret" in fh.text)

        // ZTE/Nokia .cfg: 20-byte header + zlib XML
        val deflater = java.util.zip.Deflater()
        deflater.setInput(xml.toByteArray())
        deflater.finish()
        val buf = ByteArray(512)
        val n = deflater.deflate(buf)
        val cfg = ByteArray(20) + buf.copyOf(n)
        val zte = ConfigReader.read(cfg, "zte")
        assertTrue("telecomadmin" in zte.text)
    }

    @Test
    fun configReaderPeAnalysis() {
        val data = ByteArray(0x600)
        data[0] = 'M'.code.toByte(); data[1] = 'Z'.code.toByte()
        fun put32(off: Int, v: Long) {
            for (i in 0..3) data[off + i] = ((v shr (8 * i)) and 0xFF).toByte()
        }
        fun put16(off: Int, v: Int) {
            data[off] = (v and 0xFF).toByte()
            data[off + 1] = ((v shr 8) and 0xFF).toByte()
        }
        val peOff = 0x80
        put32(0x3C, peOff.toLong())
        data[peOff] = 'P'.code.toByte(); data[peOff + 1] = 'E'.code.toByte()
        val coff = peOff + 4
        put16(coff, 0x8664); put16(coff + 2, 1)
        put32(coff + 4, 1700000000)
        put16(coff + 16, 240); put16(coff + 18, 0x2022)
        val opt = coff + 20
        put16(opt, 0x20B)
        put32(opt + 16, 0x1000)
        put32(opt + 24, 0); put32(opt + 28, 0x140000000L shr 32)
        put16(opt + 68, 3)
        put32(opt + 108, 16)
        put32(opt + 112 + 8, 0x1100); put32(opt + 112 + 12, 40)
        val sec = opt + 240
        ".text".toByteArray().copyInto(data, sec)
        put32(sec + 8, 0x400); put32(sec + 12, 0x1000)
        put32(sec + 16, 0x400); put32(sec + 20, 0x200)
        put32(0x300, 0x1140); put32(0x300 + 12, 0x1180); put32(0x300 + 16, 0x1140)
        put32(0x340, 0x1190); put32(0x344, 0)
        "KERNEL32.dll".toByteArray().copyInto(data, 0x380)
        "CreateFileA".toByteArray().copyInto(data, 0x392)
        "PyInstaller".toByteArray().copyInto(data, 0x3C0)
        val doc = ConfigReader.read(data, "auto")
        assertEquals("Windows PE", doc.brand)
        assertTrue("KERNEL32.dll" in doc.text)
        assertTrue("CreateFileA" in doc.text)
        assertTrue("PyInstaller" in doc.text)
        assertTrue(".text" in doc.text)
    }

    @Test
    fun credentialDecryptHuaweiDollar2AndFiberHomeAes() {
        val xml = "<InternetGatewayDevice><WANPPPConnection " +
            "Username=\"pelanggan01\" " +
            "Password=\"$2gvK2AHw3z-F=y]VMSfSM[oh:%,HR1&Z};('+V%|'$\"/>" +
            "</InternetGatewayDevice>"
        val doc = ConfigReader.read(xml.toByteArray(), "huawei")
        assertTrue("pelanggan01" in doc.text)
        assertTrue("sandi polos hasil dekripsi Huawei $2: sandi-pppoe-123" in doc.text)

        val uci = "config interface 'wan'\n" +
            "\toption username 'pelanggan02'\n" +
            "\toption password " +
            "'6e6c9d2eb07c872db713fc77fb96c0678575d1e8939179dda8651eee28f89d7d'\n"
        val fh = ConfigReader.read(uci.toByteArray(), "fiberhome")
        assertTrue("pelanggan02" in fh.text)
        assertTrue(
            "sandi polos hasil dekripsi FiberHome AES-ECB: sandi-fiber-789" in fh.text)
    }

    @Test
    fun credentialDecryptFiberHomeUsernameHexAes() {
        // FiberHome encrypts usernames with the same hex AES-ECB scheme
        // as passwords: PPPoE Username (64 hex), SshUserName /
        // TelnetUserName / UserId (32 hex) show original -> decrypted.
        val uci = "config interface 'wan'\n" +
            "\toption Username " +
            "'7b80d66feeb46e6182aa9b3cbb494e9a737e920481f61232c6c8ae223e21de1b'\n" +
            "config interface 'service'\n" +
            "\toption SshUserName '029b4cc6af53388c13b7b963b7f52e2c'\n" +
            "\toption TelnetUserName '611bcc2656a591d109d9db68dcf3eeef'\n" +
            "\toption UserId '42b26fabe6aaffeb539d821f7ffcae50'\n" +
            "\toption Username 'pelangganpolos'\n"
        val doc = ConfigReader.read(uci.toByteArray(), "fiberhome")
        assertTrue(
            "username polos hasil dekripsi FiberHome AES-ECB: " +
                "pelanggan02@daffiya" in doc.text)
        assertTrue(
            "username polos hasil dekripsi FiberHome AES-ECB: sshuser01" in doc.text)
        assertTrue(
            "username polos hasil dekripsi FiberHome AES-ECB: telnetuser01" in doc.text)
        assertTrue(
            "username polos hasil dekripsi FiberHome AES-ECB: userid01" in doc.text)
        // Plain usernames keep their existing display, without annotation.
        assertTrue("Username = pelangganpolos\n" in doc.text)
    }

    @Test
    fun credentialDecryptHuaweiDollar2XmlEntitiesAndLongValue() {
        // Body contains < & " stored escaped as XML entities.
        val escaped = "\$2*Hl%Laun6-;\\`#LzI&lt;`&amp;.,OV&quot;\\a8M#-:" +
            "&quot;D\$[oh:%\$"
        assertEquals("sandi-entitas-1", ConfigReader.huaweiDollar2Decrypt(escaped))
        // Long multi-block value (64-char digest) with entities.
        val longEscaped = "\$2|_XXF6k{G7U,yO(iwK-T75%q;dY3gLogst835~_)}Yx9-" +
            "&quot;Qi:3(/u4.y_ps!Hq8o+:Nk&lt;Vn5ANO~s}j0[oh:%,HR1&amp;Z};" +
            "(&apos;+V%|&apos;\$"
        val plain = ConfigReader.huaweiDollar2Decrypt(longEscaped)
        assertEquals(64, plain?.length)
    }

    @Test
    fun summaryCategoriesWanPppoeWifiTelnetWeb() {
        val xml = "<InternetGatewayDevice>" +
            "<WANPPPConnection Name=\"1_INTERNET_R_VID_200\" VLANID=\"200\" " +
            "ConnectionType=\"IP_Routed\" Username=\"pelanggan01\" " +
            "Password=\"sandi-pppoe\"/>" +
            "<WLANConfigurationInstance SSID=\"rumah\" " +
            "PreSharedKey=\"sandi-wifi\"/>" +
            "<X_HW_CLIUserInfoInstance Username=\"root\" " +
            "Userpassword=\"sandi-cli\"/>" +
            "<X_HW_WebUserInfoInstance UserName=\"telecomadmin\" " +
            "Password=\"sandi-web\"/>" +
            "</InternetGatewayDevice>"
        val text = ConfigReader.read(xml.toByteArray(), "huawei").text
        assertTrue(text.indexOf("--- WAN Info ---") <
            text.indexOf("VLANID = 200"))
        assertTrue(text.indexOf("VLANID = 200") <
            text.indexOf("--- PPPoE Info ---"))
        assertTrue(text.indexOf("--- PPPoE Info ---") <
            text.indexOf("Username = pelanggan01"))
        assertTrue(text.indexOf("--- WiFi Info ---") <
            text.indexOf("SSID = rumah"))
        assertTrue(text.indexOf("--- Telnet/SSH Info ---") <
            text.indexOf("Userpassword = sandi-cli"))
        assertTrue(text.indexOf("--- Web Admin Info ---") <
            text.indexOf("UserName = telecomadmin"))
        assertTrue(text.indexOf("UserName = telecomadmin") <
            text.indexOf("=== Isi file lengkap apa adanya ==="))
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

    @Test
    fun commandCatalogPerBrand() {
        for (brand in listOf("Huawei", "ZTE", "FiberHome")) {
            val groups = CommandCatalog.commandsFor(brand).map { it.group }.toSet()
            assertEquals(CommandCatalog.groups.toSet(), groups)
        }
        val huawei = CommandCatalog.commandsFor("Huawei").map { it.templateText }
        assertTrue("display version" in huawei)
        assertTrue("display equip hardinfo" in huawei)
        val ssid = CommandCatalog.catalog.first { it.brand == "Huawei" && "SSID" in it.label }
        assertTrue("RumahKu" in ssid.render(mapOf("ssid" to "RumahKu")))
        assertEquals("save", CommandCatalog.saveCommand("Huawei"))
        assertEquals("write", CommandCatalog.saveCommand("ZTE"))
        assertEquals("save config", CommandCatalog.saveCommand("FiberHome"))
        CommandCatalog.catalog.filter { it.template }.forEach {
            assertTrue(it.note.isNotEmpty())
        }
    }

    @Test
    fun accountPasswordHashing() {
        // PBKDF2-HMAC-SHA256 vector shared with the desktop edition.
        val salt = ByteArray(16) { it.toByte() }
        val hash = AccountStore.derive("sandibudi1", salt, 120_000).toHex()
        assertEquals(
            "11fdb9e650b374f9f17048186e5bd0e4e914408e64ee6478603a6439c31482b1",
            hash
        )
        // Wrong password derives a different hash; hex round-trips.
        val wrong = AccountStore.derive("sandi-lain", salt, 120_000).toHex()
        assertTrue(hash != wrong)
        assertEquals(hash, hash.fromHex().toHex())
        assertEquals("admin", AccountStore.DEV_USERNAME)
    }

    @Test
    fun lanDevicesArpParser() {
        val text = "IP address HW type Flags HW address Mask Device\n" +
            "192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * wlan0\n" +
            "192.168.1.99 0x1 0x0 00:00:00:00:00:00 * wlan0\n"
        val parsed = LanDevices.parseProcNetArp(text)
        assertEquals("aa:bb:cc:dd:ee:ff", parsed["192.168.1.1"])
        assertNull(parsed["192.168.1.99"])
        assertEquals(254, LanDevices.subnetHosts("192.168.1.1").size)
        val rendered = LanDevices.render(
            listOf(LanDevices.Device("192.168.1.1", "aa:bb:cc:dd:ee:ff", "router", true)),
            "192.168.1.1"
        )
        assertTrue("ONLINE" in rendered && "router" in rendered)
    }

    @Test
    fun updaterVersionCompare() {
        assertEquals(listOf(1, 6, 2), Updater.parseVersion("v1.6.2"))
        assertTrue(Updater.isNewer("1.6.2", "1.6.1"))
        assertTrue(Updater.isNewer("v1.7.0", "1.6.9"))
        assertTrue(!Updater.isNewer("1.6.2", "1.6.2"))
        assertTrue(!Updater.isNewer("1.6.1", "1.6.2"))
        assertTrue(!Updater.isNewer("1.6", "1.6.0"))
    }
}
