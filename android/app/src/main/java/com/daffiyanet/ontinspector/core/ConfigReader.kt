package com.daffiyanet.ontinspector.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.log2

/**
 * Universal ONT configuration reader (Huawei / ZTE / FiberHome) plus
 * structural PE (.exe/.dll) analysis. Everything is shown exactly as
 * stored, nothing hidden or censored.
 */
object ConfigReader {

    data class Document(
        val brand: String,
        val formatLabel: String,
        val text: String,
        val notes: List<String> = emptyList()
    ) {
        fun render(name: String = ""): String = buildString {
            if (name.isNotEmpty()) appendLine("File: $name")
            appendLine("Merek terdeteksi: $brand")
            appendLine("Format: $formatLabel")
            notes.forEach { appendLine("Catatan: $it") }
            appendLine("=".repeat(60))
            append(text)
        }
    }

    fun read(data: ByteArray, brand: String = "auto"): Document {
        if (data.isEmpty()) return Document(brand, "file kosong", "(file kosong)")
        analyzePe(data)?.let { return it }
        val attempts: List<(ByteArray) -> Document?> = when (brand.lowercase()) {
            "fiberhome" -> listOf(::readFiberHome, ::readHuawei, ::readZlibHeader)
            "zte" -> listOf(::readZlibHeader, ::readHuawei, ::readFiberHome)
            else -> listOf(::readHuawei, ::readFiberHome, ::readZlibHeader)
        }
        for (attempt in attempts) {
            val doc = attempt(data)
            if (doc != null) return withCredentialSummary(doc)
        }
        unwrap(data)?.let { (label, text) ->
            return withCredentialSummary(Document(brandLabel(brand), label, text))
        }
        return Document(
            brandLabel(brand),
            "biner tidak dikenali (hex + teks terbaca)",
            hexAndStrings(data),
            listOf("format kontainer tidak dikenali; isi ditampilkan apa adanya")
        )
    }

    private fun brandLabel(brand: String): String = when (brand.lowercase()) {
        "huawei" -> "Huawei"
        "zte" -> "ZTE"
        "fiberhome" -> "FiberHome"
        else -> "Umum"
    }

    // ------------------------------------------------------------- helpers

    private fun decodeText(data: ByteArray): String? {
        if (data.isEmpty()) return ""
        for (charset in listOf(Charsets.UTF_8, Charsets.UTF_16LE)) {
            try {
                val text = String(data, charset)
                val printable = text.count { !it.isISOControl() || it in "\r\n\t" }
                if (printable.toDouble() / maxOf(text.length, 1) > 0.92) return text
            } catch (_: Exception) {
            }
        }
        return null
    }

    private fun looksLikeXml(text: String): Boolean {
        val stripped = text.trimStart('﻿', ' ', '\t', '\r', '\n')
        return stripped.startsWith("<") && stripped.take(4096).contains(">")
    }

    private fun hexAndStrings(data: ByteArray): String {
        val lines = mutableListOf("Ukuran: ${data.size} byte", "", "--- Teks terbaca (strings) ---")
        val strings = Regex("[\\x20-\\x7e]{4,}").findAll(String(data, Charsets.ISO_8859_1))
            .map { it.value }.toList()
        lines += strings.ifEmpty { listOf("(tidak ada)") }
        lines += listOf("", "--- Hex dump ---")
        var offset = 0
        while (offset < data.size) {
            val chunk = data.copyOfRange(offset, minOf(offset + 16, data.size))
            val hex = chunk.joinToString(" ") { "%02x".format(it) }
            val ascii = chunk.map { if (it in 32..126) it.toInt().toChar() else '.' }
                .joinToString("")
            lines += "%08x  %-47s  %s".format(offset, hex, ascii)
            offset += 16
        }
        return lines.joinToString("\n")
    }

    private fun gunzip(data: ByteArray): ByteArray? = try {
        GZIPInputStream(ByteArrayInputStream(data)).readBytes()
    } catch (_: Exception) {
        null
    }

    private fun tarText(data: ByteArray): String? {
        if (data.size < 512) return null
        val parts = mutableListOf<String>()
        var offset = 0
        var found = false
        while (offset + 512 <= data.size) {
            val header = data.copyOfRange(offset, offset + 512)
            if (header.all { it == 0.toByte() }) break
            val name = String(header, 0, 100, Charsets.UTF_8).trim('\u0000', ' ')
            val sizeText = String(header, 124, 12, Charsets.US_ASCII)
                .trim('\u0000', ' ')
            val size = sizeText.toLongOrNull(8) ?: return null
            if (name.isEmpty()) return null
            found = true
            val start = offset + 512
            val content = data.copyOfRange(start, minOf(start + size.toInt(), data.size))
            parts += "===== $name (${content.size} byte) ====="
            parts += decodeText(content) ?: hexAndStrings(content)
            offset = start + ((size.toInt() + 511) / 512) * 512
        }
        return if (found) parts.joinToString("\n") else null
    }

    private fun unwrap(data: ByteArray, depth: Int = 0): Pair<String, String>? {
        if (depth > 4 || data.isEmpty()) return null
        if (data.size > 2 && data[0] == 0x1F.toByte() && data[1] == 0x8B.toByte()) {
            val inner = gunzip(data)
            if (inner != null) {
                val nested = unwrap(inner, depth + 1)
                if (nested != null) return "gzip -> ${nested.first}" to nested.second
                return "gzip" to hexAndStrings(inner)
            }
        }
        tarText(data)?.let { return "tar" to it }
        val text = decodeText(data)
        if (!text.isNullOrBlank()) {
            return (if (looksLikeXml(text)) "XML" else "teks") to text
        }
        return null
    }


    // ------------------------------------------------- credential decrypt
    // Original value and decrypted plain value are shown side by side.

    private val huaweiDollar2Key = byteArrayOf(
        0x6f, 0xc6.toByte(), 0xe3.toByte(), 0x43, 0x6a, 0x53, 0xb6.toByte(), 0x31,
        0x0d, 0xc0.toByte(), 0x9a.toByte(), 0x47, 0x54, 0x94.toByte(), 0xac.toByte(), 0x77,
        0x4e, 0x7a, 0xfb.toByte(), 0x21, 0xb9.toByte(), 0xe5.toByte(), 0x8f.toByte(), 0xc8.toByte(),
        0xe5.toByte(), 0x8b.toByte(), 0x56, 0x60, 0xe4.toByte(), 0x8e.toByte(), 0x24, 0x98.toByte()
    )
    private val fiberHomeAesKey = "ABCDEFGHIJKLMNOP".toByteArray(Charsets.US_ASCII)

    private fun b93Decode(body: String): ByteArray? {
        val out = ByteArrayOutputStream()
        var i = 0
        while (i < body.length) {
            var value = 0L
            val group = body.substring(i, minOf(i + 5, body.length))
            for ((j, ch) in group.withIndex()) {
                val digit = if (ch == '~') 0x1E else ch.code - 0x21
                if (digit !in 0 until 93) return null
                var power = 1L
                repeat(j) { power *= 93 }
                value += digit * power
            }
            for (shift in 0..3) out.write(((value shr (shift * 8)) and 0xFF).toInt())
            i += 5
        }
        return out.toByteArray()
    }

    // In the XML the base-93 body may contain < > & " ' escaped as
    // &lt; &gt; &amp; &quot; &apos; (or numeric entities); unescape in a
    // single pass first, otherwise decoding fails on the longer body.
    private fun xmlUnescape(value: String): String =
        Regex("&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);")
            .replace(value) { match ->
                val entity = match.groupValues[1]
                when {
                    entity == "lt" -> "<"
                    entity == "gt" -> ">"
                    entity == "amp" -> "&"
                    entity == "quot" -> "\""
                    entity == "apos" -> "'"
                    entity.startsWith("#x") ->
                        entity.drop(2).toIntOrNull(16)?.toChar()?.toString()
                            ?: match.value
                    entity.startsWith("#") ->
                        entity.drop(1).toIntOrNull()?.toChar()?.toString()
                            ?: match.value
                    else -> match.value
                }
            }

    fun huaweiDollar2Decrypt(value: String): String? {
        val text = xmlUnescape(value.trim())
        if (!text.startsWith("$2")) return null
        // Strip exactly one trailing "$" terminator; a body ending in
        // "$" shows as "$$" and must keep its final digit.
        val body = if (text.endsWith("$") && text.length > 3)
            text.substring(2, text.length - 1) else text.substring(2)
        if (body.isEmpty() || body.length % 5 != 0) return null
        val raw = b93Decode(body) ?: return null
        if (raw.size < 32 || (raw.size - 16) % 16 != 0) return null
        return try {
            val iv = raw.copyOfRange(raw.size - 16, raw.size)
            val ciphertext = raw.copyOfRange(0, raw.size - 16)
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE,
                SecretKeySpec(huaweiDollar2Key, "AES"), IvParameterSpec(iv))
            val decoded = String(cipher.doFinal(ciphertext), Charsets.UTF_8)
                .trimEnd('\u0000')
            if (decoded.isEmpty() || decoded.any { it.code < 0x20 }) null else decoded
        } catch (_: Exception) {
            null
        }
    }

    fun fiberHomeAesDecrypt(value: String): String? {
        val text = value.trim()
        if (text.length < 32 || text.length % 32 != 0) return null
        if (!text.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
        return try {
            val bytes = ByteArray(text.length / 2) {
                text.substring(it * 2, it * 2 + 2).toInt(16).toByte()
            }
            val cipher = Cipher.getInstance("AES/ECB/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(fiberHomeAesKey, "AES"))
            val decoded = String(cipher.doFinal(bytes), Charsets.UTF_8)
                .trimEnd('\u0000')
            if (decoded.isEmpty() || decoded.any { it.code < 0x20 }) null else decoded
        } catch (_: Exception) {
            null
        }
    }

    private val credAttr = Regex(
        "(user_?name|user_?id|password|passwd|presharedkey|psk|secret|ssid|wpa.*key|key|auth.*pass)",
        RegexOption.IGNORE_CASE)
    private val passAttr = Regex(
        "(password|passwd|presharedkey|psk|secret|key)", RegexOption.IGNORE_CASE)
    private val userAttr = Regex("(user_?name|user_?id)", RegexOption.IGNORE_CASE)

    // Huawei $2, or FiberHome hex AES-ECB (multiple of 32 hex chars).
    private fun looksEncrypted(value: String): Boolean {
        val text = value.trim()
        return text.startsWith("$2") || (text.length >= 32 &&
            text.length % 32 == 0 &&
            text.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' })
    }

    // FiberHome stores usernames (PPPoE Username, SshUserName,
    // TelnetUserName, ...) with the same hex AES-ECB scheme as
    // passwords, so username/userid fields are decrypted too.
    private fun decryptValue(
        value: String, context: String, key: String = ""
    ): Pair<String, String>? {
        val noun = if (userAttr.containsMatchIn(key)) "username" else "sandi"
        huaweiDollar2Decrypt(value)?.let { plain ->
            return if (plain.matches(Regex("[0-9a-f]{64}")) &&
                Regex("userinfo|webuser|cliuser|salt|passmode",
                    RegexOption.IGNORE_CASE).containsMatchIn(context)) {
                plain to ("hash akun web (SHA256 dari hex MD5 sandi) " +
                    "hasil dekripsi $2, bukan sandi polos")
            } else {
                plain to "$noun polos hasil dekripsi Huawei $2"
            }
        }
        fiberHomeAesDecrypt(value)?.let { plain ->
            return plain to "$noun polos hasil dekripsi FiberHome AES-ECB"
        }
        return null
    }

    // Summary categories, in display order.
    private val summaryCategories = listOf(
        "WAN Info", "PPPoE Info", "WiFi Info", "Telnet/SSH Info",
        "Web Admin Info", "Lainnya"
    )
    private val wanAttr = Regex(
        "(vlan|connectiontype|servicelist|upstream|wanaccesstype|nat|" +
            "laninterface|binding|wan.*name|name.*wan)",
        RegexOption.IGNORE_CASE)

    private fun category(context: String, key: String): String {
        val ctx = (context + " " + key).lowercase()
        if ((wanAttr.containsMatchIn(key) ||
                key.lowercase() in listOf("name", "enable", "method")) &&
            !credAttr.containsMatchIn(key)) return "WAN Info"
        if ("pppoe" in ctx || "wanppp" in ctx ||
            ("wan" in ctx && userAttr.containsMatchIn(key))) return "PPPoE Info"
        if (Regex("telnet|ssh|cliuser|clitelnet|maintainaccount|servicemanage")
                .containsMatchIn(ctx)) return "Telnet/SSH Info"
        if (Regex("webuser|web_user|appremotemanage|localuser|localadmin|" +
                "x_fh_userinfo|(?<!cli)userinfo").containsMatchIn(ctx))
            return "Web Admin Info"
        if (Regex("wlan|wifi|ssid|preshared|wep|wps|radius|keypassphrase")
                .containsMatchIn(ctx)) return "WiFi Info"
        if ("wan" in ctx || wanAttr.containsMatchIn(key)) return "WAN Info"
        return "Lainnya"
    }

    fun credentialSummary(text: String): String {
        val grouped = summaryCategories.associateWith { mutableListOf<String>() }
        val seen = mutableSetOf<String>()
        fun add(context: String, key: String, line: String) {
            if (seen.add(line)) grouped.getValue(category(context, key)) += line
        }
        fun credLine(prefix: String, key: String, value: String, context: String): String {
            var line = "$prefix$key = $value"
            // Password/key fields are always annotated; username/userid
            // fields only when the stored value looks encrypted, so
            // plain usernames keep their existing display.
            if (value.isNotEmpty() && (passAttr.containsMatchIn(key) ||
                    (userAttr.containsMatchIn(key) && looksEncrypted(value)))) {
                val decrypted = decryptValue(value, context, key)
                line += when {
                    decrypted != null -> "  ->  ${decrypted.second}: ${decrypted.first}"
                    value.startsWith("$2") -> "  ->  (format $2 tidak berhasil didekripsi)"
                    looksEncrypted(value) ->
                        "  ->  (format hex AES-ECB tidak berhasil didekripsi)"
                    else -> "  ->  (tersimpan polos seperti di file)"
                }
            }
            return line
        }
        // XML-style tags with attributes (Huawei / ZTE / Nokia).
        for (tagMatch in Regex("<([A-Za-z0-9_:\\.-]+)([^<>]*)>").findAll(text)) {
            val tag = tagMatch.groupValues[1]
            val attrText = tagMatch.groupValues[2]
            val attrs = Regex("([A-Za-z0-9_:\\.-]+)\\s*=\\s*\"([^\"]*)\"")
                .findAll(attrText).map { it.groupValues[1] to it.groupValues[2] }.toList() +
                Regex("([A-Za-z0-9_:\\.-]+)\\s*=\\s*'([^']*)'")
                    .findAll(attrText).map { it.groupValues[1] to it.groupValues[2] }.toList()
            val context = tag + " " + attrs.joinToString(" ") { it.first }
            val interesting = attrs.filter { (k, _) ->
                credAttr.containsMatchIn(k) || wanAttr.containsMatchIn(k) ||
                    ("wan" in context.lowercase() &&
                        k.lowercase() in listOf("name", "enable"))
            }
            for ((key, value) in interesting) {
                add(context, key, credLine("[$tag] ", key, value, context))
            }
        }
        // UCI options (FiberHome) and key=value lines (ZTE).
        var section = ""
        for (rawLine in text.lines()) {
            val stripped = rawLine.trim()
            val header = Regex("config\\s+(\\S+)(?:\\s+'([^']*)')?").matchEntire(stripped)
            if (header != null) {
                section = header.groupValues.drop(1).filter { it.isNotEmpty() }
                    .joinToString(" ")
                continue
            }
            val option = Regex("option\\s+(\\S+)\\s+'([^']*)'").matchEntire(stripped)
            val pair = option ?: Regex("([A-Za-z0-9_\\.-]+)\\s*=\\s*'?([^'\\s]+)'?")
                .matchEntire(stripped) ?: continue
            val key = pair.groupValues[1]
            val value = pair.groupValues[2]
            if (!(credAttr.containsMatchIn(key) || wanAttr.containsMatchIn(key) ||
                    ("wan" in section.lowercase() &&
                        key.lowercase() in listOf("name", "enable", "method")))) continue
            val where = if (section.isNotEmpty() && option != null) "[$section] " else ""
            add("$section $key", key, credLine(where, key, value, "$section $key"))
        }
        // FiberHome Web Admin forensics (ringkas): UCI_NULL is a
        // placeholder, never a guessed/empty password.
        if (Regex("x_fh_userinfo|usrconfig|fiberhome", RegexOption.IGNORE_CASE)
                .containsMatchIn(text)) {
            val web = grouped.getValue("Web Admin Info")
            web += "--- Web Admin Credential Analysis (forensik) ---"
            val uciNull = Regex("UCI_NULL").containsMatchIn(text)
            if (uciNull) {
                web += "Status pemulihan: UCI_NULL"
                web += "Kesimpulan: section akun Web Admin bernilai UCI_NULL " +
                    "(placeholder, bukan password kosong). " +
                    "NOT FOUND IN AVAILABLE BACKUP"
            } else {
                web += "Status pemulihan: lihat baris akun di atas; " +
                    "hash yang tidak terdekripsi: HASH DETECTED \u2014 " +
                    "ORIGINAL PASSWORD NOT RECOVERABLE"
            }
        }
        if (grouped.values.all { it.isEmpty() }) return ""
        val lines = mutableListOf(
            "=== Ringkasan Config (nilai asli di file -> hasil dekripsi) ===")
        for (name in summaryCategories) {
            val items = grouped.getValue(name)
            if (items.isNotEmpty()) {
                lines += "--- $name ---"
                lines += items
            }
        }
        lines += "=== Isi file lengkap apa adanya ==="
        return lines.joinToString("\n") + "\n"
    }

    private fun withCredentialSummary(doc: Document): Document {
        if (doc.brand == "Windows PE") return doc
        val summary = credentialSummary(doc.text)
        return if (summary.isNotEmpty() &&
            !doc.text.startsWith("=== Ringkasan Config")) {
            doc.copy(text = summary + doc.text)
        } else doc
    }

    // --------------------------------------------------------------- brands

    private fun readHuawei(data: ByteArray): Document? {
        if (data.size < 8 + 16 + 16 + 32) return null
        if (!(data[0] == 1.toByte() && data[1] == 0.toByte() &&
                data[2] == 0.toByte() && data[3] == 0.toByte())) return null
        val salt = data.copyOfRange(8, 24)
        val ciphertext = data.copyOfRange(24, data.size - 32)
        val trailer = data.copyOfRange(data.size - 32, data.size)
        if (ciphertext.isEmpty() || ciphertext.size % 16 != 0) return null
        var key = salt + ByteArray(16)
        val seed = "hex:13395537D2730554A176799F6D56A239".toByteArray(Charsets.US_ASCII)
        val sha = MessageDigest.getInstance("SHA-256")
        repeat(8192) { key = sha.digest(key + seed) }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        val expected = mac.doFinal(ciphertext)
        val notes = listOf(
            if (MessageDigest.isEqual(expected, trailer)) "HMAC-SHA256 cocok"
            else "HMAC-SHA256 tidak cocok (file mungkin rusak/dimodifikasi)"
        )
        return try {
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(salt))
            val plain = cipher.doFinal(ciphertext)
            val trim = 16 - (salt[15].toInt() and 0x0F)
            val xmlBytes = gunzip(plain.copyOfRange(0, plain.size - trim)) ?: return null
            val text = decodeText(xmlBytes) ?: return null
            Document("Huawei", "hw_ctree terenkripsi (AES-256-CBC + HMAC, gzip XML)",
                text, notes)
        } catch (_: Exception) {
            null
        }
    }

    private fun readFiberHome(data: ByteArray): Document? {
        val candidates = mutableListOf<Int>()
        if (data.size > 2) {
            val start = (data[0].toInt() and 0xFF) xor 0x1F
            if (((data[1].toInt() and 0xFF) xor ((start + 1) and 0xFF)) == 0x8B) {
                candidates += start
            }
        }
        for (start in listOf(0x27, 0x28)) if (start !in candidates) candidates += start
        for (start in candidates) {
            val decoded = ByteArray(data.size) { i ->
                ((data[i].toInt() and 0xFF) xor ((start + i) and 0xFF)).toByte()
            }
            if (!(decoded[0] == 0x1F.toByte() && decoded[1] == 0x8B.toByte())) continue
            val inner = gunzip(decoded) ?: continue
            val nested = unwrap(inner) ?: continue
            return Document("FiberHome",
                "usrconfig XOR 0x%02x -> gzip -> %s".format(start, nested.first),
                nested.second)
        }
        return null
    }

    private fun readZlibHeader(data: ByteArray): Document? {
        for (offset in 0 until minOf(65, data.size - 2)) {
            if ((data[offset].toInt() and 0x0F) != 8) continue
            val inner = try {
                val inflater = Inflater()
                inflater.setInput(data, offset, data.size - offset)
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (!inflater.finished()) {
                    val count = inflater.inflate(buffer)
                    if (count == 0) break
                    out.write(buffer, 0, count)
                }
                inflater.end()
                out.toByteArray()
            } catch (_: Exception) {
                null
            } ?: continue
            if (inner.isEmpty()) continue
            val nested = unwrap(inner) ?: continue
            val label = if (offset == 0) "zlib" else "header $offset byte + zlib"
            return Document("ZTE/Nokia", "$label -> ${nested.first}", nested.second)
        }
        return null
    }

    // ------------------------------------------------------------------- PE

    private fun entropy(data: ByteArray): Double {
        if (data.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (b in data) counts[b.toInt() and 0xFF]++
        var result = 0.0
        for (c in counts) if (c > 0) {
            val p = c.toDouble() / data.size
            result -= p * log2(p)
        }
        return result
    }

    private fun u16(data: ByteArray, off: Int): Int =
        (data[off].toInt() and 0xFF) or ((data[off + 1].toInt() and 0xFF) shl 8)

    private fun u32(data: ByteArray, off: Int): Long =
        (data[off].toLong() and 0xFF) or ((data[off + 1].toLong() and 0xFF) shl 8) or
            ((data[off + 2].toLong() and 0xFF) shl 16) or
            ((data[off + 3].toLong() and 0xFF) shl 24)

    private fun u64(data: ByteArray, off: Int): Long =
        u32(data, off) or (u32(data, off + 4) shl 32)

    private fun cString(data: ByteArray, offset: Int): String {
        if (offset < 0 || offset >= data.size) return ""
        var end = offset
        while (end < data.size && data[end] != 0.toByte()) end++
        return String(data, offset, end - offset, Charsets.US_ASCII)
    }

    fun analyzePe(data: ByteArray): Document? {
        if (data.size < 0x40 || data[0] != 'M'.code.toByte() ||
            data[1] != 'Z'.code.toByte()) return null
        val peOff = u32(data, 0x3C).toInt()
        if (peOff + 24 > data.size) return null
        if (!(data[peOff] == 'P'.code.toByte() && data[peOff + 1] == 'E'.code.toByte() &&
                data[peOff + 2] == 0.toByte() && data[peOff + 3] == 0.toByte())) return null
        val coff = peOff + 4
        val machine = u16(data, coff)
        val nSections = u16(data, coff + 2)
        val timestamp = u32(data, coff + 4)
        val optSize = u16(data, coff + 16)
        val characteristics = u16(data, coff + 18)
        val opt = coff + 20
        if (opt + optSize > data.size || optSize < 96) return null
        val is64 = u16(data, opt) == 0x20B
        val entry = u32(data, opt + 16)
        val imageBase = if (is64) u64(data, opt + 24) else u32(data, opt + 28)
        val subsystem = if (optSize > 70) u16(data, opt + 68) else 0
        val nDirsOff = if (is64) opt + 108 else opt + 92
        val dirsOff = if (is64) opt + 112 else opt + 96
        val nDirs = if (nDirsOff + 4 <= opt + optSize) u32(data, nDirsOff).toInt() else 0

        fun directory(index: Int): Pair<Long, Long> {
            if (index >= nDirs) return 0L to 0L
            val off = dirsOff + index * 8
            if (off + 8 > opt + optSize) return 0L to 0L
            return u32(data, off) to u32(data, off + 4)
        }

        data class Section(val name: String, val vsize: Long, val vaddr: Long,
                           val rawSize: Long, val rawPtr: Long)
        val sections = mutableListOf<Section>()
        val secOff = opt + optSize
        for (i in 0 until nSections) {
            val off = secOff + i * 40
            if (off + 40 > data.size) break
            val name = String(data, off, 8, Charsets.US_ASCII).trim('\u0000', ' ')
            sections += Section(name, u32(data, off + 8), u32(data, off + 12),
                u32(data, off + 16), u32(data, off + 20))
        }

        fun rvaToOff(rva: Long): Int? {
            for (s in sections) {
                val span = maxOf(s.vsize, s.rawSize)
                if (rva >= s.vaddr && rva < s.vaddr + span) {
                    return (s.rawPtr + (rva - s.vaddr)).toInt()
                }
            }
            return if (rva < data.size) rva.toInt() else null
        }

        val machines = mapOf(0x14C to "x86 (I386)", 0x8664 to "x64 (AMD64)",
            0x1C0 to "ARM", 0xAA64 to "ARM64", 0x200 to "IA64")
        val lines = mutableListOf("=== Analisis PE (EXE/DLL) ===")
        lines += "Ukuran file: ${data.size} byte"
        lines += "Machine: 0x%04x %s".format(machine, machines[machine] ?: "")
        lines += "Format: ${if (is64) "PE32+ (64-bit)" else "PE32 (32-bit)"}"
        lines += "Timestamp: $timestamp"
        lines += "Entry point RVA: 0x%x".format(entry)
        lines += "Image base: 0x%x".format(imageBase)
        lines += "Subsystem: $subsystem (${when (subsystem) {
            2 -> "GUI"; 3 -> "Console"; else -> "lainnya" }})"
        lines += "Characteristics: 0x%04x".format(characteristics)
        lines += ""
        lines += "--- Section (${sections.size}) ---"
        for (s in sections) {
            val blob = data.copyOfRange(
                s.rawPtr.toInt().coerceIn(0, data.size),
                (s.rawPtr + s.rawSize).toInt().coerceIn(0, data.size))
            lines += "%-10s VA=0x%x vsize=%d raw=%d offset=0x%x entropy=%.2f"
                .format(s.name, s.vaddr, s.vsize, s.rawSize, s.rawPtr, entropy(blob))
        }

        lines += ""
        lines += "--- Import DLL & fungsi ---"
        var imported = 0
        val impRva = directory(1).first
        if (impRva != 0L) {
            var off = rvaToOff(impRva)
            val thunkSize = if (is64) 8 else 4
            while (off != null && off + 20 <= data.size) {
                val oft = u32(data, off)
                val nameRva = u32(data, off + 12)
                val ft = u32(data, off + 16)
                if (oft == 0L && nameRva == 0L && ft == 0L) break
                lines += "[${cString(data, rvaToOff(nameRva) ?: -1)}]"
                var thunkOff = rvaToOff(if (oft != 0L) oft else ft)
                var guard = 0
                while (thunkOff != null && thunkOff + thunkSize <= data.size && guard < 4096) {
                    val value = if (is64) u64(data, thunkOff) else u32(data, thunkOff)
                    if (value == 0L) break
                    val ordinalFlag = if (is64) Long.MIN_VALUE else 0x80000000L
                    if (value and ordinalFlag != 0L) {
                        lines += "  ordinal ${value and 0xFFFF}"
                    } else {
                        val hintOff = rvaToOff(value and 0x7FFFFFFF) ?: 0
                        lines += "  ${cString(data, hintOff + 2)}"
                    }
                    imported++
                    thunkOff += thunkSize
                    guard++
                }
                off += 20
            }
        }
        if (imported == 0) lines += "(tidak ada import terbaca)"

        lines += ""
        lines += "--- Export ---"
        var exported = 0
        val expRva = directory(0).first
        if (expRva != 0L) {
            val off = rvaToOff(expRva)
            if (off != null && off + 40 <= data.size) {
                val nameRva = u32(data, off + 12)
                val base = u32(data, off + 16)
                val nFuncs = u32(data, off + 20)
                val nNames = u32(data, off + 24)
                val addrNames = u32(data, off + 32)
                lines += "Nama DLL: ${cString(data, rvaToOff(nameRva) ?: -1)}, " +
                    "ordinal base $base, $nFuncs fungsi, $nNames nama"
                val namesOff = rvaToOff(addrNames)
                for (i in 0 until minOf(nNames.toInt(), 4096)) {
                    if (namesOff == null || namesOff + i * 4 + 4 > data.size) break
                    val fnRva = u32(data, namesOff + i * 4)
                    lines += "  ${cString(data, rvaToOff(fnRva) ?: -1)}"
                    exported++
                }
            }
        }
        if (exported == 0) lines += "(tidak ada export)"

        val (resRva, resSize) = directory(2)
        lines += ""
        lines += "--- Resource ---"
        lines += if (resRva != 0L) "RVA=0x%x ukuran=%d byte".format(resRva, resSize)
                 else "(tidak ada resource directory)"

        val markers = listOf(
            "PyInstaller" to "PyInstaller", "pyi-" to "PyInstaller",
            "MEI" to "PyInstaller (MEI archive)", "Go build" to "Go",
            "runtime.gopark" to "Go", "UPX!" to "UPX packer",
            "UPX0" to "UPX packer", "mscoree.dll" to ".NET",
            "_CorExeMain" to ".NET", "BSJB" to ".NET metadata",
            "Qt6Core" to "Qt6", "Qt5Core" to "Qt5",
            "electron" to "Electron", "NSIS" to "NSIS installer",
            "Inno Setup" to "Inno Setup installer"
        )
        val latin = String(data, Charsets.ISO_8859_1)
        val found = markers.filter { latin.contains(it.first) }.map { it.second }
            .distinct().sorted()
        lines += ""
        lines += "--- Deteksi runtime/packer ---"
        lines += if (found.isEmpty()) "(tidak terdeteksi marker umum)"
                 else found.joinToString(", ")

        val asciiStrings = Regex("[\\x20-\\x7e]{5,}").findAll(latin).map { it.value }.toList()
        val utf16Strings = Regex("(?:[\\x20-\\x7e]\\x00){5,}").findAll(latin)
            .map { m -> m.value.filterIndexed { i, _ -> i % 2 == 0 } }.toList()
        lines += ""
        lines += "--- String ASCII (${asciiStrings.size}) ---"
        lines += asciiStrings
        lines += ""
        lines += "--- String UTF-16 (${utf16Strings.size}) ---"
        lines += utf16Strings

        return Document("Windows PE", "Executable PE (.exe/.dll)",
            lines.joinToString("\n"))
    }
}
