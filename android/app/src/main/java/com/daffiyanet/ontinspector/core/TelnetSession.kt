package com.daffiyanet.ontinspector.core

import java.net.InetSocketAddress
import java.net.Socket

/**
 * Manual Telnet session. Credentials are entered by the user, used once
 * for the login handshake, and never stored or logged. There are no
 * built-in credentials and no authentication bypass of any kind.
 */
class TelnetSession {

    private var socket: Socket? = null
    private val buffer = StringBuilder()

    val connected: Boolean get() = socket?.isConnected == true && socket?.isClosed == false

    fun connect(host: String, port: Int = 23, timeoutMs: Int = 8000) {
        NetProbe.validateHost(host)?.let { throw IllegalArgumentException(it) }
        val s = Socket()
        s.connect(InetSocketAddress(host.trim(), port), timeoutMs)
        s.soTimeout = 500
        socket = s
        buffer.clear()
    }

    /** Read whatever arrives until [needle] (case-insensitive) or timeout. */
    fun waitFor(needles: List<String>, timeoutMs: Int = 8000): Pair<Int, String> {
        val deadline = System.currentTimeMillis() + timeoutMs
        val lowered = needles.map { it.lowercase() }
        while (System.currentTimeMillis() < deadline) {
            val text = buffer.toString()
            val hay = text.lowercase()
            for ((index, needle) in lowered.withIndex()) {
                if (hay.contains(needle)) {
                    buffer.clear()
                    return index to text
                }
            }
            if (!readOnce()) break
        }
        val text = buffer.toString()
        buffer.clear()
        return -1 to text
    }

    private fun readOnce(): Boolean {
        val s = socket ?: return false
        val buf = ByteArray(4096)
        val read = try {
            s.getInputStream().read(buf)
        } catch (e: java.net.SocketTimeoutException) {
            return true
        } catch (e: Exception) {
            return false
        }
        if (read <= 0) return false
        val (visible, replies) = TelnetCodec.feed(buf.copyOf(read))
        if (replies.isNotEmpty()) {
            try { s.getOutputStream().write(replies); s.getOutputStream().flush() }
            catch (e: Exception) { /* peer gone */ }
        }
        buffer.append(visible.toString(Charsets.UTF_8))
        if (buffer.length > 512 * 1024) buffer.delete(0, buffer.length - 512 * 1024)
        return true
    }

    fun sendLine(line: String) {
        val s = socket ?: throw IllegalStateException("Belum terhubung")
        s.getOutputStream().write((line + "\r\n").toByteArray(Charsets.UTF_8))
        s.getOutputStream().flush()
    }

    /**
     * Login with user-supplied credentials only. Returns a human-readable
     * result; the credential value is never included in it.
     */
    fun login(username: String, credential: String, timeoutMs: Int = 8000): String {
        require(username.isNotBlank()) { "Username kosong" }
        require(credential.isNotEmpty()) { "Password kosong" }
        val (index, banner) = waitFor(
            listOf("username:", "user name:", "login:", "name:", "wap>", "wap#", "#", ">"),
            timeoutMs
        )
        if (index == -1) return "Tidak ada prompt login dari perangkat.\n$banner"
        if (index >= 5) return "Perangkat sudah di prompt shell; kredensial tidak dipakai.\n$banner"
        sendLine(username)
        val (pIndex, pText) = waitFor(
            listOf("password:", "passcode:", "login incorrect", "incorrect", "access denied"),
            timeoutMs
        )
        if (pIndex == -1) return "Prompt password tidak diterima.\n$pText"
        if (pIndex >= 2) return "Login ditolak sebelum password.\n$pText"
        sendLine(credential)
        val (rIndex, rText) = waitFor(
            listOf("wap>", "wap#", "wap(dopra linux)", "#", ">", "$",
                "login incorrect", "incorrect", "authentication fail", "access denied"),
            maxOf(timeoutMs, 10000)
        )
        return when {
            rIndex == -1 -> "Tidak ada prompt setelah login.\n$rText"
            rIndex >= 6 -> "Autentikasi ditolak perangkat.\n$rText"
            else -> "Login berhasil.\n$rText"
        }
    }

    /**
     * Full terminal: send the line exactly as typed (any command, chaining
     * included) and return output as-is. Empty line just sends Enter, which
     * interactive prompts/sub-menus need.
     */
    fun execute(command: String, timeoutMs: Int = 10000): String {
        if (command.isNotEmpty()) {
            CommandGuard.check(command)?.let { return "Ditolak: $it" }
        }
        sendLine(command)
        val (_, text) = waitFor(listOf("wap>", "wap#", "#", ">", "$"), timeoutMs)
        return text.ifEmpty { "(tidak ada output)" }
    }

    /** Send Ctrl-C (0x03) to interrupt a running command, then collect output. */
    fun sendCtrlC(timeoutMs: Int = 5000): String {
        val s = socket ?: throw IllegalStateException("Belum terhubung")
        s.getOutputStream().write(3)
        s.getOutputStream().flush()
        val (_, text) = waitFor(listOf("wap>", "wap#", "#", ">", "$"), timeoutMs)
        return text.ifEmpty { "(Ctrl-C terkirim)" }
    }

    fun close() {
        try { socket?.close() } catch (e: Exception) { /* ignore */ }
        socket = null
        buffer.clear()
    }
}
