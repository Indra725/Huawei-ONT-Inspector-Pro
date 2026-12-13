package com.daffiyanet.ontinspector.core

import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL

/** Read-only device detection and diagnostics. No credentials involved. */
object NetProbe {

    data class PortResult(val port: Int, val open: Boolean, val latencyMs: Long?, val banner: String?)
    data class DetectResult(
        val host: String,
        val resolved: String?,
        val reachable: Boolean,
        val pingMs: Long?,
        val ports: List<PortResult>,
        val error: String? = null
    )

    fun validateHost(host: String): String? {
        val h = host.trim()
        if (h.isEmpty()) return "Host kosong"
        if (h.any { it.isWhitespace() || it in ";|&`\$<>(){}[]'\"\\" }) return "Host tidak valid"
        return null
    }

    fun detect(host: String, ports: List<Int> = listOf(23, 80), timeoutMs: Int = 3000): DetectResult {
        validateHost(host)?.let { return DetectResult(host, null, false, null, emptyList(), it) }
        val address = try {
            InetAddress.getByName(host.trim())
        } catch (e: Exception) {
            return DetectResult(host, null, false, null, emptyList(), "DNS gagal: ${e.message}")
        }
        val started = System.currentTimeMillis()
        val reachable = try {
            address.isReachable(timeoutMs)
        } catch (e: Exception) {
            false
        }
        val pingMs = if (reachable) System.currentTimeMillis() - started else null
        val results = ports.map { port -> probePort(address, port, timeoutMs) }
        return DetectResult(host.trim(), address.hostAddress, reachable, pingMs, results)
    }

    private fun probePort(address: InetAddress, port: Int, timeoutMs: Int): PortResult {
        val started = System.currentTimeMillis()
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(address, port), timeoutMs)
                val latency = System.currentTimeMillis() - started
                var banner: String? = null
                if (port == 23) {
                    socket.soTimeout = 800
                    val buf = ByteArray(256)
                    val read = try { socket.getInputStream().read(buf) } catch (e: Exception) { -1 }
                    if (read > 0) {
                        banner = TelnetCodec.stripIac(buf.copyOf(read))
                            .toString(Charsets.UTF_8).trim().take(120)
                            .ifEmpty { null }
                    }
                }
                PortResult(port, true, latency, banner)
            }
        } catch (e: Exception) {
            PortResult(port, false, null, null)
        }
    }

    /** Read-only HTTP fingerprint of the Web UI root page. */
    fun httpFingerprint(host: String, port: Int = 80, timeoutMs: Int = 4000): String {
        validateHost(host)?.let { return it }
        return try {
            val conn = URL("http://${host.trim()}:$port/").openConnection() as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = false
            conn.requestMethod = "GET"
            val code = conn.responseCode
            val server = conn.getHeaderField("Server") ?: "-"
            val location = conn.getHeaderField("Location") ?: "-"
            val body = try {
                BufferedReader(InputStreamReader(conn.inputStream)).use { it.readText() }
            } catch (e: Exception) {
                ""
            }
            val title = Regex("(?is)<title>(.*?)</title>").find(body)
                ?.groupValues?.get(1)?.trim()?.take(80) ?: "-"
            conn.disconnect()
            "HTTP $code\nServer: $server\nLocation: $location\nTitle: $title"
        } catch (e: Exception) {
            "HTTP gagal: ${e.message}"
        }
    }
}
