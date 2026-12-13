package com.daffiyanet.ontinspector.core

import java.io.File
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Daftar perangkat di jaringan lokal sendiri: ping sweep subnet WiFi
 * terbatas (/24) + tabel ARP perangkat ini (/proc/net/arp bila diizinkan).
 * Cookie/sesi perangkat lain tidak diambil.
 */
object LanDevices {

    data class Device(
        val ip: String,
        val mac: String = "",
        val hostname: String = "",
        val online: Boolean = false,
        val source: String = ""
    )

    private val ipRegex = Regex("""\b(\d{1,3}(?:\.\d{1,3}){3})\b""")

    fun parseProcNetArp(text: String): Map<String, String> {
        val result = linkedMapOf<String, String>()
        for (line in text.lines().drop(1)) {
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size < 4) continue
            val ip = parts[0]
            val flags = parts[2]
            val mac = parts[3].lowercase()
            if (flags == "0x0" || mac == "00:00:00:00:00:00" ||
                mac == "ff:ff:ff:ff:ff:ff"
            ) continue
            if (ipRegex.matches(ip)) result[ip] = mac
        }
        return result
    }

    fun subnetHosts(referenceIp: String): List<String> {
        val octets = referenceIp.split(".")
        if (octets.size != 4) return emptyList()
        val prefix = octets.take(3).joinToString(".")
        return (1..254).map { "$prefix.$it" }
    }

    fun localIp(): String {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return ""
            for (iface in interfaces) {
                if (!iface.isUp || iface.isLoopback) continue
                for (address in iface.inetAddresses) {
                    val host = address.hostAddress ?: continue
                    if (!address.isLoopbackAddress && ipRegex.matches(host)) return host
                }
            }
        } catch (e: Exception) {
            // Diabaikan: pemanggil memakai IP router sebagai referensi.
        }
        return ""
    }

    private fun arpTable(): Map<String, String> = try {
        parseProcNetArp(File("/proc/net/arp").readText())
    } catch (e: Exception) {
        emptyMap()
    }

    fun scan(referenceHost: String): List<Device> {
        val ownIp = localIp()
        val reference = referenceHost.trim().takeIf { ipRegex.matches(it) } ?: ownIp
        if (reference.isEmpty()) return emptyList()
        val hosts = subnetHosts(reference)
        val pool = Executors.newFixedThreadPool(64)
        val online = try {
            hosts.map { ip ->
                pool.submit<Boolean> {
                    try {
                        InetAddress.getByName(ip).isReachable(400)
                    } catch (e: Exception) {
                        false
                    }
                }
            }.mapIndexedNotNull { index, future ->
                val ok = try {
                    future.get(3, TimeUnit.SECONDS)
                } catch (e: Exception) {
                    false
                }
                if (ok) hosts[index] else null
            }.toSet()
        } finally {
            pool.shutdownNow()
        }
        val arp = arpTable()
        val ips = (online + arp.keys.filter { it in hosts } +
            listOfNotNull(ownIp.takeIf { it in hosts }))
            .sortedBy { it.split(".").last().toIntOrNull() ?: 0 }
        return ips.map { ip ->
            val hostname = try {
                InetAddress.getByName(ip).canonicalHostName
                    .takeIf { it != ip } ?: ""
            } catch (e: Exception) {
                ""
            }
            Device(
                ip = ip,
                mac = arp[ip] ?: "",
                hostname = hostname,
                online = ip in online || ip == ownIp,
                source = when {
                    ip == ownIp -> "perangkat ini"
                    ip in online && ip in arp -> "ping+arp"
                    ip in online -> "ping"
                    else -> "arp"
                }
            )
        }
    }

    fun render(devices: List<Device>, referenceHost: String): String {
        val lines = mutableListOf(
            "Perangkat terhubung di jaringan lokal" +
                if (referenceHost.isNotBlank()) " (subnet router $referenceHost)" else "",
            "Total: ${devices.size} perangkat",
            "",
            "IP address       MAC address         Status   Nama host",
            "-".repeat(72)
        )
        for (device in devices) {
            lines += "%-16s %-19s %-8s %s".format(
                device.ip,
                device.mac.ifEmpty { "-" },
                if (device.online) "ONLINE" else "ARP",
                device.hostname.ifEmpty { "-" }
            )
        }
        if (devices.isEmpty()) {
            lines += "(tidak ada perangkat terdeteksi; pastikan terhubung ke WiFi/LAN router)"
        }
        lines += listOf(
            "",
            "Catatan: MAC hanya tampil bila tabel ARP HP ini menyediakannya;",
            "Android baru sering membatasi /proc/net/arp dan banyak perangkat",
            "memakai MAC acak (privasi WiFi). Cookie/sesi perangkat lain",
            "tidak diambil."
        )
        return lines.joinToString("\n")
    }
}
