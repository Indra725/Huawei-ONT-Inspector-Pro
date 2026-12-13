package com.daffiyanet.ontinspector.core

/**
 * Read-only command guard for the manual Telnet terminal.
 * Only inspection commands are allowed; anything that could change
 * device state is refused before it reaches the socket.
 */
object CommandGuard {

    private val ALLOWED_PREFIXES = listOf(
        "display", "show", "get", "ping", "traceroute", "help", "?", "exit", "quit"
    )

    private val BLOCKED = listOf(
        "set", "config", "reboot", "reset", "delete", "del", "add",
        "save", "write", "erase", "format", "upgrade", "load", "su",
        "shell", "sh", "busybox", "rm", "mv", "cp", "chmod", "kill"
    )

    fun check(command: String): String? {
        val trimmed = command.trim()
        if (trimmed.isEmpty()) return "Perintah kosong"
        if (trimmed.any { it == ';' || it == '|' || it == '&' || it == '`' || it == '$' }) {
            return "Karakter chaining tidak diizinkan"
        }
        val first = trimmed.split(Regex("\\s+")).first().lowercase()
        if (first in BLOCKED) return "Perintah '$first' mengubah perangkat, ditolak (read-only)"
        if (ALLOWED_PREFIXES.none { first == it }) {
            return "Hanya perintah read-only (display/show/get/ping/help) yang diizinkan"
        }
        return null
    }
}
