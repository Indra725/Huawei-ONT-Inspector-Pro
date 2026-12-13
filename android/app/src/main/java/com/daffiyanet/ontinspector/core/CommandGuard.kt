package com.daffiyanet.ontinspector.core

/**
 * Full manual Telnet terminal (like Termux): after the user logs in with
 * their own manually entered credentials, any line they type is sent to
 * their device exactly as typed. No command filtering. There are still
 * no built-in credentials and no authentication bypass.
 */
object CommandGuard {
    fun check(command: String): String? {
        if (command.isEmpty()) return "Perintah kosong"
        if (command.any { it == '\u0000' }) return "Karakter NUL tidak diizinkan"
        return null
    }
}
