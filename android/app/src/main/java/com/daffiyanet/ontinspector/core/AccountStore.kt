package com.daffiyanet.ontinspector.core

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * Local application accounts: login / register gate.
 *
 * Registered accounts live in on-device SQLite. Passwords are never stored
 * in plain text: each account gets a random salt and a PBKDF2-HMAC-SHA256
 * derived hash.
 *
 * A fixed developer account also exists so the application owner can always
 * sign in. Only its salt and derived hash are embedded here -- never the
 * password itself. Registering can never overwrite or shadow it: its
 * username is reserved.
 */
class AccountStore(context: Context) :
    SQLiteOpenHelper(context, "accounts.db", null, 1) {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE users (" +
                "username_key TEXT PRIMARY KEY, " +
                "username TEXT NOT NULL, " +
                "salt_hex TEXT NOT NULL, " +
                "hash_hex TEXT NOT NULL, " +
                "iterations INTEGER NOT NULL, " +
                "created_at INTEGER NOT NULL)"
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, old: Int, new: Int) = Unit

    /** Returns null on success, or an error message to show the user. */
    fun register(username: String, password: String): String? {
        val display = username.trim()
        if (display.isEmpty()) return "Username tidak boleh kosong."
        if (display.length > 64) return "Username terlalu panjang."
        if (display.any { it.isWhitespace() }) return "Username tidak boleh mengandung spasi."
        val key = display.lowercase()
        if (key == DEV_USERNAME) return "Username tersebut sudah dipakai."
        if (password.length < MIN_PASSWORD_LEN) {
            return "Sandi minimal $MIN_PASSWORD_LEN karakter."
        }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val values = ContentValues().apply {
            put("username_key", key)
            put("username", display)
            put("salt_hex", salt.toHex())
            put("hash_hex", derive(password, salt, ITERATIONS).toHex())
            put("iterations", ITERATIONS)
            put("created_at", System.currentTimeMillis() / 1000)
        }
        val rowId = writableDatabase.insertWithOnConflict(
            "users", null, values, SQLiteDatabase.CONFLICT_IGNORE
        )
        return if (rowId == -1L) "Username sudah terdaftar." else null
    }

    /** Returns the display username on success, else null. */
    fun authenticate(username: String, password: String): String? {
        val display = username.trim()
        if (display.isEmpty() || password.isEmpty()) return null
        val key = display.lowercase()
        if (key == DEV_USERNAME) {
            val candidate = derive(password, DEV_SALT_HEX.fromHex(), ITERATIONS)
            return if (MessageDigest.isEqual(candidate, DEV_HASH_HEX.fromHex())) {
                DEV_USERNAME
            } else {
                null
            }
        }
        readableDatabase.query(
            "users",
            arrayOf("username", "salt_hex", "hash_hex", "iterations"),
            "username_key = ?",
            arrayOf(key),
            null, null, null
        ).use { cursor ->
            if (!cursor.moveToFirst()) {
                derive(password, "daffiyanet-unknown-user".toByteArray(), ITERATIONS)
                return null
            }
            val storedUser = cursor.getString(0)
            val salt = cursor.getString(1).fromHex()
            val expected = cursor.getString(2).fromHex()
            val iterations = cursor.getInt(3)
            val candidate = derive(password, salt, iterations)
            return if (MessageDigest.isEqual(candidate, expected)) storedUser else null
        }
    }

    companion object {
        const val DEV_USERNAME = "admin"
        private const val DEV_SALT_HEX = "646166666979616e65742d6465762d7631"
        private const val DEV_HASH_HEX =
            "bead973656f026b1b1405c8b5f03c48fd36ee8bf2774623961ec8198c9952bbb"
        private const val ITERATIONS = 120_000
        private const val MIN_PASSWORD_LEN = 4

        internal fun derive(password: String, salt: ByteArray, iterations: Int): ByteArray {
            val spec = PBEKeySpec(password.toCharArray(), salt, iterations, 256)
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).encoded
        }
    }
}

internal fun ByteArray.toHex(): String =
    joinToString("") { "%02x".format(it) }

internal fun String.fromHex(): ByteArray =
    chunked(2).map { it.toInt(16).toByte() }.toByteArray()
