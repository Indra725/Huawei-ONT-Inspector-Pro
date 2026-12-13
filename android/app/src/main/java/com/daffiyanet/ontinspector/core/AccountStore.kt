package com.daffiyanet.ontinspector.core

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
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
data class SessionInfo(
    val sessionId: String,
    val username: String,
    val deviceName: String,
    val deviceModel: String,
    val createdAt: Long,
    val lastLoginAt: Long,
    val expiresAt: Long,
    val revoked: Boolean
) {
    val active: Boolean
        get() = !revoked && expiresAt > System.currentTimeMillis() / 1000
}

class AccountStore(private val appContext: Context) :
    SQLiteOpenHelper(appContext, "accounts.db", null, 2) {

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

    override fun onUpgrade(db: SQLiteDatabase, old: Int, new: Int) {
        // Compatible migration: old accounts.db gains session tables.
        createSessionTables(db)
    }

    override fun onOpen(db: SQLiteDatabase) {
        super.onOpen(db)
        createSessionTables(db)
    }

    private fun createSessionTables(db: SQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS sessions (" +
                "session_id TEXT PRIMARY KEY, username_key TEXT NOT NULL, " +
                "username TEXT NOT NULL, token_hash TEXT NOT NULL, " +
                "device_name TEXT NOT NULL, device_model TEXT NOT NULL, " +
                "created_at INTEGER NOT NULL, last_login_at INTEGER NOT NULL, " +
                "expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)"
        )
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS login_history (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, " +
                "event TEXT NOT NULL, device_name TEXT NOT NULL, at INTEGER NOT NULL)"
        )
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS app_settings (" +
                "key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
    }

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

    // ------------------------------------------------------------ settings
    fun getSetting(key: String, default: Int): Int {
        readableDatabase.query(
            "app_settings", arrayOf("value"), "key = ?", arrayOf(key),
            null, null, null
        ).use { c ->
            return if (c.moveToFirst()) c.getString(0).toIntOrNull() ?: default
            else default
        }
    }

    fun setSetting(key: String, value: Int) {
        writableDatabase.insertWithOnConflict(
            "app_settings", null,
            ContentValues().apply { put("key", key); put("value", value.toString()) },
            SQLiteDatabase.CONFLICT_REPLACE
        )
    }

    val sessionDays: Int get() = maxOf(1, getSetting("session_days", 30))
    val maxDevices: Int get() = maxOf(1, getSetting("max_devices", 10))

    fun recordHistory(username: String, event: String) {
        writableDatabase.insert("login_history", null, ContentValues().apply {
            put("username", username); put("event", event)
            put("device_name", deviceName())
            put("at", System.currentTimeMillis() / 1000)
        })
    }

    fun loginHistory(limit: Int = 20): List<String> {
        val out = mutableListOf<String>()
        readableDatabase.query(
            "login_history", arrayOf("username", "event", "device_name", "at"),
            null, null, null, null, "id DESC", limit.toString()
        ).use { c ->
            while (c.moveToNext()) {
                out.add("${c.getLong(3)} ${c.getString(0)} ${c.getString(1)} di ${c.getString(2)}")
            }
        }
        return out
    }

    // ------------------------------------------------------------- sessions
    /** Creates a unique local session; returns sessionId. Only the token
     *  hash is stored in SQLite; the raw token is kept encrypted with an
     *  AndroidKeyStore key when remember-me is chosen. */
    fun createSession(username: String, remember: Boolean): String {
        val display = username.trim()
        val key = display.lowercase()
        val now = System.currentTimeMillis() / 1000
        val sessionId = UUID.randomUUID().toString().replace("-", "")
        val tokenBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val token = Base64.encodeToString(
            tokenBytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val db = writableDatabase
        val activeIds = mutableListOf<String>()
        db.query(
            "sessions", arrayOf("session_id"),
            "username_key = ? AND revoked = 0 AND expires_at > ?",
            arrayOf(key, now.toString()), null, null, "last_login_at ASC"
        ).use { c -> while (c.moveToNext()) activeIds.add(c.getString(0)) }
        val excess = activeIds.size - maxDevices + 1
        if (excess > 0) {
            activeIds.take(excess).forEach { revokeSession(it) }
        }
        db.insert("sessions", null, ContentValues().apply {
            put("session_id", sessionId); put("username_key", key)
            put("username", display); put("token_hash", tokenHash(token))
            put("device_name", deviceName()); put("device_model", deviceModel())
            put("created_at", now); put("last_login_at", now)
            put("expires_at", now + sessionDays * 86400L); put("revoked", 0)
        })
        recordHistory(display, "login")
        if (remember) saveRemembered(sessionId, display, token)
        else clearRemembered()
        return sessionId
    }

    fun validateToken(sessionId: String, token: String): String? {
        if (sessionId.isEmpty() || token.isEmpty()) return null
        readableDatabase.query(
            "sessions", arrayOf("username", "token_hash", "expires_at", "revoked"),
            "session_id = ?", arrayOf(sessionId), null, null, null
        ).use { c ->
            if (!c.moveToFirst()) return null
            if (c.getInt(3) != 0) return null
            if (c.getLong(2) <= System.currentTimeMillis() / 1000) return null
            val ok = MessageDigest.isEqual(
                tokenHash(token).toByteArray(), c.getString(1).toByteArray())
            return if (ok) c.getString(0) else null
        }
    }

    /** Remember-me auto login with token rotation. Returns
     *  (username, sessionId) or null. */
    fun autoLogin(): Pair<String, String>? {
        val saved = loadRemembered() ?: return null
        val (sessionId, token) = saved
        val user = validateToken(sessionId, token)
        if (user == null) {
            clearRemembered()
            return null
        }
        val tokenBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val newToken = Base64.encodeToString(
            tokenBytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val now = System.currentTimeMillis() / 1000
        writableDatabase.update("sessions", ContentValues().apply {
            put("token_hash", tokenHash(newToken))
            put("last_login_at", now)
            put("expires_at", now + sessionDays * 86400L)
        }, "session_id = ?", arrayOf(sessionId))
        saveRemembered(sessionId, user, newToken)
        recordHistory(user, "auto-login")
        return user to sessionId
    }

    fun logoutSession(sessionId: String?, username: String) {
        if (!sessionId.isNullOrEmpty()) revokeSession(sessionId)
        clearRemembered()
        if (username.isNotEmpty()) recordHistory(username, "logout")
    }

    fun revokeSession(sessionId: String) {
        writableDatabase.update("sessions", ContentValues().apply {
            put("revoked", 1)
        }, "session_id = ?", arrayOf(sessionId))
        val saved = loadRemembered()
        if (saved != null && saved.first == sessionId) clearRemembered()
    }

    fun logoutAll(): Int {
        val count = writableDatabase.update("sessions", ContentValues().apply {
            put("revoked", 1)
        }, "revoked = 0", null)
        clearRemembered()
        return count
    }

    fun listSessions(): List<SessionInfo> {
        val out = mutableListOf<SessionInfo>()
        readableDatabase.query(
            "sessions",
            arrayOf("session_id", "username", "device_name", "device_model",
                "created_at", "last_login_at", "expires_at", "revoked"),
            null, null, null, null, "last_login_at DESC"
        ).use { c ->
            while (c.moveToNext()) {
                out.add(SessionInfo(
                    c.getString(0), c.getString(1), c.getString(2),
                    c.getString(3), c.getLong(4), c.getLong(5),
                    c.getLong(6), c.getInt(7) != 0))
            }
        }
        return out
    }

    fun listUsers(): List<String> {
        val out = mutableListOf(DEV_USERNAME)
        readableDatabase.query(
            "users", arrayOf("username"), null, null, null, null, "username"
        ).use { c -> while (c.moveToNext()) out.add(c.getString(0)) }
        return out
    }

    // ------------------------------------------- remembered token (Keystore)
    private fun prefs() = appContext.getSharedPreferences(
        "session_vault", Context.MODE_PRIVATE)

    private fun vaultKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getEntry("ont_session_key", null)
            as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                "ont_session_key",
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build())
        return generator.generateKey()
    }

    private fun saveRemembered(sessionId: String, username: String, token: String) {
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, vaultKey())
            val plain = "$sessionId\n$username\n$token".toByteArray()
            val encrypted = cipher.doFinal(plain)
            prefs().edit()
                .putString("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                .putString("data", Base64.encodeToString(encrypted, Base64.NO_WRAP))
                .apply()
        } catch (e: Exception) {
            clearRemembered()
        }
    }

    private fun loadRemembered(): Pair<String, String>? {
        return try {
            val iv = prefs().getString("iv", null) ?: return null
            val data = prefs().getString("data", null) ?: return null
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE, vaultKey(),
                GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
            val plain = String(
                cipher.doFinal(Base64.decode(data, Base64.NO_WRAP)))
            val parts = plain.split("\n")
            if (parts.size < 3) null else parts[0] to parts[2]
        } catch (e: Exception) {
            null
        }
    }

    fun clearRemembered() {
        prefs().edit().clear().apply()
    }

    companion object {
        fun deviceName(): String =
            Build.MODEL ?: "Perangkat ini"

        fun deviceModel(): String =
            "${Build.MANUFACTURER ?: ""} ${Build.MODEL ?: ""} Android ${Build.VERSION.RELEASE ?: ""}".trim()

        fun tokenHash(token: String): String =
            MessageDigest.getInstance("SHA-256")
                .digest(token.toByteArray()).toHex()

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
