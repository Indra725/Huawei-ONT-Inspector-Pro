package com.daffiyanet.ontinspector.core

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Pembaruan otomatis dari GitHub Release publik.
 *
 * APK diunduh ke penyimpanan aplikasi lalu installer Android dibuka.
 * Android tidak mengizinkan install diam-diam untuk aplikasi biasa,
 * jadi pengguna tetap menekan tombol Install sebagai konfirmasi.
 */
object Updater {
    const val RELEASES_API =
        "https://api.github.com/repos/Indra725/Huawei-ONT-Inspector-Pro/releases/latest"
    const val RELEASES_PAGE =
        "https://github.com/Indra725/Huawei-ONT-Inspector-Pro/releases/latest"

    data class UpdateInfo(
        val currentVersion: String,
        val latestVersion: String,
        val tag: String,
        val releaseUrl: String,
        val assetName: String,
        val assetUrl: String,
        val assetSize: Long
    ) {
        val updateAvailable: Boolean
            get() = isNewer(latestVersion, currentVersion)
    }

    fun parseVersion(value: String): List<Int> {
        val numbers = Regex("""\d+""").findAll(value.substringBefore("-"))
            .map { it.value.toInt() }.toList()
        return numbers.ifEmpty { listOf(0) }
    }

    fun isNewer(latest: String, current: String): Boolean {
        val a = parseVersion(latest)
        val b = parseVersion(current)
        val width = maxOf(a.size, b.size)
        for (i in 0 until width) {
            val x = a.getOrElse(i) { 0 }
            val y = b.getOrElse(i) { 0 }
            if (x != y) return x > y
        }
        return false
    }

    fun installedVersion(context: Context): String = try {
        context.packageManager.getPackageInfo(context.packageName, 0)
            .versionName ?: "0"
    } catch (e: Exception) {
        "0"
    }

    fun parseRelease(json: String, currentVersion: String): UpdateInfo {
        val data = JSONObject(json)
        val tag = data.optString("tag_name")
        var assetName = ""
        var assetUrl = ""
        var assetSize = 0L
        val assets = data.optJSONArray("assets")
        if (assets != null) {
            for (i in 0 until assets.length()) {
                val asset = assets.getJSONObject(i)
                val name = asset.optString("name")
                if (name.lowercase().endsWith(".apk")) {
                    assetName = name
                    assetUrl = asset.optString("browser_download_url")
                    assetSize = asset.optLong("size")
                    break
                }
            }
        }
        return UpdateInfo(
            currentVersion = currentVersion,
            latestVersion = tag.trimStart('v', 'V').ifEmpty { currentVersion },
            tag = tag,
            releaseUrl = data.optString("html_url", RELEASES_PAGE),
            assetName = assetName,
            assetUrl = assetUrl,
            assetSize = assetSize
        )
    }

    /** Panggil dari thread IO. */
    fun checkUpdate(context: Context): UpdateInfo {
        val connection = URL(RELEASES_API).openConnection() as HttpURLConnection
        connection.connectTimeout = 15000
        connection.readTimeout = 15000
        connection.setRequestProperty("Accept", "application/vnd.github+json")
        connection.setRequestProperty("User-Agent", "Universal-ONT-Inspector-Pro")
        val body = connection.inputStream.bufferedReader().use { it.readText() }
        return parseRelease(body, installedVersion(context))
    }

    /**
     * Unduh APK ke cache aplikasi. [onProgress] menerima 0..100, atau -1
     * bila ukuran file tidak diketahui. Panggil dari thread IO.
     */
    fun downloadApk(
        context: Context,
        info: UpdateInfo,
        onProgress: (Int) -> Unit
    ): File {
        require(info.assetUrl.isNotEmpty()) { "Asset APK tidak ditemukan di release." }
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        val target = File(dir, info.assetName.ifEmpty { "update.apk" })
        val connection = URL(info.assetUrl).openConnection() as HttpURLConnection
        connection.connectTimeout = 20000
        connection.readTimeout = 60000
        connection.setRequestProperty("User-Agent", "Universal-ONT-Inspector-Pro")
        val total = if (info.assetSize > 0) info.assetSize
            else connection.contentLengthLong
        connection.inputStream.use { input ->
            target.outputStream().use { output ->
                val buffer = ByteArray(64 * 1024)
                var done = 0L
                var lastPercent = -2
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    output.write(buffer, 0, read)
                    done += read
                    val percent = if (total > 0)
                        ((done * 100) / total).toInt().coerceIn(0, 100) else -1
                    if (percent != lastPercent) {
                        lastPercent = percent
                        onProgress(percent)
                    }
                }
            }
        }
        onProgress(100)
        return target
    }

    fun canInstallPackages(context: Context): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O ||
            context.packageManager.canRequestPackageInstalls()

    /** Buka pengaturan "Install aplikasi tidak dikenal" untuk aplikasi ini. */
    fun openInstallPermissionSettings(context: Context) {
        val intent = Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:" + context.packageName)
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }

    /** Buka installer Android; pengguna menekan Install sebagai konfirmasi. */
    fun openInstaller(context: Context, apk: File) {
        val uri = FileProvider.getUriForFile(
            context, context.packageName + ".fileprovider", apk)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }
}
