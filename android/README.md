# Huawei ONT Inspector Pro — Android

Kotlin + Jetpack Compose + Material3, min API 26 (Android 8.0+),
target/compile SDK 34.

Fitur (sama dengan desktop versi aman, read-only):

- **Deteksi**: ping + cek port 23/80 + banner Telnet, tanpa kredensial.
- **Telnet manual**: kredensial dimasukkan pengguna, dipakai sekali,
  tidak disimpan; tidak ada kredensial bawaan atau bypass. Perintah
  dibatasi read-only (display/show/get/ping/help) oleh CommandGuard.
- **XML**: analisis config (hw_ctree.xml), nilai kredensial
  disembunyikan, DOCTYPE ditolak.
- **SHA-256**: teks dan file.
- **Diagnostik**: ping, port, sidik jari HTTP Web UI (status/server/title).

## Build

```
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug      # APK debug
./gradlew :app:bundleRelease      # AAB release (unsigned tanpa keystore)
```

CI: `.github/workflows/android.yml` di root repo. AAB release unsigned
tidak bisa diupload ke Google Play; signing memakai secrets
ANDROID_KEYSTORE_* (lihat komentar di workflow). Jangan commit keystore.

Status: build APK/AAB **NOT TESTED** sampai GitHub Actions menjalankannya;
uji perangkat fisik **NOT TESTED**.
