import java.util.Base64

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// --- Fixed signing keystore -------------------------------------------------
// CI runners used to generate a fresh debug keystore on every build, so each
// APK had a different signature and Android refused in-app updates with
// "paket ini bentrok dengan paket yang sudah ada". The signing keystore is
// now committed as base64 text (android/release-keystore.b64) and decoded
// here at configuration time, so EVERY build (debug and release, local and
// CI) signs with the same key. The decoded android/release.keystore is
// git-ignored; never commit it, and never regenerate the keystore or
// updates will break again. Alias/password live in android/gradle.properties
// (ont.keystore.alias / ont.keystore.password).
val releaseKeystoreB64 = rootProject.file("release-keystore.b64")
val releaseKeystoreFile = rootProject.file("release.keystore")
if (!releaseKeystoreFile.exists() && releaseKeystoreB64.exists()) {
    val decoded = Base64.getMimeDecoder()
        .decode(releaseKeystoreB64.readText())
    releaseKeystoreFile.writeBytes(decoded)
}
val keystoreAlias = providers.gradleProperty("ont.keystore.alias").orNull
val keystorePassword = providers.gradleProperty("ont.keystore.password").orNull
val hasFixedKeystore = releaseKeystoreFile.exists() &&
    !keystoreAlias.isNullOrBlank() && !keystorePassword.isNullOrBlank()
if (!hasFixedKeystore) {
    println(
        "WARNING: fixed signing keystore not configured " +
            "(release-keystore.b64 / ont.keystore.* properties). " +
            "This APK will carry an ephemeral debug signature and " +
            "in-app updates will conflict with the installed app."
    )
}

android {
    namespace = "com.daffiyanet.ontinspector"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.daffiyanet.ontinspector"
        minSdk = 26
        targetSdk = 34
        versionCode = 11
        versionName = "1.7.7"
    }

    signingConfigs {
        if (hasFixedKeystore) {
            create("release") {
                storeFile = releaseKeystoreFile
                storeType = "PKCS12"
                storePassword = keystorePassword
                keyAlias = keystoreAlias
                keyPassword = keystorePassword
            }
        }
    }

    buildTypes {
        debug {
            // The shipped APK is the debug build; it must carry the fixed
            // signature too or in-app updates conflict again.
            if (hasFixedKeystore) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        release {
            isMinifyEnabled = false
            if (hasFixedKeystore) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.09.00")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    testImplementation("junit:junit:4.13.2")
}
