import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.compose.multiplatform)
    alias(libs.plugins.compose.compiler)
}

kotlin {
    androidTarget {
        compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
    }

    sourceSets {
        commonMain.dependencies {
            implementation(compose.runtime)
            implementation(compose.foundation)
            implementation(compose.material3)
            implementation(compose.ui)
            implementation(compose.components.resources)
            implementation(libs.material.icons.core)
            implementation(libs.navigation.compose)
            implementation(libs.lifecycle.viewmodel.compose)
            implementation(libs.kotlinx.serialization.json)
            implementation(libs.kotlinx.coroutines.core)
        }
        androidMain.dependencies {
            implementation(libs.androidx.activity.compose)
            implementation(libs.androidx.core.ktx)
            implementation(libs.kotlinx.coroutines.android)
            // The Go core, built by scripts/build-core.sh.
            implementation(files("libs/seal.aar"))
        }
    }
}

android {
    namespace = "org.openseal.app"
    compileSdk = 36
    // Pinned: the Go core (scripts/build-core.sh) is built with the same NDK,
    // and a reproducible build needs the same one.
    ndkVersion = "30.0.16248370"
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "org.openseal.app"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    // Release signing from android/keystore.properties (not in git):
    // storeFile, storePassword, keyAlias, keyPassword.
    val keystore = rootProject.file("keystore.properties").takeIf { it.exists() }?.let { f ->
        Properties().apply { f.inputStream().use { load(it) } }
    }
    signingConfigs {
        if (keystore != null) create("release") {
            storeFile = rootProject.file(keystore.getProperty("storeFile"))
            storePassword = keystore.getProperty("storePassword")
            keyAlias = keystore.getProperty("keyAlias")
            keyPassword = keystore.getProperty("keyPassword")
        }
    }

    buildTypes {
        release {
            if (keystore != null) signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // No dependency metadata block in the APK: it is encrypted for Google
    // only, and F-Droid rejects what it cannot read.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    buildFeatures {
        aidl = true
    }

    // Java sources: the OpenPGP API's parcelables (org.openintents.openpgp).
    sourceSets["main"].java.srcDir("src/androidMain/java")

    packaging {
        jniLibs { useLegacyPackaging = false }
    }
}

compose.resources {
    publicResClass = false
    packageOfResClass = "org.openseal.app.res"
    generateResClass = always
}

// Compose resources list the generated accessor chunks (String0, String1...)
// in the order the file system returns them, which differs between macOS
// and Linux and so changes the compiled code. Sort those calls, so that a
// build is the same on any host (reproducible builds).
tasks.matching { it.name.endsWith("ResourceCollectorsForAndroidMain") || it.name.endsWith("ResourceCollectorsForCommonMain") }
    .configureEach {
        doLast {
            outputs.files.asFileTree.matching { include("**/*.kt") }.forEach { f ->
                val out = mutableListOf<String>()
                val run = mutableListOf<String>()
                val call = Regex("""^\s*_collect\w+\(map\)$""")
                fun flush() { out += run.sorted(); run.clear() }
                f.readLines().forEach { line -> if (call.matches(line)) run += line else { flush(); out += line } }
                flush()
                f.writeText(out.joinToString("\n", postfix = "\n"))
            }
        }
    }
