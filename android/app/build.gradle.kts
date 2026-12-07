import com.android.build.api.variant.FilterConfiguration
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
        // The base version code: each APK's is 10 × this + its ABI's digit
        // (abiCodes below), so every ABI has its own and they never collide.
        versionCode = 2
        versionName = "0.1.1"
    }

    // One APK per ABI, plus a universal one (digit 0) for GitHub releases.
    // -Pabi=arm64-v8a builds only that ABI's APK, as F-Droid does.
    val onlyAbi = (project.findProperty("abi") as String?)?.takeIf { it.isNotBlank() }
    splits {
        abi {
            isEnable = true
            reset()
            if (onlyAbi != null) include(onlyAbi) else include(*abiCodes.keys.toTypedArray())
            isUniversalApk = onlyAbi == null
        }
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
        jniLibs {
            useLegacyPackaging = false
            // The Go core exists only for the ABIs in abiCodes. Libraries
            // other dependencies ship for more would make the APK claim
            // devices it cannot run on.
            excludes += listOf("lib/armeabi-v7a/**", "lib/x86/**")
        }
    }
}

// The digit each ABI adds to the version code. Never change one: an APK
// must keep updating to the same ABI's next one.
val abiCodes get() = mapOf("arm64-v8a" to 2, "x86_64" to 4)

androidComponents {
    onVariants { variant ->
        variant.outputs.forEach { output ->
            val abi = output.filters.find { it.filterType == FilterConfiguration.FilterType.ABI }?.identifier
            output.versionCode.set(android.defaultConfig.versionCode!! * 10 + (abi?.let { abiCodes.getValue(it) } ?: 0))
        }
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
