// A test client of OpenSeal's OpenPGP API service, driven with adb:
//   adb shell am start -n org.openseal.apitest/.Main --es action encrypt --es input text --esa uids a@b
// It logs results under the tag ApiTest. Not part of the app.
plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "org.openseal.apitest"
    compileSdk = 36
    defaultConfig {
        applicationId = "org.openseal.apitest"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1"
    }
    buildFeatures { aidl = true }
    // The same interface and parcelables as the app.
    sourceSets["main"].aidl.srcDir("../app/src/androidMain/aidl")
    sourceSets["main"].java.srcDir("../app/src/androidMain/java")
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
