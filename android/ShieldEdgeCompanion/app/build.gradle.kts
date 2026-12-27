plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "in.shieldedge.companion"
    compileSdk = 35
    defaultConfig {
        applicationId = "in.shieldedge.companion"
        minSdk = 26          // Android 8.0+: notification channels
        targetSdk = 35
        versionCode = 1
        versionName = "0.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            // Family pilot, not the Play Store: signed with this machine's own key (~/.android/debug.keystore).
            // Keep that file: a phone only accepts updates signed with the same key.
            signingConfig = signingConfigs.getByName("debug")
        }
        // The release app plus Llama, for 64-bit Arm phones with 4 GB or more. The normal app stays small and
        // installs on every phone, 32-bit ones included.
        create("llama") {
            initWith(getByName("release"))
            matchingFallbacks += "release"
            ndk { abiFilters += "arm64-v8a" }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    lint { checkReleaseBuilds = false }
    kotlinOptions { jvmTarget = "17" }
    // The same model checks run on the laptop (testDebugUnitTest) and on a phone (connectedDebugAndroidTest):
    // the two have different regex engines.
    sourceSets {
        getByName("test").java.srcDir("src/sharedTest/java")
        getByName("androidTest") {
            java.srcDir("src/sharedTest/java")
            assets.srcDir("src/sharedTest/assets")
        }
    }
}

dependencies {
    // Runs Llama on the phone. 1.6.0, which exported our model file, has no Android package.
    val executorch = "org.pytorch:executorch-android:1.7.0"
    compileOnly(executorch)
    debugImplementation(executorch)
    "llamaImplementation"(executorch)
    testImplementation(executorch)
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")   // the laptop's android.jar only has stubs
    androidTestImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.6.2")
}
