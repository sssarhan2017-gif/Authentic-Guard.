plugins {
    id("com.android.application")
}

android {
    namespace = "com.authenticguard.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.authenticguard.app"
        minSdk = 23
        // Keep broad compatibility with Android 12 devices while the app is in its
        // initial testing stage. This does not change the minimum supported OS.
        targetSdk = 32
        versionCode = 2
        versionName = "0.1.1"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
