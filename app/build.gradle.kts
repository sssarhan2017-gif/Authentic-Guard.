plugins {
    id("com.android.application")
}

android {
    namespace = "com.authenticguard.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.authenticguard.guard"
        minSdk = 23
        targetSdk = 32
        versionCode = 5
        versionName = "0.1.5"
    }

    // Explicitly enable both legacy and modern APK signatures for
    // compatibility with Android package installers.
    signingConfigs {
        getByName("debug") {
            enableV1Signing = true
            enableV2Signing = true
        }
    }

    buildTypes {
        getByName("debug") {
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}


dependencies {
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    testImplementation("junit:junit:4.13.2")
}
