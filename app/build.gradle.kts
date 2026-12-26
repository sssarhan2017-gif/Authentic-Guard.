plugins {
    id("com.android.application")
}

val releaseKeystorePath = System.getenv("ANDROID_KEYSTORE_PATH")
val releaseKeystorePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
val releaseKeyAlias = System.getenv("ANDROID_KEY_ALIAS")
val releaseKeyPassword = System.getenv("ANDROID_KEY_PASSWORD")
val debugKeystorePath = System.getenv("DEBUG_KEYSTORE_PATH")
val debugKeystorePassword = System.getenv("DEBUG_KEYSTORE_PASSWORD")
val debugKeyAlias = System.getenv("DEBUG_KEY_ALIAS")
val debugKeyPassword = System.getenv("DEBUG_KEY_PASSWORD")
val hasPersistentDebugSigning = listOf(debugKeystorePath, debugKeystorePassword, debugKeyAlias, debugKeyPassword).all { !it.isNullOrBlank() }
val statusServiceUrl = System.getenv("STATUS_SERVICE_URL") ?: ""
val statusServiceKeyId = System.getenv("STATUS_SERVICE_KEY_ID") ?: ""
val statusServicePublicKeyB64 = System.getenv("STATUS_SERVICE_PUBLIC_KEY_B64") ?: ""

val hasReleaseSigning = listOf(
    releaseKeystorePath,
    releaseKeystorePassword,
    releaseKeyAlias,
    releaseKeyPassword
).all { !it.isNullOrBlank() }

android {
    namespace = "com.authenticguard.app"
    compileSdk = 35

    buildFeatures {
        buildConfig = true
    }

    defaultConfig {
        applicationId = "com.authenticguard.guard"
        minSdk = 23
        targetSdk = 32
        versionCode = 7
        versionName = "0.3.0"
        buildConfigField("String", "STATUS_SERVICE_URL", "\"${statusServiceUrl}\"")
        buildConfigField("String", "STATUS_SERVICE_KEY_ID", "\"${statusServiceKeyId}\"")
        buildConfigField("String", "STATUS_SERVICE_PUBLIC_KEY_B64", "\"${statusServicePublicKeyB64}\"")
    }

    // Debug signing remains suitable only for CI/device testing.
    // Release signing is enabled only when a persistent keystore is supplied
    // through protected CI environment variables.
    signingConfigs {
        getByName("debug") {
            if (hasPersistentDebugSigning) {
                storeFile = file(requireNotNull(debugKeystorePath))
                storePassword = requireNotNull(debugKeystorePassword)
                keyAlias = requireNotNull(debugKeyAlias)
                keyPassword = requireNotNull(debugKeyPassword)
            }
            enableV1Signing = true
            enableV2Signing = true
        }
        create("release") {
            if (hasReleaseSigning) {
                storeFile = file(requireNotNull(releaseKeystorePath))
                storePassword = requireNotNull(releaseKeystorePassword)
                keyAlias = requireNotNull(releaseKeyAlias)
                keyPassword = requireNotNull(releaseKeyPassword)
                enableV1Signing = true
                enableV2Signing = true
            }
        }
    }

    buildTypes {
        getByName("debug") {
            applicationIdSuffix = ".test"
            signingConfig = signingConfigs.getByName("debug")
        }
        getByName("release") {
            isMinifyEnabled = false
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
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
