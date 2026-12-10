plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val communityKeystore = rootProject.file("keystore/keynexus-release.jks")
val configuredKeystorePath = providers.environmentVariable("ANDROID_KEYSTORE_PATH")
    .map { file(it) }
    .orElse(communityKeystore)
val configuredKeystore = configuredKeystorePath.get()
val releaseStorePassword = providers.environmentVariable("ANDROID_KEYSTORE_PASSWORD")
    .orElse("keynexus-community")
val releaseKeyAlias = providers.environmentVariable("ANDROID_KEY_ALIAS")
    .orElse("keynexus")
val releaseKeyPassword = providers.environmentVariable("ANDROID_KEY_PASSWORD")
    .orElse("keynexus-community")

android {
    namespace = "com.pwdsv.mobile"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "com.pwdsv.mobile"
        minSdk = 26
        targetSdk = 35
        versionCode = 213
        versionName = "2.2.0"
    }

    signingConfigs {
        if (configuredKeystore.isFile) {
            create("communityRelease") {
                storeFile = configuredKeystore
                storePassword = releaseStorePassword.get()
                keyAlias = releaseKeyAlias.get()
                keyPassword = releaseKeyPassword.get()
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (configuredKeystore.isFile) {
                signingConfigs.getByName("communityRelease")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.autofill:autofill:1.1.0")
}
