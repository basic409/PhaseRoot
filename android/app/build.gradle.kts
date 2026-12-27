// SPDX-License-Identifier: GPL-2.0-only
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.phaseroot.manager"
    compileSdk = 35
    // Build tools 34.0.0 in this SDK install is incomplete (no source.properties, Windows-only aapt2);
    // 35.0.0 is intact and matches compileSdk.
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = providers.gradleProperty("phaseroot.applicationId")
            .orNull
            ?.takeIf { it.isNotBlank() }
            ?: "com.phaseroot.manager"
        minSdk = 31
        targetSdk = 35
        versionCode = 23
        versionName = "0.4.0-beta2"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }
    }

    // Release signing must come from a real key. Falling back to the debug certificate made
    // "release" builds indistinguishable from debug ones; fail loudly instead.
    val releaseKeystore = System.getenv("PHASEROOT_RELEASE_KEYSTORE")
        ?.takeIf { it.isNotBlank() }
        ?.let { file(it) }
        ?: rootProject.file("keystore/beta.jks").takeIf { it.exists() && System.getenv("PHASEROOT_RELEASE_KEY_ALIAS").isNullOrBlank() }
        ?: rootProject.file("keystore/release.jks")
    logger.lifecycle("Release signing keystore: ${releaseKeystore.absolutePath}")
    signingConfigs {
        if (releaseKeystore.exists()) {
            create("release") {
                storeFile = releaseKeystore
                storePassword = System.getenv("PHASEROOT_RELEASE_STORE_PASSWORD") ?: ""
                keyAlias = System.getenv("PHASEROOT_RELEASE_KEY_ALIAS")
                    ?: if (releaseKeystore.name == "beta.jks") "phaseroot-beta" else "phaseroot"
                keyPassword = System.getenv("PHASEROOT_RELEASE_KEY_PASSWORD") ?: ""
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Left null when no real key exists; the task-graph guard below fails assembleRelease.
            signingConfig = signingConfigs.findByName("release")
        }
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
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
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

// A release build without a real key must fail, not silently inherit the debug certificate.
val releaseSigningConfigured = (
    System.getenv("PHASEROOT_RELEASE_KEYSTORE")
        ?.takeIf { it.isNotBlank() }
        ?.let { file(it) }
        ?: rootProject.file("keystore/beta.jks").takeIf { it.exists() && System.getenv("PHASEROOT_RELEASE_KEY_ALIAS").isNullOrBlank() }
        ?: rootProject.file("keystore/release.jks")
    ).exists()
gradle.taskGraph.whenReady {
    val wantsRelease = allTasks.any { it.name.contains("Release", ignoreCase = true) }
    if (wantsRelease && !releaseSigningConfigured) {
        throw GradleException(
            "release signing is not configured: place keystore/release.jks and set " +
                "PHASEROOT_RELEASE_STORE_PASSWORD / PHASEROOT_RELEASE_KEY_ALIAS / " +
                "PHASEROOT_RELEASE_KEY_PASSWORD (a debug-signed release is not acceptable)"
        )
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")

    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    androidTestImplementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material3:material3-window-size-class")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.navigation:navigation-compose:2.8.5")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")

    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
