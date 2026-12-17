plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "dev.latchet.phone"
    compileSdk = 34
    defaultConfig {
        minSdk = 29
        targetSdk = 34
        versionCode = System.getenv("GITHUB_RUN_NUMBER")?.toInt() ?: 1
        versionName = file("../../../Cargo.toml").readLines().first { it.startsWith("version = ") }.split('"')[1]
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    sourceSets["main"].apply {
        // Compile the SDK against the packet-enabled JNI library only in the app.
        java.srcDirs("../shared/src/main/kotlin", "../android/src/main/kotlin")
        jniLibs.srcDir("../build/native-app")
    }
    // GitHub distributes complete APKs, so compress the native library in transit.
    packaging.jniLibs.useLegacyPackaging = true
    splits.abi {
        isEnable = true
        reset()
        include("arm64-v8a", "x86_64")
        isUniversalApk = true
    }
    buildTypes["release"].apply {
        isMinifyEnabled = true
        isShrinkResources = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "../android/consumer-rules.pro", "rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    implementation("com.google.zxing:core:3.5.3")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.6.2")
}
