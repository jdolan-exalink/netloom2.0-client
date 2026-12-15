import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "ar.com.exalink.netloom.vpn"
    compileSdk = 37

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

dependencies {
    implementation(project(":tauri-android"))
    // ActivityResult (permiso de VPN): tauri-android lo trae como dependencia interna, no lo expone.
    // Misma versión que pide su appcompat 1.6.0.
    implementation("androidx.activity:activity-ktx:1.6.0")
    // wireguard-android (Apache 2.0): GoBackend = wireguard-go + VpnService.
    implementation("com.wireguard.android:tunnel:1.0.20230706")
}
