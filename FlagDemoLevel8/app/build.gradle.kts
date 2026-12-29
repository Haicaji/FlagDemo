import java.util.Properties

plugins {
    id("com.android.application")
}

// 发布签名配置：从 FlagDemo/keystore/keystore.properties 读取，文件缺失时 release 变体保持未签名
val keystorePropertiesFile = rootProject.file("../keystore/keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        keystorePropertiesFile.inputStream().use { load(it) }
    }
}

// AGP 的 namespace：生成 R 类所在的包名；清单中不再写 package 属性
android {
    namespace = "com.unpackeragent.flagdemo.level8"
    compileSdk = 36

    // 默认构建变体配置：applicationId 是最终 APK 的包名，minSdk/targetSdk 写入清单
    defaultConfig {
        applicationId = "com.unpackeragent.flagdemo.level8"
        // 与其他 Level 保持一致
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }

    // 发布签名：使用 FlagDemo/keystore 下的测试证书对 release 包签名
    signingConfigs {
        if (keystorePropertiesFile.exists()) {
            create("release") {
                storeFile = keystorePropertiesFile.parentFile.resolve(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    // 构建类型：release 开启 R8 代码压缩/优化/重命名（ProGuard 规则见 proguard-rules.pro）
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (keystorePropertiesFile.exists()) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    // Java 源码/字节码版本（javac 与 D8 处理时使用）
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}
