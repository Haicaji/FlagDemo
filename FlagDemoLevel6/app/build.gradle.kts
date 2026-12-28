plugins {
    id("com.android.application")
}

// AGP 的 namespace：生成 R 类所在的包名；清单中不再写 package 属性
android {
    namespace = "com.unpackeragent.flagdemo.level6"
    compileSdk = 36

    // 默认构建变体配置：applicationId 是最终 APK 的包名，minSdk/targetSdk 写入清单
    defaultConfig {
        applicationId = "com.unpackeragent.flagdemo.level6"
        // 与其他 Level 保持一致；纯 DEX2C 不依赖 InMemoryDexClassLoader
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }

    // 构建类型：原应用不做混淆，最终由 pack.py 做 DEX2C 转换、打包并签名
    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    // Java 源码/字节码版本（javac 与 D8 处理时使用）
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    // 允许 native 库在安装时解压到 nativeLibraryDir，供 StepState 的 System.loadLibrary 加载
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}
