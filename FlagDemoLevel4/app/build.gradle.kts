plugins {
    id("com.android.application")
}

// AGP 的 namespace：生成 R 类所在的包名；清单中不再写 package 属性
android {
    namespace = "com.unpackeragent.flagdemo.level4"
    compileSdk = 36

    // 默认构建变体配置：applicationId 是最终 APK 的包名，minSdk/targetSdk 写入清单
    defaultConfig {
        applicationId = "com.unpackeragent.flagdemo.level4"
        // AppComponentFactory.instantiateClassLoader() 从 API 29 开始被框架调用
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }

    // 构建类型：payload 不做混淆，最终由 pack.py 按函数抽取、打壳并签名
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

    // 允许 native 库在安装时解压到 nativeLibraryDir，供壳的 System.loadLibrary 加载
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}
