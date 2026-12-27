// 根构建脚本：仅声明 Android Gradle Plugin 版本，apply false 表示不在此处应用，由 app 模块应用
plugins {
    id("com.android.application") version "8.13.2" apply false
}

// 构建并发布已签名的 release APK 到 FlagDemo/release 目录
tasks.register<Copy>("publishRelease") {
    dependsOn(":app:assembleRelease")
    from(layout.projectDirectory.file("app/build/outputs/apk/release/app-release.apk"))
    into(layout.projectDirectory.dir("../release"))
    rename { "FlagDemoLevel0-release.apk" }
}
