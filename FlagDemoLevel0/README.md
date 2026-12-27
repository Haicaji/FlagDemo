# FlagDemoLevel0

用于加固与破解测试的最小 Android 应用：输入 Flag，本地校验后显示结果

- 应用名：`Level 0`
- 包名：`com.unpackeragent.flagdemo.level0`
- 正确 Flag（App 内运行时计算）：`flag{SJIRf8LvwPbfZdHLRtR/orVY+3AX2PBf1taGyvwa8GVcMI7zjspr6IaMw8AUGzBf}`
  - 计算方式：`flag{` + Base64(AES-256-CBC/PKCS#7(SHA-256("FlagDemo"), key=`flagdemo-aes-key-2026-0123456789`, iv=`flagdemo-aes-iv0`)) + `}`
- minSdk 26 / targetSdk 36 / Java 11

## 防护措施

简单反调试，`Debug.isDebuggerConnected()` 时校验直接失败

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties` 指定），Gradle Wrapper 使用 8.13 + AGP 8.13.2：

```bash
./gradlew :app:assembleDebug   # debug APK：app/build/outputs/apk/debug/app-debug.apk
./gradlew publishRelease       # 用 ../keystore 证书签名并发布到 ../release/FlagDemoLevel0-release.apk
```

## 安装运行

```bash
adb install -r ../release/FlagDemoLevel0-release.apk
adb shell am start -n com.unpackeragent.flagdemo.level0/.MainActivity
```
