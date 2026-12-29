# FlagDemoLevel8

用于加固与破解测试的最小 Android 应用（Level 8）：输入 Flag，本地校验后显示结果

- 应用名：`Level 8`
- 包名：`com.unpackeragent.flagdemo.level8`
- 正确 Flag（App 内运行时计算）：`flag{3T9W6oAupBQdS1maDd4bFjCYHw2B1SfVt2HFqKt2PUZqHqMlXImMhVLVZ6m2jwqp}`
  - 计算方式：`flag{` + Base64(AES-256-CBC/PKCS#7(SHA-256("FlagDemoLevel8"), key=`flagdemo-level8-aes-key-2026-018`, iv=`flagdemo-lv8-iv0`)) + `}`
- minSdk 29 / targetSdk 36 / Java 11

## 防护措施

纯 ProGuard/R8 混淆（只做标识符重命名与代码压缩/优化/内联，不叠加壳、抽取、VMP、字符串加密等其他加固）：

- `app/build.gradle.kts` 的 release 构建开启 `isMinifyEnabled = true`，使用 AGP 默认的 `proguard-android-optimize.txt` + `app/proguard-rules.pro`；不追加 keep 规则，Manifest 中的 `MainActivity` 由 AGP 自动生成的规则保留
- 构建产物经 R8 8.13.19 处理后的实际效果：
  - `CryptoSteps` 与 `FlagValidator` 被合并并重命名为 `a.a`；`digest()` / `encrypt(byte[])` / `computeFlag()` / `isValid(String)` 经内联后只保留两个混淆方法：`a.a.a([B)Ljava/lang/String;` 与 `a.a.b(Ljava/lang/String;)Z`
  - `MainActivity` 类名因 Manifest 引用保留；字段 `flagInput` / `resultView` 重命名为 `a` / `b`；私有方法 `showResult` 重命名为 `a`；`submitFlag` 被内联进匿名 `OnClickListener` 的 `onClick`；`MainActivity$1` 重命名为 `a.b`
  - 无额外壳类、native 库或 assets；R8 生成映射文件 `app/build/outputs/mapping/release/mapping.txt`（原始名与混淆名对照，仅用于构建/评测参考，不会打进 APK）
- 未做：字符串/常量加密、控制流平坦化/不透明谓词、数据流/MBA、垃圾代码/结构混淆、壳/函数抽取/VMP、反调试/反 Frida/签名校验、资源混淆

## 已知限制

- R8 只重命名/压缩/内联，不加密字符串常量：`strings` 仍能在 DEX 中看到 `FlagDemoLevel8`、`flagdemo-level8-aes-key-2026-018`、`flagdemo-lv8-iv0`、`SHA-256`、`AES/CBC/PKCS5Padding`
- jadx / dexdump 仍可直接反编译出完整计算逻辑（摘要 → AES → Base64 → 拼装 `flag{}`），只是类名/方法名变成 `a` / `b` 等短名
- 可被 Frida 在 Java/JNI 边界直接 hook（例如 `MessageDigest.getInstance` / `Cipher.init`）观察明文
- 这是混淆梯度中的最低一档（标识符重命名），后续字符串/常量加密、控制流混淆等见 `docs/obfuscation-design.md`

## 结构

```
FlagDemoLevel8/
├── app/                  # 原应用（纯 Java，无壳/native）：MainActivity / FlagValidator / CryptoSteps
│   ├── build.gradle.kts  # release 开启 R8，并配置发布签名
│   └── proguard-rules.pro
├── build.gradle.kts      # 根构建脚本 + publishRelease（签名并发布到 ../release/FlagDemoLevel8-release.apk）
└── ...                   # Gradle Wrapper / settings.gradle.kts / gradle.properties
```

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties` 指定），Gradle Wrapper 使用 8.13 + AGP 8.13.2：

```bash
./gradlew :app:assembleDebug   # debug APK（未混淆）：app/build/outputs/apk/debug/app-debug.apk
./gradlew publishRelease       # R8 混淆 + 签名并发布到 ../release/FlagDemoLevel8-release.apk
```

## 预期脱壳/分析方式

- 无壳，无需脱壳：直接对 APK 中的 `classes.dex` 做 `dexdump` / jadx，即可看到 `a.a.a` / `a.a.b` 的完整代码
- 类名/方法名可从 `app/build/outputs/mapping/release/mapping.txt` 对照还原（challenge 发布时该文件不随 APK 分发）
- 作为混淆评测基线：DEX 完整性、class/method/body coverage、jadx 可反编译率均为 1.0，难度仅体现在标识符不可读
