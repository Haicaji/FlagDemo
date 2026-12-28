# FlagDemoLevel1

用于加固与破解测试的最小 Android 应用（Level 1）：输入 Flag，本地校验后显示结果

- 应用名：`Level 1`
- 包名：`com.unpackeragent.flagdemo.level1`
- 正确 Flag（App 内运行时计算）：`flag{lz5+Dy1aG+9sB1ABAgcAXtBZVWdoprz30Bjw5Ley6j+EI5wYG5m+ifQ3qRp/4YuG}`
  - 计算方式：`flag{` + Base64(AES-256-CBC/PKCS#7(SHA-256("FlagDemoLevel1"), key=`flagdemo-level1-aes-key-2026-011`, iv=`flagdemo-lv1-iv0`)) + `}`
- minSdk 29 / targetSdk 36 / Java 11

## 防护措施

整体加密壳（单 Dex 整体加密 + 落地加载）：

- APK 的 `classes.dex` 只含壳类：`ShellComponentFactory`（由 Manifest 的 `appComponentFactory` 生效）+ `PayloadLoader`
- 原应用 Dex 整体 AES-256-GCM 加密后放在 `assets/payload.bin`，格式：`FDX1` | 版本(1B) | nonce(12B) | AES-256-GCM(ciphertext + 16B tag)
- 密钥：`SHA-256("FlagDemoLevel1-dex-key-2026")`（`KEY_SEED` 由 `pack.py` 生成到壳源码 `PayloadConfig` 中）
- 启动时 `ShellComponentFactory.instantiateClassLoader()` 读取并解密 payload，将明文 Dex 落地到应用私有目录 `dataDir/payload.dex`（设为只读以满足 Android 14+ 动态加载要求），再用 `DexClassLoader` 加载

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties` 指定）、JDK（`javac`）和 `cryptography`（`pip install cryptography`）：

```bash
python3 pack.py              # 构建原 APK → 编译壳 dex → 加密 Dex → 重打包、对齐、签名 → ../release/FlagDemoLevel1-release.apk
python3 pack.py --skip-build # 复用已有原 APK 重新打包
```

目录：`app/` 原应用（payload）、`shell/` 壳源码、`pack.py` 加壳器。
