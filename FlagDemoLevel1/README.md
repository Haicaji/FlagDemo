# FlagDemoLevel1

用于加固与破解测试的最小 Android 应用（Level 1：自研 Dex 加密壳）：输入 Flag，本地校验后显示结果

- 应用名：`Level 1`
- 包名：`com.unpackeragent.flagdemo.level1`
- 正确 Flag（App 内运行时计算）：`flag{lz5+Dy1aG+9sB1ABAgcAXtBZVWdoprz30Bjw5Ley6j+EI5wYG5m+ifQ3qRp/4YuG}`
  - 计算方式：`flag{` + Base64(AES-256-CBC/PKCS#7(SHA-256("FlagDemoLevel1"), key=`flagdemo-level1-aes-key-2026-011`, iv=`flagdemo-lv1-iv0`)) + `}`
- 防护措施：Dex 加密壳（AES-256-GCM + `InMemoryDexClassLoader`）
  - APK 的 `classes.dex` 只含壳类：`ShellComponentFactory` + `PayloadLoader`
  - 原应用 Dex 加密后放在 `assets/payload.bin`，格式：`FDX1` | 版本(1B) | nonce(12B) | AES-256-GCM(ciphertext + 16B tag)
  - 密钥：`SHA-256("FlagDemoLevel1-dex-key-2026")`
  - 启动时 `AppComponentFactory.instantiateClassLoader()` 读取并解密 payload，返回 `InMemoryDexClassLoader`，明文 Dex 不落盘
  - 未做：native 藏密钥、壳级反调试/反 Frida、APK 签名/CRC 校验、资源加密、混淆
- minSdk 29（`AppComponentFactory.instantiateClassLoader` 需 API 29）/ targetSdk 36 / Java 11

## 结构

```
FlagDemoLevel1/
├── app/                  # 原应用（payload）：MainActivity / FlagValidator / res / Manifest
├── shell/                # 壳源码：ShellComponentFactory / PayloadLoader（不是独立 App）
├── pack.py               # 最小加壳器：编译壳 dex、加密 payload、重打包、zipalign、签名
├── truth/                # ground truth：meta.json（稳定元信息，入库）；classes.dex / build-info.json 为构建产物（已忽略）
└── build/                # 中间产物
```

`app/src/main/AndroidManifest.xml` 预先声明了 `android:appComponentFactory="com.unpackeragent.flagdemo.level1.shell.ShellComponentFactory"`，由 `pack.py` 注入对应壳 dex 后生效。

## 加壳与发布

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties`）、JDK（`javac`）和 `cryptography`（`pip install cryptography`）：

```bash
python3 pack.py
# 输出：../release/FlagDemoLevel1-release.apk
```

`pack.py` 会依次执行：构建 `app` 的 release 原 APK → 用 `javac` + `d8` 编译 `shell/` 为壳 `classes.dex` → AES-256-GCM 加密原 Dex → 以原 APK 为底替换 `classes.dex` 并写入 `assets/payload.bin` → `zipalign` → 用 `../keystore` 签名。

`truth/meta.json` 只保存可复现的稳定字段（包名、壳类型、`key_seed`、`classes_dex_sha256` 等）并纳入 git；每次打包变化的 `truth/classes.dex`、随机 nonce / 本地证书相关的哈希与时间戳（`truth/build-info.json`）已被 git 忽略。

只重新打包已有原 APK 时：

```bash
python3 pack.py --skip-build
```

## 安装运行

```bash
adb install -r ../release/FlagDemoLevel1-release.apk
adb shell am start -n com.unpackeragent.flagdemo.level1/.MainActivity
```
