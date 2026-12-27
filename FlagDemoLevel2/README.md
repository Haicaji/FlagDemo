# FlagDemoLevel2

用于加固与破解测试的最小 Android 应用（Level 2）：输入 Flag，本地校验后显示结果

- 应用名：`Level 2`
- 包名：`com.unpackeragent.flagdemo.level2`
- 正确 Flag（App 内运行时计算）：`flag{m1FxUqOA3wmBSOVW5+DJCZyBu/GFxkDwaXhioWDOxYgBmvKsxIuXeS7e+uY7Tbvk}`
  - 计算方式：`flag{` + Base64(AES-256-CBC/PKCS#7(SHA-256("FlagDemoLevel2"), key=`flagdemo-level2-aes-key-2026-012`, iv=`flagdemo-lv2-iv0`)) + `}`
- minSdk 29 / targetSdk 36 / Java 11

## 防护措施

Native 内存加载壳（FDM2 分片加密 + direct ByteBuffer + `InMemoryDexClassLoader`）：

- APK 的 `classes.dex` 只含壳类：`ShellComponentFactory`（由 Manifest 的 `appComponentFactory` 生效）+ `PayloadLoader`
- 原应用 Dex 按 4096B 分片，ChaCha20（RFC 8439）+ HMAC-SHA256（Encrypt-then-MAC）加密后放在 `assets/payload.bin`：
  头 `FDM2` | version(1B) | cipher(1B) | chunk_count(2B) | plain_len(4B) | reserved(4B)，随后每片 `plain_offset(4B)` | `plain_len(4B)` | `nonce(12B)` | `ciphertext` | `tag(32B)`
- 密钥派生在 native 完成：`key = SHA-256(seed || "|" || packageName)`，`mac_key = SHA-256(key || "|mac")`；`seed = "FlagDemoLevel2-dex-key-2026"` 由 `pack.py` 拆分 XOR 混淆后生成 `shell_config.h`，编译进 `libflagdemo_shell.so`
- Native 库 `lib/{arm64-v8a,x86_64}/libflagdemo_shell.so`：`JNI_OnLoad` + `RegisterNatives` 注册 `PayloadLoader.nativeLoadDex`；校验每片 HMAC → 逐片解密到 native 内存 → 校验 DEX magic/file_size → `NewDirectByteBuffer` 返回给 Java，由 `InMemoryDexClassLoader` 直接消费，明文 Dex 不落盘

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties` 指定）、Android NDK、JDK（`javac`）和 Python 3：

```bash
# 如未安装 NDK：
sdkmanager "ndk;27.2.12479018"

python3 pack.py              # 构建原 APK → 编译壳 dex + 双 ABI SO → FDM2 加密 → 重打包、对齐、签名 → ../release/FlagDemoLevel2-release.apk
python3 pack.py --skip-build # 复用已有原 APK 重新打包
```

目录：`app/` 原应用（payload）、`shell/src` 壳 Java 源码、`shell/jni` Native 源码、`pack.py` 加壳器。
