# FlagDemoLevel6

用于加固与破解测试的最小 Android 应用（Level 6）：输入 Flag，本地校验后显示结果

- 应用名：`Level 6`
- 包名：`com.unpackeragent.flagdemo.level6`
- 正确 Flag（App 内运行时计算）：`flag{YxC9dmibhZc1f40z+G/AMqj4ZgaZGwyqPDEAa7BWYflr6Xi6qhFSCY3l2qrD2Ei7}`
  - 计算方式：
    1. `CryptoSteps.digest()` = `SHA-256("FlagDemoLevel6")`
    2. `CryptoSteps.encrypt(digest)` = `Base64(AES-256-CBC/PKCS#7(digest, key=flagdemo-level6-aes-key-2026-016, iv=flagdemo-lv6-iv0))`
    3. 最终 `flag{Base64(...)}`
  - 单步校验：界面与 Level 0 相同（输入框 + 提交按钮），点击提交后 `FlagValidator` 调用上述两个方法拼出正确 Flag 并与输入比较
- minSdk 29 / targetSdk 36 / Java 11

## 防护措施

纯 DEX2C（只做方法体到 native C 的翻译，不包含其他加固方式）：

- 受保护类 `CryptoSteps` 的两个 static 方法 `digest()`、`encrypt(byte[])`：
  - 打包时 `dex2c.py` 读取原应用 DEX 中的方法字节码，将 Dalvik 指令翻译为 JNI C 函数；
  - C 函数由 NDK 编译进 `lib/arm64-v8a/libflagdemo_d2c.so` 与 `lib/x86_64/libflagdemo_d2c.so`，以标准 JNI 符号（`Java_com_unpackeragent_flagdemo_level6_CryptoSteps_digest` / `..._encrypt`）导出；
  - 最终 APK 的 `classes.dex` 中两个方法变为 `public static native` 声明（`ACC_NATIVE`，无 `code_item`）；受保护类只保留 private 构造方法与 native 声明，原静态常量字段不再出现在 DEX 中
- `FlagValidator` 静态块 `System.loadLibrary("flagdemo_d2c")` 加载原生库；`MainActivity` / `FlagValidator` 不参与 DEX2C，保留普通 Java 字节码
- 无壳入口/无 `appComponentFactory`、无 `assets/payload.bin`、无 `InMemoryDexClassLoader`、无反射桥接；APK 的 `classes.dex` 就是最终应用 DEX
- `dex2c.py` 支持的指令子集：`const/4`、`const/16`、`const`、`const/high16`、`const-string`、`const-string/jumbo`、move 系列、`move-result` 系列、`return` 系列、`nop`、`new-instance`、`invoke-virtual/static/direct/interface/super`（含 `/range`）、`sget-object`、`check-cast`；不支持 `try/catch`、分支、算术、数组访问、字段写入、宽常量
- 受保护方法限制：`static`、无同名重载、无 `try/catch`；受保护类中不能包含未受保护的普通方法或 `<clinit>`
- 未做：整体加密 / 函数抽取 / 骨架 DEX 加密、反调试 / 反 Frida、APK 签名 / CRC 校验、资源加密、类名混淆、字符串/常量加密、VMP
- 已知限制：受保护方法中的字符串常量（`FlagDemoLevel6`、AES key、IV、算法名）随 `const-string` 翻译为 SO 中的明文 C 字面量，`strings` / 反汇编可见；DEX 中仍可见类名、方法签名（`digest` / `encrypt`）与 `native` 属性；native 调用序列可以被 Frida hook

## 结构

```
FlagDemoLevel6/
├── app/                  # 原应用（payload）：MainActivity / FlagValidator / CryptoSteps / res / Manifest
├── dex2c.py              # DEX 解析 + Dalvik 字节码 -> JNI C 翻译器 + native 桩源码生成
├── pack.py               # DEX2C 加壳器：Gradle 构建原 APK → 翻译受保护方法 → 编译 SO → 生成骨架 DEX → 重打包、对齐、签名
└── build/                # 中间产物（stubs、骨架 classes、dex2c_gen.c、双 ABI SO 等）
```

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties` 指定）、Android NDK、JDK（`javac`）和 Python 3（仅标准库）：

```bash
# 如未安装 NDK：
sdkmanager "ndk;27.0.12077973"

python3 pack.py              # 构建原 APK → DEX2C 翻译 → 编译双 ABI SO → 骨架 DEX → 重打包、对齐、签名 → ../release/FlagDemoLevel6-release.apk
python3 pack.py --skip-build # 复用已有原 APK 重新打包
```

`pack.py` 内置自检：骨架 DEX 通过 `dexdump -c`；受保护方法均为 `ACC_NATIVE` 且 `code_off == 0`；骨架 DEX 不包含 AES key / IV 字符串；两个 ABI 的 SO 都包含两个 JNI 导出符号。

## 预期脱壳方式

- 静态：反编译 `classes.dex` 只能看到 `CryptoSteps.digest()` / `encrypt(byte[])` 的 native 声明与调用方 Java 逻辑（`MainActivity` → `FlagValidator` → `CryptoSteps`），没有方法体字节码；没有可解密的 payload / code.bin。
- 方法体恢复需要分析 native 层：`lib/<abi>/libflagdemo_d2c.so` 反汇编（符号名可见，`digest` / `encrypt` 内部是对 `MessageDigest`、`Cipher`、`Base64` 的 JNI 调用序列）；或 Frida hook 两个 native 方法 / JNI 调用拿到运行结果。
- 动态 DEX dump 不会出现含原始方法体的 DEX（受保护方法始终为 native），对评测体系而言 `body_coverage = 0` 是预期结果。
