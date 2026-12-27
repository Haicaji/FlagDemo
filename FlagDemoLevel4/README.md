# FlagDemoLevel4

用于加固与破解测试的最小 Android 应用（Level 4）：输入 Flag，分两步本地校验后显示结果

- 应用名：`Level 4`
- 包名：`com.unpackeragent.flagdemo.level4`
- 正确 Flag（App 内运行时计算）：`flag{ajxlOCq+PdPKvLcM5AcbXzbkvp9ZINLxcxrWxu83dvSDCQiAc6Am56YiUrE6zHIi}`
  - 计算方式：
    1. 第一步 `CryptoSteps.digest()` = `SHA-256("FlagDemoLevel4")`
    2. 第二步 `CryptoSteps.encrypt(digest)` = `Base64(AES-256-CBC/PKCS#7(digest, key=flagdemo-level4-aes-key-2026-014, iv=flagdemo-lv4-iv0))`
    3. 最终 `flag{Base64(...)}`
  - 两步校验：界面有两个按钮（① 计算摘要 / ② 校验 Flag）；第一步摘要保存在 **Native 层**（SO 静态缓冲区），第二步从 Native 取出（取出时 Native 缓冲区清零）后使用并清零 Java 临时数组
- minSdk 29 / targetSdk 36 / Java 11

## 防护措施

按函数抽取壳（骨架 Dex + 按函数还原的 code.bin + Native 中间态）：

- APK 的 `classes.dex` 只含壳类：`ShellComponentFactory`、`PayloadLoader`、`ShellClassLoader`、`GuardClassLoader`、`StepRuntime`
- `assets/payload.bin`：FDM2 加密的**骨架 Dex**（沿用 Level 2 容器，密钥种子 `FlagDemoLevel4-dex-key-2026`）
  - 保留原应用全部类、字段、方法签名、字符串池和注解；`MainActivity` / `StepState` 等未抽取类保持原样
  - 同一个受保护类 `CryptoSteps` 中的 `digest()`、`encrypt(byte[])` 两个方法体分别被原地替换为等长桩（`const/4 v0, 0; return-object v0` + `nop` 填充），清空 `debug_info_off`；`code_item` 逻辑长度保持不变
  - `pack.py` 重算 DEX `signature` / `checksum`，并用 `dexdump -c` 自检
  - 受保护方法不使用 `try/catch`（异常交给调用方处理），否则无法等长替换 `code_item`
- `assets/code.bin`：FDC4 按函数方法体仓库（每条记录对应一个 (类, 函数)）
  - 布局：`header(12B) = FDC4 | version(1B) | cipher(1B) | method_count(2B) | reserved(4B)`，随后为索引项 `desc_len(2B) | descriptor | name_len(2B) | method_name | record_off(4B) | record_size(4B)`
  - 记录：`plain_len(4B) | nonce(12B) | ChaCha20 密文 | HMAC-SHA256(32B)`；明文为 `code_off(4B) | code_len(4B) | 原始 code_item 字节`
  - 每函数独立加密：`base_key = SHA-256(seed || "|" || packageName)`、`method_key = SHA-256(base_key || "|" || descriptor || "|" || method_name)`、`mac_key = SHA-256(method_key || "|mac")`；tag 覆盖 `header(12B) || descriptor || method_name || nonce || ciphertext`
  - `seed` 拆成两段 XOR 混淆后由 `pack.py` 生成 `shell_config.h`，编译进 `libflagdemo_shell.so`；骨架 Dex 仍走 FDM2 分片加密
- Native 库 `lib/{arm64-v8a,x86_64}/libflagdemo_shell.so`：`JNI_OnLoad` + `RegisterNatives` 注册 `PayloadLoader` 的六个方法
  - `nativeInit(payload, codeBin, packageName)`：FDM2 解密骨架 Dex → 校验 FDC4 索引 → 保存骨架与 code.bin → 返回 direct ByteBuffer
  - `nativeIsProtectedClass(descriptor)` / `nativeHasMethod(descriptor, methodName)`：查询受保护类与函数
  - `nativeRestoreMethodDex(descriptor, methodName)`：校验并解密该函数记录 → 复制一份骨架 Dex → 按 `code_off` 写回该函数的原始 `code_item`（其他被抽取函数仍为空桩）→ 返回 direct ByteBuffer（内存位于 Native 层）
  - `nativeStoreIntermediate(data)` / `nativeTakeIntermediate()`：中间摘要保存在 SO 的静态缓冲区（最大 256B）；store 覆盖前清零；take 把 Native 缓冲区清零后返回一份 Java 拷贝
- Java 壳运行时：
  - `PayloadLoader` 用骨架副本构造 `InMemoryDexClassLoader`（解析普通 payload 类）与 `ShellClassLoader`（返回给框架的应用 ClassLoader）
  - `ShellClassLoader` 禁止从骨架 Dex 定义受保护类 `CryptoSteps`（否则会得到空桩），只允许经 `StepRuntime` 按函数还原；每个 `(类, 函数)` 首次调用时向 native 取“仅还原该函数”的 Dex 副本，由 `GuardClassLoader`（父级哨兵，阻止回落骨架 Dex）+ 独立 `InMemoryDexClassLoader` 定义并缓存
  - 原应用通过 `StepState` 反射调用壳公开的 `StepRuntime.invoke(className, methodName, parameterTypes, args)`：点第一步只还原 `CryptoSteps.digest()`（`encrypt` 仍是空桩），点第二步才还原 `CryptoSteps.encrypt(byte[])`（`digest` 仍是空桩）；中间摘要经 `StepRuntime.storeIntermediate/takeIntermediate` 存于 Native 层
- 与 Level 3 的区别：Level 3 按类抽离/还原（两个类各一个方法，整类还原，中间摘要在 Java 层）；Level 4 在同一个类内按函数抽离，每个函数独立还原到各自独立的 Native DEX 副本，中间摘要在 Native 层
- 未做：透明 ART 方法入口 hook（当前由壳 `StepRuntime` 显式按函数调用）、反调试 / 反 Frida、APK 签名 / CRC 校验、资源加密、类名混淆、DEX2C、VMP
- 已知限制：DEX 字符串池明文保留，`CryptoSteps` 的 SEED、AES_KEY、IV 静态可见（壳只隐藏方法体逻辑）；`StepRuntime.invoke` 仅支持 static 方法，code.bin 按方法名索引，不支持同名重载

## 结构

```
FlagDemoLevel4/
├── app/                  # 原应用（payload）：MainActivity / StepState / CryptoSteps / res / Manifest
├── shell/
│   ├── src/              # 壳 Java 源码：ShellComponentFactory / PayloadLoader / ShellClassLoader / GuardClassLoader / StepRuntime
│   └── jni/              # Native 源码：native_loader.c / fdc4.c / fdm2.c / crypto.c（复用 Level 2）
├── pack.py               # 按函数抽取加壳器：DEX 按函数抽取 → 骨架 Dex → FDM2/FDC4 加密 → 重打包、对齐、签名
└── build/                # 中间产物（骨架 Dex、code.bin、SO 等）
```

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties`）、Android NDK、JDK（`javac`）和 Python 3（仅标准库）：

```bash
# 如未安装 NDK：
sdkmanager "ndk;27.2.12479018"

python3 pack.py              # 构建原 APK → 按函数抽取 → 编译壳 dex + 双 ABI SO → 重打包、对齐、签名 → ../release/FlagDemoLevel4-release.apk
python3 pack.py --skip-build # 复用已有原 APK 重新打包
```

`pack.py` 内置自检：FDM2/FDC4 加解密往返；把所有函数记录写回骨架 Dex 并重算校验和后与原 DEX 逐字节一致；骨架 Dex 通过 `dexdump -c`；壳 Dex 不含 `MainActivity` / `CryptoSteps` / 明文 seed；SO 不含明文 seed。

## 预期脱壳方式

- 静态：APK 内只有壳类；解出骨架 Dex 可看到 `CryptoSteps.digest()` / `encrypt(byte[])` 的类与方法签名，但两者都只有 `return null` 桩；真实方法体在 `assets/code.bin`，密钥在 SO 中派生。
- 动态：
  - hook `PayloadLoader.nativeRestoreMethodDex` / `InMemoryDexClassLoader` 构造；或
  - 依次点击「① 计算摘要」「② 校验 Flag」触发两个函数各自还原后，从进程内存 dump DEX（会得到两份“单函数还原副本”：digest 副本里 encrypt 仍是桩，encrypt 副本里 digest 仍是桩，需按函数合并）；或
  - hook Java 层 `StepRuntime.invoke` 或在 Native 层读取还原后的 Dex 副本。
