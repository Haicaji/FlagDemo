# FlagDemoLevel3

用于加固与破解测试的最小 Android 应用（Level 3）：输入 Flag，分两步本地校验后显示结果

- 应用名：`Level 3`
- 包名：`com.unpackeragent.flagdemo.level3`
- 正确 Flag（App 内运行时计算）：`flag{KerdWMU/wIsNUp0kAUpd7KxuF7CcwmNhazjf6ZD/iSOZvOZnwhdfKZo45a2glCI1}`
  - 计算方式：
    1. 第一步 `DigestStep.run()` = `SHA-256("FlagDemoLevel3")`
    2. 第二步 `AesStep.run(digest)` = `Base64(AES-256-CBC/PKCS#7(digest, key=flagdemo-level3-aes-key-2026-013, iv=flagdemo-lv3-iv0))`
    3. 最终 `flag{Base64(...)}`
  - 两步校验：界面有两个按钮（① 计算摘要 / ② 校验 Flag）；第一步摘要暂存在 Java 层的 `StepState.pendingDigest`，第二步取出后立即清空并清零摘要字节
- minSdk 29 / targetSdk 36 / Java 11

## 防护措施

函数抽取壳（骨架 Dex + 按类还原的 code.bin）：

- APK 的 `classes.dex` 只含壳类：`ShellComponentFactory`、`PayloadLoader`、`ShellClassLoader`、`GuardClassLoader`、`StepRuntime`
- `assets/payload.bin`：FDM2 加密的**骨架 Dex**（沿用 Level 2 容器，密钥种子 `FlagDemoLevel3-dex-key-2026`）
  - 保留原应用全部类、字段、方法签名、字符串池和注解；`MainActivity` / `StepState` 等未抽取类的方法体保持原样
  - 受保护类 `DigestStep`、`AesStep` 的 `run` 方法体被原地替换为等长桩（`const/4 v0, 0; return-object v0` + `nop` 填充），清空 `debug_info_off`；`code_item` 逻辑长度保持不变（DEX 校验器按顺序遍历 code_item，不能缩短）
  - `pack.py` 重算 DEX `signature` / `checksum`，并用 `dexdump -c` 自检
  - 受保护方法不使用 `try/catch`（异常交给反射调用方处理），否则无法等长替换 `code_item`
- `assets/code.bin`：FDC3 方法体仓库，按类存放被抽取的原始 `code_item`
  - 布局：`header(12B) = FDC3 | version(1B) | cipher(1B) | class_count(2B) | reserved(4B)`，随后为索引项 `desc_len(2B) | descriptor | record_off(4B) | record_size(4B)`
  - 类记录：`plain_len(4B) | nonce(12B) | ChaCha20 密文 | HMAC-SHA256(32B)`；明文为 `method_count(4B)` + 每条 `code_off(4B) | code_len(4B) | 原始 code_item 字节`
  - 按类独立加密：`base_key = SHA-256(seed || "|" || packageName)`、`class_key = SHA-256(base_key || "|" || descriptor)`、`mac_key = SHA-256(class_key || "|mac")`；tag 覆盖 `header(12B) || descriptor || nonce || ciphertext`
  - `seed` 拆成两段 XOR 混淆后由 `pack.py` 生成 `shell_config.h`，编译进 `libflagdemo_shell.so`；骨架 Dex 仍走 Level 2 同款 FDM2 分片加密
- Native 库 `lib/{arm64-v8a,x86_64}/libflagdemo_shell.so`：`JNI_OnLoad` + `RegisterNatives` 注册 `PayloadLoader` 的三个方法
  - `nativeInit(payload, codeBin, packageName)`：FDM2 解密骨架 Dex → 校验 FDC3 索引 → 保存骨架与 code.bin → 返回 direct ByteBuffer
  - `nativeIsProtectedClass(descriptor)`：查询 descriptor 是否在 code.bin 索引中
  - `nativeRestoreClassDex(descriptor)`：校验并解密该类记录 → 复制一份骨架 Dex → 按 `code_off` 写回原始 `code_item` → 返回 direct ByteBuffer
- Java 壳运行时：
  - `PayloadLoader` 用骨架副本构造 `InMemoryDexClassLoader`（解析普通 payload 类）与 `ShellClassLoader`（返回给框架的应用 ClassLoader）
  - `ShellClassLoader` 拦截受保护类：首次请求时调用 native 取该类 Dex 副本；`GuardClassLoader` 作为父加载器阻止受保护类回落到底层骨架 Dex 被定义成空桩；副本交给独立 `InMemoryDexClassLoader` 定义
  - 原应用通过 `StepState.loadStepClass()` 反射调用壳的 `StepRuntime.loadStep(className)` 触发按类加载：点第一步只还原 `DigestStep`，点第二步才还原 `AesStep`；未加载的类始终留在骨架空桩状态
- 未做：反调试 / 反 Frida、APK 签名 / CRC 校验、资源加密、类名混淆、按方法还原（当前粒度是类，更细粒度需要 hook ART 方法入口）、DEX2C、VMP
- 已知限制：DEX 字符串池明文保留，`DigestStep` / `AesStep` 的 SEED、AES_KEY、IV 静态可见（壳只隐藏方法体逻辑）

## 结构

```
FlagDemoLevel3/
├── app/                  # 原应用（payload）：MainActivity / StepState / DigestStep / AesStep / res / Manifest
├── shell/
│   ├── src/              # 壳 Java 源码：ShellComponentFactory / PayloadLoader / ShellClassLoader / GuardClassLoader / StepRuntime
│   └── jni/              # Native 源码：native_loader.c / fdc3.c / fdm2.c / crypto.c（复用 Level 2）
├── pack.py               # 函数抽取加壳器：DEX 抽取 → 骨架 Dex → FDM2/FDC3 加密 → 重打包、对齐、签名
└── build/                # 中间产物（骨架 Dex、code.bin、SO 等）
```

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties`）、Android NDK、JDK（`javac`）和 Python 3（仅标准库）：

```bash
# 如未安装 NDK：
sdkmanager "ndk;27.2.12479018"

python3 pack.py              # 构建原 APK → 抽取方法体 → 编译壳 dex + 双 ABI SO → 重打包、对齐、签名 → ../release/FlagDemoLevel3-release.apk
python3 pack.py --skip-build # 复用已有原 APK 重新打包
```

`pack.py` 内置自检：FDM2/FDC3 加解密往返；把还原记录写回骨架 Dex 并重算校验和后与原 DEX 逐字节一致；骨架 Dex 通过 `dexdump -c`；壳 Dex 不含 `MainActivity` / `DigestStep` / `AesStep` / 明文 seed；SO 不含明文 seed。

## 预期脱壳方式

- 静态：APK 内只有壳类；解出骨架 Dex 可看到 `DigestStep` / `AesStep` 的类与方法签名，但 `run()` 只有 `return null` 桩；真实方法体在 `assets/code.bin`，密钥在 SO 中派生。
- 动态：
  - hook `PayloadLoader.nativeRestoreClassDex` / `InMemoryDexClassLoader` 构造；或
  - 依次点击「① 计算摘要」「② 校验 Flag」触发两个类还原后，从进程内存 dump DEX（会得到多份“单类还原副本”，需按类/方法合并去重，只保留真实方法体的版本）；或
  - hook Java 层 `StepRuntime.loadStep` / 反射调用拿到还原后的 Class。
