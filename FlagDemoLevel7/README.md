# FlagDemoLevel7

用于加固与破解测试的最小 Android 应用（Level 7）：输入 Flag，本地校验后显示结果

- 应用名：`Level 7`
- 包名：`com.unpackeragent.flagdemo.level7`
- 正确 Flag（App 内运行时计算）：`flag{J0TDmbxZNurXftGaufw7xQ790EQLoJBvFPuQ01WdHHX7FTlkBPx/QBpIizlftnSj}`
  - 计算方式：
    1. `CryptoSteps.digest()` = `SHA-256("FlagDemoLevel7")`
    2. `CryptoSteps.encrypt(digest)` = `Base64(AES-256-CBC/PKCS#7(digest, key=flagdemo-level7-aes-key-2026-017, iv=flagdemo-lv7-iv0))`
    3. 最终 `flag{Base64(...)}`
  - 单步校验：界面与 Level 0 相同（输入框 + 提交按钮），点击提交后 `FlagValidator` 调用上述两个方法拼出正确 Flag 并与输入比较
- minSdk 29 / targetSdk 36 / Java 11

## 防护措施

纯 VMP 虚拟化壳（只做 VMP，不叠加 FDM2 / 函数抽取 / 反调试 / 混淆等其他加固）：

- 受保护类 `CryptoSteps` 的两个 static 方法 `digest()`、`encrypt(byte[])`：
  - 打包时 `vmp.py` 读取原应用 DEX 中的方法字节码，把 Dalvik 指令编译为**自定义寄存器 VM 字节码**，连同字符串/类/方法/字段引用池和方法表打包成 `FVMP` blob（内嵌在 SO 的只读数据区）；
  - SO 内的通用解释器 `shell/jni/vm_runtime.c` 按 FVMP blob 逐条解释执行自定义 VM 指令，并通过 JNI 调用 `MessageDigest`、`Cipher`、`Base64` 等 Java API；
  - 最终 APK 的 `classes.dex` 中两个方法变为 `public static native` 声明（`ACC_NATIVE`，无 `code_item`）；原方法体既不在 DEX 中，也不存在“还原 DEX 副本”的过程
  - 导出的 JNI 符号 `Java_com_unpackeragent_flagdemo_level7_CryptoSteps_digest` / `..._encrypt` 只是薄 wrapper：把参数送入 `fd_vm_execute(env, method_id, args, argc, &result)` 并返回解释器结果
- `FlagValidator` 静态块 `System.loadLibrary("flagdemo_vmp")` 加载原生库；`MainActivity` / `FlagValidator` 不参与 VMP，保留普通 Java 字节码
- 无壳入口 / 无 `appComponentFactory`、无 `assets/payload.bin`、无 `InMemoryDexClassLoader`、无反射桥接；APK 的 `classes.dex` 就是最终应用 DEX
- 自定义 VM 指令集（固定 opcode 表，MVP）：`CONST_STRING`、`CONST_I32`、`SGET_OBJECT`、`NEW_INSTANCE`、`MOVE`、`INVOKE_STATIC`、`INVOKE_VIRTUAL`、`INVOKE_DIRECT`（构造器）、`MOVE_RESULT_OBJECT`、`MOVE_RESULT_I32`、`RETURN`、`RETURN_VOID`、`NOP`
- 编译期支持的 Dalvik 指令子集与 L6 基本一致：`const/4`、`const/16`、`const`、`const/high16`、`const-string`、`const-string/jumbo`、move 系列、`move-result` 系列（非 wide）、`return` 系列（非 wide）、`nop`、`check-cast`、`new-instance`、`invoke-static/virtual/direct/interface`（含 `/range`）、`sget-object`
- 受保护方法限制：`static`、无同名重载、无 `try/catch`、无 `J/D` 宽参数/返回值；受保护类中不能包含未受保护的普通方法或 `<clinit>`
- 未做：整体加密 / 函数抽取 / 骨架 DEX 加密、反调试 / 反 Frida、APK 签名 / CRC 校验、资源加密、类名混淆、字符串/常量加密、VMP 字节码加密 / opcode 置换 / 解释器控制流混淆
- 已知限制：FVMP blob 是自描述的，字符串池（`FlagDemoLevel7`、AES key、IV、算法名）、方法/字段引用和自定义 VM 字节码都能从 SO 中直接定位；固定 opcode 表 + 简单寄存器 VM 便于静态 devirtualize；native 调用序列也可被 Frida hook

## 结构

```
FlagDemoLevel7/
├── app/                  # 原应用（payload）：MainActivity / FlagValidator / CryptoSteps / res / Manifest
├── vmp.py                # DEX 解析 + Dalvik 字节码 -> 自定义 VM 字节码编译器 + FVMP blob/桩/wrapper 生成
├── shell/jni/
│   ├── vm_runtime.c      # 通用寄存器 VM 解释器 + JNI 桥接（fd_vm_execute）
│   └── vm_runtime.h      # 解释器接口
├── pack.py               # 纯 VMP 加壳器：Gradle 构建原 APK → VMP 编译 → 编译双 ABI SO → 骨架 DEX → 重打包、对齐、签名
└── build/                # 中间产物（FVMP blob 头、stubs、wrapper、骨架 classes、双 ABI SO 等）
```

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties` 指定）、Android NDK、JDK（`javac`）和 Python 3（仅标准库）：

```bash
# 如未安装 NDK：
sdkmanager "ndk;27.0.12077973"

python3 pack.py              # 构建原 APK → VMP 编译 → 编译双 ABI SO → 骨架 DEX → 重打包、对齐、签名 → ../release/FlagDemoLevel7-release.apk
python3 pack.py --skip-build # 复用已有原 APK 重新打包
```

`pack.py` 内置自检：骨架 DEX 通过 `dexdump -c`；受保护方法均为 `ACC_NATIVE` 且 `code_off == 0`；骨架 DEX 不包含 AES key / IV 字符串；FVMP blob 魔数与方法数量正确；两个 ABI 的 SO 都包含 `FVMP` blob 与两个 JNI 导出符号。

## 预期脱壳方式

- 静态：反编译 `classes.dex` 只能看到 `CryptoSteps.digest()` / `encrypt(byte[])` 的 native 声明与 `FlagValidator` 调用链，没有方法体字节码；没有可解密的 payload / code.bin。
- 解释器与 VM 字节码恢复在 native 层：在 `lib/<abi>/libflagdemo_vmp.so` 中定位 `FVMP` blob，按自描述格式解析字符串/类/方法/字段池、方法表和自定义字节码（格式与 opcode 表见 [WriteUp/Level7.md](../WriteUp/Level7.md)），即可 dump 并反汇编自定义 VM 指令；动态上可 Frida hook 两个 JNI wrapper / `fd_vm_execute` / JNI 调用拿到运行结果。
- 动态 DEX dump 不会出现含原始方法体的 DEX（受保护方法始终为 native），对评测体系而言 `body_coverage = 0` 是预期结果。
