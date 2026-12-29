# FlagDemoLevel9

用于加固与破解测试的最小 Android 应用（Level 9）：输入 Flag，本地校验后显示结果

- 应用名：`Level 9`
- 包名：`com.unpackeragent.flagdemo.level9`
- 正确 Flag（App 内运行时计算）：`flag{PuDtGfqeOMQmrMBS4O5DE7ika0jHIf79vtgv7kNzCx1lt/O4ixxeHgoh+oyoCDmp}`
  - 计算方式：`flag{` + Base64(AES-256-CBC/PKCS#7(SHA-256("FlagDemoLevel9"), key=`flagdemo-level9-aes-key-2026-019`, iv=`flagdemo-lv9-iv0`)) + `}`
- minSdk 29 / targetSdk 36 / Java 11

## 防护措施

纯自定义字符映射表（LUT）字符串混淆（不叠加 R8、壳、抽取、VMP、反调试等其他加固）：

- 自定义 256 字节置换表 `LUT`：`pack.py` 以 `LUT_SEED = 0x4C395554` 经 SHA-256 驱动的 Fisher-Yates 生成置换表，写入 `LutData.java`；`LutCodec` 在类初始化时构造逆表 `INV`
- 编码规则：`encoded[i] = LUT[(plain[i] + key + i * 7) & 0xff]`，`plain[i]` 为 UTF-8 字节，`key` 为每字符串派生的单字节 key，`i * 7` 为位置步长
- `pack.py` 把 `CryptoSteps` / `FlagValidator` 中的 9 个 Java 字符串字面量（`SHA-256`、`FlagDemoLevel9`、`AES/CBC/PKCS5Padding`、AES key、`AES`、IV、`flag{`、`}`、异常消息）编码为 `ObfStrings.java` 中的 `byte[]` 与 `int key`；DEX 字符串池中不再有这些明文，整个 `classes.dex` 中没有任何 `const-string` 指令
- 运行时各使用点调用 `LutCodec.decode(ObfStrings.X, ObfStrings.X_KEY)` 按需解码（不缓存到静态字段）；`LutCodec` 通过静态初始化的 `INV` 逆表还原
- 实际产物（本次构建）：`classes.dex` 8,608 字节、APK 16,408 字节；`LutData` / `ObfStrings` 以 `fill-array-data` 存放
- `LutData.java`、`ObfStrings.java` 由 `pack.py` 生成并保存在源码目录，直接 Gradle 构建也可用
- 未做：R8 / 标识符重命名、控制流混淆、数据流/MBA、壳/函数抽取/VMP、native 实现、反调试 / 反 Frida / 签名校验

## 已知限制

- LUT 表与 `LutCodec.decode` 逻辑都在 DEX 中（未开启 R8，类名/方法名可见）；静态分析可直接读取 `LutData.TABLE` 并计算逆表，按 `plain[i] = (INV[encoded[i] & 0xff] - key - i * 7) & 0xff` 批量还原所有字符串
- 混淆只让字符串从 DEX 字符串池消失，运行时仍会生成 `java.lang.String`；Frida hook `LutCodec.decode` 或 `MessageDigest.getInstance` / `Cipher.init` 等 Java/JNI 边界即可直接看到明文
- 资源字符串（`strings.xml`）保持明文，其中 `input_hint` 仍包含 `flag{...}` 提示（属于 UI 文案，不在 DEX 中）
- 当前不叠加 Level 8 的 R8 混淆，以便单独评估 LUT 字符串混淆；两者可按需组合

## 结构

```
FlagDemoLevel9/
├── app/
│   ├── build.gradle.kts
│   └── src/main/
│       └── java/com/unpackeragent/flagdemo/level9/
│           ├── MainActivity.java
│           ├── FlagValidator.java
│           ├── CryptoSteps.java
│           ├── LutCodec.java      # 手写解码器：逆表 + 位置步长还原
│           ├── LutData.java       # pack.py 生成：256 字节 LUT
│           └── ObfStrings.java    # pack.py 生成：编码后的 byte[] 与 key
├── pack.py                        # 生成源码 → Gradle 发布 → 自检
├── build.gradle.kts               # 根构建脚本 + publishRelease
└── ...                            # Gradle Wrapper / settings.gradle.kts / gradle.properties
```

## 构建

需要本机 Android SDK（`ANDROID_HOME` 或 `local.properties` 指定）、JDK、Python 3（仅标准库），Gradle Wrapper 使用 8.13 + AGP 8.13.2：

```bash
python3 pack.py                  # 生成 LutData/ObfStrings → Gradle 构建签名 → 自检 → ../release/FlagDemoLevel9-release.apk
python3 pack.py --generate-only  # 仅重新生成 LutData.java / ObfStrings.java
./gradlew publishRelease         # 源码已生成时可直接构建发布（不运行 pack.py 自检）
```

`pack.py` 自检项：Python 侧编码/解码回环；`dexdump -c`；`classes.dex` 字符串池与原始字节无明文敏感字符串；`LutCodec`/`LutData`/`ObfStrings` 类存在；`apksigner verify`。

## 预期脱壳/分析方式

- 无壳，不需要脱壳：直接 jadx / dexdump 分析 `classes.dex`，`CryptoSteps` / `FlagValidator` 方法结构清晰，敏感字符串全部变成对 `LutCodec.decode(ObfStrings.X, ObfStrings.X_KEY)` 的调用
- 静态还原：读取 `LutData.TABLE` 构造逆表，按上述编码公式对 `ObfStrings` 的 `byte[]` 和 key 解码，即可恢复全部字符串与 flag 计算逻辑；也可直接运行/模拟 `LutCodec.decode`
- 动态还原：hook `LutCodec.decode` 的返回值，或 hook 后续 `MessageDigest` / `Cipher` API 参数即可获得明文
