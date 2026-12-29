# FlagDemo Level 8 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `release/FlagDemoLevel8-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level8` |
| 防护 | ProGuard/R8 混淆（full mode）：标识符重命名（应用类/方法/字段被压缩为 `a`/`b`）、压缩/优化/内联；DEX 明文，无壳、无 Native 库、无字符串加密 |
| Flag | `flag{3T9W6oAupBQdS1maDd4bFjCYHw2B1SfVt2HFqKt2PUZqHqMlXImMhVLVZ6m2jwqp}` |

## 思路

1. 查看 `AndroidManifest.xml`：`<application>` 没有自定义 `appComponentFactory`，只有普通 `MainActivity`。APK 内仅有：
   - `classes.dex`（3852 字节）；
   - `AndroidManifest.xml`、`resources.arsc` 与资源文件。
   没有 `assets`、没有 `lib/`，判断不是 DEX 加密/抽取壳，也没有 Native 保护。
2. `dexdump` / `jadx` 打开 `classes.dex`：
   - DEX 中只有 3 个类：`La/a;`、`La/b;`、`Lcom/unpackeragent/flagdemo/level8/MainActivity;`。
   - DEX 元数据字符串中出现
     `~~R8{"backend":"dex","compilation-mode":"release","has-checksums":false,"min-api":29,"pg-map-id":"49c9d58c92789edb769f3f4a9249d9dea8685dcab3ca8717d007beeba5dc809d","r8-mode":"full","version":"8.13.19"}`，
     且 `source_file_idx` 指向 `r8-map-id-49c9d58c92789edb769f3f4a9249d9dea8685dcab3ca8717d007beeba5dc809d`，确认是 **R8 full mode** 的标识符重命名 + 优化/内联。
   - 混淆后的类/方法名虽然变为 `a`、`b`，但 DEX 中仍保留全部字符串明文和完整控制流。
3. 分析调用链：
   - `MainActivity.onCreate()` 绑定输入框、结果文本和按钮，按钮监听器为 `La/b;`；
   - `La/b;` 实现 `View.OnClickListener`，读取并 `trim()` 输入后调用 `La/a;.b(String)`，根据返回值显示正确/错误；
   - `MainActivity.a(int, boolean)` 只负责设置结果文本和颜色。
4. `jadx` 反编译 `La/a;`：
   ```java
   public abstract class a {
       public static String a(byte[] bArr) throws Exception {
           Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
           Charset charset = StandardCharsets.UTF_8;
           cipher.init(1,
                   new SecretKeySpec("flagdemo-level8-aes-key-2026-018".getBytes(charset), "AES"),
                   new IvParameterSpec("flagdemo-lv8-iv0".getBytes(charset)));
           return Base64.getEncoder().encodeToString(cipher.doFinal(bArr));
       }

       public static boolean b(String str) {
           try {
               return ("flag{" + a(MessageDigest.getInstance("SHA-256")
                       .digest("FlagDemoLevel8".getBytes(StandardCharsets.UTF_8))) + "}")
                       .equals(str);
           } catch (Exception e) {
               throw new IllegalStateException("Failed to compute flag", e);
           }
       }
   }
   ```
   R8 已将 `digest()` / `computeFlag()` 等逻辑内联到 `b(String)` 中，并把原类压缩成 `a.a`；加密方法 `a(byte[])` 保持为独立静态方法。
5. 还原出的等价逻辑：
   ```java
   byte[] digest = sha256("FlagDemoLevel8");
   String cipherText = Base64(AES_CBC_PKCS5Padding(
           key = "flagdemo-level8-aes-key-2026-018",
           iv  = "flagdemo-lv8-iv0").encrypt(digest));
   String flag = "flag{" + cipherText + "}";
   ```
6. 结论：Level 8 只是 ProGuard/R8 的标识符重命名、压缩与优化内联，没有加密壳或 Native 加固，属于**纯静态去混淆**即可还原的样本；`jadx` 可以直接恢复关键方法逻辑，无需运行 APK。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
"""FlagDemo Level 8：R8 混淆识别与去混淆 + Flag 计算"""
import base64
import hashlib
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

APK = Path("release/FlagDemoLevel8-release.apk")

# ---------- 1. 确认 APK / DEX 结构与 R8 混淆特征 ----------
with zipfile.ZipFile(APK) as z:
    names = z.namelist()
    dex = z.read("classes.dex")

assert not any(n.startswith(("assets/", "lib/")) for n in names)
assert b"r8-map-id-" in dex and b"R8{" in dex
for needle in (
    b"AES/CBC/PKCS5Padding",
    b"flagdemo-level8-aes-key-2026-018",
    b"flagdemo-lv8-iv0",
    b"FlagDemoLevel8",
    b"SHA-256",
):
    assert needle in dex
print(f"[+] classes.dex: {len(dex)} bytes, R8 full mode (classes: a/a, a/b, MainActivity)")

# ---------- 2. 还原 R8 后的关键逻辑 ----------
# La/a; -> a(byte[]) 为 AES/CBC/PKCS5Padding + Base64 加密
#          b(String) 为 "flag{" + a(SHA-256("FlagDemoLevel8")) + "}" 比较
# La/b; -> OnClickListener，读取输入并调用 a.b(input)
# MainActivity -> 仅负责界面与结果展示
RESTORED_LOGIC = """\
flag = "flag{" + Base64(AES/CBC/PKCS5Padding(
        key = "flagdemo-level8-aes-key-2026-018",
        iv  = "flagdemo-lv8-iv0"
    ).encrypt(SHA-256("FlagDemoLevel8"))) + "}"
"""
print("[+] restored logic:")
print("    " + RESTORED_LOGIC.strip().replace("\n", "\n    "))

# ---------- 3. 计算 Flag ----------
digest = hashlib.sha256(b"FlagDemoLevel8").digest()

padder = padding.PKCS7(128).padder()
padded = padder.update(digest) + padder.finalize()
enc = Cipher(
    algorithms.AES(b"flagdemo-level8-aes-key-2026-018"),
    modes.CBC(b"flagdemo-lv8-iv0"),
).encryptor()
encrypted = enc.update(padded) + enc.finalize()
print("flag{" + base64.b64encode(encrypted).decode() + "}")
```

运行：

```bash
python3 exp.py
# [+] classes.dex: 3852 bytes, R8 full mode (classes: a/a, a/b, MainActivity)
# [+] restored logic:
#     flag = "flag{" + Base64(AES/CBC/PKCS5Padding(
#             key = "flagdemo-level8-aes-key-2026-018",
#             iv  = "flagdemo-lv8-iv0"
#         ).encrypt(SHA-256("FlagDemoLevel8"))) + "}"
# flag{3T9W6oAupBQdS1maDd4bFjCYHw2B1SfVt2HFqKt2PUZqHqMlXImMhVLVZ6m2jwqp}
```
