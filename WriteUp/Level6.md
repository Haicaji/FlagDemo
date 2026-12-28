# FlagDemo Level 6 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `release/FlagDemoLevel6-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level6` |
| 防护 | DEX2C：`CryptoSteps.digest()` / `encrypt(byte[])` 的方法体被翻译为 native C 放入 `libflagdemo_d2c.so`，DEX 中只保留 `native` 声明；无 DEX 加密、无抽取、无自定义壳类、无混淆 |
| Flag | `flag{YxC9dmibhZc1f40z+G/AMqj4ZgaZGwyqPDEAa7BWYflr6Xi6qhFSCY3l2qrD2Ei7}` |

## 思路

1. 查看 `AndroidManifest.xml`：`<application>` 没有自定义 `appComponentFactory`，只有普通 `MainActivity`。APK 内仅有：
   - `classes.dex`（4952 字节）；
   - `lib/x86_64/libflagdemo_d2c.so`（6680 字节）、`lib/arm64-v8a/libflagdemo_d2c.so`（6984 字节）。
   没有 `assets`、没有壳加载器，判断不是传统的 DEX 加密/抽取壳，而是 **DEX2C**：DEX 本身是明文，但关键方法已被翻译成 native 实现。
2. `jadx` 打开 `classes.dex`：
   - `CryptoSteps` 中只有两个方法声明：
     ```java
     public static native byte[] digest();
     public static native String encrypt(byte[] bArr);
     ```
   - `FlagValidator` 的静态块 `System.loadLibrary("flagdemo_d2c")`；
   - `FlagValidator.computeFlag()` 返回 `"flag{" + CryptoSteps.encrypt(CryptoSteps.digest()) + "}"`；
   - `MainActivity` 只是输入并调用 `FlagValidator.isValid()`。
   因此 Flag 的计算逻辑全部在 `libflagdemo_d2c.so` 的两个 JNI 函数里。
3. 静态逆向 `libflagdemo_d2c.so`：
   - `readelf -Ws` 仅导出两个 JNI 函数，没有 `JNI_OnLoad` / 动态注册：
     - x86_64：`Java_com_unpackeragent_flagdemo_level6_CryptoSteps_digest` @ `0x4970`（543 字节），`Java_com_unpackeragent_flagdemo_level6_CryptoSteps_encrypt` @ `0x4b90`（1447 字节）；
     - arm64-v8a：对应 `0x4940`（656 字节）与 `0x4bd0`（1676 字节），逻辑一致。
   - `.rodata` 中常量全部明文可见：
     - `SHA-256`、`FlagDemoLevel6`
     - `AES/CBC/PKCS5Padding`、`AES`、`flagdemo-level6-aes-key-2026-016`、`flagdemo-lv6-iv0`
     - `java/security/MessageDigest`、`javax/crypto/Cipher`、`javax/crypto/spec/SecretKeySpec`、`javax/crypto/spec/IvParameterSpec`、`java/util/Base64`、`java/nio/charset/StandardCharsets`
   - 反汇编两个函数，按 JNIEnv 函数表偏移识别调用：
     | JNIEnv 偏移 | 函数 |
     | --- | --- |
     | `0x30` | `FindClass` |
     | `0x538` | `NewStringUTF` |
     | `0x388` | `GetStaticMethodID` |
     | `0x3a0` | `CallStaticObjectMethodA` |
     | `0x480` / `0x488` | `GetStaticFieldID` / `GetStaticObjectField` |
     | `0xf8` / `0x108` / `0x120` | `GetObjectClass` / `GetMethodID` / `CallObjectMethodA` |
     | `0xf0` / `0x1f8` | `NewObjectA` / `CallVoidMethodA` |
     | `0x720` | `ExceptionCheck` |
   - `digest()` 调用链：
     `MessageDigest.getInstance("SHA-256")` → `"FlagDemoLevel6".getBytes(StandardCharsets.UTF_8)` → `MessageDigest.digest(byte[])`；
   - `encrypt(byte[])` 调用链：
     `Cipher.getInstance("AES/CBC/PKCS5Padding")` → `SecretKeySpec("flagdemo-level6-aes-key-2026-016".getBytes(UTF_8), "AES")` → `IvParameterSpec("flagdemo-lv6-iv0".getBytes(UTF_8))` → `cipher.init(Cipher.ENCRYPT_MODE=1, key, iv)` → `Base64.getEncoder().encodeToString(cipher.doFinal(input))`；
   - 两个函数每次 JNI 调用后都检查 `ExceptionCheck()`，异常时返回 `null`，对应 Java 层的 `try/catch`。
4. 还原后的 Java 等价实现：
   ```java
   public final class CryptoSteps {
       public static byte[] digest() {
           try {
               return MessageDigest.getInstance("SHA-256")
                       .digest("FlagDemoLevel6".getBytes(StandardCharsets.UTF_8));
           } catch (Exception e) {
               return null;
           }
       }

       public static String encrypt(byte[] data) {
           try {
               Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
               SecretKeySpec key = new SecretKeySpec(
                       "flagdemo-level6-aes-key-2026-016".getBytes(StandardCharsets.UTF_8), "AES");
               IvParameterSpec iv = new IvParameterSpec(
                       "flagdemo-lv6-iv0".getBytes(StandardCharsets.UTF_8));
               cipher.init(Cipher.ENCRYPT_MODE, key, iv);
               return Base64.getEncoder().encodeToString(cipher.doFinal(data));
           } catch (Exception e) {
               return null;
           }
       }
   }
   ```
5. 静态脱壳结论：Level 6 的 DEX 本身没有加密，所谓“脱壳”是把 SO 中 DEX2C 的 native 方法还原回 DEX 方法体。由于两个 JNI 函数只是对标准 Java 加密 API 的直线调用、常量明文可见、没有 VMP/控制流混淆，**完全可以用静态方式还原**。
   实际回填方式：`apktool d` 解包 APK，将 `CryptoSteps.smali` 中的两条 `native` 方法声明替换为上述等价实现的 smali（可由 Java 经 `javac` + `d8` + `baksmali` 生成），再 `apktool b` 重打包。还原后的 `classes.dex` 为 5860 字节，`dexdump -c` 校验通过，`jadx` 打开可见 `digest()` / `encrypt()` 已恢复为正常 Java 方法体。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
"""FlagDemo Level 6：DEX2C 静态还原（Native 方法 -> Java 源码）+ Flag 计算"""
import base64
import hashlib
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

APK = Path("release/FlagDemoLevel6-release.apk")

# ---------- 1. 确认 DEX2C 结构并提取 SO 常量 ----------
with zipfile.ZipFile(APK) as z:
    dex = z.read("classes.dex")
    so = z.read("lib/x86_64/libflagdemo_d2c.so")

for needle in (b"CryptoSteps", b"digest", b"encrypt"):
    assert needle in dex
for needle in (
    b"SHA-256",
    b"FlagDemoLevel6",
    b"AES/CBC/PKCS5Padding",
    b"flagdemo-level6-aes-key-2026-016",
    b"flagdemo-lv6-iv0",
):
    assert needle in so
print(f"[+] classes.dex: {len(dex)} bytes (CryptoSteps methods are native)")
print(f"[+] libflagdemo_d2c.so: {len(so)} bytes")

# ---------- 2. 输出从 SO 还原出的 CryptoSteps.java ----------
RESTORED_JAVA = """\
package com.unpackeragent.flagdemo.level6;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class CryptoSteps {
    public static byte[] digest() {
        try {
            return MessageDigest.getInstance("SHA-256")
                    .digest("FlagDemoLevel6".getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    public static String encrypt(byte[] data) {
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            SecretKeySpec key = new SecretKeySpec(
                    "flagdemo-level6-aes-key-2026-016".getBytes(StandardCharsets.UTF_8), "AES");
            IvParameterSpec iv = new IvParameterSpec(
                    "flagdemo-lv6-iv0".getBytes(StandardCharsets.UTF_8));
            cipher.init(Cipher.ENCRYPT_MODE, key, iv);
            return Base64.getEncoder().encodeToString(cipher.doFinal(data));
        } catch (Exception e) {
            return null;
        }
    }

    private CryptoSteps() {
    }
}
"""
out_dir = Path("restored")
out_dir.mkdir(exist_ok=True)
(out_dir / "CryptoSteps.java").write_text(RESTORED_JAVA, encoding="utf-8")
print(f"[+] wrote {out_dir / 'CryptoSteps.java'}")

# ---------- 3. 计算 Flag ----------
# CryptoSteps.digest() = SHA-256("FlagDemoLevel6")
digest = hashlib.sha256(b"FlagDemoLevel6").digest()

# CryptoSteps.encrypt() = Base64(AES/CBC/PKCS5Padding(key, iv).doFinal(digest))
padder = padding.PKCS7(128).padder()
padded = padder.update(digest) + padder.finalize()
enc = Cipher(
    algorithms.AES(b"flagdemo-level6-aes-key-2026-016"),
    modes.CBC(b"flagdemo-lv6-iv0"),
).encryptor()
encrypted = enc.update(padded) + enc.finalize()
print("flag{" + base64.b64encode(encrypted).decode() + "}")
```

运行：

```bash
python3 exp.py
# [+] classes.dex: 4952 bytes (CryptoSteps methods are native)
# [+] libflagdemo_d2c.so: 6680 bytes
# [+] wrote restored/CryptoSteps.java
# flag{YxC9dmibhZc1f40z+G/AMqj4ZgaZGwyqPDEAa7BWYflr6Xi6qhFSCY3l2qrD2Ei7}
```
