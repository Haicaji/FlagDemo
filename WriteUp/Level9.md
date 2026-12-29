# FlagDemo Level 9 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `release/FlagDemoLevel9-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level9` |
| 防护 | 自定义字符映射表（LUT）字符串混淆：敏感字符串以编码后的 byte 数组存放在 `ObfStrings`，运行时由 `LutCodec.decode()` 使用 256 项置换表 `LutData.TABLE` 求逆映射并滚动减 key（每字节 `+7`）还原；DEX 明文，无壳、无 Native 库、无标识符混淆 |
| Flag | `flag{PuDtGfqeOMQmrMBS4O5DE7ika0jHIf79vtgv7kNzCx1lt/O4ixxeHgoh+oyoCDmp}` |

## 思路

1. 查看 `AndroidManifest.xml`：`<application>` 没有自定义 `appComponentFactory`，只有普通 `MainActivity`。APK 内仅有：
   - `classes.dex`（8608 字节）；
   - `AndroidManifest.xml`、`resources.arsc` 与资源文件。
   没有 `assets`、没有 `lib/`，判断不是 DEX 加密/抽取壳，也没有 Native 保护。
2. `jadx` / `dexdump` 打开 `classes.dex`：
   - DEX 明文，类名和方法名未混淆，可看到 `CryptoSteps`、`FlagValidator`、`LutCodec`、`LutData`、`ObfStrings`、`MainActivity`；
   - 常量池中没有 `FlagDemoLevel9`、`SHA-256`、`AES/CBC/PKCS5Padding` 等明文字符串，说明关键字符串被运行时解码；
   - `FlagValidator.computeFlag()` 调用 `LutCodec.decode(ObfStrings.*, key)` 和 `CryptoSteps.digest()` / `encrypt(byte[])`；
   - `CryptoSteps` 中所有算法名、种子、key、iv 均通过 `LutCodec.decode()` 还原。
3. 分析 LUT 字符串混淆实现：
   - `LutData.TABLE` 是 256 个 int 的数组（`fill-array-data` 静态初始化），恰好是 `0..255` 的一个置换；
   - `LutCodec` 静态块执行 `INV[TABLE[i]] = i`，得到逆置换表 `LutCodec.INV`；
   - `LutCodec.STEP = 7`，解码函数逻辑为：
     ```java
     byte[] out = new byte[enc.length];
     for (int i = 0; i < enc.length; i++) {
         out[i] = (byte) ((INV[enc[i] & 0xff] - key) & 0xff);
         key = (key + 7) & 0xff;
     }
     return new String(out, StandardCharsets.UTF_8);
     ```
   - `ObfStrings` 中每个字符串对应一个 `byte[]` 和一个初始 key 常量，例如 `SHA_256` 对应 `SHA_256_KEY = 237`，`SEED` 对应 `SEED_KEY = 255`。
4. 按上述算法解码 `ObfStrings` 中所有数组：

   | 常量 | 初始 key | 解码结果 |
   | --- | --- | --- |
   | `SHA_256` | `237` | `SHA-256` |
   | `SEED` | `255` | `FlagDemoLevel9` |
   | `TRANSFORMATION` | `220` | `AES/CBC/PKCS5Padding` |
   | `KEY_TEXT` | `10` | `flagdemo-level9-aes-key-2026-019` |
   | `KEY_ALGORITHM` | `66` | `AES` |
   | `IV_TEXT` | `77` | `flagdemo-lv9-iv0` |
   | `FLAG_PREFIX` | `15` | `flag{` |
   | `FLAG_SUFFIX` | `190` | `}` |
   | `ERROR_MESSAGE` | `224` | `Failed to compute flag` |

5. 还原出的关键 Java 逻辑：
   ```java
   public final class CryptoSteps {
       public static byte[] digest() throws Exception {
           return MessageDigest.getInstance(LutCodec.decode(ObfStrings.SHA_256, 237))
                   .digest(LutCodec.decode(ObfStrings.SEED, 255)
                           .getBytes(StandardCharsets.UTF_8));
       }

       public static String encrypt(byte[] data) throws Exception {
           String transformation = LutCodec.decode(ObfStrings.TRANSFORMATION, 220);
           String keyAlgorithm  = LutCodec.decode(ObfStrings.KEY_ALGORITHM, 66);
           String keyText       = LutCodec.decode(ObfStrings.KEY_TEXT, 10);
           String ivText        = LutCodec.decode(ObfStrings.IV_TEXT, 77);

           Cipher cipher = Cipher.getInstance(transformation);
           cipher.init(Cipher.ENCRYPT_MODE,
                   new SecretKeySpec(keyText.getBytes(StandardCharsets.UTF_8), keyAlgorithm),
                   new IvParameterSpec(ivText.getBytes(StandardCharsets.UTF_8)));
           return Base64.getEncoder().encodeToString(cipher.doFinal(data));
       }
   }
   ```
   `FlagValidator.computeFlag()` 的流程为：
   ```java
   String prefix = LutCodec.decode(ObfStrings.FLAG_PREFIX, 15);   // "flag{"
   String suffix = LutCodec.decode(ObfStrings.FLAG_SUFFIX, 190);  // "}"
   return prefix + CryptoSteps.encrypt(CryptoSteps.digest()) + suffix;
   ```
   即：
   ```text
   digest  = SHA-256("FlagDemoLevel9")
   aesData = AES/CBC/PKCS5Padding(key="flagdemo-level9-aes-key-2026-019",
                                  iv="flagdemo-lv9-iv0").doFinal(digest)
   flag    = "flag{" + Base64(aesData) + "}"
   ```
6. 结论：Level 9 的 DEX 未加壳，LUT 表、密文字节数组和初始 key 均以明文常量形式保存在 DEX 中，`LutCodec.decode()` 逻辑简单且无控制流混淆，因此只需静态提取 `TABLE` 和 `ObfStrings` 数组即可完全还原所有字符串并计算 Flag。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
"""FlagDemo Level 9：LUT 字符串混淆还原 + Flag 计算"""
import base64
import hashlib
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

APK = Path("release/FlagDemoLevel9-release.apk")

# ---------- 1. 确认 APK / DEX 结构 ----------
with zipfile.ZipFile(APK) as z:
    names = z.namelist()
    dex = z.read("classes.dex")

assert not any(n.startswith(("assets/", "lib/")) for n in names)
assert b"LutCodec" in dex and b"LutData" in dex and b"ObfStrings" in dex
for plain in (b"FlagDemoLevel9", b"SHA-256", b"AES/CBC/PKCS5Padding"):
    assert plain not in dex, f"unexpected plaintext: {plain}"
print(f"[+] classes.dex: {len(dex)} bytes, LutCodec/LutData/ObfStrings present, strings obfuscated")

# ---------- 2. LutData.TABLE：256 字节置换表 ----------
TABLE = [
    238, 54, 105, 119, 19, 45, 193, 141, 150, 241, 174, 38, 188, 32, 145, 82,
    215, 209, 8, 168, 163, 133, 23, 49, 206, 5, 228, 227, 48, 175, 118, 166,
    72, 211, 114, 190, 240, 252, 137, 151, 22, 69, 96, 203, 254, 170, 66, 33,
    46, 95, 177, 71, 35, 26, 125, 76, 248, 2, 14, 149, 21, 9, 198, 89,
    41, 79, 191, 136, 117, 70, 97, 42, 204, 186, 100, 223, 179, 65, 11, 37,
    144, 134, 214, 218, 56, 86, 84, 224, 108, 185, 15, 192, 157, 121, 98, 53,
    101, 161, 140, 156, 44, 99, 25, 213, 143, 73, 202, 155, 6, 111, 120, 31,
    236, 154, 87, 17, 249, 129, 158, 55, 235, 110, 61, 88, 225, 107, 229, 29,
    36, 194, 20, 60, 208, 181, 251, 197, 245, 131, 58, 160, 142, 171, 239, 91,
    219, 102, 162, 10, 244, 109, 221, 220, 242, 90, 122, 116, 59, 165, 139, 234,
    230, 247, 195, 135, 237, 40, 255, 253, 103, 127, 172, 24, 13, 176, 112, 50,
    106, 85, 207, 132, 126, 243, 233, 210, 216, 173, 246, 115, 201, 12, 52, 196,
    94, 167, 51, 178, 184, 7, 93, 138, 189, 232, 231, 153, 68, 180, 148, 128,
    0, 81, 159, 28, 74, 217, 77, 92, 62, 30, 64, 18, 124, 113, 83, 75,
    78, 16, 147, 3, 34, 187, 205, 39, 226, 182, 1, 250, 183, 4, 146, 63,
    43, 130, 57, 200, 27, 169, 104, 152, 212, 199, 47, 222, 80, 164, 123, 67,
]
assert sorted(TABLE) == list(range(256))

INV = [0] * 256
for i, v in enumerate(TABLE):
    INV[v] = i

# ---------- 3. ObfStrings 中的密文字节数组与初始 key ----------
# 数值由 jadx 从 classes.dex 的 ObfStrings.<clinit> 读取（有符号 byte 转无符号）
ITEMS = {
    "SHA_256":       ([41, 21, 21, 33, -107, 70, 65], 237),
    "SEED":          ([70, 87, 120, 88, 53, -59, -35, -22, 60, -121, 115, 85, -60, 10], 255),
    "TRANSFORMATION":([-81, 22, 9, 72, -107, 79, -70, 21, 44, 25, 99, -31, 99, -59, -22, 127, 106, -55, -67, -67], 220),
    "KEY_TEXT":      ([-20, 107, 110, -5, 58, -94, -9, -84, 31, -13, -13, -76, -78, 81, 40, -26, 18, -51, -34, -55, 54, 105, -81, 62, 34, -74, 57, -92, -34, 45, 32, 48], 10),
    "KEY_ALGORITHM": ([60, -17, -121], 66),
    "IV_TEXT":       ([-124, 94, -55, -24, -76, -39, 34, 4, -49, -44, -15, 28, -108, -47, -4, -51], 77),
    "FLAG_PREFIX":   ([-127, 20, -27, -96, -1], 15),
    "FLAG_SUFFIX":   ([-107], 190),
    "ERROR_MESSAGE": ([-119, -52, -32, -95, -95, -43, 96, -75, -59, 89, -125, 59, -9, 24, -46, 12, -13, 55, -72, 81, -76, 64], 224),
}

def decode(encoded, key):
    """复现 LutCodec.decode：INV 逆置换后滚动减 key，每字节 key += 7"""
    out = bytearray()
    for b in encoded:
        out.append((INV[b & 0xff] - key) & 0xff)
        key = (key + 7) & 0xff
    return out.decode("utf-8")

decoded = {}
for name, (arr, key) in ITEMS.items():
    decoded[name] = decode(arr, key)
    print(f"[+] {name:14s} = {decoded[name]!r}")

# ---------- 4. 复现 FlagValidator.computeFlag() ----------
digest = hashlib.sha256(decoded["SEED"].encode("utf-8")).digest()

padder = padding.PKCS7(128).padder()
padded = padder.update(digest) + padder.finalize()
enc = Cipher(
    algorithms.AES(decoded["KEY_TEXT"].encode("utf-8")),
    modes.CBC(decoded["IV_TEXT"].encode("utf-8")),
).encryptor()
encrypted = enc.update(padded) + enc.finalize()
flag = (
    decoded["FLAG_PREFIX"]
    + base64.b64encode(encrypted).decode("ascii")
    + decoded["FLAG_SUFFIX"]
)
print(flag)
```

运行：

```bash
python3 exp.py
# [+] classes.dex: 8608 bytes, LutCodec/LutData/ObfStrings present, strings obfuscated
# [+] SHA_256        = 'SHA-256'
# [+] SEED           = 'FlagDemoLevel9'
# [+] TRANSFORMATION = 'AES/CBC/PKCS5Padding'
# [+] KEY_TEXT       = 'flagdemo-level9-aes-key-2026-019'
# [+] KEY_ALGORITHM  = 'AES'
# [+] IV_TEXT        = 'flagdemo-lv9-iv0'
# [+] FLAG_PREFIX    = 'flag{'
# [+] FLAG_SUFFIX    = '}'
# [+] ERROR_MESSAGE  = 'Failed to compute flag'
# flag{PuDtGfqeOMQmrMBS4O5DE7ika0jHIf79vtgv7kNzCx1lt/O4ixxeHgoh+oyoCDmp}
```
