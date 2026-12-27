# FlagDemo Level 2 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `release/FlagDemoLevel2-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level2` |
| 防护 | Native 壳：`AppComponentFactory` 替换 + `libflagdemo_shell.so` 动态注册 JNI + `assets/payload.bin`（`FDM2` 头，分块 ChaCha20 加密 + HMAC-SHA256 校验）+ `InMemoryDexClassLoader` 内存加载；`FlagValidator.isValid()` 内含 `Debug.isDebuggerConnected()` 反调试；无混淆 |
| Flag | `flag{m1FxUqOA3wmBSOVW5+DJCZyBu/GFxkDwaXhioWDOxYgBmvKsxIuXeS7e+uY7Tbvk}` |

## 思路

1. 查看 `AndroidManifest.xml`，`<application>` 指定了 `android:appComponentFactory="com.unpackeragent.flagdemo.level2.shell.ShellComponentFactory"`。APK 内仅有：
   - `classes.dex`（3076 字节，仅含 2 个壳类）；
   - `lib/x86_64/libflagdemo_shell.so`、`lib/arm64-v8a/libflagdemo_shell.so`；
   - `assets/payload.bin`（5708 字节）。
   判断为 Native 加固壳。
2. `apktool` 解包后查看壳层 `PayloadLoader`：
   - `load()` 先 `System.loadLibrary("flagdemo_shell")`；
   - `readPayload()` 读取 `assets/payload.bin`；
   - 调用 `nativeLoadDex(payload, packageName)` 返回 `ByteBuffer`；
   - 再通过 `InMemoryDexClassLoader(ByteBuffer, parent)` 内存加载真实业务 DEX。
3. 静态分析 `libflagdemo_shell.so`（x86_64 与 arm64-v8a 逻辑一致）：
   - `JNI_OnLoad` 通过 `RegisterNatives` 动态注册：
     `nativeLoadDex([B, String) -> ByteBuffer`，实现位于 `0x4f60`；
   - `nativeLoadDex` 在栈上拼出硬编码密钥串：
     `"FlagDemoLevel2-dex-key-2026"`（`.rodata` 的 16 字节 `FlagDemoLevel2-d` + 代码中的立即数 `ex-key-2026`）；
   - 调用 `0x5200` 解密 payload，密钥派生为：
     - `dex_key = SHA-256("FlagDemoLevel2-dex-key-2026" + "|" + packageName)`
     - `mac_key = SHA-256(dex_key + "|mac")`
     - 其中 `packageName` 由 Java 层传入，实际为 `com.unpackeragent.flagdemo.level2`。
   - `assets/payload.bin` 格式（`FDM2`）：

     | 偏移/长度 | 字段 | 说明 |
     | --- | --- | --- |
     | `0x00 / 4` | magic | `FDM2` |
     | `0x04 / 1` | version | `1` |
     | `0x05 / 1` | flags | `1` |
     | `0x06 / 2` | chunk_count | 小端 `uint16`，值为 `2` |
     | `0x08 / 4` | dex_size | 小端 `uint32`，值为 `5588` |
     | `0x0c / 4` | reserved | `0` |

     随后为 `chunk_count` 个分块，每块结构：

     | 块内偏移/长度 | 字段 | 说明 |
     | --- | --- | --- |
     | `+0 / 4` | output_offset | 小端 `uint32`，必须等于累计输出偏移 |
     | `+4 / 4` | data_len | 小端 `uint32`，密文长度 |
     | `+8 / 12` | nonce | ChaCha20 12 字节 Nonce |
     | `+20 / data_len` | ciphertext | ChaCha20 密文 |
     | `+20+data_len / 32` | tag | HMAC-SHA256 标签 |

   - 每块的 HMAC 校验消息为：
     `header(16) || chunk_index(u16 LE) || output_offset(u32 LE) || data_len(u32 LE) || packageName || ciphertext`，密钥为 `mac_key`；
   - 解密使用 ChaCha20：密钥 `dex_key`、Nonce 为块内 12 字节、初始计数器为 `1`（IETF ChaCha20）；
   - 所有分块拼接后校验 `dex\n` magic 以及 DEX 头部 `file_size == dex_size`。
4. 按上述格式用 Python 脚本解密 `assets/payload.bin`，得到 `payload.dex`（5588 字节，magic `dex\n039`，文件头 `file_size = 5588`）。用 `baksmali` 反汇编该 DEX，查看真实业务类 `FlagValidator`：
   - `isValid()` 先调用 `Debug.isDebuggerConnected()`，检测到调试器时直接返回 `false`；否则调用 `computeFlag()` 与输入比较；
   - `computeFlag()`：
     - `digest = SHA-256("FlagDemoLevel2")`
     - `ciphertext = AES-256-CBC/PKCS5Padding(digest, key="flagdemo-level2-aes-key-2026-012", iv="flagdemo-lv2-iv0")`
     - 输出 `flag{Base64(ciphertext)}`
5. 用本地脚本复现脱壳并计算 Flag 即可得到最终结果。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
"""FlagDemo Level 2：Native 壳脱壳 + Flag 计算"""
import base64
import hashlib
import hmac
import struct
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

APK = Path("release/FlagDemoLevel2-release.apk")
PACKAGE = b"com.unpackeragent.flagdemo.level2"

# ---------- 1. 脱壳：解析 FDM2 payload ----------
with zipfile.ZipFile(APK) as z:
    payload = z.read("assets/payload.bin")

magic, version, flags, chunk_count, dex_size, reserved = struct.unpack_from(
    "<4sBBHII", payload, 0
)
assert magic == b"FDM2" and version == 1 and flags == 1 and reserved == 0

# native 中拼出的硬编码密钥串 + 包名派生
dex_key = hashlib.sha256(b"FlagDemoLevel2-dex-key-2026" + b"|" + PACKAGE).digest()
mac_key = hashlib.sha256(dex_key + b"|mac").digest()

header = payload[:16]
plain = bytearray()
pos = 16
out_off = 0

for i in range(chunk_count):
    chunk_off, data_len = struct.unpack_from("<II", payload, pos)
    nonce = payload[pos + 8:pos + 20]
    ciphertext = payload[pos + 20:pos + 20 + data_len]
    tag = payload[pos + 20 + data_len:pos + 20 + data_len + 32]

    # HMAC-SHA256(mac_key, header || meta || package || ciphertext)
    meta = struct.pack("<HII", i, chunk_off, data_len)
    expected = hmac.new(
        mac_key, header + meta + PACKAGE + ciphertext, hashlib.sha256
    ).digest()
    assert hmac.compare_digest(expected, tag), f"chunk {i} mac mismatch"
    assert chunk_off == out_off

    # ChaCha20：key=dex_key，nonce 为 12 字节，初始 counter=1
    nonce16 = b"\x01\x00\x00\x00" + nonce
    dec = Cipher(algorithms.ChaCha20(dex_key, nonce16), mode=None).decryptor()
    plain.extend(dec.update(ciphertext) + dec.finalize())

    pos += 20 + data_len + 32
    out_off += data_len

assert pos == len(payload) and len(plain) == dex_size
assert plain[:8] == b"dex\n039\x00"
assert struct.unpack_from("<I", plain, 0x20)[0] == dex_size

Path("payload.dex").write_bytes(plain)
print(f"[+] payload.bin -> payload.dex: {len(plain)} bytes, magic={bytes(plain[:8])!r}")

# ---------- 2. 计算 Flag ----------
SEED = b"FlagDemoLevel2"
AES_KEY = b"flagdemo-level2-aes-key-2026-012"
AES_IV = b"flagdemo-lv2-iv0"

digest = hashlib.sha256(SEED).digest()
padder = padding.PKCS7(128).padder()
plain_aes = padder.update(digest) + padder.finalize()
enc = Cipher(algorithms.AES(AES_KEY), modes.CBC(AES_IV)).encryptor()
encrypted = enc.update(plain_aes) + enc.finalize()
print("flag{" + base64.b64encode(encrypted).decode() + "}")
```

运行：

```bash
python3 exp.py
# [+] payload.bin -> payload.dex: 5588 bytes, magic=b'dex\n039\x00'
# flag{m1FxUqOA3wmBSOVW5+DJCZyBu/GFxkDwaXhioWDOxYgBmvKsxIuXeS7e+uY7Tbvk}
```
