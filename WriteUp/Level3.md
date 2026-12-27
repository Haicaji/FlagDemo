# FlagDemo Level 3 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `release/FlagDemoLevel3-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level3` |
| 防护 | 函数抽取壳：`AppComponentFactory` 替换 + `assets/payload.bin`（FDM2 加密的骨架 Dex，`DigestStep.run` / `AesStep.run` 被替换为 `return null` 桩）+ `assets/code.bin`（FDC3 按类加密的方法体仓库）+ `libflagdemo_shell.so` 按类还原 + `InMemoryDexClassLoader`；两步校验 UI；中间摘要存 Java 层；无混淆 |
| Flag | `flag{KerdWMU/wIsNUp0kAUpd7KxuF7CcwmNhazjf6ZD/iSOZvOZnwhdfKZo45a2glCI1}` |

## 思路

1. 查看 `AndroidManifest.xml`，`<application>` 指定了 `android:appComponentFactory="com.unpackeragent.flagdemo.level3.shell.ShellComponentFactory"`。APK 内只有：
   - `classes.dex`（6500 字节，仅含壳类：`ShellComponentFactory` / `PayloadLoader` / `ShellClassLoader` / `GuardClassLoader` / `StepRuntime`）；
   - `lib/x86_64/libflagdemo_shell.so`、`lib/arm64-v8a/libflagdemo_shell.so`；
   - `assets/payload.bin`（7980 字节）、`assets/code.bin`（413 字节）。
2. 逆壳 Java：
   - `PayloadLoader.load()` 读取 `payload.bin` 与 `code.bin`，调用 `nativeInit()` 得到骨架 Dex 的 direct `ByteBuffer`；用骨架副本创建 `InMemoryDexClassLoader`（普通 payload 类）和 `ShellClassLoader`（返回给框架的应用 ClassLoader）。
   - `ShellClassLoader` 拦截受保护类：`nativeIsProtectedClass(descriptor)` 判断是否受保护 → `nativeRestoreClassDex(descriptor)` 取回该类还原后的 Dex 副本 → `GuardClassLoader` 作为父加载器阻止受保护类回落到骨架 Dex 被定义成空桩 → 独立的 `InMemoryDexClassLoader` 定义该类。
   - `StepRuntime.loadStep(className)` 暴露给 payload；原应用 `StepState.loadStepClass()` 通过反射调用它。
   - 界面有两个按钮：第一步只加载 `DigestStep`，调用 `run()` 计算 SHA-256 摘要并存入 `StepState.pendingDigest`；第二步才加载 `AesStep`，调用 `run(digest)` 计算 Base64 并与 `flag{...}` 比较。因此点击第一步后只有 `DigestStep` 的方法体被还原，点击第二步后 `AesStep` 才被还原。
3. 逆向 `libflagdemo_shell.so`（两个 ABI 逻辑一致）：
   - `JNI_OnLoad` 通过 `RegisterNatives` 注册 `PayloadLoader` 的 `nativeInit`、`nativeIsProtectedClass`、`nativeRestoreClassDex`；
   - `shell_config.h` 中的 seed 分两段 XOR 混淆（`0x5A` / `0xA5`），还原得 `FlagDemoLevel3-dex-key-2026`；
   - `nativeInit` 用 FDM2 容器解密骨架 Dex（与 Level 2 相同的分片 ChaCha20 + HMAC-SHA256 格式），并用 `fd_fdc3_validate` 校验 `code.bin` 索引；
   - `code.bin` 为 FDC3 方法体仓库：
     - `header(12B) = "FDC3" | version(1B)=1 | cipher(1B)=1 | class_count(2B) | reserved(4B)=0`
     - 索引项：`desc_len(2B) | descriptor | record_off(4B) | record_size(4B)`
     - 类记录：`plain_len(4B) | nonce(12B) | ChaCha20 密文 | HMAC-SHA256(32B)`
     - 类记录明文：`method_count(4B)` + 每条 `code_off(4B) | code_len(4B) | 原始 code_item 字节`
     - 按类密钥派生：
       - `base_key = SHA-256("FlagDemoLevel3-dex-key-2026" + "|" + packageName)`
       - `class_key = SHA-256(base_key + "|" + descriptor)`
       - `mac_key = SHA-256(class_key + "|mac")`
       - `tag = HMAC-SHA256(mac_key, header(12B) || descriptor || nonce || ciphertext)`
   - `nativeRestoreClassDex(descriptor)` 校验 HMAC → 解密该类记录 → 复制骨架 Dex → 按 `code_off` 把原始 `code_item` 写回副本 → `NewDirectByteBuffer` 返回。
4. 静态分析：按 FDM2 解密 `assets/payload.bin` 得骨架 Dex（`dex\n039`，7860 字节），`jadx` 打开可见 `DigestStep` / `AesStep` 的类、方法签名与字符串常量，但 `run()` 方法体只剩 `return null`（`const/4 v0, 0; return-object v0` + `nop` 桩）；真实逻辑保存在 `code.bin` 中，且密钥在 SO 中派生。
5. 动态脱壳思路：hook `nativeRestoreClassDex` / `InMemoryDexClassLoader` 构造，或依次点击两个按钮触发两类还原后从进程内存 dump 多份“单类还原副本”并合并。按静态方式则按上述格式解密 `payload.bin` 与 `code.bin`，把各类记录写回骨架 Dex 即可还原完整原始 DEX。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
"""FlagDemo Level 3：函数抽取壳脱壳（FDM2 骨架 + FDC3 方法体）+ Flag 计算"""
import base64
import hashlib
import hmac
import struct
import zipfile
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

APK = Path("release/FlagDemoLevel3-release.apk")
PACKAGE = "com.unpackeragent.flagdemo.level3"
SEED = b"FlagDemoLevel3-dex-key-2026"


def chacha20_xor(key, nonce, data, counter=1):
    # cryptography 的 16 字节 nonce = counter(u32 LE) || 12 字节 nonce
    nonce16 = struct.pack("<I", counter) + nonce
    dec = Cipher(algorithms.ChaCha20(key, nonce16), mode=None).decryptor()
    return dec.update(data) + dec.finalize()


with zipfile.ZipFile(APK) as z:
    payload = z.read("assets/payload.bin")
    code_bin = z.read("assets/code.bin")

pkg = PACKAGE.encode()
base_key = hashlib.sha256(SEED + b"|" + pkg).digest()
mac_key = hashlib.sha256(base_key + b"|mac").digest()

# ---------- 1. FDM2 解密骨架 Dex ----------
magic, version, cipher, chunk_count, plain_len, reserved = struct.unpack_from(
    "<4sBBHII", payload, 0
)
assert magic == b"FDM2" and version == 1 and cipher == 1 and reserved == 0
header = payload[:16]
skeleton = bytearray(plain_len)
pos, covered = 16, 0
for i in range(chunk_count):
    off, clen = struct.unpack_from("<II", payload, pos)
    nonce = payload[pos + 8:pos + 20]
    ct = payload[pos + 20:pos + 20 + clen]
    tag = payload[pos + 20 + clen:pos + 20 + clen + 32]
    aad = header + struct.pack("<HII", i, off, clen) + pkg
    assert hmac.compare_digest(
        hmac.new(mac_key, aad + ct, hashlib.sha256).digest(), tag
    )
    skeleton[off:off + clen] = chacha20_xor(base_key, nonce, ct)
    pos += 20 + clen + 32
    covered += clen
assert pos == len(payload) and covered == plain_len
print(f"[+] skeleton dex: {len(skeleton)} bytes")

# ---------- 2. FDC3 解密各类方法体并写回骨架 Dex ----------
magic, version, cipher, class_count, reserved = struct.unpack_from(
    "<4sBBHI", code_bin, 0
)
assert magic == b"FDC3" and version == 1 and cipher == 1 and reserved == 0
restored = bytearray(skeleton)
pos = 12
for _ in range(class_count):
    desc_len = struct.unpack_from("<H", code_bin, pos)[0]
    pos += 2
    desc = code_bin[pos:pos + desc_len]
    pos += desc_len
    rec_off, rec_size = struct.unpack_from("<II", code_bin, pos)
    pos += 8
    plain_len = struct.unpack_from("<I", code_bin, rec_off)[0]
    nonce = code_bin[rec_off + 4:rec_off + 16]
    ct = code_bin[rec_off + 16:rec_off + 16 + plain_len]
    tag = code_bin[rec_off + 16 + plain_len:rec_off + 16 + plain_len + 32]

    class_key = hashlib.sha256(base_key + b"|" + desc).digest()
    class_mac = hashlib.sha256(class_key + b"|mac").digest()
    aad = code_bin[:12] + desc + nonce + ct
    assert hmac.compare_digest(
        hmac.new(class_mac, aad, hashlib.sha256).digest(), tag
    )

    rec = chacha20_xor(class_key, nonce, ct)
    count = struct.unpack_from("<I", rec, 0)[0]
    p = 4
    for _ in range(count):
        code_off, code_len = struct.unpack_from("<II", rec, p)
        p += 8
        restored[code_off:code_off + code_len] = rec[p:p + code_len]
        p += code_len
    assert p == len(rec)
    print(f"[+] restored {desc.decode()} ({count} method(s))")

# 重算 DEX signature(SHA-1) 与 checksum(Adler-32)
restored[12:32] = hashlib.sha1(restored[32:]).digest()
restored[8:12] = struct.pack("<I", zlib.adler32(restored[12:]) & 0xFFFFFFFF)
Path("payload.dex").write_bytes(restored)
print(f"[+] payload.dex: {len(restored)} bytes")

# ---------- 3. 计算 Flag ----------
digest = hashlib.sha256(b"FlagDemoLevel3").digest()
padder = padding.PKCS7(128).padder()
padded = padder.update(digest) + padder.finalize()
enc = Cipher(
    algorithms.AES(b"flagdemo-level3-aes-key-2026-013"),
    modes.CBC(b"flagdemo-lv3-iv0"),
).encryptor()
encrypted = enc.update(padded) + enc.finalize()
print("flag{" + base64.b64encode(encrypted).decode() + "}")
```

运行：

```bash
python3 exp.py
# [+] skeleton dex: 7860 bytes
# [+] restored Lcom/unpackeragent/flagdemo/level3/DigestStep; (1 method(s))
# [+] restored Lcom/unpackeragent/flagdemo/level3/AesStep; (1 method(s))
# [+] payload.dex: 7860 bytes
# flag{KerdWMU/wIsNUp0kAUpd7KxuF7CcwmNhazjf6ZD/iSOZvOZnwhdfKZo45a2glCI1}
```
