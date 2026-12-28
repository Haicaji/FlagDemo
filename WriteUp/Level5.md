# FlagDemo Level 5 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `release/FlagDemoLevel5-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level5` |
| 防护 | 按函数抽取壳：`AppComponentFactory` 替换 + `assets/payload.bin`（FDM2 加密的骨架 Dex，`CryptoSteps.digest()` / `encrypt(byte[])` 均被替换为 `return null` 桩）+ `assets/code.bin`（FDC4 按函数加密的方法体仓库）+ `libflagdemo_shell.so` 按函数还原 + `InMemoryDexClassLoader`；两步校验 UI；中间摘要存 Native 层；无混淆 |
| Flag | `flag{wmZu8Eu/C9ELYQTrQ6OAw/aiISNU1h0mQAEGbBPjFQjzGtx0KQQKp6bkGxnZ7Tcq}` |

## 思路

1. 查看 `AndroidManifest.xml`，`<application>` 指定了 `android:appComponentFactory="com.unpackeragent.flagdemo.level5.shell.ShellComponentFactory"`。APK 内只有：
   - `classes.dex`（7940 字节，仅含壳类：`ShellComponentFactory` / `PayloadLoader` / `ShellClassLoader` / `GuardClassLoader` / `StepRuntime`）；
   - `lib/x86_64/libflagdemo_shell.so`、`lib/arm64-v8a/libflagdemo_shell.so`；
   - `assets/payload.bin`（8080 字节）、`assets/code.bin`（427 字节）。
2. 逆壳 Java：
   - `PayloadLoader.load()` 读取 `payload.bin` 与 `code.bin`，调用 `nativeInit()` 得到骨架 Dex 的 direct `ByteBuffer`；用骨架副本创建 `InMemoryDexClassLoader`（普通 payload 类）和 `ShellClassLoader`（返回给框架的应用 ClassLoader）。
   - `ShellClassLoader` 禁止从骨架 Dex 定义受保护类 `CryptoSteps`（否则得到空桩）；每对 `(类, 函数)` 首次调用时向 native 请求“仅还原该函数”的 Dex 副本，由 `GuardClassLoader`（父级哨兵，阻止回落骨架 Dex）+ 独立 `InMemoryDexClassLoader` 定义并缓存。
   - `StepRuntime` 暴露给 payload：`invoke(className, methodName, parameterTypes, args)` 按函数还原并反射调用（仅支持 static 方法）；`storeIntermediate(byte[])` / `takeIntermediate()` 把两步校验的中间摘要保存在 Native 层。
   - 原应用 `MainActivity` 两个按钮：第一步通过 `StepState` 反射调用 `StepRuntime.invoke("...CryptoSteps", "digest", [], [])` 并把摘要 `storeIntermediate` 存入 Native；第二步 `takeIntermediate()` 取回摘要后调用 `StepRuntime.invoke("...CryptoSteps", "encrypt", [byte[].class], [digest])` 计算 Base64 并与 `flag{...}` 比较。因此第一步只还原 `digest`（`encrypt` 仍是空桩），第二步才还原 `encrypt`（`digest` 仍是空桩）。
3. 逆向 `libflagdemo_shell.so`（两个 ABI 逻辑一致）：
   - `JNI_OnLoad` 通过 `RegisterNatives` 注册 `PayloadLoader` 的 `nativeInit`、`nativeIsProtectedClass`、`nativeHasMethod`、`nativeRestoreMethodDex`、`nativeStoreIntermediate`、`nativeTakeIntermediate`；
   - `shell_config.h` 中 seed 分两段 XOR 混淆（`0x5A` / `0xA5`），还原得 `FlagDemoLevel5-dex-key-2026`；
   - `nativeInit` 用 FDM2 容器解密骨架 Dex（与 Level 2 相同的分片 ChaCha20 + HMAC-SHA256 格式），并用 `fd_fdc4_validate` 校验 `code.bin` 索引；
   - `code.bin` 为 FDC4 按函数方法体仓库：
     - `header(12B) = "FDC4" | version(1B)=1 | cipher(1B)=1 | method_count(2B) | reserved(4B)=0`
     - 索引项：`desc_len(2B) | descriptor | name_len(2B) | method_name | record_off(4B) | record_size(4B)`
     - 记录：`plain_len(4B) | nonce(12B) | ChaCha20 密文 | HMAC-SHA256(32B)`
     - 记录明文：`code_off(4B) | code_len(4B) | 原始 code_item 字节`
     - 每函数密钥派生：
       - `base_key = SHA-256("FlagDemoLevel5-dex-key-2026" + "|" + packageName)`
       - `method_key = SHA-256(base_key + "|" + descriptor + "|" + method_name)`
       - `mac_key = SHA-256(method_key + "|mac")`
       - `tag = HMAC-SHA256(mac_key, header(12B) || descriptor || method_name || nonce || ciphertext)`
   - `nativeRestoreMethodDex(descriptor, methodName)` 校验 HMAC → 解密该函数记录 → 复制骨架 Dex → 按 `code_off` 把原始 `code_item` 写回副本 → `NewDirectByteBuffer` 返回（内存位于 Native 层）；
   - `nativeStoreIntermediate` / `nativeTakeIntermediate` 使用 SO 静态缓冲区保存中间摘要：store 覆盖前清零旧值，take 返回 Java 拷贝后立即清零 Native 缓冲区。
4. 静态分析：按 FDM2 解密 `assets/payload.bin` 得骨架 Dex（`dex\n039`，7960 字节），`jadx` 打开可见 `CryptoSteps.digest()` 与 `encrypt(byte[])` 的签名与字符串常量，但两个方法体都只剩 `return null` 桩；真实逻辑保存在 `code.bin` 中，且每个函数单独加密，密钥在 SO 中按 `(descriptor, method_name)` 派生。
5. 动态脱壳思路：hook `nativeRestoreMethodDex` / `InMemoryDexClassLoader` 构造，或依次点击两个按钮触发两个函数各自还原后，从进程内存 dump 多份“单函数还原副本”并按函数合并。按静态方式则按上述格式解密 `payload.bin` 与 `code.bin`，把各函数记录写回骨架 Dex 即可还原完整原始 DEX。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
"""FlagDemo Level 5：按函数抽取壳脱壳（FDM2 骨架 + FDC4 按函数方法体）+ Flag 计算"""
import base64
import hashlib
import hmac
import struct
import zipfile
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

APK = Path("release/FlagDemoLevel5-release.apk")
PACKAGE = "com.unpackeragent.flagdemo.level5"
SEED = b"FlagDemoLevel5-dex-key-2026"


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

# ---------- 2. FDC4 按函数解密并写回骨架 Dex ----------
magic, version, cipher, method_count, reserved = struct.unpack_from(
    "<4sBBHI", code_bin, 0
)
assert magic == b"FDC4" and version == 1 and cipher == 1 and reserved == 0
restored = bytearray(skeleton)
pos = 12
for _ in range(method_count):
    desc_len = struct.unpack_from("<H", code_bin, pos)[0]
    pos += 2
    desc = code_bin[pos:pos + desc_len]
    pos += desc_len
    name_len = struct.unpack_from("<H", code_bin, pos)[0]
    pos += 2
    name = code_bin[pos:pos + name_len]
    pos += name_len
    rec_off, rec_size = struct.unpack_from("<II", code_bin, pos)
    pos += 8
    plain_len = struct.unpack_from("<I", code_bin, rec_off)[0]
    nonce = code_bin[rec_off + 4:rec_off + 16]
    ct = code_bin[rec_off + 16:rec_off + 16 + plain_len]
    tag = code_bin[rec_off + 16 + plain_len:rec_off + 16 + plain_len + 32]

    method_key = hashlib.sha256(base_key + b"|" + desc + b"|" + name).digest()
    method_mac = hashlib.sha256(method_key + b"|mac").digest()
    aad = code_bin[:12] + desc + name + nonce + ct
    assert hmac.compare_digest(
        hmac.new(method_mac, aad, hashlib.sha256).digest(), tag
    )

    rec = chacha20_xor(method_key, nonce, ct)
    code_off, code_len = struct.unpack_from("<II", rec, 0)
    assert len(rec) == 8 + code_len
    restored[code_off:code_off + code_len] = rec[8:]
    print(f"[+] restored {desc.decode()}->{name.decode()} @ {code_off:#x} ({code_len} bytes)")

# 重算 DEX signature(SHA-1) 与 checksum(Adler-32)
restored[12:32] = hashlib.sha1(restored[32:]).digest()
restored[8:12] = struct.pack("<I", zlib.adler32(restored[12:]) & 0xFFFFFFFF)
Path("payload.dex").write_bytes(restored)
print(f"[+] payload.dex: {len(restored)} bytes")

# ---------- 3. 计算 Flag ----------
digest = hashlib.sha256(b"FlagDemoLevel5").digest()
padder = padding.PKCS7(128).padder()
padded = padder.update(digest) + padder.finalize()
enc = Cipher(
    algorithms.AES(b"flagdemo-level5-aes-key-2026-015"),
    modes.CBC(b"flagdemo-lv5-iv0"),
).encryptor()
encrypted = enc.update(padded) + enc.finalize()
print("flag{" + base64.b64encode(encrypted).decode() + "}")
```

运行：

```bash
python3 exp.py
# [+] skeleton dex: 7960 bytes
# [+] restored Lcom/unpackeragent/flagdemo/level5/CryptoSteps;->digest @ 0x920 (54 bytes)
# [+] restored Lcom/unpackeragent/flagdemo/level5/CryptoSteps;->encrypt @ 0x958 (118 bytes)
# [+] payload.dex: 7960 bytes
# flag{wmZu8Eu/C9ELYQTrQ6OAw/aiISNU1h0mQAEGbBPjFQjzGtx0KQQKp6bkGxnZ7Tcq}
```
