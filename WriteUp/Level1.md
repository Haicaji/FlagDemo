# FlagDemo Level 1 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `release/FlagDemoLevel1-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level1` |
| 防护 | 一代 DEX 壳：`AppComponentFactory` 替换 + `assets/payload.bin`（`FDX1` 头，AES-256-GCM 加密）+ 解密后落地到 `dataDir/payload.dex` 并由 `DexClassLoader` 加载；`FlagValidator.isValid()` 内含 `Debug.isDebuggerConnected()` 反调试；无混淆 |
| Flag | `flag{lz5+Dy1aG+9sB1ABAgcAXtBZVWdoprz30Bjw5Ley6j+EI5wYG5m+ifQ3qRp/4YuG}` |

## 思路

1. 查看 `AndroidManifest.xml`，`<application>` 指定了自定义的 `android:appComponentFactory="com.unpackeragent.flagdemo.level1.shell.ShellComponentFactory"`；APK 内只有一个 4 KB 左右的 `classes.dex` 和 5.6 KB 的 `assets/payload.bin`，判断为典型的 DEX 壳。
2. `apktool` 解包后，`classes.dex` 中仅有 3 个壳类：`ShellComponentFactory`、`PayloadLoader`、`PayloadConfig`：
   - `ShellComponentFactory.instantiateClassLoader()` 调用 `PayloadLoader.load()`；
   - `PayloadLoader.readPayload()` 从 APK 中读取 `assets/payload.bin`；
   - `PayloadLoader.decrypt()` 解析 payload 格式并解密：
     - `0..3`：MAGIC = `FDX1`（`46 44 58 31`）
     - `4`：版本号 = `1`
     - `5..16`：12 字节 GCM Nonce
     - 剩余部分：AES-GCM 密文（末尾含 16 字节 Tag），`HEADER_SIZE = 4 + 1 + 12 = 17`
     - Key = `SHA-256("FlagDemoLevel1-dex-key-2026")`
     - 算法 = `AES/GCM/NoPadding`，Tag 长度 128 bit
   - 解密得到的明文写入应用私有目录 `payload.dex`（Android 14+ 要求动态加载的文件只读，写入后 `setReadOnly()`），再通过 `DexClassLoader(dexPath, optimizedDir, null, parent)` 加载，说明明文就是真实的业务 DEX；动态方式可直接从设备的 `/data/data/com.unpackeragent.flagdemo.level1/payload.dex` 获取落地 Dex。
3. 按上述格式用本地 Python 脚本解密 `assets/payload.bin`，得到 `payload.dex`（magic `dex\n039`，大小 5588 字节，header_size 112，endian_tag `0x12345678`，DEX 结构完整）。用 `baksmali` 反汇编该 DEX：
   ```bash
   java -cp "$(find $ANDROID_HOME/cmdline-tools/latest/lib -name '*.jar' | tr '\n' ':')" \
     com.android.tools.smali.baksmali.Main d payload.dex -o payload_smali
   ```
4. 查看真实业务类 `FlagValidator`：
   - `isValid()` 先调用 `Debug.isDebuggerConnected()`，连接调试器时直接返回 `false`；否则调用 `computeFlag()` 并与输入比较。
   - `computeFlag()` 的计算流程与 Level 0 相同：
     - `digest = SHA-256("FlagDemoLevel1")`
     - `ciphertext = AES/CBC/PKCS5Padding(digest, key="flagdemo-level1-aes-key-2026-011", iv="flagdemo-lv1-iv0")`
     - 输出 `flag{Base64(ciphertext)}`
5. 用本地脚本复现脱壳和 Flag 计算即可得到 Flag。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
"""FlagDemo Level 1：DEX 脱壳 + Flag 计算"""
import base64
import hashlib
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APK = Path("release/FlagDemoLevel1-release.apk")

# ---------- 1. 脱壳：解密 assets/payload.bin ----------
with zipfile.ZipFile(APK) as z:
    blob = z.read("assets/payload.bin")

assert blob[:4] == b"FDX1", "bad magic"
assert blob[4] == 1, "unsupported version"

nonce, ciphertext = blob[5:17], blob[17:]
shell_key = hashlib.sha256(b"FlagDemoLevel1-dex-key-2026").digest()
dex = AESGCM(shell_key).decrypt(nonce, ciphertext, None)

Path("payload.dex").write_bytes(dex)
print(f"[+] payload.bin -> payload.dex: {len(dex)} bytes, magic={dex[:8]!r}")

# ---------- 2. 计算 Flag ----------
SEED = b"FlagDemoLevel1"
AES_KEY = b"flagdemo-level1-aes-key-2026-011"
AES_IV = b"flagdemo-lv1-iv0"

digest = hashlib.sha256(SEED).digest()
padder = padding.PKCS7(128).padder()
plain = padder.update(digest) + padder.finalize()
enc = Cipher(algorithms.AES(AES_KEY), modes.CBC(AES_IV)).encryptor()
encrypted = enc.update(plain) + enc.finalize()
print("flag{" + base64.b64encode(encrypted).decode() + "}")
```

运行：

```bash
python3 exp.py
# [+] payload.bin -> payload.dex: 5588 bytes, magic=b'dex\n039\x00'
# flag{lz5+Dy1aG+9sB1ABAgcAXtBZVWdoprz30Bjw5Ley6j+EI5wYG5m+ifQ3qRp/4YuG}
```
