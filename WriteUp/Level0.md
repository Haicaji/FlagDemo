# FlagDemo Level 0 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `FlagDemo/release/FlagDemoLevel0-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level0` |
| 防护 | 无壳、无混淆；仅 `Debug.isDebuggerConnected()` 反调试 |
| Flag | `flag{SJIRf8LvwPbfZdHLRtR/orVY+3AX2PBf1taGyvwa8GVcMI7zjspr6IaMw8AUGzBf}` |

## 思路

1. 直接 `jadx` 打开 APK，从 `AndroidManifest.xml` 找到入口 `MainActivity`。
2. `MainActivity.submitFlag()` 调用 `FlagValidator.isValid(input)`。
3. `FlagValidator.computeFlag()` 在运行时计算 Flag：
   - `digest = SHA-256("FlagDemo")`
   - `ciphertext = AES-256-CBC/PKCS#7(digest, key="flagdemo-aes-key-2026-0123456789", iv="flagdemo-aes-iv0")`
   - 输出 `flag{Base64(ciphertext)}`
4. 按上述算法用本地脚本复现即可得到 Flag。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
import base64
import hashlib
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SEED = b"FlagDemo"
KEY = b"flagdemo-aes-key-2026-0123456789"
IV = b"flagdemo-aes-iv0"

digest = hashlib.sha256(SEED).digest()
padder = padding.PKCS7(128).padder()
plain = padder.update(digest) + padder.finalize()
enc = Cipher(algorithms.AES(KEY), modes.CBC(IV)).encryptor()
ciphertext = enc.update(plain) + enc.finalize()
print("flag{" + base64.b64encode(ciphertext).decode() + "}")
```

运行：

```bash
python3 exp.py
# flag{SJIRf8LvwPbfZdHLRtR/orVY+3AX2PBf1taGyvwa8GVcMI7zjspr6IaMw8AUGzBf}
```
