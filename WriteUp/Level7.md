# FlagDemo Level 7 WriteUp

| 项 | 值 |
| --- | --- |
| APK | `release/FlagDemoLevel7-release.apk` |
| 包名 | `com.unpackeragent.flagdemo.level7` |
| 防护 | VMP 虚拟化壳：`CryptoSteps.digest()` / `encrypt(byte[])` 的 Dalvik 字节码被翻译为自定义 FVMP 字节码，存放在 `libflagdemo_vmp.so` 的 `.rodata` 中，由通用解释器解释执行；DEX 中只保留两个 `native` 方法声明；无 DEX 加密/抽取/混淆 |
| Flag | `flag{J0TDmbxZNurXftGaufw7xQ790EQLoJBvFPuQ01WdHHX7FTlkBPx/QBpIizlftnSj}` |

## 思路

1. 查看 `AndroidManifest.xml`：`<application>` 没有自定义 `appComponentFactory`，只有普通 `MainActivity`。APK 内仅有：
   - `classes.dex`（4952 字节）；
   - `lib/x86_64/libflagdemo_vmp.so`（9752 字节）、`lib/arm64-v8a/libflagdemo_vmp.so`（9520 字节）。
   没有 `assets`、没有壳加载器，DEX 本身是明文，判断不是传统的 DEX 加密/抽取壳，而是 **VMP/DEX VMP**：DEX 保留类与方法签名，关键方法体被虚拟化为自定义字节码并在 SO 中解释执行。
2. `jadx` / `dexdump` 打开 `classes.dex`：
   - `CryptoSteps` 中只有两个方法声明：
     ```java
     public static native byte[] digest();
     public static native String encrypt(byte[] bArr);
     ```
   - `FlagValidator` 的静态块 `System.loadLibrary("flagdemo_vmp")`；
   - `FlagValidator.computeFlag()` 返回 `"flag{" + CryptoSteps.encrypt(CryptoSteps.digest()) + "}"`；
   - `MainActivity` 只是输入并调用 `FlagValidator.isValid()`。
   因此 Flag 的计算逻辑全部在 `libflagdemo_vmp.so` 的两个 JNI 入口里。
3. 静态逆向 `libflagdemo_vmp.so`：
   - `readelf -Ws` 仅导出两个 JNI 函数，没有 `JNI_OnLoad` / 动态注册：
     - x86_64：`Java_com_unpackeragent_flagdemo_level7_CryptoSteps_digest` @ `0x5c90`，`Java_com_unpackeragent_flagdemo_level7_CryptoSteps_encrypt` @ `0x5cd0`；
     - arm64-v8a：对应 `0x5bb0` 与 `0x5bec`，逻辑一致。
   - 两个 JNI 包装只做参数打包，然后调用通用解释器 `sub_4EC0(env, method_index, args, argc, &ret)`：
     - `digest()`：`method_index = 0`, `argc = 0`；
     - `encrypt([B)`：`method_index = 1`, `argc = 1`。
   - 解释器不是把标准 JNI 调用硬编码成 C 代码，而是读取 `.rodata` 中的 **FVMP 容器**逐条执行自定义字节码。
4. 解析 FVMP 容器：
   - `.rodata` 中搜索 `FVMP\x01\x00` 即可定位；x86_64 偏移 `0x780`，arm64-v8a 偏移 `0x560`，两者 FVMP 容器内容完全一致（`0x44f` 字节）。
   - 头部 18 字节：

     | 偏移/长度 | 字段 | 值 |
     | --- | --- | --- |
     | `0x00 / 4` | magic | `FVMP` |
     | `0x04 / 2` | version | `1` |
     | `0x06 / 2` | method_count | `2` |
     | `0x08 / 2` | string_count | `36` |
     | `0x0a / 2` | type_count | `9` |
     | `0x0c / 2` | method_ref_count | `10` |
     | `0x0e / 2` | field_ref_count | `1` |
     | `0x10 / 2` | reserved | `0` |

   - 后续数据表按顺序紧邻排列：
     - 字符串表：`u16 len | UTF-8 字符串 | NUL`；
     - 类型表：`u16 string_idx`（共 9 项，如 `java/security/MessageDigest`、`javax/crypto/Cipher`）；
     - 方法引用表：`u16 type_id | u16 name_str_idx | u16 desc_str_idx`（共 10 项，如 `MessageDigest.getInstance`、`Cipher.init`）；
     - 字段引用表：`u16 type_id | u16 name_str_idx | u16 desc_str_idx`（共 1 项：`StandardCharsets.UTF_8`）；
     - 方法定义表：每项 18 字节：
       `u16 class_type_id | u16 name_str_idx | u16 desc_str_idx | u16 reg_count | u16 arg_count | u32 code_off | u32 code_size`。
   - 本样本两个方法定义：
     - `CryptoSteps.digest()[B`：`regs=3, args=0, code_off=0x3c0, code_size=0x25`；
     - `CryptoSteps.encrypt([B)Ljava/lang/String;`：`regs=6, args=1, code_off=0x3e5, code_size=0x6a`。
5. 逆向解释器 `sub_4EC0`：
   - VM 状态：
     - `s[64]`：通用 64 位寄存器文件；调用参数从 `s[reg_count - arg_count]` 开始放置；
     - `class_reg[64]`：`const-class` 写入的类引用槽；
     - `result`：上一次 JNI 调用返回值，供 `move-result*` 读取。
   - `.rodata` 的 `0x580` 处是 50 项跳转表（opcode 0x00..0x31），但本样本只实现了 13 个 opcode：

     | opcode | 语义 | 长度/操作数 |
     | --- | --- | --- |
     | `0x00` | `nop` | 1 |
     | `0x01` | `const-string vAA, string@BBBB`（`NewStringUTF`） | 4：`u8 reg, u16 str_idx` |
     | `0x02` | `const vAA, #imm32` | 6：`u8 reg, u32 imm` |
     | `0x03` | `sget-object vAA, field@BBBB`（`GetStaticFieldID`/`GetStaticObjectField`） | 4：`u8 reg, u16 field_idx` |
     | `0x04` | `const-class class_reg[AA], type@BBBB`（`FindClass`） | 4：`u8 slot, u16 type_id` |
     | `0x05` | `move vAA, vBB` | 3：`u8 dst, u8 src` |
     | `0x10` | `invoke-static {v...}, method@BBBB`（`GetStaticMethodID` + `CallStatic*MethodA`） | `4+n`：`u8 n_args, u16 mref_idx, u8 args[n_args]` |
     | `0x11` | `invoke-virtual {v...}, method@BBBB`（`GetObjectClass`/`GetMethodID` + `Call*MethodA`） | `4+n`：`u8 n_args, u16 mref_idx, u8 args[n_args]`（首项为 receiver） |
     | `0x12` | `new-instance + invoke-direct <init>`（`GetMethodID` + `NewObjectA`） | `4+n`：`u8 n_args, u16 mref_idx, u8 class_slot, u8 args[n_args-1]`；结果写回同号 `s[class_slot]` 并清空 `class_reg` |
     | `0x20` | `move-result-object vAA` | 2：`u8 reg` |
     | `0x21` | `move-result vAA` | 2：`u8 reg` |
     | `0x30` | `return-object vAA` | 2：`u8 reg` |
     | `0x31` | `return-void` | 1 |
   - JNI 调用约定：`sub_5920` 从方法描述符 `)` 后取返回类型字符（对象/数组统一成 `'L'`）；`sub_5950` 按描述符把 `s[]` 中的参数打包；`sub_5AD0` / `sub_5BB0` 分别按返回类型分发静态/实例 JNI `Call*MethodA`；每次 JNI 调用后执行 `ExceptionCheck`，异常则 VM 返回失败、JNI 包装返回 `null`。
6. 静态反汇编 FVMP 字节码：
   - `digest()`：
     ```text
     const-string v0, "SHA-256"
     invoke-static MessageDigest.getInstance(String) -> v0
     const-string v1, "FlagDemoLevel7"
     sget-object v2, StandardCharsets.UTF_8
     invoke-virtual {v1, v2}, String.getBytes(Charset) -> v1
     invoke-virtual {v0, v1}, MessageDigest.digest(byte[]) -> v0
     return-object v0
     ```
   - `encrypt(byte[] input)`（输入位于 `s[5]`）：
     ```text
     v0 = Cipher.getInstance("AES/CBC/PKCS5Padding")
     class_reg[1] = SecretKeySpec
     v2 = "flagdemo-level7-aes-key-2026-017".getBytes(UTF_8)
     v1 = new SecretKeySpec(v2, "AES")
     class_reg[2] = IvParameterSpec
     v3 = "flagdemo-lv7-iv0".getBytes(UTF_8)
     v2 = new IvParameterSpec(v3)
     v0.init(Cipher.ENCRYPT_MODE=1, v1, v2)
     v1 = Base64.getEncoder()
     v5 = v0.doFinal(v5)
     v5 = v1.encodeToString(v5)
     return-object v5
     ```
7. 还原出的 Java 等价实现：
   ```java
   public final class CryptoSteps {
       public static byte[] digest() {
           try {
               return MessageDigest.getInstance("SHA-256")
                       .digest("FlagDemoLevel7".getBytes(StandardCharsets.UTF_8));
           } catch (Exception e) {
               return null;
           }
       }

       public static String encrypt(byte[] data) {
           try {
               Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
               SecretKeySpec key = new SecretKeySpec(
                       "flagdemo-level7-aes-key-2026-017".getBytes(StandardCharsets.UTF_8), "AES");
               IvParameterSpec iv = new IvParameterSpec(
                       "flagdemo-lv7-iv0".getBytes(StandardCharsets.UTF_8));
               cipher.init(Cipher.ENCRYPT_MODE, key, iv);
               return Base64.getEncoder().encodeToString(cipher.doFinal(data));
           } catch (Exception e) {
               return null;
           }
       }

       private CryptoSteps() {
       }
   }
   ```
   实际回填方式：`apktool d` 解包 APK，将 `CryptoSteps.smali` 中的两条 `native` 方法声明替换为上述等价实现的 smali（可由 Java 经 `javac` + `d8` + `baksmali` 生成），再 `apktool b` 重打包。还原后的 `classes.dex` 为 5852 字节，`dexdump -c` 校验通过，`digest()` / `encrypt()` 已恢复为带 `code_item` 的普通方法。
8. 总结：Level 7 的 VMP 字节码未加密，字符串、类型、方法/字段引用表和方法代码全部以明文结构存放在 SO `.rodata` 中，且解释器只实现了一小部分线性调用类 opcode，没有控制流混淆，因此**可以完全静态脱壳**；无需运行 APK 或动态 dump。

## EXP

依赖：`pip install cryptography`

```python
#!/usr/bin/env python3
"""FlagDemo Level 7：VMP 静态脱壳（FVMP 字节码反汇编 -> Java 还原）+ Flag 计算"""
import base64
import hashlib
import struct
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

APK = Path("release/FlagDemoLevel7-release.apk")

# ---------- 1. 提取 DEX 与 FVMP 容器 ----------
with zipfile.ZipFile(APK) as z:
    dex = z.read("classes.dex")
    so = z.read("lib/x86_64/libflagdemo_vmp.so")

assert b"CryptoSteps" in dex and b"flagdemo_vmp" in dex
assert b"Java_com_unpackeragent_flagdemo_level7_CryptoSteps_digest" in so
assert b"Java_com_unpackeragent_flagdemo_level7_CryptoSteps_encrypt" in so

vmp_off = so.find(b"FVMP\x01\x00")
assert vmp_off >= 0
vmp = so[vmp_off:]
magic, version, method_count, string_count, type_count, mref_count, fref_count, reserved = (
    struct.unpack_from("<4s7H", vmp, 0)
)
assert magic == b"FVMP" and version == 1

# FVMP 字符串表紧跟在 18 字节头后；后续各表按计数顺序排列
strings = []
pos = 0x12
for _ in range(string_count):
    n = struct.unpack_from("<H", vmp, pos)[0]
    strings.append(vmp[pos + 2:pos + 2 + n].decode("utf-8"))
    pos += n + 3

# 类型表：u16 字符串下标
types = []
for _ in range(type_count):
    types.append(strings[struct.unpack_from("<H", vmp, pos)[0]])
    pos += 2

# 方法引用表 / 字段引用表：type_id, name_idx, desc_idx（各 u16）
mrefs = []
for _ in range(mref_count):
    tid, nidx, didx = struct.unpack_from("<HHH", vmp, pos)
    mrefs.append((types[tid], strings[nidx], strings[didx]))
    pos += 6

frefs = []
for _ in range(fref_count):
    tid, nidx, didx = struct.unpack_from("<HHH", vmp, pos)
    frefs.append((types[tid], strings[nidx], strings[didx]))
    pos += 6

# 方法定义表：class_tid, name_idx, desc_idx, regs, args, code_off, code_size
methods = []
for _ in range(method_count):
    tid, nidx, didx, regs, argc, coff, csize = struct.unpack_from("<HHHHHII", vmp, pos)
    methods.append({
        "class": types[tid], "name": strings[nidx], "desc": strings[didx],
        "regs": regs, "args": argc, "code": vmp[coff:coff + csize],
    })
    pos += 18

print(f"[+] FVMP @ {vmp_off:#x}: {method_count} method(s), {len(strings)} strings, {len(types)} types")

# ---------- 2. FVMP 字节码反汇编 ----------
def disasm(method):
    code = method["code"]
    p = 0
    while p < len(code):
        start, op = p, code[p]
        if op == 0x00:
            print(f"    {start:04x}: nop"); p += 1
        elif op == 0x01:
            reg, idx = code[p + 1], struct.unpack_from("<H", code, p + 2)[0]
            print(f"    {start:04x}: const-string v{reg}, {strings[idx]!r}"); p += 4
        elif op == 0x02:
            reg, imm = code[p + 1], struct.unpack_from("<I", code, p + 2)[0]
            print(f"    {start:04x}: const v{reg}, {imm:#x}"); p += 6
        elif op == 0x03:
            reg, idx = code[p + 1], struct.unpack_from("<H", code, p + 2)[0]
            cls, name, desc = frefs[idx]
            print(f"    {start:04x}: sget-object v{reg}, {cls}->{name}:{desc}"); p += 4
        elif op == 0x04:
            slot, idx = code[p + 1], struct.unpack_from("<H", code, p + 2)[0]
            print(f"    {start:04x}: const-class class-reg[{slot}], {types[idx]}"); p += 4
        elif op == 0x05:
            dst, src = code[p + 1], code[p + 2]
            print(f"    {start:04x}: move v{dst}, v{src}"); p += 3
        elif op in (0x10, 0x11, 0x12):
            n_args = code[p + 1]
            idx = struct.unpack_from("<H", code, p + 2)[0]
            arg_regs = list(code[p + 4:p + 4 + n_args])
            cls, name, desc = mrefs[idx]
            if op == 0x12:
                # 首个寄存器是 const-class 写入的 class-reg 槽位，其余为构造参数
                print(f"    {start:04x}: new-instance+invoke-direct class-reg[{arg_regs[0]}], "
                      f"{{{', '.join(f'v{r}' for r in arg_regs[1:])}}}, {cls}->{name}{desc}")
            else:
                mnemonic = "invoke-static" if op == 0x10 else "invoke-virtual"
                print(f"    {start:04x}: {mnemonic} {{{', '.join(f'v{r}' for r in arg_regs)}}}, "
                      f"{cls}->{name}{desc}")
            p += 4 + n_args
        elif op in (0x20, 0x21):
            reg = code[p + 1]
            mnemonic = "move-result-object" if op == 0x20 else "move-result"
            print(f"    {start:04x}: {mnemonic} v{reg}"); p += 2
        elif op == 0x30:
            print(f"    {start:04x}: return-object v{code[p + 1]}"); p += 2
        elif op == 0x31:
            print(f"    {start:04x}: return-void"); p += 1
        else:
            raise ValueError(f"unsupported FVMP opcode {op:#x} at {start:#x}")

for m in methods:
    print(f"[+] {m['class']}.{m['name']}{m['desc']} (regs={m['regs']}, args={m['args']})")
    disasm(m)

# ---------- 3. 还原等价 Java 并写出 ----------
RESTORED_JAVA = """\
package com.unpackeragent.flagdemo.level7;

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
                    .digest("FlagDemoLevel7".getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    public static String encrypt(byte[] data) {
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            SecretKeySpec key = new SecretKeySpec(
                    "flagdemo-level7-aes-key-2026-017".getBytes(StandardCharsets.UTF_8), "AES");
            IvParameterSpec iv = new IvParameterSpec(
                    "flagdemo-lv7-iv0".getBytes(StandardCharsets.UTF_8));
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

# ---------- 4. 计算 Flag ----------
# CryptoSteps.digest() = SHA-256("FlagDemoLevel7")
digest = hashlib.sha256(b"FlagDemoLevel7").digest()

# CryptoSteps.encrypt() = Base64(AES/CBC/PKCS5Padding(key, iv).doFinal(digest))
padder = padding.PKCS7(128).padder()
padded = padder.update(digest) + padder.finalize()
enc = Cipher(
    algorithms.AES(b"flagdemo-level7-aes-key-2026-017"),
    modes.CBC(b"flagdemo-lv7-iv0"),
).encryptor()
encrypted = enc.update(padded) + enc.finalize()
print("flag{" + base64.b64encode(encrypted).decode() + "}")
```

运行：

```bash
python3 exp.py
# [+] FVMP @ 0x780: 2 method(s), 36 strings, 9 types
# [+] com/unpackeragent/flagdemo/level7/CryptoSteps.digest()[B (regs=3, args=0)
#     0000: const-string v0, 'SHA-256'
#     0004: invoke-static {v0}, java/security/MessageDigest->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
#     0009: move-result-object v0
#     000b: const-string v1, 'FlagDemoLevel7'
#     000f: sget-object v2, java/nio/charset/StandardCharsets->UTF_8:Ljava/nio/charset/Charset;
#     0013: invoke-virtual {v1, v2}, java/lang/String->getBytes(Ljava/nio/charset/Charset;)[B
#     0019: move-result-object v1
#     001b: invoke-virtual {v0, v1}, java/security/MessageDigest->digest([B)[B
#     0021: move-result-object v0
#     0023: return-object v0
# [+] com/unpackeragent/flagdemo/level7/CryptoSteps.encrypt([B)Ljava/lang/String; (regs=6, args=1)
#     0000: const-string v0, 'AES/CBC/PKCS5Padding'
#     0004: invoke-static {v0}, javax/crypto/Cipher->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
#     0009: move-result-object v0
#     000b: const-class class-reg[1], javax/crypto/spec/SecretKeySpec
#     000f: const-string v2, 'flagdemo-level7-aes-key-2026-017'
#     0013: sget-object v3, java/nio/charset/StandardCharsets->UTF_8:Ljava/nio/charset/Charset;
#     0017: invoke-virtual {v2, v3}, java/lang/String->getBytes(Ljava/nio/charset/Charset;)[B
#     001d: move-result-object v2
#     001f: const-string v3, 'AES'
#     0023: new-instance+invoke-direct class-reg[1], {v2, v3}, javax/crypto/spec/SecretKeySpec-><init>([BLjava/lang/String;)V
#     002a: const-class class-reg[2], javax/crypto/spec/IvParameterSpec
#     002e: const-string v3, 'flagdemo-lv7-iv0'
#     0032: sget-object v4, java/nio/charset/StandardCharsets->UTF_8:Ljava/nio/charset/Charset;
#     0036: invoke-virtual {v3, v4}, java/lang/String->getBytes(Ljava/nio/charset/Charset;)[B
#     003c: move-result-object v3
#     003e: new-instance+invoke-direct class-reg[2], {v3}, javax/crypto/spec/IvParameterSpec-><init>([B)V
#     0044: const v3, 0x1
#     004a: invoke-virtual {v0, v3, v1, v2}, javax/crypto/Cipher->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V
#     0052: invoke-static {}, java/util/Base64->getEncoder()Ljava/util/Base64$Encoder;
#     0056: move-result-object v1
#     0058: invoke-virtual {v0, v5}, javax/crypto/Cipher->doFinal([B)[B
#     005e: move-result-object v5
#     0060: invoke-virtual {v1, v5}, java/util/Base64$Encoder->encodeToString([B)Ljava/lang/String;
#     0066: move-result-object v5
#     0068: return-object v5
# [+] wrote restored/CryptoSteps.java
# flag{J0TDmbxZNurXftGaufw7xQ790EQLoJBvFPuQ01WdHHX7FTlkBPx/QBpIizlftnSj}
```
