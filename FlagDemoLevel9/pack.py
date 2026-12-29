#!/usr/bin/env python3
"""FlagDemoLevel9 字符串 LUT 混淆：生成 LutData/ObfStrings 源码 → Gradle 构建发布 → 自检。"""

import argparse
import hashlib
import os
import re
import struct
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LEVEL_NAME = "FlagDemoLevel9"
JAVA_DIR = ROOT / "app" / "src" / "main" / "java" / "com" / "unpackeragent" / "flagdemo" / "level9"
LUT_DATA_JAVA = JAVA_DIR / "LutData.java"
OBF_STRINGS_JAVA = JAVA_DIR / "ObfStrings.java"
RELEASE_DIR = ROOT.parent / "release"
DEFAULT_OUTPUT = RELEASE_DIR / f"{LEVEL_NAME}-release.apk"

# LUT 置换表种子与位置步长；LutCodec.java 中的 STEP 必须与这里一致
LUT_SEED = 0x4C395554  # "L9UT"
STEP = 7

# 需要做 LUT 混淆的全部 Java 字符串字面量：ObfStrings 常量名 -> 明文
PLAIN_STRINGS = {
    "SHA_256": "SHA-256",
    "SEED": "FlagDemoLevel9",
    "TRANSFORMATION": "AES/CBC/PKCS5Padding",
    "KEY_TEXT": "flagdemo-level9-aes-key-2026-019",
    "KEY_ALGORITHM": "AES",
    "IV_TEXT": "flagdemo-lv9-iv0",
    "FLAG_PREFIX": "flag{",
    "FLAG_SUFFIX": "}",
    "ERROR_MESSAGE": "Failed to compute flag",
}

VERSION_RE = re.compile(r"\d+")


def run(cmd, cwd=None):
    print("+", " ".join(str(part) for part in cmd))
    subprocess.run([str(part) for part in cmd], cwd=cwd, check=True)


def version_key(path):
    return tuple(int(part) for part in VERSION_RE.findall(path.name))


def find_android_sdk():
    candidates = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    local_properties = ROOT / "local.properties"
    if local_properties.is_file():
        for line in local_properties.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("sdk.dir="):
                candidates.append(line.split("=", 1)[1].strip())
    candidates.append(str(Path.home() / "Android" / "Sdk"))
    for candidate in candidates:
        if candidate and Path(candidate).is_dir():
            return Path(candidate)
    raise SystemExit("未找到 Android SDK，请设置 ANDROID_HOME 或 local.properties 的 sdk.dir")


def find_build_tools(sdk):
    build_tools_root = sdk / "build-tools"
    if not build_tools_root.is_dir():
        raise SystemExit(f"未找到 build-tools: {build_tools_root}")
    for candidate in sorted(
        (path for path in build_tools_root.iterdir() if path.is_dir()),
        key=version_key,
        reverse=True,
    ):
        if all((candidate / tool).is_file() for tool in ("dexdump", "apksigner")):
            return candidate
    raise SystemExit(f"build-tools 中缺少 dexdump/apksigner: {build_tools_root}")


def build_lut(seed):
    lut = list(range(256))
    for i in range(255, 0, -1):
        digest = hashlib.sha256(struct.pack("<II", seed, i)).digest()
        j = int.from_bytes(digest[:4], "little") % (i + 1)
        lut[i], lut[j] = lut[j], lut[i]
    if sorted(lut) != list(range(256)):
        raise SystemExit("LUT 不是 256 字节置换")
    return lut


def build_inverse(lut):
    inverse = [0] * 256
    for i, value in enumerate(lut):
        inverse[value] = i
    return inverse


def string_key(name):
    digest = hashlib.sha256(struct.pack("<I", LUT_SEED) + name.encode("utf-8")).digest()
    return digest[0]


def encode_string(text, key, lut):
    data = text.encode("utf-8")
    return bytes(lut[(b + key + i * STEP) & 0xFF] for i, b in enumerate(data))


def decode_bytes(data, key, inverse):
    return bytes((inverse[b] - key - i * STEP) & 0xFF for i, b in enumerate(data))


def generate_lut_data_java(lut):
    lines = [
        "// 由 pack.py 生成；不要手工修改。",
        "package com.unpackeragent.flagdemo.level9;",
        "",
        "/** 自定义 256 字节字符映射表（LUT）。 */",
        "final class LutData {",
        "    static final int[] TABLE = {",
    ]
    for start in range(0, 256, 16):
        chunk = ", ".join(f"0x{value:02x}" for value in lut[start:start + 16])
        lines.append(f"            {chunk},")
    lines += [
        "    };",
        "",
        "    private LutData() {",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def generate_obf_strings_java(encoded):
    lines = [
        "// 由 pack.py 生成；不要手工修改。",
        "package com.unpackeragent.flagdemo.level9;",
        "",
        "/** 经 LUT 编码的敏感字符串字节数组与每字符串 key。 */",
        "final class ObfStrings {",
    ]
    for name, (key, data) in encoded.items():
        lines.append(f"    static final byte[] {name} = {{")
        for start in range(0, len(data), 12):
            chunk = ", ".join(f"(byte) 0x{value:02x}" for value in data[start:start + 12])
            lines.append(f"            {chunk},")
        lines.append("    };")
        lines.append(f"    static final int {name}_KEY = 0x{key:02x};")
        lines.append("")
    lines += [
        "    private ObfStrings() {",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def generate_sources():
    lut = build_lut(LUT_SEED)
    inverse = build_inverse(lut)
    encoded = {}
    for name, text in PLAIN_STRINGS.items():
        key = string_key(name)
        data = encode_string(text, key, lut)
        if decode_bytes(data, key, inverse) != text.encode("utf-8"):
            raise SystemExit(f"LUT 编解码自检失败: {name}")
        encoded[name] = (key, data)
    LUT_DATA_JAVA.parent.mkdir(parents=True, exist_ok=True)
    LUT_DATA_JAVA.write_text(generate_lut_data_java(lut), encoding="utf-8")
    OBF_STRINGS_JAVA.write_text(generate_obf_strings_java(encoded), encoding="utf-8")
    print(f"[+] generated {LUT_DATA_JAVA.relative_to(ROOT)}")
    print(f"[+] generated {OBF_STRINGS_JAVA.relative_to(ROOT)} ({len(encoded)} strings, STEP={STEP})")


def read_uleb128(data, pos):
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise ValueError("uleb128 截断")
        value = data[pos]
        pos += 1
        result |= (value & 0x7F) << shift
        if (value & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("uleb128 过长")


def read_dex_strings(data):
    if len(data) < 112 or data[:4] != b"dex\n":
        raise SystemExit("classes.dex magic 无效")
    string_count, string_ids_off = struct.unpack_from("<II", data, 0x38)
    strings = set()
    for i in range(string_count):
        data_off = struct.unpack_from("<I", data, string_ids_off + i * 4)[0]
        _utf16_len, pos = read_uleb128(data, data_off)
        end = data.find(b"\x00", pos)
        if end < 0:
            raise SystemExit("DEX string_data_item 未终止")
        strings.add(data[pos:end].decode("utf-8", "replace"))
    return strings


def verify_apk(apk, build_tools):
    if not apk.is_file():
        raise SystemExit(f"APK 不存在: {apk}")
    with zipfile.ZipFile(apk) as archive:
        dex_entries = sorted(
            name for name in archive.namelist() if re.fullmatch(r"classes\d*\.dex", name)
        )
        if dex_entries != ["classes.dex"]:
            raise SystemExit(f"APK 应只包含 classes.dex，实际: {dex_entries}")
        dex = archive.read("classes.dex")

    strings = read_dex_strings(dex)
    leaked = sorted(text for text in PLAIN_STRINGS.values() if text in strings)
    if leaked:
        raise SystemExit(f"classes.dex 字符串池仍包含明文敏感字符串: {leaked}")
    for text in PLAIN_STRINGS.values():
        if len(text) >= 8 and text.encode("utf-8") in dex:
            raise SystemExit(f"classes.dex 中仍包含明文字节序列: {text!r}")
    for marker in ("LutCodec", "LutData", "ObfStrings"):
        if not any(marker in value for value in strings):
            raise SystemExit(f"classes.dex 缺少预期类标记: {marker}")

    verify_dir = ROOT / "build" / "verify"
    verify_dir.mkdir(parents=True, exist_ok=True)
    dex_path = verify_dir / "classes.dex"
    dex_path.write_bytes(dex)
    run([build_tools / "dexdump", "-c", dex_path])
    run([build_tools / "apksigner", "verify", apk])
    print(
        f"[+] verified {apk.name}: {apk.stat().st_size} bytes, "
        f"classes.dex {len(dex)} bytes, 0 plaintext sensitive strings"
    )


def main():
    parser = argparse.ArgumentParser(description="FlagDemoLevel9 自定义 LUT 字符串混淆打包/自检")
    parser.add_argument("--generate-only", action="store_true", help="只生成 LutData.java / ObfStrings.java，不构建")
    parser.add_argument("--skip-build", action="store_true", help="跳过 Gradle，使用已有 release APK 自检")
    args = parser.parse_args()

    generate_sources()
    if args.generate_only:
        return
    if not args.skip_build:
        run([ROOT / "gradlew", "publishRelease", "--console=plain"], cwd=ROOT)
    sdk = find_android_sdk()
    build_tools = find_build_tools(sdk)
    verify_apk(DEFAULT_OUTPUT, build_tools)


if __name__ == "__main__":
    main()
