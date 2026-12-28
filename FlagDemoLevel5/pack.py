#!/usr/bin/env python3
"""FlagDemoLevel5 专用加壳器：按函数抽取壳（骨架 Dex + 按函数还原的 code.bin）。"""

import argparse
import hashlib
import hmac
import os
import re
import secrets
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LEVEL_NAME = "FlagDemoLevel5"
PACKAGE_NAME = "com.unpackeragent.flagdemo.level5"
SHELL_PACKAGE = "com.unpackeragent.flagdemo.level5.shell"
PAYLOAD_ASSET = "payload.bin"
CODE_ASSET = "code.bin"
PAYLOAD_MAGIC = b"FDM2"
PAYLOAD_VERSION = 1
PAYLOAD_CIPHER_CHACHA20_HMAC_SHA256 = 1
PAYLOAD_CHUNK_SIZE = 4096
CODE_MAGIC = b"FDC4"
CODE_VERSION = 1
CODE_CIPHER_CHACHA20_HMAC_SHA256 = 1
KEY_SEED = "FlagDemoLevel5-dex-key-2026"
NATIVE_LIBRARY = "flagdemo_shell"
ABIS = ("arm64-v8a", "x86_64")
MIN_SDK = 29
COMPILE_SDK = 36

# 需要抽取方法体的类（按此顺序生成 code.bin 索引）
PROTECTED_CLASSES = (
    "Lcom/unpackeragent/flagdemo/level5/CryptoSteps;",
)
# 每类需要按函数抽取的方法名（按此顺序生成 code.bin 索引）
EXPECTED_METHODS = {
    "Lcom/unpackeragent/flagdemo/level5/CryptoSteps;": ("digest", "encrypt"),
}

BUILD_DIR = ROOT / "build" / "pack"
RELEASE_DIR = ROOT.parent / "release"
KEYSTORE_PROPERTIES = ROOT.parent / "keystore" / "keystore.properties"
DEFAULT_OUTPUT = RELEASE_DIR / f"{LEVEL_NAME}-release.apk"
SHELL_SOURCE_DIR = ROOT / "shell" / "src"
SHELL_JNI_DIR = ROOT / "shell" / "jni"
DEX_ENTRY_RE = re.compile(r"classes\d*\.dex")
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
        if all((candidate / tool).is_file() for tool in ("d8", "zipalign", "apksigner")):
            return candidate
    raise SystemExit(f"build-tools 中缺少 d8/zipalign/apksigner: {build_tools_root}")


def find_android_jar(sdk):
    preferred = sdk / "platforms" / f"android-{COMPILE_SDK}" / "android.jar"
    if preferred.is_file():
        return preferred
    platforms_root = sdk / "platforms"
    if platforms_root.is_dir():
        for candidate in sorted(
            (path for path in platforms_root.iterdir() if path.is_dir()),
            key=version_key,
            reverse=True,
        ):
            android_jar = candidate / "android.jar"
            if android_jar.is_file():
                return android_jar
    raise SystemExit(f"未找到 android.jar: {platforms_root}")


def find_ndk(sdk):
    candidates = []
    for env_name in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        value = os.environ.get(env_name)
        if value:
            candidates.append(Path(value))
    ndk_root = sdk / "ndk"
    if ndk_root.is_dir():
        candidates.extend(sorted(
            (path for path in ndk_root.iterdir() if path.is_dir()),
            key=version_key,
            reverse=True,
        ))
    for candidate in candidates:
        toolchain_bin = candidate / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
        if all(
            (toolchain_bin / f"{prefix}-linux-android{MIN_SDK}-clang").is_file()
            for prefix in ("aarch64", "x86_64")
        ):
            return toolchain_bin
    raise SystemExit(
        "未找到 Android NDK（需要 clang + llvm-strip）。请安装 NDK，"
        "例如: sdkmanager \"ndk;27.2.12479018\""
    )


# ---------------------------------------------------------------------------
# 轻量 DEX 解析 / 方法体抽取（仅依赖标准库）
# ---------------------------------------------------------------------------

class DexParseError(Exception):
    pass


def _u16(data, off):
    if off < 0 or off + 2 > len(data):
        raise DexParseError(f"u16 越界: {off:#x}")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    if off < 0 or off + 4 > len(data):
        raise DexParseError(f"u32 越界: {off:#x}")
    return struct.unpack_from("<I", data, off)[0]


def _write_u16(data, off, value):
    struct.pack_into("<H", data, off, value)


def _write_u32(data, off, value):
    struct.pack_into("<I", data, off, value)


def read_uleb128(data, pos):
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise DexParseError("uleb128 截断")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
    raise DexParseError("uleb128 过长")


def read_sleb128(data, pos):
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise DexParseError("sleb128 截断")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if (byte & 0x80) == 0:
            if shift < 32 and (byte & 0x40):
                result |= -(1 << shift)
            return result, pos
    raise DexParseError("sleb128 过长")


class DexFile:
    def __init__(self, data):
        if len(data) < 112 or data[:4] != b"dex\n" or data[7] != 0:
            raise DexParseError("不是合法 DEX（magic 错误）")
        self.data = data
        self.file_size = _u32(data, 32)
        self.header_size = _u32(data, 36)
        self.string_ids_size = _u32(data, 56)
        self.string_ids_off = _u32(data, 60)
        self.type_ids_size = _u32(data, 64)
        self.type_ids_off = _u32(data, 68)
        self.proto_ids_size = _u32(data, 72)
        self.proto_ids_off = _u32(data, 76)
        self.method_ids_size = _u32(data, 88)
        self.method_ids_off = _u32(data, 92)
        self.class_defs_size = _u32(data, 96)
        self.class_defs_off = _u32(data, 100)
        self._strings = None

    def string(self, idx):
        if self._strings is None:
            strings = []
            for i in range(self.string_ids_size):
                str_data_off = _u32(self.data, self.string_ids_off + i * 4)
                _, pos = read_uleb128(self.data, str_data_off)
                end = self.data.find(b"\x00", pos)
                if end < 0:
                    raise DexParseError("string_data_item 缺少结尾 NUL")
                strings.append(self.data[pos:end].decode("utf-8", errors="replace"))
            self._strings = strings
        if idx >= len(self._strings):
            raise DexParseError(f"string_idx 越界: {idx}")
        return self._strings[idx]

    def type_descriptor(self, type_idx):
        if type_idx >= self.type_ids_size:
            raise DexParseError(f"type_idx 越界: {type_idx}")
        return self.string(_u32(self.data, self.type_ids_off + type_idx * 4))

    def method_info(self, method_idx):
        if method_idx >= self.method_ids_size:
            raise DexParseError(f"method_idx 越界: {method_idx}")
        off = self.method_ids_off + method_idx * 8
        proto_idx = _u16(self.data, off + 2)
        name_idx = _u32(self.data, off + 4)
        if proto_idx >= self.proto_ids_size:
            raise DexParseError(f"proto_idx 越界: {proto_idx}")
        return_type_idx = _u32(self.data, self.proto_ids_off + proto_idx * 12 + 4)
        return self.string(name_idx), self.type_descriptor(return_type_idx)


def parse_class_data_methods(data, class_data_off):
    pos = class_data_off
    static_fields, pos = read_uleb128(data, pos)
    instance_fields, pos = read_uleb128(data, pos)
    direct_methods, pos = read_uleb128(data, pos)
    virtual_methods, pos = read_uleb128(data, pos)

    for _ in range(static_fields + instance_fields):
        _, pos = read_uleb128(data, pos)  # field_idx_diff
        _, pos = read_uleb128(data, pos)  # access_flags

    methods = []
    for count in (direct_methods, virtual_methods):
        method_idx = 0
        for _ in range(count):
            diff, pos = read_uleb128(data, pos)
            method_idx += diff
            access_flags, pos = read_uleb128(data, pos)
            code_off, pos = read_uleb128(data, pos)
            methods.append((method_idx, access_flags, code_off))
    return methods


def parse_code_item(data, code_off):
    if code_off == 0 or code_off + 16 > len(data):
        raise DexParseError(f"code_off 越界: {code_off:#x}")
    registers_size = _u16(data, code_off)
    ins_size = _u16(data, code_off + 2)
    outs_size = _u16(data, code_off + 4)
    tries_size = _u16(data, code_off + 6)
    debug_info_off = _u32(data, code_off + 8)
    insns_size = _u32(data, code_off + 12)

    insns_off = code_off + 16
    end = insns_off + insns_size * 2
    if end > len(data):
        raise DexParseError(f"code_item insns 越界: {code_off:#x}")
    if tries_size > 0:
        if insns_size % 2 == 1:
            end += 2  # padding
        end += tries_size * 8  # try_items
        if end > len(data):
            raise DexParseError(f"code_item try_items 越界: {code_off:#x}")
        handlers_size, pos = read_uleb128(data, end)
        for _ in range(handlers_size):
            handler_size, pos = read_sleb128(data, pos)
            for _ in range(abs(handler_size)):
                _, pos = read_uleb128(data, pos)  # type_idx
                _, pos = read_uleb128(data, pos)  # addr
            if handler_size <= 0:
                _, pos = read_uleb128(data, pos)  # catch_all_addr
        end = pos
    if end > len(data):
        raise DexParseError(f"code_item catch handler 越界: {code_off:#x}")
    return {
        "registers_size": registers_size,
        "ins_size": ins_size,
        "outs_size": outs_size,
        "tries_size": tries_size,
        "debug_info_off": debug_info_off,
        "insns_size": insns_size,
        "end": end,
    }


def stub_for_return_type(return_desc):
    """返回 (stub_16bit_units, min_registers)；stub 需保持验证器可接受。"""
    if return_desc == "V":
        return [0x000E], 0  # return-void
    if return_desc in ("J", "D"):
        return [0x0016, 0x0000, 0x0010], 2  # const-wide/16 v0, 0 ; return-wide v0
    if return_desc.startswith("L") or return_desc.startswith("["):
        return [0x0012, 0x0011], 1  # const/4 v0, 0 ; return-object v0
    if return_desc == "F":
        return [0x0015, 0x0000, 0x000F], 1  # const/high16 v0, 0 ; return v0
    return [0x0012, 0x000F], 1  # const/4 v0, 0 ; return v0


def patch_stub(skeleton, code_off, code_info, stub_units):
    # 仅替换 insns 并清空 debug_info；code_item 逻辑长度保持不变
    _write_u32(skeleton, code_off + 8, 0)  # debug_info_off = 0
    insns_size = code_info["insns_size"]
    units = list(stub_units) + [0] * (insns_size - len(stub_units))
    packed = struct.pack(f"<{insns_size}H", *units)
    insns_off = code_off + 16
    skeleton[insns_off:insns_off + insns_size * 2] = packed


def recompute_dex_checksum(data):
    data = bytearray(data)
    data[12:32] = hashlib.sha1(data[32:]).digest()
    checksum = zlib.adler32(data[12:]) & 0xFFFFFFFF
    data[8:12] = struct.pack("<I", checksum)
    return bytes(data)


def extract_method_code(dex_bytes):
    """从原 DEX 按函数抽取受保护方法体，返回 (skeleton_dex, method_entries, method_labels)。"""
    dex = DexFile(dex_bytes)
    skeleton = bytearray(dex_bytes)
    # (descriptor, method_name) -> (code_off, 原始 code_item 字节)
    method_entries = {}
    method_labels = {}
    seen_offsets = set()

    for class_idx in range(dex.class_defs_size):
        def_off = dex.class_defs_off + class_idx * 32
        descriptor = dex.type_descriptor(_u32(dex.data, def_off))
        if descriptor not in PROTECTED_CLASSES:
            continue
        class_data_off = _u32(dex.data, def_off + 24)
        if class_data_off == 0:
            raise SystemExit(f"受保护类没有 class_data: {descriptor}")
        for method_idx, access_flags, code_off in parse_class_data_methods(dex.data, class_data_off):
            if code_off == 0:
                continue
            name, return_desc = dex.method_info(method_idx)
            # 跳过构造器/静态初始化器，避免桩破坏验证器对 <init> 的要求
            if name.startswith("<"):
                continue
            if name not in EXPECTED_METHODS.get(descriptor, ()):
                continue
            if (descriptor, name) in method_entries:
                raise SystemExit(f"暂不支持同名重载的受保护函数: {descriptor}->{name}")
            code_info = parse_code_item(dex.data, code_off)
            stub_units, min_registers = stub_for_return_type(return_desc)
            if code_info["insns_size"] < len(stub_units):
                raise SystemExit(f"方法 insns 过小，无法写桩: {descriptor}->{name}{return_desc}")
            if code_info["registers_size"] < min_registers:
                raise SystemExit(f"方法寄存器不足，无法写桩: {descriptor}->{name}{return_desc}")
            # 桩替换必须保持 code_item 逻辑长度不变（DEX 校验器按顺序遍历 code_item），
            # 因此只支持无 try/catch 的方法；异常处理逻辑放到调用方。
            if code_info["tries_size"] != 0:
                raise SystemExit(
                    f"暂不支持抽取带 try/catch 的方法: {descriptor}->{name}{return_desc}"
                    "（请把异常处理移到调用方或未抽取的方法中）"
                )
            if code_off in seen_offsets:
                raise SystemExit(f"code_item 被多个方法共享，无法安全抽取: {code_off:#x}")
            seen_offsets.add(code_off)
            original = bytes(dex.data[code_off:code_info["end"]])
            patch_stub(skeleton, code_off, code_info, stub_units)
            method_entries[(descriptor, name)] = (code_off, original)
            method_labels[(descriptor, name)] = f"{name}{return_desc}"

    for descriptor in PROTECTED_CLASSES:
        for expected in EXPECTED_METHODS.get(descriptor, ()):
            if (descriptor, expected) not in method_entries:
                raise SystemExit(
                    f"未找到受保护函数（需检查类名/方法名）: {descriptor}->{expected}"
                )

    skeleton_bytes = recompute_dex_checksum(skeleton)

    # 往返校验：把所有原 code_item 写回骨架 DEX 并重算校验和后必须与原 DEX 逐字节一致
    restored = bytearray(skeleton_bytes)
    for code_off, original in method_entries.values():
        restored[code_off:code_off + len(original)] = original
    if recompute_dex_checksum(restored) != dex_bytes:
        raise SystemExit("骨架 DEX 还原往返校验失败")

    return skeleton_bytes, method_entries, method_labels


# ---------------------------------------------------------------------------
# FDM2 容器（骨架 Dex 使用）与 FDC4 按函数方法体仓库（复用 ChaCha20 + HMAC-SHA256）
# ---------------------------------------------------------------------------

def _rotl32(value, bits):
    return ((value << bits) & 0xFFFFFFFF) | (value >> (32 - bits))


def _chacha20_block(key, counter, nonce):
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state.extend(struct.unpack("<8I", key))
    state.append(counter & 0xFFFFFFFF)
    state.extend(struct.unpack("<3I", nonce))
    x = list(state)

    def quarter_round(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] = _rotl32(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] = _rotl32(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] = _rotl32(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] = _rotl32(x[b] ^ x[c], 7)

    for _ in range(10):
        quarter_round(0, 4, 8, 12)
        quarter_round(1, 5, 9, 13)
        quarter_round(2, 6, 10, 14)
        quarter_round(3, 7, 11, 15)
        quarter_round(0, 5, 10, 15)
        quarter_round(1, 6, 11, 12)
        quarter_round(2, 7, 8, 13)
        quarter_round(3, 4, 9, 14)

    output = [(x[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *output)


def _chacha20_xor(key, nonce, data, counter=1):
    output = bytearray(len(data))
    for block_index in range((len(data) + 63) // 64):
        block = _chacha20_block(key, counter + block_index, nonce)
        start = block_index * 64
        end = min(start + 64, len(data))
        for index in range(start, end):
            output[index] = data[index] ^ block[index - start]
    return bytes(output)


def derive_keys(package_name):
    key = hashlib.sha256(KEY_SEED.encode("utf-8") + b"|" + package_name.encode("utf-8")).digest()
    mac_key = hashlib.sha256(key + b"|mac").digest()
    return key, mac_key


def derive_method_keys(package_name, descriptor, method_name):
    base_key = hashlib.sha256(
        KEY_SEED.encode("utf-8") + b"|" + package_name.encode("utf-8")
    ).digest()
    method_key = hashlib.sha256(
        base_key + b"|" + descriptor.encode("utf-8") + b"|" + method_name.encode("utf-8")
    ).digest()
    mac_key = hashlib.sha256(method_key + b"|mac").digest()
    return method_key, mac_key


def _chunk_aad(header, index, plain_offset, chunk_len, package_bytes):
    return header + struct.pack("<HII", index, plain_offset, chunk_len) + package_bytes


def encrypt_payload(dex_bytes, package_name=PACKAGE_NAME, chunk_size=PAYLOAD_CHUNK_SIZE):
    if not dex_bytes:
        raise SystemExit("原始 Dex 为空")
    chunk_count = (len(dex_bytes) + chunk_size - 1) // chunk_size
    if chunk_count == 0 or chunk_count > 256:
        raise SystemExit(f"分片数量非法: {chunk_count}")
    header = struct.pack(
        "<4sBBHII",
        PAYLOAD_MAGIC,
        PAYLOAD_VERSION,
        PAYLOAD_CIPHER_CHACHA20_HMAC_SHA256,
        chunk_count,
        len(dex_bytes),
        0,
    )
    key, mac_key = derive_keys(package_name)
    package_bytes = package_name.encode("utf-8")

    records = []
    for index in range(chunk_count):
        plain_offset = index * chunk_size
        chunk = dex_bytes[plain_offset:plain_offset + chunk_size]
        nonce = secrets.token_bytes(12)
        ciphertext = _chacha20_xor(key, nonce, chunk, counter=1)
        aad = _chunk_aad(header, index, plain_offset, len(chunk), package_bytes)
        tag = hmac.new(mac_key, aad + ciphertext, hashlib.sha256).digest()
        records.append(struct.pack("<II", plain_offset, len(chunk)) + nonce + ciphertext + tag)

    payload = header + b"".join(records)
    if decrypt_payload(payload, package_name) != dex_bytes:
        raise SystemExit("payload 加解密往返校验失败")
    return payload


def decrypt_payload(payload, package_name=PACKAGE_NAME):
    if len(payload) < 16 or payload[:4] != PAYLOAD_MAGIC:
        raise ValueError("bad FDM2 magic")
    version, cipher, chunk_count, plain_len, reserved = struct.unpack_from("<BBHII", payload, 4)
    if version != PAYLOAD_VERSION or cipher != PAYLOAD_CIPHER_CHACHA20_HMAC_SHA256:
        raise ValueError("unsupported FDM2 version/cipher")
    if chunk_count == 0 or chunk_count > 256 or reserved != 0:
        raise ValueError("bad FDM2 header")
    header = payload[:16]
    package_bytes = package_name.encode("utf-8")
    key, mac_key = derive_keys(package_name)

    plain = bytearray(plain_len)
    pos = 16
    covered = 0
    for index in range(chunk_count):
        if pos + 20 > len(payload):
            raise ValueError("truncated chunk metadata")
        plain_offset, chunk_len = struct.unpack_from("<II", payload, pos)
        nonce = payload[pos + 8:pos + 20]
        pos += 20
        if chunk_len == 0 or plain_offset != covered or plain_offset + chunk_len > plain_len:
            raise ValueError("bad chunk layout")
        if pos + chunk_len + 32 > len(payload):
            raise ValueError("truncated chunk data")
        ciphertext = payload[pos:pos + chunk_len]
        tag = payload[pos + chunk_len:pos + chunk_len + 32]
        aad = _chunk_aad(header, index, plain_offset, chunk_len, package_bytes)
        expected = hmac.new(mac_key, aad + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            raise ValueError("chunk tag mismatch")
        plain[plain_offset:plain_offset + chunk_len] = _chacha20_xor(key, nonce, ciphertext, counter=1)
        pos += chunk_len + 32
        covered += chunk_len
    if pos != len(payload) or covered != plain_len:
        raise ValueError("trailing data or length mismatch")
    return bytes(plain)


def encode_method_plaintext(code_off, original):
    return struct.pack("<II", code_off, len(original)) + original


def build_code_blob(method_entries, package_name=PACKAGE_NAME):
    keys = []
    for descriptor in PROTECTED_CLASSES:
        for name in EXPECTED_METHODS.get(descriptor, ()):
            if (descriptor, name) in method_entries:
                keys.append((descriptor, name))
    if len(keys) != len(method_entries):
        raise SystemExit("code.bin 中包含未登记的受保护函数")
    header = struct.pack(
        "<4sBBHI",
        CODE_MAGIC,
        CODE_VERSION,
        CODE_CIPHER_CHACHA20_HMAC_SHA256,
        len(keys),
        0,
    )
    index_size = sum(
        2 + len(desc.encode("utf-8")) + 2 + len(name.encode("utf-8")) + 8
        for desc, name in keys
    )
    offset = len(header) + index_size
    index_parts = []
    record_parts = []
    for descriptor, name in keys:
        desc_bytes = descriptor.encode("utf-8")
        name_bytes = name.encode("utf-8")
        code_off, original = method_entries[(descriptor, name)]
        plaintext = encode_method_plaintext(code_off, original)
        method_key, mac_key = derive_method_keys(package_name, descriptor, name)
        nonce = secrets.token_bytes(12)
        ciphertext = _chacha20_xor(method_key, nonce, plaintext, counter=1)
        tag = hmac.new(
            mac_key,
            header + desc_bytes + name_bytes + nonce + ciphertext,
            hashlib.sha256,
        ).digest()
        record = struct.pack("<I", len(plaintext)) + nonce + ciphertext + tag
        index_parts.append(
            struct.pack("<H", len(desc_bytes)) + desc_bytes
            + struct.pack("<H", len(name_bytes)) + name_bytes
            + struct.pack("<II", offset, len(record))
        )
        record_parts.append(record)
        offset += len(record)

    blob = header + b"".join(index_parts) + b"".join(record_parts)
    for descriptor, name in keys:
        decrypted = decrypt_method_record(blob, descriptor, name, package_name)
        if decrypted != encode_method_plaintext(*method_entries[(descriptor, name)]):
            raise SystemExit(f"FDC4 加解密往返校验失败: {descriptor}->{name}")
    return blob


def decrypt_method_record(blob, descriptor, method_name, package_name=PACKAGE_NAME):
    if len(blob) < 12 or blob[:4] != CODE_MAGIC:
        raise ValueError("bad FDC4 magic")
    version, cipher, method_count, reserved = struct.unpack_from("<BBHI", blob, 4)
    if version != CODE_VERSION or cipher != CODE_CIPHER_CHACHA20_HMAC_SHA256:
        raise ValueError("unsupported FDC4 version/cipher")
    if method_count == 0 or reserved != 0:
        raise ValueError("bad FDC4 header")
    pos = 12
    desc_bytes = descriptor.encode("utf-8")
    name_bytes = method_name.encode("utf-8")
    for _ in range(method_count):
        desc_len = struct.unpack_from("<H", blob, pos)[0]
        pos += 2
        entry_desc = blob[pos:pos + desc_len]
        pos += desc_len
        name_len = struct.unpack_from("<H", blob, pos)[0]
        pos += 2
        entry_name = blob[pos:pos + name_len]
        pos += name_len
        rec_off, rec_size = struct.unpack_from("<II", blob, pos)
        pos += 8
        if entry_desc != desc_bytes or entry_name != name_bytes:
            continue
        plain_len = struct.unpack_from("<I", blob, rec_off)[0]
        if plain_len + 48 != rec_size:
            raise ValueError("bad FDC4 record size")
        nonce = blob[rec_off + 4:rec_off + 16]
        ciphertext = blob[rec_off + 16:rec_off + 16 + plain_len]
        tag = blob[rec_off + 16 + plain_len:rec_off + 16 + plain_len + 32]
        method_key, mac_key = derive_method_keys(package_name, descriptor, method_name)
        expected = hmac.new(
            mac_key,
            blob[:12] + desc_bytes + name_bytes + nonce + ciphertext,
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected, tag):
            raise ValueError("FDC4 tag mismatch")
        return _chacha20_xor(method_key, nonce, ciphertext, counter=1)
    raise ValueError("FDC4 (descriptor, method) not found")


# ---------------------------------------------------------------------------
# Shell dex / native lib / APK 打包
# ---------------------------------------------------------------------------

def build_payload_apk():
    run([ROOT / "gradlew", ":app:assembleRelease", "--console=plain"], cwd=ROOT)


def find_payload_apk(explicit_apk, skip_build):
    if explicit_apk:
        apk = Path(explicit_apk).resolve()
        if not apk.is_file():
            raise SystemExit(f"原应用 APK 不存在: {apk}")
        return apk
    if not skip_build:
        build_payload_apk()
    output_dir = ROOT / "app" / "build" / "outputs" / "apk" / "release"
    unsigned = output_dir / "app-release-unsigned.apk"
    if unsigned.is_file():
        return unsigned
    apks = sorted(
        (path for path in output_dir.glob("*.apk") if path.is_file()),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    if not apks:
        raise SystemExit(f"未找到原应用 APK，请先构建: {output_dir}")
    return apks[0]


def compile_shell(android_jar, d8):
    work_dir = BUILD_DIR / "shell"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    classes_dir = work_dir / "classes"
    classes_dir.mkdir(parents=True)

    sources = sorted(SHELL_SOURCE_DIR.rglob("*.java"))
    if not sources:
        raise SystemExit(f"未找到壳源码: {SHELL_SOURCE_DIR}")
    javac = shutil.which("javac")
    if not javac:
        raise SystemExit("未找到 javac")
    run([
        javac,
        "-source", "11",
        "-target", "11",
        "-Xlint:-options",
        "-classpath", android_jar,
        "-d", classes_dir,
        *sources,
    ])

    class_files = sorted(classes_dir.rglob("*.class"))
    if not class_files:
        raise SystemExit("壳源码未编译出 class 文件")
    dex_dir = work_dir / "dex"
    dex_dir.mkdir()
    run([
        d8,
        "--release",
        "--min-api", str(MIN_SDK),
        "--lib", android_jar,
        "--output", dex_dir,
        *class_files,
    ])
    dex_path = dex_dir / "classes.dex"
    if not dex_path.is_file():
        raise SystemExit("d8 未生成 classes.dex")
    shell_dex = dex_path.read_bytes()
    if not shell_dex.startswith(b"dex\n"):
        raise SystemExit("壳 dex 格式无效")
    for forbidden in (
        b"MainActivity",
        b"CryptoSteps",
        KEY_SEED.encode("utf-8"),
    ):
        if forbidden in shell_dex:
            raise SystemExit(f"壳 dex 中不应包含 {forbidden.decode('utf-8', 'replace')}")
    return shell_dex


def generate_native_config(config_dir):
    config_dir.mkdir(parents=True, exist_ok=True)
    seed = KEY_SEED.encode("utf-8")
    split = max(1, len(seed) // 2)
    part_a = seed[:split]
    part_b = seed[split:]
    array_a = ", ".join(f"0x{byte ^ 0x5A:02x}" for byte in part_a)
    array_b = ", ".join(f"0x{byte ^ 0xA5:02x}" for byte in part_b)
    (config_dir / "shell_config.h").write_text(
        "/* Generated by pack.py; do not edit. */\n"
        "#ifndef FLAGDEMO_SHELL_CONFIG_H\n"
        "#define FLAGDEMO_SHELL_CONFIG_H\n"
        "\n"
        f"#define FD_SEED_A_LEN {len(part_a)}\n"
        f"static const unsigned char FD_SEED_A[] = {{ {array_a} }};\n"
        f"#define FD_SEED_B_LEN {len(part_b)}\n"
        f"static const unsigned char FD_SEED_B[] = {{ {array_b} }};\n"
        "\n"
        "#endif /* FLAGDEMO_SHELL_CONFIG_H */\n",
        encoding="utf-8",
    )


def compile_native(ndk_bin):
    work_dir = BUILD_DIR / "native"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    config_dir = work_dir / "gen"
    generate_native_config(config_dir)
    out_dir = work_dir / "libs"
    sources = [
        SHELL_JNI_DIR / "native_loader.c",
        SHELL_JNI_DIR / "fdm2.c",
        SHELL_JNI_DIR / "fdc4.c",
        SHELL_JNI_DIR / "crypto.c",
    ]
    abi_prefixes = {"arm64-v8a": "aarch64", "x86_64": "x86_64"}
    strip = ndk_bin / "llvm-strip"
    libs = {}
    for abi in ABIS:
        compiler = ndk_bin / f"{abi_prefixes[abi]}-linux-android{MIN_SDK}-clang"
        if not compiler.is_file():
            raise SystemExit(f"未找到 NDK 编译器: {compiler}")
        abi_dir = out_dir / abi
        abi_dir.mkdir(parents=True)
        lib_path = abi_dir / f"lib{NATIVE_LIBRARY}.so"
        run([
            compiler,
            "-shared",
            "-fPIC",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fvisibility=hidden",
            "-I", config_dir,
            "-Wl,-z,relro,-z,now",
            "-Wl,-z,max-page-size=16384",
            "-o", lib_path,
            *sources,
        ])
        if strip.is_file():
            run([strip, "--strip-unneeded", lib_path])
        lib_bytes = lib_path.read_bytes()
        if KEY_SEED.encode("utf-8") in lib_bytes:
            raise SystemExit(f"{abi} 原生库中不应出现明文 KEY_SEED")
        libs[abi] = lib_bytes
    return libs


def extract_payload_dex(payload_apk):
    with zipfile.ZipFile(payload_apk) as apk:
        dex_entries = [name for name in apk.namelist() if DEX_ENTRY_RE.fullmatch(name)]
        if len(dex_entries) != 1:
            raise SystemExit(f"原应用 APK 应只包含 1 个 classes*.dex，实际: {dex_entries}")
        return dex_entries[0], apk.read(dex_entries[0])


def validate_skeleton_dex(skeleton_bytes, build_tools):
    dexdump = build_tools / "dexdump"
    if not dexdump.is_file():
        return
    skeleton_path = BUILD_DIR / "skeleton.dex"
    skeleton_path.write_bytes(skeleton_bytes)
    run([dexdump, "-c", skeleton_path])


def build_repacked_apk(payload_apk, shell_dex, native_libs, payload_bin, code_bin, repacked_apk):
    with zipfile.ZipFile(payload_apk) as source:
        with zipfile.ZipFile(repacked_apk, "w") as target:
            for info in source.infolist():
                name = info.filename
                if name.startswith("META-INF/"):
                    continue
                if DEX_ENTRY_RE.fullmatch(name) or name.startswith("lib/"):
                    continue
                if name in (f"assets/{PAYLOAD_ASSET}", f"assets/{CODE_ASSET}"):
                    continue
                if name.endswith("/"):
                    target.writestr(info, b"")
                else:
                    target.writestr(info, source.read(name))

            dex_info = zipfile.ZipInfo("classes.dex")
            dex_info.compress_type = zipfile.ZIP_DEFLATED
            target.writestr(dex_info, shell_dex)

            for abi in sorted(native_libs):
                lib_info = zipfile.ZipInfo(f"lib/{abi}/lib{NATIVE_LIBRARY}.so")
                lib_info.compress_type = zipfile.ZIP_STORED
                target.writestr(lib_info, native_libs[abi])

            for asset_name, asset_bytes in ((PAYLOAD_ASSET, payload_bin), (CODE_ASSET, code_bin)):
                asset_info = zipfile.ZipInfo(f"assets/{asset_name}")
                asset_info.compress_type = zipfile.ZIP_STORED
                target.writestr(asset_info, asset_bytes)


def load_properties(path):
    properties = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        properties[key.strip()] = value.strip()
    return properties


def align_and_sign(repacked_apk, output_apk, build_tools):
    if not KEYSTORE_PROPERTIES.is_file():
        raise SystemExit(f"缺少签名配置: {KEYSTORE_PROPERTIES}")
    properties = load_properties(KEYSTORE_PROPERTIES)
    store_file = (KEYSTORE_PROPERTIES.parent / properties["storeFile"]).resolve()
    aligned_apk = BUILD_DIR / "aligned.apk"
    run([build_tools / "zipalign", "-f", "-p", "4", repacked_apk, aligned_apk])
    output_apk.parent.mkdir(parents=True, exist_ok=True)
    if output_apk.exists():
        output_apk.unlink()
    run([
        build_tools / "apksigner", "sign",
        "--ks", store_file,
        "--ks-pass", "pass:" + properties["storePassword"],
        "--ks-key-alias", properties["keyAlias"],
        "--key-pass", "pass:" + properties["keyPassword"],
        "--v4-signing-enabled", "false",
        "--out", output_apk,
        aligned_apk,
    ])
    run([build_tools / "apksigner", "verify", "--print-certs", output_apk])


def main():
    parser = argparse.ArgumentParser(description="FlagDemoLevel5 按函数抽取加壳器")
    parser.add_argument("--apk", help="使用已有的原应用 APK（要求 Manifest 已配置 appComponentFactory）")
    parser.add_argument("--skip-build", action="store_true", help="跳过 Gradle，使用上次构建的原 APK")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT, help=f"输出 APK 路径（默认 {DEFAULT_OUTPUT}）")
    args = parser.parse_args()

    sdk = find_android_sdk()
    android_jar = find_android_jar(sdk)
    build_tools = find_build_tools(sdk)
    ndk_bin = find_ndk(sdk)
    d8 = build_tools / "d8"

    payload_apk = find_payload_apk(args.apk, args.skip_build)
    print(f"原应用 APK: {payload_apk}")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    shell_dex = compile_shell(android_jar, d8)
    native_libs = compile_native(ndk_bin)
    dex_entry, dex_bytes = extract_payload_dex(payload_apk)
    print(f"payload dex: {dex_entry} ({len(dex_bytes)} bytes)")

    skeleton_bytes, method_entries, method_labels = extract_method_code(dex_bytes)
    for descriptor, name in method_entries:
        print(f"抽取 {descriptor}->{method_labels[(descriptor, name)]}")
    validate_skeleton_dex(skeleton_bytes, build_tools)

    payload_bin = encrypt_payload(skeleton_bytes)
    code_bin = build_code_blob(method_entries)
    print(f"骨架 DEX: {len(skeleton_bytes)} bytes -> payload.bin {len(payload_bin)} bytes")
    print(f"方法体仓库: code.bin {len(code_bin)} bytes")

    repacked_apk = BUILD_DIR / "repacked.apk"
    if repacked_apk.exists():
        repacked_apk.unlink()
    build_repacked_apk(payload_apk, shell_dex, native_libs, payload_bin, code_bin, repacked_apk)

    output_apk = args.out.resolve()
    align_and_sign(repacked_apk, output_apk, build_tools)
    print(f"壳 APK: {output_apk}")


if __name__ == "__main__":
    main()
