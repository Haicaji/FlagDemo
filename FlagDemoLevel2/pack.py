#!/usr/bin/env python3
"""FlagDemoLevel2 专用加壳器：Native 内存加载壳（FDM2 分片加密 + direct ByteBuffer）。"""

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
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LEVEL_NAME = "FlagDemoLevel2"
PACKAGE_NAME = "com.unpackeragent.flagdemo.level2"
SHELL_PACKAGE = "com.unpackeragent.flagdemo.level2.shell"
PAYLOAD_ASSET = "payload.bin"
PAYLOAD_MAGIC = b"FDM2"
PAYLOAD_VERSION = 1
PAYLOAD_CIPHER_CHACHA20_HMAC_SHA256 = 1
PAYLOAD_CHUNK_SIZE = 4096
KEY_SEED = "FlagDemoLevel2-dex-key-2026"
NATIVE_LIBRARY = "flagdemo_shell"
ABIS = ("arm64-v8a", "x86_64")
MIN_SDK = 29
COMPILE_SDK = 36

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
        "例如: sdkmanager 'ndk;27.2.12479018'，或设置 ANDROID_NDK_HOME"
    )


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


# ---------------------------------------------------------------------------
# FDM2 container crypto (must stay byte-for-byte compatible with shell/jni)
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


# ---------------------------------------------------------------------------
# Shell dex / native lib compilation
# ---------------------------------------------------------------------------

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
    for forbidden in (b"MainActivity", b"FlagValidator", KEY_SEED.encode("utf-8")):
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


def build_repacked_apk(payload_apk, shell_dex, native_libs, payload_bin, repacked_apk):
    with zipfile.ZipFile(payload_apk) as source:
        with zipfile.ZipFile(repacked_apk, "w") as target:
            for info in source.infolist():
                name = info.filename
                if name.startswith("META-INF/"):
                    continue
                if DEX_ENTRY_RE.fullmatch(name) or name.startswith("lib/"):
                    continue
                if name == f"assets/{PAYLOAD_ASSET}":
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

            payload_info = zipfile.ZipInfo(f"assets/{PAYLOAD_ASSET}")
            payload_info.compress_type = zipfile.ZIP_STORED
            target.writestr(payload_info, payload_bin)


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
    parser = argparse.ArgumentParser(description="FlagDemoLevel2 Native 内存加载加壳器")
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
    payload_bin = encrypt_payload(dex_bytes)

    repacked_apk = BUILD_DIR / "repacked.apk"
    if repacked_apk.exists():
        repacked_apk.unlink()
    build_repacked_apk(payload_apk, shell_dex, native_libs, payload_bin, repacked_apk)

    output_apk = args.out.resolve()
    align_and_sign(repacked_apk, output_apk, build_tools)
    print(f"壳 APK: {output_apk}")


if __name__ == "__main__":
    main()
