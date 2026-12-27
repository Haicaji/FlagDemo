#!/usr/bin/env python3
"""FlagDemoLevel1 专用最小加壳器：把原应用 APK 的 classes.dex 加密并替换为壳 dex。"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    raise SystemExit("缺少 cryptography，请先执行: pip install cryptography")

ROOT = Path(__file__).resolve().parent
LEVEL_NAME = "FlagDemoLevel1"
PACKAGE_NAME = "com.unpackeragent.flagdemo.level1"
SHELL_PACKAGE = "com.unpackeragent.flagdemo.level1.shell"
PAYLOAD_ASSET = "payload.bin"
PAYLOAD_MAGIC = b"FDX1"
PAYLOAD_VERSION = 1
KEY_SEED = "FlagDemoLevel1-dex-key-2026"
MIN_SDK = 29
COMPILE_SDK = 36

BUILD_DIR = ROOT / "build" / "pack"
TRUTH_DIR = ROOT / "truth"
RELEASE_DIR = ROOT.parent / "release"
KEYSTORE_PROPERTIES = ROOT.parent / "keystore" / "keystore.properties"
DEFAULT_OUTPUT = RELEASE_DIR / f"{LEVEL_NAME}-release.apk"
SHELL_SOURCE_DIR = ROOT / "shell" / "src"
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
    generated_package = work_dir / "gen" / Path(*SHELL_PACKAGE.split("."))
    generated_package.mkdir(parents=True)
    (generated_package / "PayloadConfig.java").write_text(
        "package {0};\n\n"
        "final class PayloadConfig {{\n"
        "    static final String KEY_SEED = \"{1}\";\n"
        "    static final String PAYLOAD_ASSET = \"{2}\";\n\n"
        "    private PayloadConfig() {{\n"
        "    }}\n"
        "}}\n".format(SHELL_PACKAGE, KEY_SEED, PAYLOAD_ASSET),
        encoding="utf-8",
    )

    classes_dir = work_dir / "classes"
    classes_dir.mkdir()
    sources = sorted(SHELL_SOURCE_DIR.rglob("*.java")) + [generated_package / "PayloadConfig.java"]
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
    for forbidden in (b"MainActivity", b"FlagValidator"):
        if forbidden in shell_dex:
            raise SystemExit(f"壳 dex 中不应包含 {forbidden.decode()}")
    return shell_dex


def extract_payload_dex(payload_apk):
    with zipfile.ZipFile(payload_apk) as apk:
        dex_entries = [name for name in apk.namelist() if DEX_ENTRY_RE.fullmatch(name)]
        if len(dex_entries) != 1:
            raise SystemExit(f"原应用 APK 应只包含 1 个 classes*.dex，实际: {dex_entries}")
        return dex_entries[0], apk.read(dex_entries[0])


def encrypt_payload(dex_bytes):
    key = hashlib.sha256(KEY_SEED.encode("utf-8")).digest()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, dex_bytes, None)
    payload = PAYLOAD_MAGIC + bytes([PAYLOAD_VERSION]) + nonce + ciphertext
    if AESGCM(key).decrypt(nonce, ciphertext, None) != dex_bytes:
        raise SystemExit("payload 加解密往返校验失败")
    return payload


def build_repacked_apk(payload_apk, shell_dex, payload_bin, repacked_apk):
    with zipfile.ZipFile(payload_apk) as source:
        with zipfile.ZipFile(repacked_apk, "w") as target:
            for info in source.infolist():
                name = info.filename
                if name.startswith("META-INF/"):
                    continue
                if DEX_ENTRY_RE.fullmatch(name):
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


def write_truth(dex_bytes, payload_apk, payload_bin, output_apk):
    TRUTH_DIR.mkdir(parents=True, exist_ok=True)
    (TRUTH_DIR / "classes.dex").write_bytes(dex_bytes)
    # 稳定字段（可复现）：随源码入库
    meta = {
        "name": LEVEL_NAME,
        "level": 1,
        "package": PACKAGE_NAME,
        "shell": "minimal-dex-aes-gcm",
        "payload_asset": PAYLOAD_ASSET,
        "payload_format": "FDX1 | version=1 | nonce(12B) | AES-256-GCM(ciphertext|tag)",
        "key_seed": KEY_SEED,
        "classes_dex_sha256": hashlib.sha256(dex_bytes).hexdigest(),
    }
    (TRUTH_DIR / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    # 易变字段（随机 nonce / 本地证书 / 时间戳）：不入库
    build_info = {
        "payload_apk_sha256": hashlib.sha256(payload_apk.read_bytes()).hexdigest(),
        "payload_bin_sha256": hashlib.sha256(payload_bin).hexdigest(),
        "release_apk_sha256": hashlib.sha256(output_apk.read_bytes()).hexdigest(),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    (TRUTH_DIR / "build-info.json").write_text(
        json.dumps(build_info, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser(description="FlagDemoLevel1 最小 Dex 加密加壳器")
    parser.add_argument("--apk", help="使用已有的原应用 APK（要求 Manifest 已配置 appComponentFactory）")
    parser.add_argument("--skip-build", action="store_true", help="跳过 Gradle，使用上次构建的原 APK")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT, help=f"输出 APK 路径（默认 {DEFAULT_OUTPUT}）")
    args = parser.parse_args()

    sdk = find_android_sdk()
    android_jar = find_android_jar(sdk)
    build_tools = find_build_tools(sdk)
    d8 = build_tools / "d8"

    payload_apk = find_payload_apk(args.apk, args.skip_build)
    print(f"原应用 APK: {payload_apk}")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    shell_dex = compile_shell(android_jar, d8)
    dex_entry, dex_bytes = extract_payload_dex(payload_apk)
    print(f"payload dex: {dex_entry} ({len(dex_bytes)} bytes)")
    payload_bin = encrypt_payload(dex_bytes)

    repacked_apk = BUILD_DIR / "repacked.apk"
    if repacked_apk.exists():
        repacked_apk.unlink()
    build_repacked_apk(payload_apk, shell_dex, payload_bin, repacked_apk)

    output_apk = args.out.resolve()
    align_and_sign(repacked_apk, output_apk, build_tools)
    write_truth(dex_bytes, payload_apk, payload_bin, output_apk)
    print(f"壳 APK: {output_apk}")
    print(f"ground truth: {TRUTH_DIR / 'classes.dex'}")
    print(f"build info: {TRUTH_DIR / 'build-info.json'}")


if __name__ == "__main__":
    main()
