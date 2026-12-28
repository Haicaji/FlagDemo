#!/usr/bin/env python3
"""FlagDemoLevel7 专用加壳器：纯 VMP（受保护方法编译为自定义 VM 字节码，由 SO 内解释器执行）。"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

import vmp
from vmp import DexFile, DexParseError, VmpCompileError, parse_class_data_methods

ROOT = Path(__file__).resolve().parent
LEVEL_NAME = "FlagDemoLevel7"
PACKAGE_NAME = "com.unpackeragent.flagdemo.level7"
NATIVE_LIBRARY = "flagdemo_vmp"
ABIS = ("arm64-v8a", "x86_64")
MIN_SDK = 29
COMPILE_SDK = 36

PROTECTED_CLASSES = (
    "Lcom/unpackeragent/flagdemo/level7/CryptoSteps;",
)
EXPECTED_METHODS = {
    "Lcom/unpackeragent/flagdemo/level7/CryptoSteps;": ("digest", "encrypt"),
}

# 仅用于自检：这些字符串只出现在受保护方法体中，骨架 DEX 不应包含
SENSITIVE_STRINGS = (
    b"flagdemo-level7-aes-key-2026-017",
    b"flagdemo-lv7-iv0",
)

BUILD_DIR = ROOT / "build" / "pack"
RELEASE_DIR = ROOT.parent / "release"
KEYSTORE_PROPERTIES = ROOT.parent / "keystore" / "keystore.properties"
DEFAULT_OUTPUT = RELEASE_DIR / f"{LEVEL_NAME}-release.apk"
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
        "例如: sdkmanager \"ndk;27.0.12077973\""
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


def find_javac():
    javac = shutil.which("javac")
    if not javac:
        raise SystemExit("未找到 javac")
    return javac


def find_gradle_classes_dir():
    javac_root = ROOT / "app" / "build" / "intermediates" / "javac"
    if not javac_root.is_dir():
        raise SystemExit(f"未找到 Gradle javac 输出目录: {javac_root}")
    candidates = []
    for path in javac_root.rglob("classes"):
        if path.is_dir():
            class_files = list(path.rglob("*.class"))
            if class_files:
                newest = max(f.stat().st_mtime for f in class_files)
                candidates.append((("release" in str(path), newest), path))
    if not candidates:
        raise SystemExit(f"Gradle javac 输出目录下没有 .class: {javac_root}")
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def find_r_jar():
    intermediates = ROOT / "app" / "build" / "intermediates"
    candidates = [path for path in intermediates.rglob("R.jar") if path.is_file()]
    if not candidates:
        raise SystemExit(f"未找到 Gradle R.jar: {intermediates}")
    candidates.sort(
        key=lambda path: ("release" in str(path), path.stat().st_mtime),
        reverse=True,
    )
    return candidates[0]


def extract_payload_dex(payload_apk):
    with zipfile.ZipFile(payload_apk) as apk:
        dex_entries = [name for name in apk.namelist() if DEX_ENTRY_RE.fullmatch(name)]
        if len(dex_entries) != 1:
            raise SystemExit(f"原应用 APK 应只包含 1 个 classes*.dex，实际: {dex_entries}")
        return dex_entries[0], apk.read(dex_entries[0])


def compile_stub_sources(javac, android_jar, protected_classes):
    stub_src_dir = BUILD_DIR / "vmp" / "stubs"
    stub_classes_dir = BUILD_DIR / "vmp" / "stub_classes"
    for pc in protected_classes:
        source_path = stub_src_dir / pc.stub_path
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.write_text(pc.stub_source, encoding="utf-8")
    sources = sorted(stub_src_dir.rglob("*.java"))
    stub_classes_dir.mkdir(parents=True, exist_ok=True)
    run([
        javac,
        "-source", "11",
        "-target", "11",
        "-Xlint:-options",
        "-classpath", android_jar,
        "-d", stub_classes_dir,
        *sources,
    ])
    return stub_classes_dir


def build_skeleton_dex(android_jar, build_tools, d8, javac, protected_classes):
    work_dir = BUILD_DIR / "vmp"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)

    stub_classes_dir = compile_stub_sources(javac, android_jar, protected_classes)
    skeleton_classes_dir = work_dir / "skeleton_classes"
    shutil.copytree(find_gradle_classes_dir(), skeleton_classes_dir)

    for pc in protected_classes:
        rel = vmp.internal_class_name(pc.descriptor) + ".class"
        target = skeleton_classes_dir / rel
        if target.exists():
            target.unlink()
        if target.parent.is_dir():
            for inner in target.parent.glob(target.stem + "$*.class"):
                inner.unlink()

    for class_file in stub_classes_dir.rglob("*.class"):
        rel = class_file.relative_to(stub_classes_dir)
        dest = skeleton_classes_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(class_file, dest)

    dex_out_dir = work_dir / "skeleton_dex"
    dex_out_dir.mkdir(parents=True)
    class_files = sorted(skeleton_classes_dir.rglob("*.class"))
    r_jar = find_r_jar()
    run([
        d8,
        "--release",
        "--min-api", str(MIN_SDK),
        "--lib", android_jar,
        "--output", dex_out_dir,
        *class_files,
        r_jar,
    ])
    dex_path = dex_out_dir / "classes.dex"
    if not dex_path.is_file():
        raise SystemExit("d8 未生成骨架 classes.dex")
    skeleton_bytes = dex_path.read_bytes()
    if not skeleton_bytes.startswith(b"dex\n"):
        raise SystemExit("骨架 DEX 格式无效")

    # 自检：受保护方法必须是 native 且没有 code_item；DEX 不包含受保护方法字符串
    dex = DexFile(skeleton_bytes)
    found = set()
    for class_idx in range(dex.class_defs_size):
        def_off = dex.class_defs_off + class_idx * 32
        class_idx_raw, _flags, _super, _ifaces, _src, _ann, class_data_off, _sv = \
            struct.unpack_from("<IIIIIIII", dex.data, def_off)
        descriptor = dex.type_descriptor(class_idx_raw)
        if descriptor not in PROTECTED_CLASSES:
            continue
        for method_idx, method_flags, code_off in parse_class_data_methods(dex.data, class_data_off):
            method = dex.method_ref(method_idx)
            if method["name"] in EXPECTED_METHODS.get(descriptor, ()):
                if not (method_flags & 0x100) or code_off != 0:
                    raise SystemExit(
                        f"骨架 DEX 中受保护方法不是 native 声明: {descriptor}->{method['name']}"
                    )
                found.add((descriptor, method["name"]))
    expected = {
        (descriptor, name)
        for descriptor, names in EXPECTED_METHODS.items()
        for name in names
    }
    if found != expected:
        raise SystemExit(f"骨架 DEX 受保护方法缺失: {sorted(expected - found)}")
    for needle in SENSITIVE_STRINGS:
        if needle in skeleton_bytes:
            raise SystemExit(
                f"骨架 DEX 不应包含受保护方法字符串: {needle.decode('utf-8', 'replace')}"
            )
    skeleton_path = BUILD_DIR / "skeleton.dex"
    skeleton_path.write_bytes(skeleton_bytes)
    dexdump = build_tools / "dexdump"
    if dexdump.is_file():
        run([dexdump, "-c", skeleton_path])
    return skeleton_bytes


def compile_native(ndk_bin, protected_classes, program_h, methods_h, generated_wrappers, blob):
    work_dir = BUILD_DIR / "native"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    gen_dir = BUILD_DIR / "vmp"
    gen_dir.mkdir(parents=True, exist_ok=True)
    (gen_dir / "vmp_program.h").write_text(program_h, encoding="utf-8")
    (gen_dir / "vmp_methods.h").write_text(methods_h, encoding="utf-8")
    wrappers_path = gen_dir / "vmp_wrappers.c"
    wrappers_path.write_text(generated_wrappers, encoding="utf-8")
    runtime_path = SHELL_JNI_DIR / "vm_runtime.c"
    if not runtime_path.is_file():
        raise SystemExit(f"未找到 VM 运行时源码: {runtime_path}")

    expected_symbols = sorted(
        {method.jni_symbol for pc in protected_classes for method in pc.methods}
    )
    out_dir = work_dir / "libs"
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
            "-I", gen_dir,
            "-I", SHELL_JNI_DIR,
            "-Wl,-z,relro,-z,now",
            "-Wl,-z,max-page-size=16384",
            "-o", lib_path,
            runtime_path,
            wrappers_path,
        ])
        if strip.is_file():
            run([strip, "--strip-unneeded", lib_path])
        lib_bytes = lib_path.read_bytes()
        if b"FVMP" not in lib_bytes:
            raise SystemExit(f"{abi} 原生库中未找到 FVMP blob")
        for symbol in expected_symbols:
            if symbol.encode("ascii") not in lib_bytes:
                raise SystemExit(f"{abi} 原生库缺少 JNI 导出符号: {symbol}")
        libs[abi] = lib_bytes
    return libs


def build_repacked_apk(payload_apk, skeleton_dex, native_libs, repacked_apk):
    with zipfile.ZipFile(payload_apk) as source:
        with zipfile.ZipFile(repacked_apk, "w") as target:
            for info in source.infolist():
                name = info.filename
                if name.startswith("META-INF/"):
                    continue
                if DEX_ENTRY_RE.fullmatch(name) or name.startswith("lib/"):
                    continue
                if name.endswith("/"):
                    target.writestr(info, b"")
                else:
                    target.writestr(info, source.read(name))

            dex_info = zipfile.ZipInfo("classes.dex")
            dex_info.compress_type = zipfile.ZIP_DEFLATED
            target.writestr(dex_info, skeleton_dex)

            for abi in sorted(native_libs):
                lib_info = zipfile.ZipInfo(f"lib/{abi}/lib{NATIVE_LIBRARY}.so")
                lib_info.compress_type = zipfile.ZIP_STORED
                target.writestr(lib_info, native_libs[abi])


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
    parser = argparse.ArgumentParser(description="FlagDemoLevel7 纯 VMP 加壳器")
    parser.add_argument("--apk", help="使用已有的原应用 APK")
    parser.add_argument("--skip-build", action="store_true", help="跳过 Gradle，使用上次构建的原 APK")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT, help=f"输出 APK 路径（默认 {DEFAULT_OUTPUT}）")
    args = parser.parse_args()

    sdk = find_android_sdk()
    android_jar = find_android_jar(sdk)
    build_tools = find_build_tools(sdk)
    ndk_bin = find_ndk(sdk)
    d8 = build_tools / "d8"
    javac = find_javac()

    payload_apk = find_payload_apk(args.apk, args.skip_build)
    print(f"原应用 APK: {payload_apk}")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    dex_entry, dex_bytes = extract_payload_dex(payload_apk)
    print(f"payload dex: {dex_entry} ({len(dex_bytes)} bytes)")
    (BUILD_DIR / "payload.dex").write_bytes(dex_bytes)

    try:
        _dex, protected_classes, blob, program_h, methods_h, wrappers_c = vmp.compile_methods(
            dex_bytes, PROTECTED_CLASSES, EXPECTED_METHODS
        )
    except (DexParseError, VmpCompileError) as exc:
        raise SystemExit(f"VMP 编译失败: {exc}")

    expected_methods = sum(len(pc.methods) for pc in protected_classes)
    if blob[:4] != b"FVMP" or len(blob) < 18:
        raise SystemExit("FVMP blob 头非法")
    blob_method_count = struct.unpack_from("<H", blob, 6)[0]
    if blob_method_count != expected_methods:
        raise SystemExit(f"FVMP 方法数量不匹配: {blob_method_count} != {expected_methods}")

    for pc in protected_classes:
        for method in pc.methods:
            sig = vmp.jni_method_signature(method.param_descs, method.return_desc)
            print(
                f"编译 {method.class_desc}->{method.method_name}{sig} "
                f"-> VM#{method.vm_index} ({len(method.vm_code)} bytes vm code)"
            )
    print(f"FVMP blob: {len(blob)} bytes, methods={blob_method_count}")

    skeleton_bytes = build_skeleton_dex(
        android_jar, build_tools, d8, javac, protected_classes
    )
    print(f"骨架 DEX: {len(skeleton_bytes)} bytes")

    native_libs = compile_native(
        ndk_bin, protected_classes, program_h, methods_h, wrappers_c, blob
    )
    for abi in sorted(native_libs):
        print(f"原生库: lib/{abi}/lib{NATIVE_LIBRARY}.so ({len(native_libs[abi])} bytes)")

    repacked_apk = BUILD_DIR / "repacked.apk"
    if repacked_apk.exists():
        repacked_apk.unlink()
    build_repacked_apk(payload_apk, skeleton_bytes, native_libs, repacked_apk)

    output_apk = args.out.resolve()
    align_and_sign(repacked_apk, output_apk, build_tools)
    print(f"VMP APK: {output_apk}")


if __name__ == "__main__":
    main()
