package com.unpackeragent.flagdemo.level2.shell;

import android.content.pm.ApplicationInfo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import dalvik.system.InMemoryDexClassLoader;

/**
 * 内存加载壳：读取 APK 中的密文 payload，交给 native 解密并通过 direct ByteBuffer
 * 直接提供给 InMemoryDexClassLoader，明文 Dex 不落盘，Java 层也不保留完整明文 byte[]。
 */
final class PayloadLoader {
    private static final String PAYLOAD_ASSET = "payload.bin";
    private static final String NATIVE_LIBRARY = "flagdemo_shell";

    private static ClassLoader payloadClassLoader;
    // 保持对 direct ByteBuffer 的强引用，确保其指向的 native 内存
    // 在 InMemoryDexClassLoader 使用期间不会被释放
    private static ByteBuffer dexBuffer;

    private PayloadLoader() {
    }

    static synchronized ClassLoader load(ClassLoader parent, ApplicationInfo applicationInfo) {
        if (payloadClassLoader != null) {
            return payloadClassLoader;
        }
        try {
            System.loadLibrary(NATIVE_LIBRARY);
        } catch (UnsatisfiedLinkError e) {
            throw new IllegalStateException("Failed to load shell library", e);
        }
        byte[] payload = readPayload(applicationInfo.sourceDir);
        ByteBuffer directBuffer = nativeLoadDex(payload, applicationInfo.packageName);
        if (directBuffer == null) {
            throw new IllegalStateException("Failed to decrypt payload");
        }
        dexBuffer = directBuffer;
        payloadClassLoader = new InMemoryDexClassLoader(directBuffer.asReadOnlyBuffer(), parent);
        return payloadClassLoader;
    }

    // 由 libflagdemo_shell.so 通过 JNI_OnLoad + RegisterNatives 注册
    private static native ByteBuffer nativeLoadDex(byte[] payload, String packageName);

    private static byte[] readPayload(String apkPath) {
        try (ZipFile zip = new ZipFile(new File(apkPath))) {
            ZipEntry entry = zip.getEntry("assets/" + PAYLOAD_ASSET);
            if (entry == null) {
                throw new IllegalStateException("Missing payload asset");
            }
            try (InputStream in = zip.getInputStream(entry)) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    out.write(buffer, 0, read);
                }
                return out.toByteArray();
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read payload", e);
        }
    }
}
