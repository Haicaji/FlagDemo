package com.unpackeragent.flagdemo.level4.shell;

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
 * 按函数抽取壳的资源加载入口：
 * - 读取 payload.bin（FDM2 加密的骨架 Dex）与 code.bin（FDC4 按函数加密的方法体仓库）；
 * - 交给 native 解密骨架 Dex 并保存 code.bin 索引；
 * - 某函数被调用时，再按 (类, 函数) 向 native 请求仅还原该函数的 Dex 副本；
 * - 两步校验的中间摘要由 native 缓冲区保存（取回时清零）。
 */
final class PayloadLoader {
    private static final String PAYLOAD_ASSET = "payload.bin";
    private static final String CODE_ASSET = "code.bin";
    private static final String NATIVE_LIBRARY = "flagdemo_shell";

    private static ShellClassLoader shellClassLoader;
    // 保持对骨架 direct ByteBuffer 的强引用，确保 native 内存（及其副本源）不被回收
    private static ByteBuffer skeletonBuffer;

    private PayloadLoader() {
    }

    static synchronized ClassLoader load(ClassLoader parent, ApplicationInfo applicationInfo) {
        if (shellClassLoader != null) {
            return shellClassLoader;
        }
        try {
            System.loadLibrary(NATIVE_LIBRARY);
        } catch (UnsatisfiedLinkError e) {
            throw new IllegalStateException("Failed to load shell library", e);
        }
        byte[] payload = readAsset(applicationInfo.sourceDir, PAYLOAD_ASSET);
        byte[] codeBin = readAsset(applicationInfo.sourceDir, CODE_ASSET);
        ByteBuffer skeleton = nativeInit(payload, codeBin, applicationInfo.packageName);
        if (skeleton == null) {
            throw new IllegalStateException("Failed to decrypt skeleton dex");
        }
        skeletonBuffer = skeleton;
        // 骨架 Dex 加载器：负责普通 payload 类（MainActivity / StepState / R 等）
        ClassLoader skeletonLoader =
                new InMemoryDexClassLoader(skeleton.asReadOnlyBuffer(), parent);
        // 应用 ClassLoader：拦截受保护类，受保护函数只能在按函数还原的副本上调用
        shellClassLoader = new ShellClassLoader(parent, skeletonLoader, skeleton);
        return shellClassLoader;
    }

    static Class<?> loadMethodClass(String className, String methodName) throws ClassNotFoundException {
        ShellClassLoader loader = shellClassLoader;
        if (loader == null) {
            throw new IllegalStateException("Shell not initialized");
        }
        return loader.loadMethodClass(className, methodName);
    }

    static boolean isProtectedClass(String descriptor) {
        return nativeIsProtectedClass(descriptor);
    }

    static boolean hasMethod(String descriptor, String methodName) {
        return nativeHasMethod(descriptor, methodName);
    }

    static ByteBuffer restoreMethodDex(String descriptor, String methodName) {
        return nativeRestoreMethodDex(descriptor, methodName);
    }

    static void storeIntermediate(byte[] data) {
        nativeStoreIntermediate(data);
    }

    static byte[] takeIntermediate() {
        return nativeTakeIntermediate();
    }

    // 由 libflagdemo_shell.so 通过 JNI_OnLoad + RegisterNatives 注册
    private static native ByteBuffer nativeInit(byte[] payload, byte[] codeBin, String packageName);

    private static native boolean nativeIsProtectedClass(String descriptor);

    private static native boolean nativeHasMethod(String descriptor, String methodName);

    private static native ByteBuffer nativeRestoreMethodDex(String descriptor, String methodName);

    private static native void nativeStoreIntermediate(byte[] data);

    private static native byte[] nativeTakeIntermediate();

    private static byte[] readAsset(String apkPath, String assetName) {
        try (ZipFile zip = new ZipFile(new File(apkPath))) {
            ZipEntry entry = zip.getEntry("assets/" + assetName);
            if (entry == null) {
                throw new IllegalStateException("Missing asset: " + assetName);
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
            throw new IllegalStateException("Failed to read asset: " + assetName, e);
        }
    }
}
