package com.unpackeragent.flagdemo.level3.shell;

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
 * 函数抽取壳的资源加载入口：
 * - 读取 skeleton.dex（明文骨架 Dex）与 code.bin（FDC3 加密的方法体仓库）；
 * - 交给 native 校验骨架 Dex 并保存 code.bin 索引；
 * - 受保护类被加载时，再按类向 native 请求还原后的 Dex 副本。
 */
final class PayloadLoader {
    private static final String SKELETON_ASSET = "skeleton.dex";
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
        byte[] skeletonDex = readAsset(applicationInfo.sourceDir, SKELETON_ASSET);
        byte[] codeBin = readAsset(applicationInfo.sourceDir, CODE_ASSET);
        ByteBuffer skeleton = nativeInit(skeletonDex, codeBin, applicationInfo.packageName);
        if (skeleton == null) {
            throw new IllegalStateException("Failed to initialize skeleton dex");
        }
        skeletonBuffer = skeleton;
        // 骨架 Dex 加载器：负责普通 payload 类（MainActivity / StepState / R 等）
        ClassLoader skeletonLoader =
                new InMemoryDexClassLoader(skeleton.asReadOnlyBuffer(), parent);
        // 应用 ClassLoader：拦截受保护类，按类请求 native 还原后交给独立加载器定义
        shellClassLoader = new ShellClassLoader(parent, skeletonLoader, skeleton);
        return shellClassLoader;
    }

    static Class<?> loadProtectedClass(String className) throws ClassNotFoundException {
        ShellClassLoader loader = shellClassLoader;
        if (loader == null) {
            throw new IllegalStateException("Shell not initialized");
        }
        return loader.loadProtectedClass(className);
    }

    static boolean isProtectedClass(String descriptor) {
        return nativeIsProtectedClass(descriptor);
    }

    static ByteBuffer restoreClassDex(String descriptor) {
        return nativeRestoreClassDex(descriptor);
    }

    // 由 libflagdemo_shell.so 通过 JNI_OnLoad + RegisterNatives 注册
    private static native ByteBuffer nativeInit(byte[] skeletonDex, byte[] codeBin, String packageName);

    private static native boolean nativeIsProtectedClass(String descriptor);

    private static native ByteBuffer nativeRestoreClassDex(String descriptor);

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
