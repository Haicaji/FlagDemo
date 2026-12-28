package com.unpackeragent.flagdemo.level4;

import java.lang.reflect.Method;

/**
 * 两步校验之间的中间状态（不参与方法抽取，位于 Java 层）。
 * 第一步存入 SHA-256 摘要，第二步取出后立即清空。
 */
final class StepState {
    private static byte[] pendingDigest;

    private StepState() {
    }

    static void store(byte[] digest) {
        pendingDigest = digest;
    }

    static byte[] consume() {
        byte[] digest = pendingDigest;
        pendingDigest = null;
        return digest;
    }

    /**
     * 通过壳的 StepRuntime 按类名加载受保护类，触发壳还原该类的方法体。
     * 壳类在原 APK 的 classes.dex 中，这里用反射避免编译期依赖壳源码。
     */
    static Class<?> loadStepClass(String className) throws ReflectiveOperationException {
        Class<?> runtime = Class.forName("com.unpackeragent.flagdemo.level4.shell.StepRuntime");
        Method loadStep = runtime.getMethod("loadStep", String.class);
        return (Class<?>) loadStep.invoke(null, className);
    }
}
