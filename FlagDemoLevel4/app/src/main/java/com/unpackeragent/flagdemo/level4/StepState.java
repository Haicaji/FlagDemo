package com.unpackeragent.flagdemo.level4;

import java.lang.reflect.Method;

/**
 * 两步校验与壳之间的桥接（不参与方法抽取，位于 Java 层）。
 * 通过反射调用壳公开的 StepRuntime：按函数名触发按函数还原并执行；
 * 中间摘要不再放 Java 静态字段，而是由壳的 StepRuntime / SO 保存在 Native 层。
 */
final class StepState {
    private static final String STEP_RUNTIME_CLASS = "com.unpackeragent.flagdemo.level4.shell.StepRuntime";

    private StepState() {
    }

    static Object invokeStep(String className, String methodName,
                             Class<?>[] parameterTypes, Object[] args) throws ReflectiveOperationException {
        Class<?> runtime = Class.forName(STEP_RUNTIME_CLASS);
        Method invoke = runtime.getMethod(
                "invoke", String.class, String.class, Class[].class, Object[].class);
        return invoke.invoke(null, className, methodName, parameterTypes, args);
    }

    static void storeIntermediate(byte[] data) throws ReflectiveOperationException {
        Class<?> runtime = Class.forName(STEP_RUNTIME_CLASS);
        runtime.getMethod("storeIntermediate", byte[].class).invoke(null, (Object) data);
    }

    static byte[] takeIntermediate() throws ReflectiveOperationException {
        Class<?> runtime = Class.forName(STEP_RUNTIME_CLASS);
        return (byte[]) runtime.getMethod("takeIntermediate").invoke(null);
    }
}
