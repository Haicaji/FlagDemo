package com.unpackeragent.flagdemo.level5.shell;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/**
 * 提供给原应用（payload）的窄接口：
 * - invoke(className, methodName, ...)：按函数触发还原，在独立的 Native DEX 副本上反射调用（仅支持 static 方法）；
 * - storeIntermediate / takeIntermediate：两步校验的中间摘要保存在 Native 层，
 *   take 时把 native 缓冲区清零后返回一份 Java 拷贝。
 */
public final class StepRuntime {
    private StepRuntime() {
    }

    public static Object invoke(String className, String methodName,
                                Class<?>[] parameterTypes, Object[] args) throws Exception {
        if (className == null || methodName == null || parameterTypes == null || args == null) {
            throw new IllegalArgumentException("Invalid invoke arguments");
        }
        Class<?> stepClass = PayloadLoader.loadMethodClass(className, methodName);
        Method method = stepClass.getMethod(methodName, parameterTypes);
        if (!Modifier.isStatic(method.getModifiers())) {
            throw new UnsupportedOperationException("Only static methods are supported: " + methodName);
        }
        return method.invoke(null, args);
    }

    public static void storeIntermediate(byte[] data) {
        PayloadLoader.storeIntermediate(data);
    }

    public static byte[] takeIntermediate() {
        return PayloadLoader.takeIntermediate();
    }
}
