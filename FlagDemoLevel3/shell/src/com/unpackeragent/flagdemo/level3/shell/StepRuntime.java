package com.unpackeragent.flagdemo.level3.shell;

/**
 * 提供给原应用（payload）的窄接口：按类名触发受保护类的还原与加载。
 * 反射调用方式见原应用的 StepState.loadStepClass()。
 */
public final class StepRuntime {
    private StepRuntime() {
    }

    public static Class<?> loadStep(String className) throws ClassNotFoundException {
        return PayloadLoader.loadProtectedClass(className);
    }
}
