package com.unpackeragent.flagdemo.level5.shell;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import dalvik.system.InMemoryDexClassLoader;

/**
 * 应用 ClassLoader（返回给框架）：
 * - 普通 payload 类交给骨架 Dex 加载器解析；
 * - 受保护类禁止从骨架 Dex 定义成空桩，只能经 StepRuntime 按函数还原后调用；
 * - 每个受保护函数首次调用时向 native 请求“仅还原该函数”的 Dex 副本，
 *   由独立 InMemoryDexClassLoader 定义并缓存（同一类的不同函数各自一份副本）；
 * - 壳自身与系统类交给父加载器（原始 PathClassLoader / boot classpath）。
 */
final class ShellClassLoader extends ClassLoader {
    private static final String PAYLOAD_PREFIX = "com.unpackeragent.flagdemo.level5.";
    private static final String SHELL_PREFIX = "com.unpackeragent.flagdemo.level5.shell.";

    private final ClassLoader skeletonLoader;
    // key = className + "#" + methodName；每个函数各自独立还原一份 Native DEX 副本与类
    private final Map<String, Class<?>> methodClasses = new HashMap<>();
    // 保持还原 Dex 的 direct ByteBuffer 与加载器强引用
    private final List<Object> keepAlive = new ArrayList<>();
    @SuppressWarnings("unused")
    private final ByteBuffer directDexBuffer;

    ShellClassLoader(ClassLoader parent, ClassLoader skeletonLoader, ByteBuffer directDexBuffer) {
        super(parent);
        this.skeletonLoader = skeletonLoader;
        this.directDexBuffer = directDexBuffer;
    }

    @Override
    public Class<?> loadClass(String name) throws ClassNotFoundException {
        return loadClass(name, false);
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        if (isPayloadClass(name)) {
            String descriptor = "L" + name.replace('.', '/') + ";";
            if (PayloadLoader.isProtectedClass(descriptor)) {
                throw new ClassNotFoundException(
                        "Protected class must be invoked via StepRuntime: " + name);
            }
            return skeletonLoader.loadClass(name);
        }
        return super.loadClass(name, resolve);
    }

    synchronized Class<?> loadMethodClass(String className, String methodName)
            throws ClassNotFoundException {
        if (!isPayloadClass(className) || methodName == null || methodName.isEmpty()) {
            throw new ClassNotFoundException(className + "#" + methodName);
        }
        String cacheKey = className + "#" + methodName;
        Class<?> cached = methodClasses.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        String descriptor = "L" + className.replace('.', '/') + ";";
        if (!PayloadLoader.hasMethod(descriptor, methodName)) {
            throw new ClassNotFoundException("Not a protected method: " + cacheKey);
        }
        ByteBuffer restored = PayloadLoader.restoreMethodDex(descriptor, methodName);
        if (restored == null) {
            throw new ClassNotFoundException("Failed to restore method: " + cacheKey);
        }
        // 该副本只还原目标函数，其余被抽取函数仍为空桩；
        // GuardClassLoader 阻止父级把受保护类从骨架 Dex 定义成空桩
        GuardClassLoader guard = new GuardClassLoader(skeletonLoader);
        InMemoryDexClassLoader restoredLoader =
                new InMemoryDexClassLoader(restored.asReadOnlyBuffer(), guard);
        Class<?> loaded = restoredLoader.loadClass(className);
        methodClasses.put(cacheKey, loaded);
        keepAlive.add(restored);
        keepAlive.add(restoredLoader);
        return loaded;
    }

    private static boolean isPayloadClass(String name) {
        return name.startsWith(PAYLOAD_PREFIX) && !name.startsWith(SHELL_PREFIX);
    }
}
