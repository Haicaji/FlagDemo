package com.unpackeragent.flagdemo.level4.shell;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import dalvik.system.InMemoryDexClassLoader;

/**
 * 应用 ClassLoader（返回给框架）：
 * - 普通 payload 类交给骨架 Dex 加载器解析；
 * - 受保护类首次被请求时向 native 还原该类 Dex 副本，由独立的 InMemoryDexClassLoader 定义；
 * - 壳自身与系统类交给父加载器（原始 PathClassLoader / boot classpath）。
 */
final class ShellClassLoader extends ClassLoader {
    private static final String PAYLOAD_PREFIX = "com.unpackeragent.flagdemo.level4.";
    private static final String SHELL_PREFIX = "com.unpackeragent.flagdemo.level4.shell.";

    private final ClassLoader skeletonLoader;
    private final Map<String, Class<?>> protectedClasses = new HashMap<>();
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
            if (isProtectedClass(name)) {
                return loadProtectedClass(name);
            }
            return skeletonLoader.loadClass(name);
        }
        return super.loadClass(name, resolve);
    }

    synchronized Class<?> loadProtectedClass(String name) throws ClassNotFoundException {
        if (!isPayloadClass(name)) {
            throw new ClassNotFoundException(name);
        }
        Class<?> cached = protectedClasses.get(name);
        if (cached != null) {
            return cached;
        }
        String descriptor = "L" + name.replace('.', '/') + ";";
        if (!PayloadLoader.isProtectedClass(descriptor)) {
            throw new ClassNotFoundException(name);
        }
        ByteBuffer restored = PayloadLoader.restoreClassDex(descriptor);
        if (restored == null) {
            throw new ClassNotFoundException("Failed to restore class: " + name);
        }
        // GuardClassLoader 阻止父级把受保护类从骨架 Dex 定义成空桩
        GuardClassLoader guard = new GuardClassLoader(skeletonLoader);
        InMemoryDexClassLoader restoredLoader =
                new InMemoryDexClassLoader(restored.asReadOnlyBuffer(), guard);
        Class<?> loaded = restoredLoader.loadClass(name);
        protectedClasses.put(name, loaded);
        keepAlive.add(restored);
        keepAlive.add(restoredLoader);
        return loaded;
    }

    private static boolean isPayloadClass(String name) {
        return name.startsWith(PAYLOAD_PREFIX) && !name.startsWith(SHELL_PREFIX);
    }

    private static boolean isProtectedClass(String name) {
        String descriptor = "L" + name.replace('.', '/') + ";";
        return PayloadLoader.isProtectedClass(descriptor);
    }
}
