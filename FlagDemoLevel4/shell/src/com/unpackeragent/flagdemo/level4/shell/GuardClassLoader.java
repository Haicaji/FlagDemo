package com.unpackeragent.flagdemo.level4.shell;

/**
 * 按函数还原加载器的父加载器哨兵：
 * 阻止受保护类（任一被抽取函数所在的类）回落到底层骨架 Dex 被定义成空桩，
 * 其余类照常委托给骨架 Dex 加载器解析。
 */
final class GuardClassLoader extends ClassLoader {
    GuardClassLoader(ClassLoader skeletonLoader) {
        super(skeletonLoader);
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        if (name.startsWith("com.unpackeragent.flagdemo.level4.")
                && !name.startsWith("com.unpackeragent.flagdemo.level4.shell.")) {
            String descriptor = "L" + name.replace('.', '/') + ";";
            if (PayloadLoader.isProtectedClass(descriptor)) {
                throw new ClassNotFoundException(name);
            }
        }
        return super.loadClass(name, resolve);
    }
}
