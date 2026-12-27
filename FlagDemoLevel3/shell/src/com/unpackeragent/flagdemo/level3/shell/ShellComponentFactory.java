package com.unpackeragent.flagdemo.level3.shell;

import android.app.AppComponentFactory;
import android.content.pm.ApplicationInfo;

/**
 * 壳入口：在 LoadedApk 创建应用 ClassLoader 时，返回承载“骨架 Dex”的加载器。
 */
public class ShellComponentFactory extends AppComponentFactory {
    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        return PayloadLoader.load(cl, aInfo);
    }
}
