package com.unpackeragent.flagdemo.level1.shell;

import android.app.AppComponentFactory;
import android.content.pm.ApplicationInfo;

/**
 * 壳入口：在 LoadedApk 创建应用 ClassLoader 时，返回承载解密后 payload dex 的加载器。
 */
public class ShellComponentFactory extends AppComponentFactory {
    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        return PayloadLoader.load(cl, aInfo);
    }
}
