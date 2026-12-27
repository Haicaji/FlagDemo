package com.unpackeragent.flagdemo.level3;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * 第一步：计算 SHA-256 摘要。
 * 本类的 run() 方法体在打包时被抽取到 code.bin，运行时按类还原后才会出现真实字节码。
 * 方法内不使用 try/catch（异常由反射调用方处理），保证方法体可原地替换为等长桩指令。
 */
public final class DigestStep {
    private static final String SEED = "FlagDemoLevel3";

    private DigestStep() {
    }

    public static byte[] run() throws Exception {
        return MessageDigest.getInstance("SHA-256")
                .digest(SEED.getBytes(StandardCharsets.UTF_8));
    }
}
