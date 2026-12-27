package com.unpackeragent.flagdemo.level3;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 第二步：AES-256-CBC/PKCS#7 + Base64。
 * 本类的 run(byte[]) 方法体在打包时被抽取到 code.bin，运行时按类还原后才会出现真实字节码。
 * 方法内不使用 try/catch（异常由反射调用方处理），保证方法体可原地替换为等长桩指令。
 */
public final class AesStep {
    private static final String AES_KEY = "flagdemo-level3-aes-key-2026-013";
    private static final String AES_IV = "flagdemo-lv3-iv0";

    private AesStep() {
    }

    public static String run(byte[] digest) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(AES_KEY.getBytes(StandardCharsets.UTF_8), "AES"),
                new IvParameterSpec(AES_IV.getBytes(StandardCharsets.UTF_8)));
        return Base64.getEncoder().encodeToString(cipher.doFinal(digest));
    }
}
