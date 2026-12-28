package com.unpackeragent.flagdemo.level6;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 两个受保护函数在打包时由 dex2c.py 翻译成 C 编译进 libflagdemo_d2c.so，
 * 最终 APK 的 DEX 中只剩 native 方法声明：
 * - digest()：SHA-256 摘要
 * - encrypt(byte[])：AES-256-CBC/PKCS#7 + Base64
 * 方法内不使用 try/catch（异常交给调用方）。
 */
public final class CryptoSteps {
    private static final String SEED = "FlagDemoLevel6";
    private static final String AES_KEY = "flagdemo-level6-aes-key-2026-016";
    private static final String AES_IV = "flagdemo-lv6-iv0";

    private CryptoSteps() {
    }

    public static byte[] digest() throws Exception {
        return MessageDigest.getInstance("SHA-256")
                .digest(SEED.getBytes(StandardCharsets.UTF_8));
    }

    public static String encrypt(byte[] digest) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(AES_KEY.getBytes(StandardCharsets.UTF_8), "AES"),
                new IvParameterSpec(AES_IV.getBytes(StandardCharsets.UTF_8)));
        return Base64.getEncoder().encodeToString(cipher.doFinal(digest));
    }
}
