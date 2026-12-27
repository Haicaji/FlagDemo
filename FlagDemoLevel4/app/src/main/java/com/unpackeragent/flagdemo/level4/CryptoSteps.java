package com.unpackeragent.flagdemo.level4;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 两个受保护函数被分别抽离到 code.bin，运行时按函数还原到各自独立的 Native DEX 副本：
 * - digest()：SHA-256 摘要
 * - encrypt(byte[])：AES-256-CBC/PKCS#7 + Base64
 * 方法内不使用 try/catch（异常交给调用方），保证方法体可原地替换为等长桩指令。
 */
public final class CryptoSteps {
    private static final String SEED = "FlagDemoLevel4";
    private static final String AES_KEY = "flagdemo-level4-aes-key-2026-014";
    private static final String AES_IV = "flagdemo-lv4-iv0";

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
