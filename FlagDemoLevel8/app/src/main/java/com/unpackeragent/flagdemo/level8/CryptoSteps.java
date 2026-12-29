package com.unpackeragent.flagdemo.level8;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Flag 计算步骤：Level 8 只启用 R8/ProGuard 混淆，两个方法仍是普通 DEX 方法，
 * 打包时由 R8 重命名，并在满足条件时内联到调用方：
 * - digest()：SHA-256 摘要
 * - encrypt(byte[])：AES-256-CBC/PKCS#7 + Base64
 */
public final class CryptoSteps {
    private static final String SEED = "FlagDemoLevel8";
    private static final String AES_KEY = "flagdemo-level8-aes-key-2026-018";
    private static final String AES_IV = "flagdemo-lv8-iv0";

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
