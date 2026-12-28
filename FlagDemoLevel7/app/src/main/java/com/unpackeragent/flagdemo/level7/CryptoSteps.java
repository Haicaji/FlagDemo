package com.unpackeragent.flagdemo.level7;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 两个受保护函数在打包时由 vmp.py 编译为自定义 VM 字节码并放入 libflagdemo_vmp.so，
 * 最终 APK 的 DEX 中只剩 native 方法声明（调用时进入 SO 内的 VM 解释器）：
 * - digest()：SHA-256 摘要
 * - encrypt(byte[])：AES-256-CBC/PKCS#7 + Base64
 * 方法内不使用 try/catch（异常交给调用方）。
 */
public final class CryptoSteps {
    private static final String SEED = "FlagDemoLevel7";
    private static final String AES_KEY = "flagdemo-level7-aes-key-2026-017";
    private static final String AES_IV = "flagdemo-lv7-iv0";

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
