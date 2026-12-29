package com.unpackeragent.flagdemo.level9;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Flag 计算步骤：Level 9 只做自定义字符映射表（LUT）字符串混淆，
 * 敏感字符串不落在 DEX 字符串池中，而是在使用时经 LutCodec 解码：
 * - digest()：SHA-256 摘要
 * - encrypt(byte[])：AES-256-CBC/PKCS#7 + Base64
 */
public final class CryptoSteps {
    private CryptoSteps() {
    }

    public static byte[] digest() throws Exception {
        String algorithm = LutCodec.decode(ObfStrings.SHA_256, ObfStrings.SHA_256_KEY);
        String seed = LutCodec.decode(ObfStrings.SEED, ObfStrings.SEED_KEY);
        return MessageDigest.getInstance(algorithm)
                .digest(seed.getBytes(StandardCharsets.UTF_8));
    }

    public static String encrypt(byte[] digest) throws Exception {
        String transformation = LutCodec.decode(ObfStrings.TRANSFORMATION, ObfStrings.TRANSFORMATION_KEY);
        String keyAlgorithm = LutCodec.decode(ObfStrings.KEY_ALGORITHM, ObfStrings.KEY_ALGORITHM_KEY);
        String keyText = LutCodec.decode(ObfStrings.KEY_TEXT, ObfStrings.KEY_TEXT_KEY);
        String ivText = LutCodec.decode(ObfStrings.IV_TEXT, ObfStrings.IV_TEXT_KEY);
        Cipher cipher = Cipher.getInstance(transformation);
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(keyText.getBytes(StandardCharsets.UTF_8), keyAlgorithm),
                new IvParameterSpec(ivText.getBytes(StandardCharsets.UTF_8)));
        return Base64.getEncoder().encodeToString(cipher.doFinal(digest));
    }
}
