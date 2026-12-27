package com.unpackeragent.flagdemo.level2;

import android.os.Debug;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 本地 Flag 校验器：正确 Flag 在运行时由 SHA-256("FlagDemoLevel2") + AES-256-CBC 计算得到，不落盘到常量中。
 */
public final class FlagValidator {
    // Flag 计算参数：AES-256-CBC + PKCS#7 填充，结果 Base64 编码
    private static final String SEED = "FlagDemoLevel2";
    private static final String AES_KEY = "flagdemo-level2-aes-key-2026-012";
    private static final String AES_IV = "flagdemo-lv2-iv0";

    private FlagValidator() {
    }

    /**
     * 校验用户输入是否与运行时计算出的正确 Flag 完全一致。
     */
    public static boolean isValid(String input) {
        // 反调试：检测到调试器连接时直接判定失败
        if (Debug.isDebuggerConnected()) {
            return false;
        }
        return computeFlag().equals(input);
    }

    // 计算正确 Flag：flag{Base64(AES-256-CBC/PKCS7(SHA-256("FlagDemoLevel2")))}
    private static String computeFlag() {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(SEED.getBytes(StandardCharsets.UTF_8));
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(AES_KEY.getBytes(StandardCharsets.UTF_8), "AES"),
                    new IvParameterSpec(AES_IV.getBytes(StandardCharsets.UTF_8)));
            byte[] ciphertext = cipher.doFinal(digest);
            return "flag{" + Base64.getEncoder().encodeToString(ciphertext) + "}";
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to compute flag", e);
        }
    }
}
