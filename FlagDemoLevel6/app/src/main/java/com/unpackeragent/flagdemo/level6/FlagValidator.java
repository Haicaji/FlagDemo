package com.unpackeragent.flagdemo.level6;

/**
 * 本地 Flag 校验器：正确 Flag 在运行时由 {@link CryptoSteps} 计算。
 * CryptoSteps 的 digest() / encrypt(byte[]) 方法体已由 DEX2C 翻译为 native 实现，
 * 本类只负责加载 DEX2C 原生库并拼装/比较 Flag。
 */
public final class FlagValidator {
    static {
        System.loadLibrary("flagdemo_d2c");
    }

    private FlagValidator() {
    }

    /**
     * 校验用户输入是否与运行时计算出的正确 Flag 完全一致。
     */
    public static boolean isValid(String input) {
        return computeFlag().equals(input);
    }

    // 计算正确 Flag：flag{Base64(AES-256-CBC/PKCS7(SHA-256("FlagDemoLevel6")))}
    private static String computeFlag() {
        try {
            return "flag{" + CryptoSteps.encrypt(CryptoSteps.digest()) + "}";
        } catch (Exception e) {
            throw new IllegalStateException("Failed to compute flag", e);
        }
    }
}
