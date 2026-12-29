package com.unpackeragent.flagdemo.level9;

/**
 * 本地 Flag 校验器：正确 Flag 在运行时由 {@link CryptoSteps} 计算。
 * Level 9 只做自定义字符映射表（LUT）字符串混淆，不引入壳或 native 库。
 */
public final class FlagValidator {
    private FlagValidator() {
    }

    /**
     * 校验用户输入是否与运行时计算出的正确 Flag 完全一致。
     */
    public static boolean isValid(String input) {
        return computeFlag().equals(input);
    }

    // 计算正确 Flag：flag{Base64(AES-256-CBC/PKCS7(SHA-256("FlagDemoLevel9")))}
    private static String computeFlag() {
        try {
            String prefix = LutCodec.decode(ObfStrings.FLAG_PREFIX, ObfStrings.FLAG_PREFIX_KEY);
            String suffix = LutCodec.decode(ObfStrings.FLAG_SUFFIX, ObfStrings.FLAG_SUFFIX_KEY);
            return prefix + CryptoSteps.encrypt(CryptoSteps.digest()) + suffix;
        } catch (Exception e) {
            throw new IllegalStateException(
                    LutCodec.decode(ObfStrings.ERROR_MESSAGE, ObfStrings.ERROR_MESSAGE_KEY), e);
        }
    }
}
