package com.unpackeragent.flagdemo.level9;

import java.nio.charset.StandardCharsets;

/**
 * 自定义字符映射表（LUT）解码器。
 * pack.py 的编码规则：
 *   encoded[i] = LUT[(plain[i] + key + i * STEP) & 0xff]
 * 这里用静态初始化构造的逆表 INV 还原：
 *   plain[i] = (INV[encoded[i] & 0xff] - key - i * STEP) & 0xff
 */
final class LutCodec {
    private static final int STEP = 7;
    private static final int[] INV = new int[256];

    static {
        int[] lut = LutData.TABLE;
        for (int i = 0; i < 256; i++) {
            INV[lut[i]] = i;
        }
    }

    private LutCodec() {
    }

    static String decode(byte[] encoded, int key) {
        byte[] plain = new byte[encoded.length];
        int shift = key;
        for (int i = 0; i < encoded.length; i++) {
            plain[i] = (byte) ((INV[encoded[i] & 0xff] - shift) & 0xff);
            shift = (shift + STEP) & 0xff;
        }
        return new String(plain, StandardCharsets.UTF_8);
    }
}
