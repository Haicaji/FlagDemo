// 由 pack.py 生成；不要手工修改。
package com.unpackeragent.flagdemo.level9;

/** 经 LUT 编码的敏感字符串字节数组与每字符串 key。 */
final class ObfStrings {
    static final byte[] SHA_256 = {
            (byte) 0x29, (byte) 0x15, (byte) 0x15, (byte) 0x21, (byte) 0x95, (byte) 0x46, (byte) 0x41,
    };
    static final int SHA_256_KEY = 0xed;

    static final byte[] SEED = {
            (byte) 0x46, (byte) 0x57, (byte) 0x78, (byte) 0x58, (byte) 0x35, (byte) 0xc5, (byte) 0xdd, (byte) 0xea, (byte) 0x3c, (byte) 0x87, (byte) 0x73, (byte) 0x55,
            (byte) 0xc4, (byte) 0x0a,
    };
    static final int SEED_KEY = 0xff;

    static final byte[] TRANSFORMATION = {
            (byte) 0xaf, (byte) 0x16, (byte) 0x09, (byte) 0x48, (byte) 0x95, (byte) 0x4f, (byte) 0xba, (byte) 0x15, (byte) 0x2c, (byte) 0x19, (byte) 0x63, (byte) 0xe1,
            (byte) 0x63, (byte) 0xc5, (byte) 0xea, (byte) 0x7f, (byte) 0x6a, (byte) 0xc9, (byte) 0xbd, (byte) 0xbd,
    };
    static final int TRANSFORMATION_KEY = 0xdc;

    static final byte[] KEY_TEXT = {
            (byte) 0xec, (byte) 0x6b, (byte) 0x6e, (byte) 0xfb, (byte) 0x3a, (byte) 0xa2, (byte) 0xf7, (byte) 0xac, (byte) 0x1f, (byte) 0xf3, (byte) 0xf3, (byte) 0xb4,
            (byte) 0xb2, (byte) 0x51, (byte) 0x28, (byte) 0xe6, (byte) 0x12, (byte) 0xcd, (byte) 0xde, (byte) 0xc9, (byte) 0x36, (byte) 0x69, (byte) 0xaf, (byte) 0x3e,
            (byte) 0x22, (byte) 0xb6, (byte) 0x39, (byte) 0xa4, (byte) 0xde, (byte) 0x2d, (byte) 0x20, (byte) 0x30,
    };
    static final int KEY_TEXT_KEY = 0x0a;

    static final byte[] KEY_ALGORITHM = {
            (byte) 0x3c, (byte) 0xef, (byte) 0x87,
    };
    static final int KEY_ALGORITHM_KEY = 0x42;

    static final byte[] IV_TEXT = {
            (byte) 0x84, (byte) 0x5e, (byte) 0xc9, (byte) 0xe8, (byte) 0xb4, (byte) 0xd9, (byte) 0x22, (byte) 0x04, (byte) 0xcf, (byte) 0xd4, (byte) 0xf1, (byte) 0x1c,
            (byte) 0x94, (byte) 0xd1, (byte) 0xfc, (byte) 0xcd,
    };
    static final int IV_TEXT_KEY = 0x4d;

    static final byte[] FLAG_PREFIX = {
            (byte) 0x81, (byte) 0x14, (byte) 0xe5, (byte) 0xa0, (byte) 0xff,
    };
    static final int FLAG_PREFIX_KEY = 0x0f;

    static final byte[] FLAG_SUFFIX = {
            (byte) 0x95,
    };
    static final int FLAG_SUFFIX_KEY = 0xbe;

    static final byte[] ERROR_MESSAGE = {
            (byte) 0x89, (byte) 0xcc, (byte) 0xe0, (byte) 0xa1, (byte) 0xa1, (byte) 0xd5, (byte) 0x60, (byte) 0xb5, (byte) 0xc5, (byte) 0x59, (byte) 0x83, (byte) 0x3b,
            (byte) 0xf7, (byte) 0x18, (byte) 0xd2, (byte) 0x0c, (byte) 0xf3, (byte) 0x37, (byte) 0xb8, (byte) 0x51, (byte) 0xb4, (byte) 0x40,
    };
    static final int ERROR_MESSAGE_KEY = 0xe0;

    private ObfStrings() {
    }
}
