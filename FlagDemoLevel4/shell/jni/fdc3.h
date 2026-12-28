#ifndef FLAGDEMO_FDC3_H
#define FLAGDEMO_FDC3_H

#include <stddef.h>
#include <stdint.h>

enum {
    FD_FDC3_OK = 0,
    FD_FDC3_ERR_ARGUMENT = -1,
    FD_FDC3_ERR_FORMAT = -2,
    FD_FDC3_ERR_AUTH = -3,
    FD_FDC3_ERR_NOMEM = -4,
    FD_FDC3_ERR_NOT_FOUND = -5,
};

#define FD_FDC3_MAX_PLAIN (16u * 1024u * 1024u)
#define FD_FDC3_MAX_CLASSES 1024u

/*
 * FDC3 方法体仓库（与 pack.py 生成的结果逐字节兼容）：
 *   header(12) = "FDC3" | version(1) | cipher(1) | class_count(u16) | reserved(u32)
 *   index      = 重复 class_count 次: desc_len(u16) | descriptor | record_off(u32) | record_size(u32)
 *   record     = plain_len(u32) | nonce(12) | ChaCha20(ciphertext) | HMAC-SHA256(tag, 32)
 *
 * 每个类记录单独加解密，密钥派生：
 *   base_key  = SHA-256(seed || "|" || package_name)
 *   class_key = SHA-256(base_key || "|" || descriptor)
 *   mac_key   = SHA-256(class_key || "|mac")
 *   tag       = HMAC-SHA256(mac_key, header(12) || descriptor || nonce || ciphertext)
 *
 * 类记录明文格式：
 *   method_count(u32) | 重复: code_off(u32) | code_len(u32) | 原始 code_item 字节
 */

/* 校验 FDC3 头部与索引/记录长度字段是否自洽。 */
int fd_fdc3_validate(const uint8_t *blob, size_t len);

/* 查询 descriptor 是否存在于索引中，存在返回 1，否则返回 0。 */
int fd_fdc3_contains(const uint8_t *blob, size_t len, const char *descriptor);

/* 按类解密方法体记录；descriptor 不存在时返回 FD_FDC3_ERR_NOT_FOUND。 */
int fd_fdc3_decrypt_class(const uint8_t *blob, size_t len,
                          const uint8_t *seed, size_t seed_len,
                          const char *package_name,
                          const char *descriptor,
                          uint8_t **out_plain, size_t *out_plain_len);

#endif /* FLAGDEMO_FDC3_H */
