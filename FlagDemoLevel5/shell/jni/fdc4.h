#ifndef FLAGDEMO_FDC4_H
#define FLAGDEMO_FDC4_H

#include <stddef.h>
#include <stdint.h>

enum {
    FD_FDC4_OK = 0,
    FD_FDC4_ERR_ARGUMENT = -1,
    FD_FDC4_ERR_FORMAT = -2,
    FD_FDC4_ERR_AUTH = -3,
    FD_FDC4_ERR_NOMEM = -4,
    FD_FDC4_ERR_NOT_FOUND = -5,
};

#define FD_FDC4_MAX_PLAIN (16u * 1024u * 1024u)
#define FD_FDC4_MAX_METHODS 4096u

/*
 * FDC4 按函数方法体仓库（与 pack.py 生成的结果逐字节兼容）：
 *   header(12) = "FDC4" | version(1) | cipher(1) | method_count(u16) | reserved(u32)
 *   index      = 重复 method_count 次:
 *                  desc_len(u16) | descriptor | name_len(u16) | method_name |
 *                  record_off(u32) | record_size(u32)
 *   record     = plain_len(u32) | nonce(12) | ChaCha20(ciphertext) | HMAC-SHA256(tag, 32)
 *   plaintext  = code_off(u32) | code_len(u32) | 原始 code_item 字节
 *
 * 每个函数单独加解密，密钥派生：
 *   base_key   = SHA-256(seed || "|" || package_name)
 *   method_key = SHA-256(base_key || "|" || descriptor || "|" || method_name)
 *   mac_key    = SHA-256(method_key || "|mac")
 *   tag        = HMAC-SHA256(mac_key, header(12) || descriptor || method_name || nonce || ciphertext)
 */

/* 校验 FDC4 头部、索引与记录长度字段是否自洽。 */
int fd_fdc4_validate(const uint8_t *blob, size_t len);

/* 查询 (descriptor, method_name) 是否存在：存在返回 1，否则返回 0。 */
int fd_fdc4_contains(const uint8_t *blob, size_t len,
                     const char *descriptor, const char *method_name);

/* 查询 descriptor 下是否存在任意被抽取函数：存在返回 1，否则返回 0。 */
int fd_fdc4_contains_class(const uint8_t *blob, size_t len, const char *descriptor);

/* 按函数解密方法体记录；不存在时返回 FD_FDC4_ERR_NOT_FOUND。 */
int fd_fdc4_decrypt_method(const uint8_t *blob, size_t len,
                           const uint8_t *seed, size_t seed_len,
                           const char *package_name,
                           const char *descriptor,
                           const char *method_name,
                           uint8_t **out_plain, size_t *out_plain_len);

#endif /* FLAGDEMO_FDC4_H */
