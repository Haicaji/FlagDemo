#ifndef FLAGDEMO_FDM2_H
#define FLAGDEMO_FDM2_H

#include <stddef.h>
#include <stdint.h>

enum {
    FD_FDM2_OK = 0,
    FD_FDM2_ERR_ARGUMENT = -1,
    FD_FDM2_ERR_FORMAT = -2,
    FD_FDM2_ERR_AUTH = -3,
    FD_FDM2_ERR_NOMEM = -4,
    FD_FDM2_ERR_DEX = -5,
};

/*
 * 解密 FDM2 分片容器：
 *   key      = SHA-256(seed || "|" || package_name)
 *   mac_key  = SHA-256(key || "|mac")
 *   chunk    = 每片 ChaCha20(nonce, counter=1) + HMAC-SHA256(AAD || ciphertext)
 * 成功时返回 malloc 分配的完整明文 Dex（*out_plain），失败时返回负错误码。
 */
int fd_fdm2_decrypt(const uint8_t *seed, size_t seed_len, const char *package_name,
                    const uint8_t *payload, size_t payload_len,
                    uint8_t **out_plain, size_t *out_len);

#endif /* FLAGDEMO_FDM2_H */
