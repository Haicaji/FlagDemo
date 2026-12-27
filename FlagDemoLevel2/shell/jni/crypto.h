#ifndef FLAGDEMO_CRYPTO_H
#define FLAGDEMO_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} fd_sha256_ctx;

typedef struct {
    fd_sha256_ctx inner;
    fd_sha256_ctx outer;
} fd_hmac_sha256_ctx;

void fd_sha256_init(fd_sha256_ctx *ctx);
void fd_sha256_update(fd_sha256_ctx *ctx, const uint8_t *data, size_t len);
void fd_sha256_final(fd_sha256_ctx *ctx, uint8_t out[32]);
void fd_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

void fd_hmac_sha256_init(fd_hmac_sha256_ctx *ctx, const uint8_t *key, size_t key_len);
void fd_hmac_sha256_update(fd_hmac_sha256_ctx *ctx, const uint8_t *data, size_t len);
void fd_hmac_sha256_final(fd_hmac_sha256_ctx *ctx, uint8_t out[32]);

/* RFC 8439 ChaCha20 with 32-byte key, 12-byte nonce, 32-bit block counter. */
void fd_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                     const uint8_t *in, uint8_t *out, size_t len);

void fd_secure_zero(void *ptr, size_t len);
int fd_constant_time_equal(const uint8_t *a, const uint8_t *b, size_t len);

uint16_t fd_load_u16_le(const uint8_t *data);
uint32_t fd_load_u32_le(const uint8_t *data);
void fd_store_u16_le(uint8_t *out, uint16_t value);
void fd_store_u32_le(uint8_t *out, uint32_t value);

#endif /* FLAGDEMO_CRYPTO_H */
