#include "crypto.h"

#include <string.h>

static const uint32_t FD_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static const uint32_t FD_SHA256_H0[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

static uint32_t fd_rotr32(uint32_t value, unsigned int bits) {
    return (value >> bits) | (value << (32u - bits));
}

static uint32_t fd_rotl32(uint32_t value, unsigned int bits) {
    return (value << bits) | (value >> (32u - bits));
}

static uint32_t fd_load_u32_be(const uint8_t *data) {
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           (uint32_t)data[3];
}

static void fd_store_u32_be(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

uint16_t fd_load_u16_le(const uint8_t *data) {
    return (uint16_t)((uint16_t)data[0] | ((uint16_t)data[1] << 8));
}

uint32_t fd_load_u32_le(const uint8_t *data) {
    return ((uint32_t)data[0]) |
           ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

void fd_store_u16_le(uint8_t *out, uint16_t value) {
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
}

void fd_store_u32_le(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
    out[2] = (uint8_t)(value >> 16);
    out[3] = (uint8_t)(value >> 24);
}

static void fd_sha256_transform(fd_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = fd_load_u32_be(block + i * 4);
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t s0 = fd_rotr32(w[i - 15], 7) ^ fd_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = fd_rotr32(w[i - 2], 17) ^ fd_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0; i < 64; ++i) {
        uint32_t s1 = fd_rotr32(e, 6) ^ fd_rotr32(e, 11) ^ fd_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + FD_SHA256_K[i] + w[i];
        uint32_t s0 = fd_rotr32(a, 2) ^ fd_rotr32(a, 13) ^ fd_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void fd_sha256_init(fd_sha256_ctx *ctx) {
    memcpy(ctx->state, FD_SHA256_H0, sizeof(FD_SHA256_H0));
    ctx->bitlen = 0;
    ctx->datalen = 0;
}

void fd_sha256_update(fd_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            fd_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

void fd_sha256_final(fd_sha256_ctx *ctx, uint8_t out[32]) {
    size_t i = ctx->datalen;
    uint64_t bitlen = ctx->bitlen + (uint64_t)ctx->datalen * 8;

    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) {
            ctx->data[i++] = 0;
        }
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) {
            ctx->data[i++] = 0;
        }
        fd_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    for (size_t j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (uint8_t)(bitlen >> (j * 8));
    }
    fd_sha256_transform(ctx, ctx->data);

    for (size_t j = 0; j < 8; ++j) {
        fd_store_u32_be(out + j * 4, ctx->state[j]);
    }
    fd_secure_zero(ctx, sizeof(*ctx));
}

void fd_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    fd_sha256_ctx ctx;
    fd_sha256_init(&ctx);
    fd_sha256_update(&ctx, data, len);
    fd_sha256_final(&ctx, out);
}

void fd_hmac_sha256_init(fd_hmac_sha256_ctx *ctx, const uint8_t *key, size_t key_len) {
    uint8_t key_block[64];
    memset(key_block, 0, sizeof(key_block));
    if (key_len > sizeof(key_block)) {
        fd_sha256(key, key_len, key_block);
    } else if (key_len > 0) {
        memcpy(key_block, key, key_len);
    }

    uint8_t pad[64];
    for (size_t i = 0; i < sizeof(pad); ++i) {
        pad[i] = (uint8_t)(key_block[i] ^ 0x36);
    }
    fd_sha256_init(&ctx->inner);
    fd_sha256_update(&ctx->inner, pad, sizeof(pad));

    for (size_t i = 0; i < sizeof(pad); ++i) {
        pad[i] = (uint8_t)(key_block[i] ^ 0x5c);
    }
    fd_sha256_init(&ctx->outer);
    fd_sha256_update(&ctx->outer, pad, sizeof(pad));

    fd_secure_zero(key_block, sizeof(key_block));
    fd_secure_zero(pad, sizeof(pad));
}

void fd_hmac_sha256_update(fd_hmac_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    fd_sha256_update(&ctx->inner, data, len);
}

void fd_hmac_sha256_final(fd_hmac_sha256_ctx *ctx, uint8_t out[32]) {
    uint8_t inner_hash[32];
    fd_sha256_final(&ctx->inner, inner_hash);
    fd_sha256_update(&ctx->outer, inner_hash, sizeof(inner_hash));
    fd_sha256_final(&ctx->outer, out);
    fd_secure_zero(inner_hash, sizeof(inner_hash));
    fd_secure_zero(ctx, sizeof(*ctx));
}

void fd_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                     const uint8_t *in, uint8_t *out, size_t len) {
    uint32_t state[16];
    state[0] = 0x61707865u;
    state[1] = 0x3320646eu;
    state[2] = 0x79622d32u;
    state[3] = 0x6b206574u;
    for (size_t i = 0; i < 8; ++i) {
        state[4 + i] = fd_load_u32_le(key + i * 4);
    }
    for (size_t i = 0; i < 3; ++i) {
        state[13 + i] = fd_load_u32_le(nonce + i * 4);
    }

    uint8_t block[64];
    size_t offset = 0;
    while (offset < len) {
        state[12] = counter;
        uint32_t x[16];
        memcpy(x, state, sizeof(x));

        for (size_t round = 0; round < 10; ++round) {
            x[0] += x[4];  x[12] ^= x[0];  x[12] = fd_rotl32(x[12], 16);
            x[8] += x[12]; x[4] ^= x[8];   x[4] = fd_rotl32(x[4], 12);
            x[0] += x[4];  x[12] ^= x[0];  x[12] = fd_rotl32(x[12], 8);
            x[8] += x[12]; x[4] ^= x[8];   x[4] = fd_rotl32(x[4], 7);

            x[1] += x[5];  x[13] ^= x[1];  x[13] = fd_rotl32(x[13], 16);
            x[9] += x[13]; x[5] ^= x[9];   x[5] = fd_rotl32(x[5], 12);
            x[1] += x[5];  x[13] ^= x[1];  x[13] = fd_rotl32(x[13], 8);
            x[9] += x[13]; x[5] ^= x[9];   x[5] = fd_rotl32(x[5], 7);

            x[2] += x[6];  x[14] ^= x[2];  x[14] = fd_rotl32(x[14], 16);
            x[10] += x[14]; x[6] ^= x[10];  x[6] = fd_rotl32(x[6], 12);
            x[2] += x[6];  x[14] ^= x[2];  x[14] = fd_rotl32(x[14], 8);
            x[10] += x[14]; x[6] ^= x[10];  x[6] = fd_rotl32(x[6], 7);

            x[3] += x[7];  x[15] ^= x[3];  x[15] = fd_rotl32(x[15], 16);
            x[11] += x[15]; x[7] ^= x[11];  x[7] = fd_rotl32(x[7], 12);
            x[3] += x[7];  x[15] ^= x[3];  x[15] = fd_rotl32(x[15], 8);
            x[11] += x[15]; x[7] ^= x[11];  x[7] = fd_rotl32(x[7], 7);

            x[0] += x[5];  x[15] ^= x[0];  x[15] = fd_rotl32(x[15], 16);
            x[10] += x[15]; x[5] ^= x[10];  x[5] = fd_rotl32(x[5], 12);
            x[0] += x[5];  x[15] ^= x[0];  x[15] = fd_rotl32(x[15], 8);
            x[10] += x[15]; x[5] ^= x[10];  x[5] = fd_rotl32(x[5], 7);

            x[1] += x[6];  x[12] ^= x[1];  x[12] = fd_rotl32(x[12], 16);
            x[11] += x[12]; x[6] ^= x[11];  x[6] = fd_rotl32(x[6], 12);
            x[1] += x[6];  x[12] ^= x[1];  x[12] = fd_rotl32(x[12], 8);
            x[11] += x[12]; x[6] ^= x[11];  x[6] = fd_rotl32(x[6], 7);

            x[2] += x[7];  x[13] ^= x[2];  x[13] = fd_rotl32(x[13], 16);
            x[8] += x[13]; x[7] ^= x[8];   x[7] = fd_rotl32(x[7], 12);
            x[2] += x[7];  x[13] ^= x[2];  x[13] = fd_rotl32(x[13], 8);
            x[8] += x[13]; x[7] ^= x[8];   x[7] = fd_rotl32(x[7], 7);

            x[3] += x[4];  x[14] ^= x[3];  x[14] = fd_rotl32(x[14], 16);
            x[9] += x[14]; x[4] ^= x[9];   x[4] = fd_rotl32(x[4], 12);
            x[3] += x[4];  x[14] ^= x[3];  x[14] = fd_rotl32(x[14], 8);
            x[9] += x[14]; x[4] ^= x[9];   x[4] = fd_rotl32(x[4], 7);
        }

        for (size_t i = 0; i < 16; ++i) {
            fd_store_u32_le(block + i * 4, x[i] + state[i]);
        }

        size_t remaining = len - offset;
        size_t chunk = remaining < sizeof(block) ? remaining : sizeof(block);
        for (size_t i = 0; i < chunk; ++i) {
            out[offset + i] = (uint8_t)(in[offset + i] ^ block[i]);
        }
        offset += chunk;
        counter += 1;
    }
    fd_secure_zero(block, sizeof(block));
    fd_secure_zero(state, sizeof(state));
}

void fd_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len > 0) {
        *p++ = 0;
        --len;
    }
}

int fd_constant_time_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0;
}
