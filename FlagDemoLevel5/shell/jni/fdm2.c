#include "fdm2.h"

#include "crypto.h"

#include <stdlib.h>
#include <string.h>

#define FD_FDM2_HEADER_SIZE 16u
#define FD_FDM2_CHUNK_META_SIZE 20u
#define FD_FDM2_TAG_SIZE 32u
#define FD_FDM2_MAX_PLAIN (64u * 1024u * 1024u)
#define FD_FDM2_MAX_PACKAGE 256u
#define FD_FDM2_DEX_HEADER_SIZE 112u

static void fd_derive_keys(const uint8_t *seed, size_t seed_len,
                           const char *package_name, size_t package_len,
                           uint8_t key[32], uint8_t mac_key[32]) {
    fd_sha256_ctx ctx;

    fd_sha256_init(&ctx);
    fd_sha256_update(&ctx, seed, seed_len);
    fd_sha256_update(&ctx, (const uint8_t *)"|", 1);
    fd_sha256_update(&ctx, (const uint8_t *)package_name, package_len);
    fd_sha256_final(&ctx, key);

    fd_sha256_init(&ctx);
    fd_sha256_update(&ctx, key, 32);
    fd_sha256_update(&ctx, (const uint8_t *)"|mac", 4);
    fd_sha256_final(&ctx, mac_key);
}

int fd_fdm2_decrypt(const uint8_t *seed, size_t seed_len, const char *package_name,
                    const uint8_t *payload, size_t payload_len,
                    uint8_t **out_plain, size_t *out_len) {
    uint8_t key[32] = {0};
    uint8_t mac_key[32] = {0};
    uint8_t *plain = NULL;
    int result = FD_FDM2_OK;
    uint32_t plain_len = 0;

    if (seed == NULL || seed_len == 0 || package_name == NULL || payload == NULL ||
        out_plain == NULL || out_len == NULL) {
        return FD_FDM2_ERR_ARGUMENT;
    }
    *out_plain = NULL;
    *out_len = 0;

    size_t package_len = strlen(package_name);
    if (package_len == 0 || package_len > FD_FDM2_MAX_PACKAGE) {
        return FD_FDM2_ERR_ARGUMENT;
    }
    if (payload_len < FD_FDM2_HEADER_SIZE) {
        return FD_FDM2_ERR_FORMAT;
    }
    if (memcmp(payload, "FDM2", 4) != 0 || payload[4] != 1u || payload[5] != 1u) {
        return FD_FDM2_ERR_FORMAT;
    }

    uint16_t chunk_count = fd_load_u16_le(payload + 6);
    plain_len = fd_load_u32_le(payload + 8);
    if (chunk_count == 0 || chunk_count > 256 ||
        plain_len < FD_FDM2_DEX_HEADER_SIZE || plain_len > FD_FDM2_MAX_PLAIN ||
        fd_load_u32_le(payload + 12) != 0u) {
        return FD_FDM2_ERR_FORMAT;
    }

    fd_derive_keys(seed, seed_len, package_name, package_len, key, mac_key);

    plain = (uint8_t *)malloc(plain_len);
    if (plain == NULL) {
        result = FD_FDM2_ERR_NOMEM;
        goto cleanup;
    }

    uint32_t covered = 0;
    size_t pos = FD_FDM2_HEADER_SIZE;
    for (uint32_t index = 0; index < (uint32_t)chunk_count; ++index) {
        if (payload_len - pos < FD_FDM2_CHUNK_META_SIZE) {
            result = FD_FDM2_ERR_FORMAT;
            goto cleanup;
        }
        uint32_t plain_offset = fd_load_u32_le(payload + pos);
        uint32_t chunk_len = fd_load_u32_le(payload + pos + 4);
        const uint8_t *nonce = payload + pos + 8;
        pos += FD_FDM2_CHUNK_META_SIZE;

        if (chunk_len == 0 || plain_offset != covered ||
            plain_offset > plain_len || chunk_len > plain_len - plain_offset) {
            result = FD_FDM2_ERR_FORMAT;
            goto cleanup;
        }
        if ((size_t)chunk_len + FD_FDM2_TAG_SIZE > payload_len - pos) {
            result = FD_FDM2_ERR_FORMAT;
            goto cleanup;
        }

        const uint8_t *cipher = payload + pos;
        const uint8_t *tag = cipher + chunk_len;

        uint8_t meta[10];
        fd_store_u16_le(meta, (uint16_t)index);
        fd_store_u32_le(meta + 2, plain_offset);
        fd_store_u32_le(meta + 6, chunk_len);

        uint8_t expected_tag[FD_FDM2_TAG_SIZE];
        fd_hmac_sha256_ctx hmac;
        fd_hmac_sha256_init(&hmac, mac_key, sizeof(mac_key));
        fd_hmac_sha256_update(&hmac, payload, FD_FDM2_HEADER_SIZE);
        fd_hmac_sha256_update(&hmac, meta, sizeof(meta));
        fd_hmac_sha256_update(&hmac, (const uint8_t *)package_name, package_len);
        fd_hmac_sha256_update(&hmac, cipher, chunk_len);
        fd_hmac_sha256_final(&hmac, expected_tag);

        int tag_ok = fd_constant_time_equal(expected_tag, tag, FD_FDM2_TAG_SIZE);
        fd_secure_zero(expected_tag, sizeof(expected_tag));
        fd_secure_zero(&hmac, sizeof(hmac));
        if (!tag_ok) {
            result = FD_FDM2_ERR_AUTH;
            goto cleanup;
        }

        fd_chacha20_xor(key, nonce, 1u, cipher, plain + plain_offset, chunk_len);
        pos += (size_t)chunk_len + FD_FDM2_TAG_SIZE;
        covered += chunk_len;
    }

    if (pos != payload_len || covered != plain_len) {
        result = FD_FDM2_ERR_FORMAT;
        goto cleanup;
    }
    if (memcmp(plain, "dex\n", 4) != 0 || plain[7] != 0 ||
        fd_load_u32_le(plain + 32) != plain_len) {
        result = FD_FDM2_ERR_DEX;
        goto cleanup;
    }

cleanup:
    if (result == FD_FDM2_OK) {
        *out_plain = plain;
        *out_len = plain_len;
    } else if (plain != NULL) {
        fd_secure_zero(plain, plain_len);
        free(plain);
    }
    fd_secure_zero(key, sizeof(key));
    fd_secure_zero(mac_key, sizeof(mac_key));
    return result;
}
