#include "fdc3.h"

#include "crypto.h"

#include <stdlib.h>
#include <string.h>

#define FD_FDC3_HEADER_SIZE 12u
#define FD_FDC3_RECORD_FIXED 48u /* plain_len(4) + nonce(12) + tag(32) */
#define FD_FDC3_MAX_DESC 255u
#define FD_FDC3_MAX_METHODS 65536u

static int fd_fdc3_check_header(const uint8_t *blob, size_t len, uint16_t *out_count) {
    if (blob == NULL || len < FD_FDC3_HEADER_SIZE) {
        return FD_FDC3_ERR_FORMAT;
    }
    if (memcmp(blob, "FDC3", 4) != 0 || blob[4] != 1u || blob[5] != 1u) {
        return FD_FDC3_ERR_FORMAT;
    }
    uint16_t class_count = fd_load_u16_le(blob + 6);
    if (class_count == 0 || (uint32_t)class_count > FD_FDC3_MAX_CLASSES ||
        fd_load_u32_le(blob + 8) != 0u) {
        return FD_FDC3_ERR_FORMAT;
    }

    size_t pos = FD_FDC3_HEADER_SIZE;
    for (uint32_t i = 0; i < (uint32_t)class_count; ++i) {
        if (len - pos < 2) {
            return FD_FDC3_ERR_FORMAT;
        }
        uint16_t desc_len = fd_load_u16_le(blob + pos);
        pos += 2;
        if (desc_len == 0 || (uint32_t)desc_len > FD_FDC3_MAX_DESC ||
            len - pos < (size_t)desc_len + 8u) {
            return FD_FDC3_ERR_FORMAT;
        }
        pos += (size_t)desc_len;
        uint32_t rec_off = fd_load_u32_le(blob + pos);
        uint32_t rec_size = fd_load_u32_le(blob + pos + 4);
        pos += 8;
        if (rec_off > len || (size_t)rec_size > len - (size_t)rec_off ||
            (size_t)rec_size < FD_FDC3_RECORD_FIXED) {
            return FD_FDC3_ERR_FORMAT;
        }
        uint32_t plain_len = fd_load_u32_le(blob + rec_off);
        if (plain_len > FD_FDC3_MAX_PLAIN ||
            (size_t)plain_len + FD_FDC3_RECORD_FIXED != (size_t)rec_size) {
            return FD_FDC3_ERR_FORMAT;
        }
    }

    if (out_count != NULL) {
        *out_count = class_count;
    }
    return FD_FDC3_OK;
}

static int fd_fdc3_find_record(const uint8_t *blob, size_t len, const char *descriptor,
                               uint32_t *out_off, uint32_t *out_size) {
    uint16_t class_count = 0;
    int rc = fd_fdc3_check_header(blob, len, &class_count);
    if (rc != FD_FDC3_OK) {
        return rc;
    }
    size_t desc_len = strlen(descriptor);
    if (desc_len == 0 || desc_len > FD_FDC3_MAX_DESC) {
        return FD_FDC3_ERR_ARGUMENT;
    }

    size_t pos = FD_FDC3_HEADER_SIZE;
    for (uint32_t i = 0; i < (uint32_t)class_count; ++i) {
        uint16_t entry_len = fd_load_u16_le(blob + pos);
        pos += 2;
        if ((size_t)entry_len == desc_len && memcmp(blob + pos, descriptor, desc_len) == 0) {
            *out_off = fd_load_u32_le(blob + pos + entry_len);
            *out_size = fd_load_u32_le(blob + pos + entry_len + 4);
            return FD_FDC3_OK;
        }
        pos += (size_t)entry_len + 8u;
    }
    return FD_FDC3_ERR_NOT_FOUND;
}

int fd_fdc3_validate(const uint8_t *blob, size_t len) {
    return fd_fdc3_check_header(blob, len, NULL);
}

int fd_fdc3_contains(const uint8_t *blob, size_t len, const char *descriptor) {
    if (descriptor == NULL) {
        return 0;
    }
    uint32_t rec_off = 0;
    uint32_t rec_size = 0;
    return fd_fdc3_find_record(blob, len, descriptor, &rec_off, &rec_size) == FD_FDC3_OK ? 1 : 0;
}

int fd_fdc3_decrypt_class(const uint8_t *blob, size_t len,
                          const uint8_t *seed, size_t seed_len,
                          const char *package_name,
                          const char *descriptor,
                          uint8_t **out_plain, size_t *out_plain_len) {
    if (blob == NULL || seed == NULL || seed_len == 0 || package_name == NULL ||
        descriptor == NULL || out_plain == NULL || out_plain_len == NULL) {
        return FD_FDC3_ERR_ARGUMENT;
    }
    *out_plain = NULL;
    *out_plain_len = 0;

    size_t desc_len = strlen(descriptor);
    size_t package_len = strlen(package_name);
    if (desc_len == 0 || desc_len > FD_FDC3_MAX_DESC ||
        package_len == 0 || package_len > 256) {
        return FD_FDC3_ERR_ARGUMENT;
    }

    uint32_t rec_off = 0;
    uint32_t rec_size = 0;
    int rc = fd_fdc3_find_record(blob, len, descriptor, &rec_off, &rec_size);
    if (rc != FD_FDC3_OK) {
        return rc;
    }

    uint32_t plain_len = fd_load_u32_le(blob + rec_off);
    if (plain_len < 4u || plain_len > FD_FDC3_MAX_PLAIN ||
        (size_t)plain_len + FD_FDC3_RECORD_FIXED != (size_t)rec_size) {
        return FD_FDC3_ERR_FORMAT;
    }
    const uint8_t *nonce = blob + rec_off + 4;
    const uint8_t *cipher = nonce + 12;
    const uint8_t *tag = cipher + plain_len;

    uint8_t base_key[32] = {0};
    uint8_t class_key[32] = {0};
    uint8_t mac_key[32] = {0};
    uint8_t expected_tag[32] = {0};
    fd_sha256_ctx sha;

    fd_sha256_init(&sha);
    fd_sha256_update(&sha, seed, seed_len);
    fd_sha256_update(&sha, (const uint8_t *)"|", 1);
    fd_sha256_update(&sha, (const uint8_t *)package_name, package_len);
    fd_sha256_final(&sha, base_key);

    fd_sha256_init(&sha);
    fd_sha256_update(&sha, base_key, sizeof(base_key));
    fd_sha256_update(&sha, (const uint8_t *)"|", 1);
    fd_sha256_update(&sha, (const uint8_t *)descriptor, desc_len);
    fd_sha256_final(&sha, class_key);

    fd_sha256_init(&sha);
    fd_sha256_update(&sha, class_key, sizeof(class_key));
    fd_sha256_update(&sha, (const uint8_t *)"|mac", 4);
    fd_sha256_final(&sha, mac_key);

    fd_hmac_sha256_ctx hmac;
    fd_hmac_sha256_init(&hmac, mac_key, sizeof(mac_key));
    fd_hmac_sha256_update(&hmac, blob, FD_FDC3_HEADER_SIZE);
    fd_hmac_sha256_update(&hmac, (const uint8_t *)descriptor, desc_len);
    fd_hmac_sha256_update(&hmac, nonce, 12);
    fd_hmac_sha256_update(&hmac, cipher, plain_len);
    fd_hmac_sha256_final(&hmac, expected_tag);

    int tag_ok = fd_constant_time_equal(expected_tag, tag, sizeof(expected_tag));
    fd_secure_zero(expected_tag, sizeof(expected_tag));
    if (!tag_ok) {
        rc = FD_FDC3_ERR_AUTH;
        goto cleanup;
    }

    uint8_t *plain = (uint8_t *)malloc(plain_len);
    if (plain == NULL) {
        rc = FD_FDC3_ERR_NOMEM;
        goto cleanup;
    }
    fd_chacha20_xor(class_key, nonce, 1u, cipher, plain, plain_len);

    uint32_t method_count = fd_load_u32_le(plain);
    if (method_count == 0 || method_count > FD_FDC3_MAX_METHODS) {
        fd_secure_zero(plain, plain_len);
        free(plain);
        rc = FD_FDC3_ERR_FORMAT;
        goto cleanup;
    }
    size_t pos = 4;
    for (uint32_t i = 0; i < method_count; ++i) {
        if (plain_len - pos < 8) {
            fd_secure_zero(plain, plain_len);
            free(plain);
            rc = FD_FDC3_ERR_FORMAT;
            goto cleanup;
        }
        uint32_t code_len = fd_load_u32_le(plain + pos + 4);
        if (code_len < 16u || (size_t)code_len > plain_len - pos - 8) {
            fd_secure_zero(plain, plain_len);
            free(plain);
            rc = FD_FDC3_ERR_FORMAT;
            goto cleanup;
        }
        pos += 8 + (size_t)code_len;
    }
    if (pos != plain_len) {
        fd_secure_zero(plain, plain_len);
        free(plain);
        rc = FD_FDC3_ERR_FORMAT;
        goto cleanup;
    }

    *out_plain = plain;
    *out_plain_len = plain_len;
    rc = FD_FDC3_OK;

cleanup:
    fd_secure_zero(base_key, sizeof(base_key));
    fd_secure_zero(class_key, sizeof(class_key));
    fd_secure_zero(mac_key, sizeof(mac_key));
    return rc;
}
