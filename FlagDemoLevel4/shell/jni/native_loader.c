#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "fdm2.h"
#include "fdc4.h"
#include "shell_config.h"

#define FD_SEED_LEN (FD_SEED_A_LEN + FD_SEED_B_LEN)
#define FD_MAX_PACKAGE 255u
#define FD_DEX_HEADER_SIZE 112u
#define FD_MAX_INTERMEDIATE 256u

typedef struct {
    uint8_t *data;
    size_t len;
} fd_buffer_entry;

static uint8_t *g_skeleton = NULL;
static size_t g_skeleton_len = 0;
static uint8_t *g_code_bin = NULL;
static size_t g_code_bin_len = 0;
static char g_package[FD_MAX_PACKAGE + 1] = {0};

static fd_buffer_entry *g_restored = NULL;
static size_t g_restored_count = 0;
static size_t g_restored_cap = 0;

// 两步校验的中间摘要：保存在 Native 层，take 时清零
static uint8_t g_intermediate[FD_MAX_INTERMEDIATE] = {0};
static size_t g_intermediate_len = 0;
static int g_intermediate_ready = 0;

static void decode_seed(uint8_t seed[FD_SEED_LEN]) {
    size_t i = 0;
    for (size_t j = 0; j < FD_SEED_A_LEN; ++j) {
        seed[i++] = (uint8_t)(FD_SEED_A[j] ^ 0x5Au);
    }
    for (size_t j = 0; j < FD_SEED_B_LEN; ++j) {
        seed[i++] = (uint8_t)(FD_SEED_B[j] ^ 0xA5u);
    }
}

static void throw_illegal_state(JNIEnv *env, const char *message) {
    jclass clazz = (*env)->FindClass(env, "java/lang/IllegalStateException");
    if (clazz != NULL) {
        (*env)->ThrowNew(env, clazz, message);
    }
}

static int read_byte_array(JNIEnv *env, jbyteArray array, uint8_t **out_data, size_t *out_len) {
    if (array == NULL) {
        return -1;
    }
    jsize size = (*env)->GetArrayLength(env, array);
    if (size <= 0) {
        return -1;
    }
    uint8_t *copy = (uint8_t *)malloc((size_t)size);
    if (copy == NULL) {
        return -1;
    }
    (*env)->GetByteArrayRegion(env, array, 0, size, (jbyte *)copy);
    if ((*env)->ExceptionCheck(env)) {
        fd_secure_zero(copy, (size_t)size);
        free(copy);
        return -1;
    }
    *out_data = copy;
    *out_len = (size_t)size;
    return 0;
}

static int track_restored_buffer(uint8_t *data, size_t len) {
    if (g_restored_count == g_restored_cap) {
        size_t new_cap = g_restored_cap == 0 ? 8u : g_restored_cap * 2u;
        fd_buffer_entry *grown =
            (fd_buffer_entry *)realloc(g_restored, new_cap * sizeof(*grown));
        if (grown == NULL) {
            return -1;
        }
        g_restored = grown;
        g_restored_cap = new_cap;
    }
    g_restored[g_restored_count].data = data;
    g_restored[g_restored_count].len = len;
    g_restored_count++;
    return 0;
}

static int apply_method_record(uint8_t *dex, size_t dex_len,
                               const uint8_t *record, size_t record_len) {
    if (record_len < 8 + 16) {
        return -1;
    }
    uint32_t code_off = fd_load_u32_le(record);
    uint32_t code_len = fd_load_u32_le(record + 4);
    if (code_len < 16u || (size_t)code_len != record_len - 8u) {
        return -1;
    }
    if (code_off < FD_DEX_HEADER_SIZE || (size_t)code_off > dex_len ||
        (size_t)code_len > dex_len - (size_t)code_off) {
        return -1;
    }
    memcpy(dex + code_off, record + 8, code_len);
    return 0;
}

static jobject native_init(JNIEnv *env, jclass clazz, jbyteArray payload,
                           jbyteArray code_bin, jstring package_name) {
    (void)clazz;
    if (payload == NULL || code_bin == NULL || package_name == NULL) {
        throw_illegal_state(env, "Invalid init arguments");
        return NULL;
    }
    const char *package_chars = (*env)->GetStringUTFChars(env, package_name, NULL);
    if (package_chars == NULL) {
        return NULL;
    }
    size_t package_len = strlen(package_chars);
    if (package_len == 0 || package_len > FD_MAX_PACKAGE) {
        (*env)->ReleaseStringUTFChars(env, package_name, package_chars);
        throw_illegal_state(env, "Invalid package name");
        return NULL;
    }

    uint8_t *payload_copy = NULL;
    size_t payload_len = 0;
    if (read_byte_array(env, payload, &payload_copy, &payload_len) != 0) {
        (*env)->ReleaseStringUTFChars(env, package_name, package_chars);
        throw_illegal_state(env, "Invalid payload");
        return NULL;
    }
    uint8_t *code_copy = NULL;
    size_t code_len = 0;
    if (read_byte_array(env, code_bin, &code_copy, &code_len) != 0) {
        fd_secure_zero(payload_copy, payload_len);
        free(payload_copy);
        (*env)->ReleaseStringUTFChars(env, package_name, package_chars);
        throw_illegal_state(env, "Invalid code blob");
        return NULL;
    }

    uint8_t seed[FD_SEED_LEN];
    decode_seed(seed);
    uint8_t *skeleton = NULL;
    size_t skeleton_len = 0;
    int rc = fd_fdm2_decrypt(seed, sizeof(seed), package_chars,
                             payload_copy, payload_len,
                             &skeleton, &skeleton_len);
    fd_secure_zero(seed, sizeof(seed));
    fd_secure_zero(payload_copy, payload_len);
    free(payload_copy);
    payload_copy = NULL;

    if (rc != FD_FDM2_OK || skeleton == NULL || skeleton_len == 0) {
        if (skeleton != NULL) {
            fd_secure_zero(skeleton, skeleton_len);
            free(skeleton);
        }
        if (code_copy != NULL) {
            fd_secure_zero(code_copy, code_len);
            free(code_copy);
        }
        (*env)->ReleaseStringUTFChars(env, package_name, package_chars);
        throw_illegal_state(env, "Skeleton payload verification failed");
        return NULL;
    }
    if (fd_fdc4_validate(code_copy, code_len) != FD_FDC4_OK) {
        fd_secure_zero(skeleton, skeleton_len);
        free(skeleton);
        fd_secure_zero(code_copy, code_len);
        free(code_copy);
        (*env)->ReleaseStringUTFChars(env, package_name, package_chars);
        throw_illegal_state(env, "Code blob format invalid");
        return NULL;
    }

    if (g_skeleton != NULL) {
        fd_secure_zero(g_skeleton, g_skeleton_len);
        free(g_skeleton);
    }
    if (g_code_bin != NULL) {
        fd_secure_zero(g_code_bin, g_code_bin_len);
        free(g_code_bin);
    }
    g_skeleton = skeleton;
    g_skeleton_len = skeleton_len;
    g_code_bin = code_copy;
    g_code_bin_len = code_len;
    memcpy(g_package, package_chars, package_len);
    g_package[package_len] = '\0';
    (*env)->ReleaseStringUTFChars(env, package_name, package_chars);

    fd_secure_zero(g_intermediate, sizeof(g_intermediate));
    g_intermediate_len = 0;
    g_intermediate_ready = 0;

    jobject buffer = (*env)->NewDirectByteBuffer(env, g_skeleton, (jlong)g_skeleton_len);
    if (buffer == NULL) {
        throw_illegal_state(env, "Failed to create skeleton buffer");
        return NULL;
    }
    return buffer;
}

static jboolean native_is_protected_class(JNIEnv *env, jclass clazz, jstring descriptor) {
    (void)clazz;
    if (descriptor == NULL || g_code_bin == NULL || g_code_bin_len == 0) {
        return JNI_FALSE;
    }
    const char *desc_chars = (*env)->GetStringUTFChars(env, descriptor, NULL);
    if (desc_chars == NULL) {
        return JNI_FALSE;
    }
    jboolean result = fd_fdc4_contains_class(g_code_bin, g_code_bin_len, desc_chars)
                          ? JNI_TRUE
                          : JNI_FALSE;
    (*env)->ReleaseStringUTFChars(env, descriptor, desc_chars);
    return result;
}

static jboolean native_has_method(JNIEnv *env, jclass clazz,
                                  jstring descriptor, jstring method_name) {
    (void)clazz;
    if (descriptor == NULL || method_name == NULL ||
        g_code_bin == NULL || g_code_bin_len == 0) {
        return JNI_FALSE;
    }
    const char *desc_chars = (*env)->GetStringUTFChars(env, descriptor, NULL);
    if (desc_chars == NULL) {
        return JNI_FALSE;
    }
    const char *name_chars = (*env)->GetStringUTFChars(env, method_name, NULL);
    if (name_chars == NULL) {
        (*env)->ReleaseStringUTFChars(env, descriptor, desc_chars);
        return JNI_FALSE;
    }
    jboolean result = fd_fdc4_contains(g_code_bin, g_code_bin_len, desc_chars, name_chars)
                          ? JNI_TRUE
                          : JNI_FALSE;
    (*env)->ReleaseStringUTFChars(env, method_name, name_chars);
    (*env)->ReleaseStringUTFChars(env, descriptor, desc_chars);
    return result;
}

static jobject native_restore_method_dex(JNIEnv *env, jclass clazz,
                                         jstring descriptor, jstring method_name) {
    (void)clazz;
    if (descriptor == NULL || method_name == NULL || g_skeleton == NULL || g_code_bin == NULL) {
        throw_illegal_state(env, "Shell not initialized");
        return NULL;
    }
    const char *desc_chars = (*env)->GetStringUTFChars(env, descriptor, NULL);
    if (desc_chars == NULL) {
        return NULL;
    }
    const char *name_chars = (*env)->GetStringUTFChars(env, method_name, NULL);
    if (name_chars == NULL) {
        (*env)->ReleaseStringUTFChars(env, descriptor, desc_chars);
        return NULL;
    }

    uint8_t seed[FD_SEED_LEN];
    decode_seed(seed);
    uint8_t *record = NULL;
    size_t record_len = 0;
    int rc = fd_fdc4_decrypt_method(g_code_bin, g_code_bin_len, seed, sizeof(seed),
                                    g_package, desc_chars, name_chars, &record, &record_len);
    fd_secure_zero(seed, sizeof(seed));
    (*env)->ReleaseStringUTFChars(env, method_name, name_chars);
    (*env)->ReleaseStringUTFChars(env, descriptor, desc_chars);

    if (rc == FD_FDC4_ERR_NOT_FOUND) {
        return NULL;
    }
    if (rc != FD_FDC4_OK || record == NULL || record_len == 0) {
        throw_illegal_state(env, "Failed to decrypt method code");
        return NULL;
    }

    uint8_t *dex_copy = (uint8_t *)malloc(g_skeleton_len);
    if (dex_copy == NULL) {
        fd_secure_zero(record, record_len);
        free(record);
        throw_illegal_state(env, "Out of memory");
        return NULL;
    }
    memcpy(dex_copy, g_skeleton, g_skeleton_len);

    int apply_rc = apply_method_record(dex_copy, g_skeleton_len, record, record_len);
    fd_secure_zero(record, record_len);
    free(record);
    if (apply_rc != 0) {
        fd_secure_zero(dex_copy, g_skeleton_len);
        free(dex_copy);
        throw_illegal_state(env, "Invalid method code record");
        return NULL;
    }

    if (track_restored_buffer(dex_copy, g_skeleton_len) != 0) {
        fd_secure_zero(dex_copy, g_skeleton_len);
        free(dex_copy);
        throw_illegal_state(env, "Out of memory");
        return NULL;
    }

    jobject buffer = (*env)->NewDirectByteBuffer(env, dex_copy, (jlong)g_skeleton_len);
    if (buffer == NULL) {
        throw_illegal_state(env, "Failed to create method dex buffer");
        return NULL;
    }
    return buffer;
}

static void native_store_intermediate(JNIEnv *env, jclass clazz, jbyteArray data) {
    (void)clazz;
    if (data == NULL) {
        throw_illegal_state(env, "Null intermediate data");
        return;
    }
    jsize len = (*env)->GetArrayLength(env, data);
    if (len <= 0 || (size_t)len > FD_MAX_INTERMEDIATE) {
        throw_illegal_state(env, "Invalid intermediate length");
        return;
    }
    uint8_t temp[FD_MAX_INTERMEDIATE];
    (*env)->GetByteArrayRegion(env, data, 0, len, (jbyte *)temp);
    if ((*env)->ExceptionCheck(env)) {
        fd_secure_zero(temp, sizeof(temp));
        return;
    }
    fd_secure_zero(g_intermediate, sizeof(g_intermediate));
    memcpy(g_intermediate, temp, (size_t)len);
    g_intermediate_len = (size_t)len;
    g_intermediate_ready = 1;
    fd_secure_zero(temp, sizeof(temp));
}

static jbyteArray native_take_intermediate(JNIEnv *env, jclass clazz) {
    (void)clazz;
    if (!g_intermediate_ready || g_intermediate_len == 0) {
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)g_intermediate_len);
    if (out == NULL) {
        fd_secure_zero(g_intermediate, sizeof(g_intermediate));
        g_intermediate_len = 0;
        g_intermediate_ready = 0;
        return NULL;
    }
    (*env)->SetByteArrayRegion(env, out, 0, (jsize)g_intermediate_len,
                               (const jbyte *)g_intermediate);
    jboolean failed = (*env)->ExceptionCheck(env);
    // 取出即清零 Native 缓冲区，由调用方使用返回的 Java 拷贝并在用完后清零
    fd_secure_zero(g_intermediate, sizeof(g_intermediate));
    g_intermediate_len = 0;
    g_intermediate_ready = 0;
    if (failed) {
        return NULL;
    }
    return out;
}

static const JNINativeMethod FD_NATIVE_METHODS[] = {
    {
        "nativeInit",
        "([B[BLjava/lang/String;)Ljava/nio/ByteBuffer;",
        (void *)native_init,
    },
    {
        "nativeIsProtectedClass",
        "(Ljava/lang/String;)Z",
        (void *)native_is_protected_class,
    },
    {
        "nativeHasMethod",
        "(Ljava/lang/String;Ljava/lang/String;)Z",
        (void *)native_has_method,
    },
    {
        "nativeRestoreMethodDex",
        "(Ljava/lang/String;Ljava/lang/String;)Ljava/nio/ByteBuffer;",
        (void *)native_restore_method_dex,
    },
    {
        "nativeStoreIntermediate",
        "([B)V",
        (void *)native_store_intermediate,
    },
    {
        "nativeTakeIntermediate",
        "()[B",
        (void *)native_take_intermediate,
    },
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass clazz = (*env)->FindClass(env, "com/unpackeragent/flagdemo/level4/shell/PayloadLoader");
    if (clazz == NULL) {
        return JNI_ERR;
    }
    if ((*env)->RegisterNatives(env, clazz, FD_NATIVE_METHODS,
                                (jint)(sizeof(FD_NATIVE_METHODS) / sizeof(FD_NATIVE_METHODS[0]))) != JNI_OK) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    if (g_skeleton != NULL) {
        fd_secure_zero(g_skeleton, g_skeleton_len);
        free(g_skeleton);
        g_skeleton = NULL;
        g_skeleton_len = 0;
    }
    if (g_code_bin != NULL) {
        fd_secure_zero(g_code_bin, g_code_bin_len);
        free(g_code_bin);
        g_code_bin = NULL;
        g_code_bin_len = 0;
    }
    for (size_t i = 0; i < g_restored_count; ++i) {
        if (g_restored[i].data != NULL) {
            fd_secure_zero(g_restored[i].data, g_restored[i].len);
            free(g_restored[i].data);
        }
    }
    free(g_restored);
    g_restored = NULL;
    g_restored_count = 0;
    g_restored_cap = 0;
    fd_secure_zero(g_intermediate, sizeof(g_intermediate));
    g_intermediate_len = 0;
    g_intermediate_ready = 0;
}
