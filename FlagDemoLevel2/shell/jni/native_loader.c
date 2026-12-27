#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "fdm2.h"
#include "shell_config.h"

#define FD_SEED_LEN (FD_SEED_A_LEN + FD_SEED_B_LEN)

static uint8_t *g_dex_memory = NULL;
static size_t g_dex_memory_len = 0;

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

static jobject native_load_dex(JNIEnv *env, jclass clazz, jbyteArray payload, jstring package_name) {
    (void)clazz;

    if (payload == NULL || package_name == NULL) {
        throw_illegal_state(env, "Invalid payload arguments");
        return NULL;
    }

    jsize payload_size = (*env)->GetArrayLength(env, payload);
    if (payload_size <= 0) {
        throw_illegal_state(env, "Empty payload");
        return NULL;
    }

    const char *package_chars = (*env)->GetStringUTFChars(env, package_name, NULL);
    if (package_chars == NULL) {
        return NULL;
    }

    uint8_t *payload_copy = (uint8_t *)malloc((size_t)payload_size);
    if (payload_copy == NULL) {
        (*env)->ReleaseStringUTFChars(env, package_name, package_chars);
        throw_illegal_state(env, "Out of memory");
        return NULL;
    }

    (*env)->GetByteArrayRegion(env, payload, 0, payload_size, (jbyte *)payload_copy);
    if ((*env)->ExceptionCheck(env)) {
        fd_secure_zero(payload_copy, (size_t)payload_size);
        free(payload_copy);
        (*env)->ReleaseStringUTFChars(env, package_name, package_chars);
        return NULL;
    }

    uint8_t seed[FD_SEED_LEN];
    decode_seed(seed);

    uint8_t *plain = NULL;
    size_t plain_len = 0;
    int rc = fd_fdm2_decrypt(seed, sizeof(seed), package_chars,
                             payload_copy, (size_t)payload_size,
                             &plain, &plain_len);

    fd_secure_zero(seed, sizeof(seed));
    fd_secure_zero(payload_copy, (size_t)payload_size);
    free(payload_copy);
    (*env)->ReleaseStringUTFChars(env, package_name, package_chars);

    if (rc != FD_FDM2_OK || plain == NULL || plain_len == 0) {
        if (plain != NULL) {
            fd_secure_zero(plain, plain_len);
            free(plain);
        }
        throw_illegal_state(env, "Payload verification failed");
        return NULL;
    }

    jobject direct_buffer = (*env)->NewDirectByteBuffer(env, plain, (jlong)plain_len);
    if (direct_buffer == NULL) {
        fd_secure_zero(plain, plain_len);
        free(plain);
        return NULL;
    }

    // 由 Java 静态字段持有该 direct buffer 引用，这里保留指针用于卸载时清理
    g_dex_memory = plain;
    g_dex_memory_len = plain_len;
    return direct_buffer;
}

static const JNINativeMethod FD_NATIVE_METHODS[] = {
    {
        "nativeLoadDex",
        "([BLjava/lang/String;)Ljava/nio/ByteBuffer;",
        (void *)native_load_dex,
    },
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass clazz = (*env)->FindClass(env, "com/unpackeragent/flagdemo/level2/shell/PayloadLoader");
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
    if (g_dex_memory != NULL) {
        fd_secure_zero(g_dex_memory, g_dex_memory_len);
        free(g_dex_memory);
        g_dex_memory = NULL;
        g_dex_memory_len = 0;
    }
}
