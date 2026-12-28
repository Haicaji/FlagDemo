#include <jni.h>
#include <stdint.h>
#include <string.h>

#include "vm_runtime.h"
#include "vmp_program.h"
#include "vmp_methods.h"

#define FD_VM_HEADER_SIZE 18u
#define FD_VM_METHOD_ENTRY_SIZE 18u
#define FD_VM_MAX_REGS 64u
#define FD_VM_MAX_ARGS 16u

#define FD_VM_OP_NOP 0x00u
#define FD_VM_OP_CONST_STRING 0x01u
#define FD_VM_OP_CONST_I32 0x02u
#define FD_VM_OP_SGET_OBJECT 0x03u
#define FD_VM_OP_NEW_INSTANCE 0x04u
#define FD_VM_OP_MOVE 0x05u
#define FD_VM_OP_INVOKE_STATIC 0x10u
#define FD_VM_OP_INVOKE_VIRTUAL 0x11u
#define FD_VM_OP_INVOKE_DIRECT 0x12u
#define FD_VM_OP_MOVE_RESULT_OBJECT 0x20u
#define FD_VM_OP_MOVE_RESULT_I32 0x21u
#define FD_VM_OP_RETURN 0x30u
#define FD_VM_OP_RETURN_VOID 0x31u

#define FD_VM_FAIL_IF_EXC(env) \
    do { \
        if ((*env)->ExceptionCheck(env)) { \
            return -1; \
        } \
    } while (0)

typedef struct {
    uint16_t method_count;
    uint16_t string_count;
    uint16_t class_count;
    uint16_t method_ref_count;
    uint16_t field_ref_count;
    uint32_t strings_off;
    uint32_t classes_off;
    uint32_t method_refs_off;
    uint32_t fields_off;
    uint32_t table_off;
} fd_vm_view;

static uint16_t fd_vm_u16(const uint8_t *data) {
    return (uint16_t)((uint16_t)data[0] | ((uint16_t)data[1] << 8));
}

static uint32_t fd_vm_u32(const uint8_t *data) {
    return (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

static int fd_vm_parse_view(fd_vm_view *view) {
    const uint8_t *blob = fd_vmp_blob;
    if (FD_VMP_BLOB_LEN < FD_VM_HEADER_SIZE) {
        return -1;
    }
    if (memcmp(blob, "FVMP", 4) != 0 || blob[4] != 1u || blob[5] != 0u) {
        return -1;
    }
    view->method_count = fd_vm_u16(blob + 6);
    view->string_count = fd_vm_u16(blob + 8);
    view->class_count = fd_vm_u16(blob + 10);
    view->method_ref_count = fd_vm_u16(blob + 12);
    view->field_ref_count = fd_vm_u16(blob + 14);
    if (fd_vm_u16(blob + 16) != 0u) {
        return -1;
    }

    uint32_t off = FD_VM_HEADER_SIZE;
    view->strings_off = off;
    for (uint16_t i = 0; i < view->string_count; ++i) {
        if ((size_t)off + 2u > FD_VMP_BLOB_LEN) {
            return -1;
        }
        uint16_t len = fd_vm_u16(blob + off);
        off += 2u;
        if ((size_t)off + (size_t)len + 1u > FD_VMP_BLOB_LEN) {
            return -1;
        }
        if (blob[off + len] != 0u) {
            return -1;
        }
        off += (uint32_t)len + 1u;
    }
    view->classes_off = off;
    off += (uint32_t)view->class_count * 2u;
    view->method_refs_off = off;
    off += (uint32_t)view->method_ref_count * 6u;
    view->fields_off = off;
    off += (uint32_t)view->field_ref_count * 6u;
    view->table_off = off;
    off += (uint32_t)view->method_count * FD_VM_METHOD_ENTRY_SIZE;
    if ((size_t)off > FD_VMP_BLOB_LEN) {
        return -1;
    }
    return 0;
}

static const char *fd_vm_string(const fd_vm_view *view, uint16_t index) {
    if (index >= view->string_count) {
        return NULL;
    }
    uint32_t off = view->strings_off;
    const uint8_t *blob = fd_vmp_blob;
    for (uint16_t i = 0; i < view->string_count; ++i) {
        if ((size_t)off + 2u > FD_VMP_BLOB_LEN) {
            return NULL;
        }
        uint16_t len = fd_vm_u16(blob + off);
        const char *text = (const char *)(blob + off + 2u);
        if ((size_t)off + 2u + (size_t)len + 1u > FD_VMP_BLOB_LEN) {
            return NULL;
        }
        if (i == index) {
            return text;
        }
        off += 2u + (uint32_t)len + 1u;
    }
    return NULL;
}

static const char *fd_vm_class_name(const fd_vm_view *view, uint16_t class_idx) {
    if (class_idx >= view->class_count) {
        return NULL;
    }
    uint32_t off = view->classes_off + (uint32_t)class_idx * 2u;
    if ((size_t)off + 2u > FD_VMP_BLOB_LEN) {
        return NULL;
    }
    uint16_t str_idx = fd_vm_u16(fd_vmp_blob + off);
    return fd_vm_string(view, str_idx);
}

static int fd_vm_method_ref(const fd_vm_view *view, uint16_t index,
                            uint16_t *class_idx, uint16_t *name_idx, uint16_t *sig_idx) {
    if (index >= view->method_ref_count) {
        return -1;
    }
    uint32_t off = view->method_refs_off + (uint32_t)index * 6u;
    if ((size_t)off + 6u > FD_VMP_BLOB_LEN) {
        return -1;
    }
    const uint8_t *p = fd_vmp_blob + off;
    *class_idx = fd_vm_u16(p);
    *name_idx = fd_vm_u16(p + 2);
    *sig_idx = fd_vm_u16(p + 4);
    return 0;
}

static int fd_vm_field_ref(const fd_vm_view *view, uint16_t index,
                           uint16_t *class_idx, uint16_t *name_idx, uint16_t *type_idx) {
    if (index >= view->field_ref_count) {
        return -1;
    }
    uint32_t off = view->fields_off + (uint32_t)index * 6u;
    if ((size_t)off + 6u > FD_VMP_BLOB_LEN) {
        return -1;
    }
    const uint8_t *p = fd_vmp_blob + off;
    *class_idx = fd_vm_u16(p);
    *name_idx = fd_vm_u16(p + 2);
    *type_idx = fd_vm_u16(p + 4);
    return 0;
}

static int fd_vm_method_entry(const fd_vm_view *view, uint16_t index,
                              uint16_t *registers_size, uint16_t *ins_size,
                              uint32_t *code_off, uint32_t *code_size) {
    if (index >= view->method_count) {
        return -1;
    }
    uint32_t off = view->table_off + (uint32_t)index * FD_VM_METHOD_ENTRY_SIZE;
    if ((size_t)off + FD_VM_METHOD_ENTRY_SIZE > FD_VMP_BLOB_LEN) {
        return -1;
    }
    const uint8_t *p = fd_vmp_blob + off;
    *registers_size = fd_vm_u16(p + 6);
    *ins_size = fd_vm_u16(p + 8);
    *code_off = fd_vm_u32(p + 10);
    *code_size = fd_vm_u32(p + 14);
    if ((uint64_t)*code_off + (uint64_t)*code_size > FD_VMP_BLOB_LEN) {
        return -1;
    }
    return 0;
}

static const char *fd_vm_next_type(const char *p, char *kind) {
    if (p == NULL || *p == '\0') {
        return NULL;
    }
    if (*p == '[') {
        while (*p == '[') {
            p++;
        }
        if (*p == 'L') {
            while (*p != ';' && *p != '\0') {
                p++;
            }
            if (*p == ';') {
                p++;
            }
        } else if (*p != '\0') {
            p++;
        }
        *kind = 'L';
        return p;
    }
    if (*p == 'L') {
        while (*p != ';' && *p != '\0') {
            p++;
        }
        if (*p == ';') {
            p++;
        }
        *kind = 'L';
        return p;
    }
    *kind = *p;
    return p + 1;
}

static char fd_vm_return_kind(const char *sig) {
    if (sig == NULL) {
        return '\0';
    }
    const char *close = strchr(sig, ')');
    if (close == NULL) {
        return '\0';
    }
    close++;
    if (*close == '[' || *close == 'L') {
        return 'L';
    }
    return *close;
}

static int fd_vm_fill_args(const char *sig, const jvalue *regs, uint16_t registers_size,
                           const uint8_t *arg_regs, int provided_args, jvalue *out_args) {
    if (sig == NULL || sig[0] != '(') {
        return -1;
    }
    if (provided_args < 0 || (unsigned int)provided_args > FD_VM_MAX_ARGS) {
        return -1;
    }
    const char *p = sig + 1;
    int count = 0;
    while (*p != ')' && *p != '\0') {
        if (count >= provided_args) {
            return -1;
        }
        char kind = '\0';
        p = fd_vm_next_type(p, &kind);
        if (p == NULL) {
            return -1;
        }
        uint8_t reg = arg_regs[count];
        if (reg >= registers_size) {
            return -1;
        }
        switch (kind) {
            case 'L':
                out_args[count].l = regs[reg].l;
                break;
            case 'Z':
                out_args[count].z = (jboolean)regs[reg].i;
                break;
            case 'B':
                out_args[count].b = (jbyte)regs[reg].i;
                break;
            case 'C':
                out_args[count].c = (jchar)regs[reg].i;
                break;
            case 'S':
                out_args[count].s = (jshort)regs[reg].i;
                break;
            case 'I':
                out_args[count].i = regs[reg].i;
                break;
            case 'F':
                out_args[count].f = regs[reg].f;
                break;
            default:
                return -1;
        }
        count++;
    }
    if (*p != ')' || count != provided_args) {
        return -1;
    }
    return 0;
}

static int fd_vm_call_static(JNIEnv *env, jclass cls, jmethodID mid,
                             char ret_kind, const jvalue *args, jvalue *ret) {
    switch (ret_kind) {
        case 'V':
            (*env)->CallStaticVoidMethodA(env, cls, mid, args);
            break;
        case 'L':
            ret->l = (*env)->CallStaticObjectMethodA(env, cls, mid, args);
            break;
        case 'Z':
            ret->i = (jint)(*env)->CallStaticBooleanMethodA(env, cls, mid, args);
            break;
        case 'B':
            ret->i = (jint)(*env)->CallStaticByteMethodA(env, cls, mid, args);
            break;
        case 'C':
            ret->i = (jint)(*env)->CallStaticCharMethodA(env, cls, mid, args);
            break;
        case 'S':
            ret->i = (jint)(*env)->CallStaticShortMethodA(env, cls, mid, args);
            break;
        case 'I':
            ret->i = (*env)->CallStaticIntMethodA(env, cls, mid, args);
            break;
        case 'J':
            ret->j = (*env)->CallStaticLongMethodA(env, cls, mid, args);
            break;
        case 'F':
            ret->f = (*env)->CallStaticFloatMethodA(env, cls, mid, args);
            break;
        case 'D':
            ret->d = (*env)->CallStaticDoubleMethodA(env, cls, mid, args);
            break;
        default:
            return -1;
    }
    return 0;
}

static int fd_vm_call_virtual(JNIEnv *env, jobject recv, jmethodID mid,
                              char ret_kind, const jvalue *args, jvalue *ret) {
    switch (ret_kind) {
        case 'V':
            (*env)->CallVoidMethodA(env, recv, mid, args);
            break;
        case 'L':
            ret->l = (*env)->CallObjectMethodA(env, recv, mid, args);
            break;
        case 'Z':
            ret->i = (jint)(*env)->CallBooleanMethodA(env, recv, mid, args);
            break;
        case 'B':
            ret->i = (jint)(*env)->CallByteMethodA(env, recv, mid, args);
            break;
        case 'C':
            ret->i = (jint)(*env)->CallCharMethodA(env, recv, mid, args);
            break;
        case 'S':
            ret->i = (jint)(*env)->CallShortMethodA(env, recv, mid, args);
            break;
        case 'I':
            ret->i = (*env)->CallIntMethodA(env, recv, mid, args);
            break;
        case 'J':
            ret->j = (*env)->CallLongMethodA(env, recv, mid, args);
            break;
        case 'F':
            ret->f = (*env)->CallFloatMethodA(env, recv, mid, args);
            break;
        case 'D':
            ret->d = (*env)->CallDoubleMethodA(env, recv, mid, args);
            break;
        default:
            return -1;
    }
    return 0;
}

int fd_vm_execute(JNIEnv *env, uint16_t method_idx,
                  const jvalue *args, size_t arg_count, jvalue *out_result) {
    if (env == NULL || out_result == NULL) {
        return -1;
    }
    fd_vm_view view;
    if (fd_vm_parse_view(&view) != 0) {
        return -1;
    }
    uint16_t registers_size = 0;
    uint16_t ins_size = 0;
    uint32_t code_off = 0;
    uint32_t code_size = 0;
    if (fd_vm_method_entry(&view, method_idx, &registers_size, &ins_size,
                           &code_off, &code_size) != 0) {
        return -1;
    }
    if (registers_size == 0 || registers_size > FD_VM_MAX_REGS) {
        return -1;
    }
    if (arg_count != (size_t)ins_size || ins_size > registers_size) {
        return -1;
    }
    if (args == NULL && arg_count != 0) {
        return -1;
    }

    jvalue regs[FD_VM_MAX_REGS];
    jclass pending[FD_VM_MAX_REGS];
    memset(regs, 0, sizeof(regs));
    memset(pending, 0, sizeof(pending));
    memset(out_result, 0, sizeof(*out_result));

    uint32_t arg_base = (uint32_t)registers_size - (uint32_t)ins_size;
    for (size_t i = 0; i < arg_count; ++i) {
        regs[arg_base + (uint32_t)i] = args[i];
    }

    jvalue ret;
    memset(&ret, 0, sizeof(ret));
    const uint8_t *pc = fd_vmp_blob + code_off;
    const uint8_t *end = pc + code_size;

    while (pc < end) {
        uint8_t op = *pc++;
        switch (op) {
            case FD_VM_OP_NOP:
                break;

            case FD_VM_OP_MOVE: {
                if ((size_t)(end - pc) < 2u) {
                    return -1;
                }
                uint8_t dst = pc[0];
                uint8_t src = pc[1];
                pc += 2;
                if (dst >= registers_size || src >= registers_size) {
                    return -1;
                }
                regs[dst] = regs[src];
                break;
            }

            case FD_VM_OP_CONST_I32: {
                if ((size_t)(end - pc) < 5u) {
                    return -1;
                }
                uint8_t dst = pc[0];
                int32_t imm = (int32_t)fd_vm_u32(pc + 1);
                pc += 5;
                if (dst >= registers_size) {
                    return -1;
                }
                regs[dst].i = (jint)imm;
                break;
            }

            case FD_VM_OP_CONST_STRING: {
                if ((size_t)(end - pc) < 3u) {
                    return -1;
                }
                uint8_t dst = pc[0];
                uint16_t str_idx = fd_vm_u16(pc + 1);
                pc += 3;
                if (dst >= registers_size) {
                    return -1;
                }
                const char *text = fd_vm_string(&view, str_idx);
                if (text == NULL) {
                    return -1;
                }
                regs[dst].l = (*env)->NewStringUTF(env, text);
                FD_VM_FAIL_IF_EXC(env);
                break;
            }

            case FD_VM_OP_SGET_OBJECT: {
                if ((size_t)(end - pc) < 3u) {
                    return -1;
                }
                uint8_t dst = pc[0];
                uint16_t field_idx = fd_vm_u16(pc + 1);
                pc += 3;
                if (dst >= registers_size) {
                    return -1;
                }
                uint16_t class_idx = 0, name_idx = 0, type_idx = 0;
                if (fd_vm_field_ref(&view, field_idx, &class_idx, &name_idx, &type_idx) != 0) {
                    return -1;
                }
                const char *class_name = fd_vm_class_name(&view, class_idx);
                const char *field_name = fd_vm_string(&view, name_idx);
                const char *field_type = fd_vm_string(&view, type_idx);
                if (class_name == NULL || field_name == NULL || field_type == NULL) {
                    return -1;
                }
                jclass cls = (*env)->FindClass(env, class_name);
                if (cls == NULL) {
                    return -1;
                }
                jfieldID fid = (*env)->GetStaticFieldID(env, cls, field_name, field_type);
                if (fid == NULL) {
                    return -1;
                }
                regs[dst].l = (*env)->GetStaticObjectField(env, cls, fid);
                FD_VM_FAIL_IF_EXC(env);
                break;
            }

            case FD_VM_OP_NEW_INSTANCE: {
                if ((size_t)(end - pc) < 3u) {
                    return -1;
                }
                uint8_t dst = pc[0];
                uint16_t class_idx = fd_vm_u16(pc + 1);
                pc += 3;
                if (dst >= registers_size) {
                    return -1;
                }
                const char *class_name = fd_vm_class_name(&view, class_idx);
                if (class_name == NULL) {
                    return -1;
                }
                jclass cls = (*env)->FindClass(env, class_name);
                if (cls == NULL) {
                    return -1;
                }
                pending[dst] = cls;
                break;
            }

            case FD_VM_OP_INVOKE_STATIC:
            case FD_VM_OP_INVOKE_VIRTUAL:
            case FD_VM_OP_INVOKE_DIRECT: {
                if ((size_t)(end - pc) < 3u) {
                    return -1;
                }
                uint8_t argc = pc[0];
                uint16_t method_ref_idx = fd_vm_u16(pc + 1);
                const uint8_t *arg_regs = pc + 3;
                if ((size_t)(end - pc) < (size_t)3u + (size_t)argc) {
                    return -1;
                }
                pc += (size_t)3u + (size_t)argc;
                if (argc > FD_VM_MAX_ARGS) {
                    return -1;
                }
                uint16_t class_idx = 0, name_idx = 0, sig_idx = 0;
                if (fd_vm_method_ref(&view, method_ref_idx, &class_idx, &name_idx, &sig_idx) != 0) {
                    return -1;
                }
                const char *class_name = fd_vm_class_name(&view, class_idx);
                const char *name = fd_vm_string(&view, name_idx);
                const char *sig = fd_vm_string(&view, sig_idx);
                if (class_name == NULL || name == NULL || sig == NULL) {
                    return -1;
                }
                char ret_kind = fd_vm_return_kind(sig);
                jvalue call_args[FD_VM_MAX_ARGS];
                memset(call_args, 0, sizeof(call_args));
                memset(&ret, 0, sizeof(ret));

                if (op == FD_VM_OP_INVOKE_STATIC) {
                    if (fd_vm_fill_args(sig, regs, registers_size, arg_regs,
                                        (int)argc, call_args) != 0) {
                        return -1;
                    }
                    jclass cls = (*env)->FindClass(env, class_name);
                    if (cls == NULL) {
                        return -1;
                    }
                    jmethodID mid = (*env)->GetStaticMethodID(env, cls, name, sig);
                    if (mid == NULL) {
                        return -1;
                    }
                    if (fd_vm_call_static(env, cls, mid, ret_kind, call_args, &ret) != 0) {
                        return -1;
                    }
                    FD_VM_FAIL_IF_EXC(env);
                } else if (op == FD_VM_OP_INVOKE_VIRTUAL) {
                    if (argc < 1u || arg_regs[0] >= registers_size) {
                        return -1;
                    }
                    jobject recv = regs[arg_regs[0]].l;
                    if (fd_vm_fill_args(sig, regs, registers_size, arg_regs + 1,
                                        (int)(argc - 1u), call_args) != 0) {
                        return -1;
                    }
                    jclass cls = (*env)->GetObjectClass(env, recv);
                    if (cls == NULL) {
                        return -1;
                    }
                    jmethodID mid = (*env)->GetMethodID(env, cls, name, sig);
                    if (mid == NULL) {
                        return -1;
                    }
                    if (fd_vm_call_virtual(env, recv, mid, ret_kind, call_args, &ret) != 0) {
                        return -1;
                    }
                    FD_VM_FAIL_IF_EXC(env);
                } else {
                    if (argc < 1u || arg_regs[0] >= registers_size) {
                        return -1;
                    }
                    jclass cls = pending[arg_regs[0]];
                    if (cls == NULL) {
                        return -1;
                    }
                    if (fd_vm_fill_args(sig, regs, registers_size, arg_regs + 1,
                                        (int)(argc - 1u), call_args) != 0) {
                        return -1;
                    }
                    jmethodID mid = (*env)->GetMethodID(env, cls, name, sig);
                    if (mid == NULL) {
                        return -1;
                    }
                    jobject obj = (*env)->NewObjectA(env, cls, mid, call_args);
                    FD_VM_FAIL_IF_EXC(env);
                    pending[arg_regs[0]] = NULL;
                    regs[arg_regs[0]].l = obj;
                }
                break;
            }

            case FD_VM_OP_MOVE_RESULT_OBJECT: {
                if ((size_t)(end - pc) < 1u) {
                    return -1;
                }
                uint8_t dst = *pc++;
                if (dst >= registers_size) {
                    return -1;
                }
                regs[dst].l = ret.l;
                break;
            }

            case FD_VM_OP_MOVE_RESULT_I32: {
                if ((size_t)(end - pc) < 1u) {
                    return -1;
                }
                uint8_t dst = *pc++;
                if (dst >= registers_size) {
                    return -1;
                }
                regs[dst].i = ret.i;
                break;
            }

            case FD_VM_OP_RETURN: {
                if ((size_t)(end - pc) < 1u) {
                    return -1;
                }
                uint8_t reg = *pc++;
                if (reg >= registers_size) {
                    return -1;
                }
                *out_result = regs[reg];
                return 0;
            }

            case FD_VM_OP_RETURN_VOID: {
                memset(out_result, 0, sizeof(*out_result));
                return 0;
            }

            default:
                return -1;
        }
    }
    return -1;
}
