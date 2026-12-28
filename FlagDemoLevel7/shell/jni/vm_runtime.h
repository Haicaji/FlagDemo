#ifndef FLAGDEMO_VM_RUNTIME_H
#define FLAGDEMO_VM_RUNTIME_H

#include <jni.h>
#include <stdint.h>

/*
 * 执行 FVMP blob 中的第 method_idx 个受保护方法：
 * - args 为静态方法参数（仅支持单 word 参数：对象引用与 32 位基本类型）；
 * - 成功返回 0 并把返回值写入 out_result，失败返回非 0（JNI 异常保持挂起）。
 */
int fd_vm_execute(JNIEnv *env, uint16_t method_idx,
                  const jvalue *args, size_t arg_count, jvalue *out_result);

#endif /* FLAGDEMO_VM_RUNTIME_H */
