#!/usr/bin/env python3
"""FlagDemoLevel6 专用 DEX2C 转换器：Dalvik 字节码 -> JNI C 代码 + native 桩 Java 源码。

只支持 FlagDemo 需要的 Dalvik 指令子集：
  const/4, const/16, const, const/high16, const-string, const-string/jumbo,
  move / move-object 系列, move-result / move-result-wide / move-result-object,
  return / return-wide / return-object / return-void, nop,
  new-instance, invoke-virtual / invoke-static / invoke-direct / invoke-interface,
  invoke-*/range, sget-object, check-cast。

不支持异常表（try/catch）、分支、算术、数组访问、字段写入、宽常量等指令；
遇到不支持的指令直接报错，避免生成语义错误的 C 代码。
"""

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


class DexParseError(Exception):
    pass


class TranslateError(Exception):
    pass


# ---------------------------------------------------------------------------
# DEX 基础解析（仅标准库）
# ---------------------------------------------------------------------------


def _u16(data, off):
    if off < 0 or off + 2 > len(data):
        raise DexParseError(f"u16 越界: {off:#x}")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    if off < 0 or off + 4 > len(data):
        raise DexParseError(f"u32 越界: {off:#x}")
    return struct.unpack_from("<I", data, off)[0]


def read_uleb128(data, pos):
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise DexParseError("uleb128 截断")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
    raise DexParseError("uleb128 过长")


def read_sleb128(data, pos):
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise DexParseError("sleb128 截断")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if (byte & 0x80) == 0:
            if shift < 32 and (byte & 0x40):
                result |= -(1 << shift)
            return result, pos
    raise DexParseError("sleb128 过长")


class DexFile:
    def __init__(self, data):
        if len(data) < 112 or data[:4] != b"dex\n" or data[7] != 0:
            raise DexParseError("不是合法 DEX（magic 错误）")
        self.data = data
        self.string_ids_size = _u32(data, 56)
        self.string_ids_off = _u32(data, 60)
        self.type_ids_size = _u32(data, 64)
        self.type_ids_off = _u32(data, 68)
        self.proto_ids_size = _u32(data, 72)
        self.proto_ids_off = _u32(data, 76)
        self.field_ids_size = _u32(data, 80)
        self.field_ids_off = _u32(data, 84)
        self.method_ids_size = _u32(data, 88)
        self.method_ids_off = _u32(data, 92)
        self.class_defs_size = _u32(data, 96)
        self.class_defs_off = _u32(data, 100)
        self._strings = None

    def string_bytes(self, idx):
        if self._strings is None:
            strings = []
            for i in range(self.string_ids_size):
                str_data_off = _u32(self.data, self.string_ids_off + i * 4)
                _, pos = read_uleb128(self.data, str_data_off)
                end = self.data.find(b"\x00", pos)
                if end < 0:
                    raise DexParseError("string_data_item 缺少结尾 NUL")
                strings.append(bytes(self.data[pos:end]))
            self._strings = strings
        if idx < 0 or idx >= len(self._strings):
            raise DexParseError(f"string_idx 越界: {idx}")
        return self._strings[idx]

    def string(self, idx):
        return self.string_bytes(idx).decode("utf-8", errors="replace")

    def type_descriptor(self, type_idx):
        if type_idx < 0 or type_idx >= self.type_ids_size:
            raise DexParseError(f"type_idx 越界: {type_idx}")
        return self.string(_u32(self.data, self.type_ids_off + type_idx * 4))

    def proto_info(self, proto_idx):
        if proto_idx < 0 or proto_idx >= self.proto_ids_size:
            raise DexParseError(f"proto_idx 越界: {proto_idx}")
        off = self.proto_ids_off + proto_idx * 12
        _shorty_idx, return_type_idx, params_off = struct.unpack_from("<III", self.data, off)
        return_desc = self.type_descriptor(return_type_idx)
        params = []
        if params_off:
            count = _u32(self.data, params_off)
            for i in range(count):
                params.append(self.type_descriptor(_u16(self.data, params_off + 4 + i * 2)))
        return return_desc, params

    def method_ref(self, method_idx):
        if method_idx < 0 or method_idx >= self.method_ids_size:
            raise DexParseError(f"method_idx 越界: {method_idx}")
        off = self.method_ids_off + method_idx * 8
        class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", self.data, off)
        return_desc, params = self.proto_info(proto_idx)
        return {
            "class": self.type_descriptor(class_idx),
            "name": self.string(name_idx),
            "return": return_desc,
            "params": params,
        }

    def field_ref(self, field_idx):
        if field_idx < 0 or field_idx >= self.field_ids_size:
            raise DexParseError(f"field_idx 越界: {field_idx}")
        off = self.field_ids_off + field_idx * 8
        class_idx, type_idx, name_idx = struct.unpack_from("<HHI", self.data, off)
        return {
            "class": self.type_descriptor(class_idx),
            "type": self.type_descriptor(type_idx),
            "name": self.string(name_idx),
        }


def parse_class_data_methods(data, class_data_off):
    pos = class_data_off
    static_fields, pos = read_uleb128(data, pos)
    instance_fields, pos = read_uleb128(data, pos)
    direct_methods, pos = read_uleb128(data, pos)
    virtual_methods, pos = read_uleb128(data, pos)

    for _ in range(static_fields + instance_fields):
        _, pos = read_uleb128(data, pos)  # field_idx_diff
        _, pos = read_uleb128(data, pos)  # access_flags

    methods = []
    for count in (direct_methods, virtual_methods):
        method_idx = 0
        for _ in range(count):
            diff, pos = read_uleb128(data, pos)
            method_idx += diff
            access_flags, pos = read_uleb128(data, pos)
            code_off, pos = read_uleb128(data, pos)
            methods.append((method_idx, access_flags, code_off))
    return methods


def parse_code_item(data, code_off):
    if code_off == 0 or code_off + 16 > len(data):
        raise DexParseError(f"code_off 越界: {code_off:#x}")
    registers_size = _u16(data, code_off)
    ins_size = _u16(data, code_off + 2)
    outs_size = _u16(data, code_off + 4)
    tries_size = _u16(data, code_off + 6)
    debug_info_off = _u32(data, code_off + 8)
    insns_size = _u32(data, code_off + 12)
    insns_off = code_off + 16
    insns_end = insns_off + insns_size * 2
    if insns_end > len(data):
        raise DexParseError(f"code_item insns 越界: {code_off:#x}")
    insns = list(struct.unpack_from(f"<{insns_size}H", data, insns_off))
    return {
        "registers_size": registers_size,
        "ins_size": ins_size,
        "outs_size": outs_size,
        "tries_size": tries_size,
        "debug_info_off": debug_info_off,
        "insns_size": insns_size,
        "insns": insns,
        "code_off": code_off,
    }


# ---------------------------------------------------------------------------
# 指令解码（FlagDemo 所需子集）
# ---------------------------------------------------------------------------


@dataclass
class Instr:
    offset: int  # 16-bit code unit offset
    op: int
    name: str
    a: int = 0
    b: int = 0
    lit: int = 0
    ref_idx: int = 0
    regs: List[int] = field(default_factory=list)
    width: int = 1


_INVOKE_OPS = {
    0x6E: ("invoke-virtual", "virtual"),
    0x6F: ("invoke-super", "super"),
    0x70: ("invoke-direct", "direct"),
    0x71: ("invoke-static", "static"),
    0x72: ("invoke-interface", "interface"),
    0x74: ("invoke-virtual/range", "virtual"),
    0x75: ("invoke-super/range", "super"),
    0x76: ("invoke-direct/range", "direct"),
    0x77: ("invoke-static/range", "static"),
    0x78: ("invoke-interface/range", "interface"),
}


def _signed(value, bits):
    sign = 1 << (bits - 1)
    mask = (1 << bits) - 1
    value &= mask
    return value - (1 << bits) if value & sign else value


def decode_instructions(insns: Sequence[int], label: str) -> List[Instr]:
    result: List[Instr] = []
    size = len(insns)
    pos = 0

    def need(units):
        if pos + units > size:
            raise TranslateError(f"{label}: 指令在 0x{pos:x} 处截断")

    while pos < size:
        u0 = insns[pos]
        op = u0 & 0xFF
        start = pos

        if u0 in (0x0100, 0x0200, 0x0300):
            raise TranslateError(f"{label}: 不支持 switch 伪指令 @0x{start:x}")
        if op == 0x00:  # nop
            result.append(Instr(start, op, "nop", width=1))
            pos += 1
        elif op in (0x01, 0x04, 0x07):  # move / move-wide / move-object (12x)
            a = (u0 >> 8) & 0xF
            b = (u0 >> 12) & 0xF
            name = {0x01: "move", 0x04: "move-wide", 0x07: "move-object"}[op]
            result.append(Instr(start, op, name, a=a, b=b, width=1))
            pos += 1
        elif op in (0x02, 0x05, 0x08):  # move/from16 (22x)
            need(2)
            a = (u0 >> 8) & 0xFF
            b = insns[pos + 1]
            name = {0x02: "move/from16", 0x05: "move-wide/from16", 0x08: "move-object/from16"}[op]
            result.append(Instr(start, op, name, a=a, b=b, width=2))
            pos += 2
        elif op in (0x03, 0x06, 0x09):  # move/16 (32x)
            need(3)
            a = insns[pos + 1]
            b = insns[pos + 2]
            name = {0x03: "move/16", 0x06: "move-wide/16", 0x09: "move-object/16"}[op]
            result.append(Instr(start, op, name, a=a, b=b, width=3))
            pos += 3
        elif op in (0x0A, 0x0B, 0x0C):  # move-result* (11x)
            a = (u0 >> 8) & 0xFF
            name = {0x0A: "move-result", 0x0B: "move-result-wide", 0x0C: "move-result-object"}[op]
            result.append(Instr(start, op, name, a=a, width=1))
            pos += 1
        elif op == 0x0D:  # move-exception (11x)
            a = (u0 >> 8) & 0xFF
            result.append(Instr(start, op, "move-exception", a=a, width=1))
            pos += 1
        elif op in (0x0E, 0x0F, 0x10, 0x11):  # return*
            name = {0x0E: "return-void", 0x0F: "return", 0x10: "return-wide", 0x11: "return-object"}[op]
            a = (u0 >> 8) & 0xFF if op != 0x0E else 0
            result.append(Instr(start, op, name, a=a, width=1))
            pos += 1
        elif op == 0x12:  # const/4 (11n)
            a = (u0 >> 8) & 0xF
            lit = _signed(u0 >> 12, 4)
            result.append(Instr(start, op, "const/4", a=a, lit=lit, width=1))
            pos += 1
        elif op == 0x13:  # const/16 (21s)
            need(2)
            a = (u0 >> 8) & 0xFF
            lit = _signed(insns[pos + 1], 16)
            result.append(Instr(start, op, "const/16", a=a, lit=lit, width=2))
            pos += 2
        elif op == 0x14:  # const (31i)
            need(3)
            a = (u0 >> 8) & 0xFF
            raw = insns[pos + 1] | (insns[pos + 2] << 16)
            lit = _signed(raw, 32)
            result.append(Instr(start, op, "const", a=a, lit=lit, width=3))
            pos += 3
        elif op == 0x15:  # const/high16 (21h)
            need(2)
            a = (u0 >> 8) & 0xFF
            raw = insns[pos + 1] << 16
            lit = _signed(raw, 32)
            result.append(Instr(start, op, "const/high16", a=a, lit=lit, width=2))
            pos += 2
        elif op == 0x1A:  # const-string (21c)
            need(2)
            a = (u0 >> 8) & 0xFF
            result.append(Instr(start, op, "const-string", a=a, ref_idx=insns[pos + 1], width=2))
            pos += 2
        elif op == 0x1B:  # const-string/jumbo (31c)
            need(3)
            a = (u0 >> 8) & 0xFF
            idx = insns[pos + 1] | (insns[pos + 2] << 16)
            result.append(Instr(start, op, "const-string/jumbo", a=a, ref_idx=idx, width=3))
            pos += 3
        elif op == 0x1F:  # check-cast (21c)
            need(2)
            a = (u0 >> 8) & 0xFF
            result.append(Instr(start, op, "check-cast", a=a, ref_idx=insns[pos + 1], width=2))
            pos += 2
        elif op == 0x22:  # new-instance (21c)
            need(2)
            a = (u0 >> 8) & 0xFF
            result.append(Instr(start, op, "new-instance", a=a, ref_idx=insns[pos + 1], width=2))
            pos += 2
        elif op == 0x62:  # sget-object (21c)
            need(2)
            a = (u0 >> 8) & 0xFF
            result.append(Instr(start, op, "sget-object", a=a, ref_idx=insns[pos + 1], width=2))
            pos += 2
        elif op in _INVOKE_OPS:
            name, kind = _INVOKE_OPS[op]
            if op < 0x74:  # 35c
                need(3)
                argc = (u0 >> 12) & 0xF
                g = (u0 >> 8) & 0xF
                method_idx = insns[pos + 1]
                u2 = insns[pos + 2]
                c = u2 & 0xF
                d = (u2 >> 4) & 0xF
                e = (u2 >> 8) & 0xF
                f = (u2 >> 12) & 0xF
                regs = [c, d, e, f, g][:argc]
                width = 3
            else:  # 3rc
                need(3)
                argc = (u0 >> 8) & 0xFF
                method_idx = insns[pos + 1]
                first = insns[pos + 2]
                regs = list(range(first, first + argc))
                width = 3
            result.append(
                Instr(start, op, name, ref_idx=method_idx, regs=regs, width=width)
            )
            pos += width
        else:
            raise TranslateError(
                f"{label}: 不支持的指令 opcode 0x{op:02x} @0x{start:x}（0x{u0:04x}）"
            )
    return result


# ---------------------------------------------------------------------------
# 类型 / C 代码生成辅助
# ---------------------------------------------------------------------------

_PRIM_C = {
    "Z": "jboolean",
    "B": "jbyte",
    "C": "jchar",
    "S": "jshort",
    "I": "jint",
    "J": "jlong",
    "F": "jfloat",
    "D": "jdouble",
}

_PRIM_JAVA = {
    "Z": "boolean",
    "B": "byte",
    "C": "char",
    "S": "short",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
    "V": "void",
}


def is_object_desc(desc: str) -> bool:
    return desc.startswith("L") or desc.startswith("[")


def c_type(desc: str) -> str:
    if desc == "V":
        return "void"
    if is_object_desc(desc):
        return "jobject"
    if desc not in _PRIM_C:
        raise TranslateError(f"未知类型描述符: {desc}")
    return _PRIM_C[desc]


def default_return_stmt(desc: str) -> str:
    if desc == "V":
        return "return;"
    if is_object_desc(desc):
        return "return NULL;"
    return "return 0;"


def java_type(desc: str) -> str:
    dims = 0
    while desc.startswith("["):
        dims += 1
        desc = desc[1:]
    if desc in _PRIM_JAVA:
        base = _PRIM_JAVA[desc]
    elif desc.startswith("L") and desc.endswith(";"):
        base = desc[1:-1].replace("/", ".")
    else:
        raise TranslateError(f"无法转换为 Java 类型: {desc}")
    return base + "[]" * dims


def internal_class_name(desc: str) -> str:
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1]
    raise TranslateError(f"不是类描述符: {desc}")


def jni_method_signature(params: Sequence[str], ret: str) -> str:
    return "(" + "".join(params) + ")" + ret


def jni_mangled_escape(name: str) -> str:
    out = []
    for ch in name:
        if ch.isalnum():
            out.append(ch)
        elif ch == "/":
            out.append("_")
        elif ch == ".":
            out.append("_")
        elif ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        else:
            # 低位字符用 _0xxxx 形式，JNI 规范要求小写十六进制
            out.append(f"_0{ord(ch):04x}")
    return "".join(out)


def jni_symbol_for(class_desc: str, method_name: str) -> str:
    internal = internal_class_name(class_desc)
    return "Java_" + jni_mangled_escape(internal) + "_" + jni_mangled_escape(method_name)


def c_string_literal(raw: bytes) -> str:
    out = ['"']
    for byte in raw:
        if byte == 0x5C:
            out.append("\\\\")
        elif byte == 0x22:
            out.append('\\"')
        elif 0x20 <= byte <= 0x7E:
            out.append(chr(byte))
        else:
            out.append(f"\\{byte:03o}")
    out.append('"')
    return "".join(out)


def param_word_size(desc: str) -> int:
    return 2 if desc in ("J", "D") else 1


def assign_jvalue(target: str, reg: int, desc: str) -> str:
    if is_object_desc(desc):
        return f"{target}.l = v[{reg}].l;"
    if desc == "J":
        return f"{target}.j = v[{reg}].j;"
    if desc == "D":
        return f"{target}.d = v[{reg}].d;"
    if desc == "F":
        return f"{target}.f = v[{reg}].f;"
    if desc == "Z":
        return f"{target}.z = (jboolean)v[{reg}].i;"
    if desc == "B":
        return f"{target}.b = (jbyte)v[{reg}].i;"
    if desc == "C":
        return f"{target}.c = (jchar)v[{reg}].i;"
    if desc == "S":
        return f"{target}.s = (jshort)v[{reg}].i;"
    if desc == "I":
        return f"{target}.i = v[{reg}].i;"
    raise TranslateError(f"未知参数类型: {desc}")


def jni_call_kind(desc: str) -> str:
    if is_object_desc(desc):
        return "Object"
    return {
        "V": "Void",
        "Z": "Boolean",
        "B": "Byte",
        "C": "Char",
        "S": "Short",
        "I": "Int",
        "J": "Long",
        "F": "Float",
        "D": "Double",
    }[desc]


@dataclass
class ProtectedMethod:
    class_desc: str
    method_name: str
    method_idx: int
    access_flags: int
    code_off: int
    return_desc: str
    param_descs: List[str]
    jni_symbol: str
    c_function: str


@dataclass
class ProtectedClass:
    descriptor: str
    access_flags: int
    superclass: Optional[str]
    methods: List[ProtectedMethod]
    constructors: List[Tuple[int, List[str]]]  # (access_flags, params)
    stub_source: str
    stub_path: str  # 相对 Java 源码根目录的路径


class MethodCGenerator:
    def __init__(self, dex: DexFile, class_desc: str, method_name: str,
                 access_flags: int, code_info: dict, return_desc: str,
                 param_descs: List[str], jni_symbol: str):
        self.dex = dex
        self.class_desc = class_desc
        self.method_name = method_name
        self.access_flags = access_flags
        self.code_info = code_info
        self.return_desc = return_desc
        self.param_descs = param_descs
        self.jni_symbol = jni_symbol
        self.lines: List[str] = []
        self.pending_cls: Dict[int, str] = {}
        self.registers_size = code_info["registers_size"]
        self.fail_stmt = default_return_stmt(return_desc)
        self.saw_return = False

    def emit(self, text: str, indent: int = 4):
        prefix = " " * indent
        for line in text.splitlines():
            self.lines.append(prefix + line if line else "")

    def emit_fail_check(self, indent: int = 4):
        self.emit(f"if ((*env)->ExceptionCheck(env)) {{ {self.fail_stmt} }}", indent)

    def check_reg(self, reg: int, label: str):
        if reg < 0 or reg >= self.registers_size:
            raise TranslateError(
                f"{label}: 寄存器 v{reg} 越界（registers_size={self.registers_size}）"
            )

    def generate(self) -> str:
        label = f"{self.class_desc}->{self.method_name}"
        if not (self.access_flags & 0x8):
            raise TranslateError(f"{label}: 仅支持 static 受保护方法")

        instrs = decode_instructions(self.code_info["insns"], label)

        signature_params = []
        for index, desc in enumerate(self.param_descs):
            signature_params.append(f"{c_type(desc)} p{index}")

        header_params = ["JNIEnv *env", "jclass clazz", *signature_params]
        self.emit(
            f"JNIEXPORT {c_type(self.return_desc)} JNICALL {self.jni_symbol}("
            + ", ".join(header_params) + ") {",
            indent=0,
        )
        self.emit("(void)clazz;")
        self.emit(f"jvalue v[{max(1, self.registers_size)}];")
        self.emit("jvalue ret;")
        self.emit("memset(v, 0, sizeof(v));")
        self.emit("memset(&ret, 0, sizeof(ret));")

        # 静态参数位于寄存器末尾，按 word 顺序映射
        expected_words = sum(param_word_size(p) for p in self.param_descs)
        if self.code_info["ins_size"] != expected_words:
            raise TranslateError(
                f"{label}: ins_size={self.code_info['ins_size']} 与参数 word 数 "
                f"{expected_words} 不一致"
            )
        reg = self.registers_size - self.code_info["ins_size"]
        for index, desc in enumerate(self.param_descs):
            # 对宽类型直接写 union 对应成员
            if desc == "J":
                self.emit(f"v[{reg}].j = p{index};")
            elif desc == "D":
                self.emit(f"v[{reg}].d = p{index};")
            elif desc == "F":
                self.emit(f"v[{reg}].f = p{index};")
            elif is_object_desc(desc):
                self.emit(f"v[{reg}].l = p{index};")
            else:
                self.emit(f"v[{reg}].i = (jint)p{index};")
            reg += param_word_size(desc)
        if reg != self.registers_size:
            raise TranslateError(f"{label}: 参数寄存器映射后未到达 registers_size")

        for ins in instrs:
            self.emit_instruction(ins, label)

        if not self.saw_return:
            raise TranslateError(f"{label}: 方法没有 return 指令（不支持隐式返回）")
        self.emit("}", indent=0)
        return "\n".join(self.lines)

    def emit_instruction(self, ins: Instr, label: str):
        op = ins.op
        if op == 0x00:  # nop
            return
        if op in (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09):
            self.check_reg(ins.a, label)
            self.check_reg(ins.b, label)
            self.emit(f"v[{ins.a}] = v[{ins.b}];")
            return
        if op in (0x0A, 0x0B, 0x0C):
            self.check_reg(ins.a, label)
            member = {0x0A: "i", 0x0B: "j", 0x0C: "l"}[op]
            self.emit(f"v[{ins.a}].{member} = ret.{member};")
            return
        if op in (0x12, 0x13, 0x14, 0x15):
            self.check_reg(ins.a, label)
            self.emit(f"v[{ins.a}].i = {ins.lit};")
            return
        if op in (0x1A, 0x1B):
            self.check_reg(ins.a, label)
            raw = self.dex.string_bytes(ins.ref_idx)
            self.emit(f"v[{ins.a}].l = (*env)->NewStringUTF(env, {c_string_literal(raw)});")
            self.emit_fail_check()
            return
        if op == 0x1F:  # check-cast：DEX 校验已保证类型，运行时对象本就可转换，按 no-op 处理
            self.check_reg(ins.a, label)
            return
        if op == 0x22:  # new-instance
            self.check_reg(ins.a, label)
            type_desc = self.dex.type_descriptor(ins.ref_idx)
            var = f"fd_new_{ins.offset:04x}"
            self.emit(
                f'jclass {var} = (*env)->FindClass(env, {c_string_literal(internal_class_name(type_desc).encode())});'
            )
            self.emit(f"if ({var} == NULL) {{ {self.fail_stmt} }}")
            self.pending_cls[ins.a] = var
            return
        if op == 0x62:  # sget-object
            self.check_reg(ins.a, label)
            field = self.dex.field_ref(ins.ref_idx)
            if not is_object_desc(field["type"]):
                raise TranslateError(f"{label}: sget-object 字段类型不是对象: {field['type']}")
            cls_name = internal_class_name(field["class"]).encode()
            name = field["name"].encode()
            ftype = field["type"].encode()
            self.emit("{")
            self.emit(
                f"jclass fd_cls = (*env)->FindClass(env, {c_string_literal(cls_name)});", 8
            )
            self.emit(f"if (fd_cls == NULL) {{ {self.fail_stmt} }}", 8)
            self.emit(
                f"jfieldID fd_fid = (*env)->GetStaticFieldID(env, fd_cls, "
                f"{c_string_literal(name)}, {c_string_literal(ftype)});",
                8,
            )
            self.emit(f"if (fd_fid == NULL) {{ {self.fail_stmt} }}", 8)
            self.emit(
                f"v[{ins.a}].l = (*env)->GetStaticObjectField(env, fd_cls, fd_fid);", 8
            )
            self.emit_fail_check(8)
            self.emit("}")
            return
        if op in _INVOKE_OPS:
            self.emit_invoke(ins, label)
            return
        if op == 0x0E:  # return-void
            if self.return_desc != "V":
                raise TranslateError(f"{label}: return-void 但方法返回类型为 {self.return_desc}")
            self.saw_return = True
            self.emit("return;")
            return
        if op == 0x0F:  # return
            self.check_reg(ins.a, label)
            self.saw_return = True
            if self.return_desc == "F":
                self.emit(f"return v[{ins.a}].f;")
            elif self.return_desc in ("Z", "B", "C", "S", "I"):
                self.emit(f"return ({c_type(self.return_desc)})v[{ins.a}].i;")
            else:
                raise TranslateError(
                    f"{label}: return 指令与方法返回类型 {self.return_desc} 不匹配"
                )
            return
        if op == 0x10:  # return-wide
            self.check_reg(ins.a, label)
            self.saw_return = True
            if self.return_desc == "J":
                self.emit(f"return v[{ins.a}].j;")
            elif self.return_desc == "D":
                self.emit(f"return v[{ins.a}].d;")
            else:
                raise TranslateError(
                    f"{label}: return-wide 指令与方法返回类型 {self.return_desc} 不匹配"
                )
            return
        if op == 0x11:  # return-object
            self.check_reg(ins.a, label)
            self.saw_return = True
            if not is_object_desc(self.return_desc):
                raise TranslateError(
                    f"{label}: return-object 指令与方法返回类型 {self.return_desc} 不匹配"
                )
            self.emit(f"return v[{ins.a}].l;")
            return
        raise TranslateError(f"{label}: 不支持的指令 {ins.name} @0x{ins.offset:x}")

    def emit_invoke(self, ins: Instr, label: str):
        method = self.dex.method_ref(ins.ref_idx)
        name = method["name"]
        params = method["params"]
        ret_desc = method["return"]
        kind = _INVOKE_OPS[ins.op][1]
        regs = list(ins.regs)
        word_expected = sum(param_word_size(p) for p in params) + (0 if kind == "static" else 1)
        if len(regs) != word_expected:
            raise TranslateError(
                f"{label}: {ins.name} 参数寄存器数量不匹配: got {len(regs)}, want {word_expected}"
            )
        for r in regs:
            self.check_reg(r, label)

        sig = jni_method_signature(params, ret_desc)
        call_kind = jni_call_kind(ret_desc)
        arg_assigns: List[str] = []
        if kind == "static":
            param_regs = regs
            receiver_reg = None
        else:
            receiver_reg = regs[0]
            param_regs = regs[1:]

        reg_cursor = 0
        for p_index, desc in enumerate(params):
            r = param_regs[reg_cursor]
            arg_assigns.append(assign_jvalue(f"fd_args[{p_index}]", r, desc))
            reg_cursor += param_word_size(desc)
        if reg_cursor != len(param_regs):
            raise TranslateError(f"{label}: 参数寄存器长度与原型不一致")

        if kind == "direct" and name == "<init>":
            if receiver_reg is None:
                raise TranslateError(f"{label}: 构造函数调用缺少 receiver")
            pending = self.pending_cls.pop(receiver_reg, None)
            if pending is None:
                raise TranslateError(
                    f"{label}: invoke-direct <init> 的 v{receiver_reg} 不是 new-instance 结果"
                )
            self.emit("{")
            self.emit(
                f'jmethodID fd_mid = (*env)->GetMethodID(env, {pending}, "<init>", '
                f"{c_string_literal(sig.encode())});",
                8,
            )
            self.emit(f"if (fd_mid == NULL) {{ {self.fail_stmt} }}", 8)
            if arg_assigns:
                self.emit(f"jvalue fd_args[{len(params)}];", 8)
                for line in arg_assigns:
                    self.emit(line, 8)
                args_expr = "fd_args"
            else:
                args_expr = "NULL"
            self.emit(
                f"v[{receiver_reg}].l = (*env)->NewObjectA(env, {pending}, fd_mid, {args_expr});",
                8,
            )
            self.emit_fail_check(8)
            self.emit("}")
            return

        # 普通调用：static / virtual / interface / direct(private) / super
        if kind == "static":
            self.emit("{")
            cls_name = internal_class_name(method["class"]).encode()
            self.emit(
                f"jclass fd_cls = (*env)->FindClass(env, {c_string_literal(cls_name)});", 8
            )
            self.emit(f"if (fd_cls == NULL) {{ {self.fail_stmt} }}", 8)
            self.emit(
                f"jmethodID fd_mid = (*env)->GetStaticMethodID(env, fd_cls, "
                f"{c_string_literal(name.encode())}, {c_string_literal(sig.encode())});",
                8,
            )
            self.emit(f"if (fd_mid == NULL) {{ {self.fail_stmt} }}", 8)
            if arg_assigns:
                self.emit(f"jvalue fd_args[{len(params)}];", 8)
                for line in arg_assigns:
                    self.emit(line, 8)
                args_expr = "fd_args"
            else:
                args_expr = "NULL"
            call = f"(*env)->CallStatic{call_kind}MethodA(env, fd_cls, fd_mid, {args_expr})"
            self.emit_call_result(call, ret_desc, 8)
            self.emit_fail_check(8)
            self.emit("}")
            return

        # 实例调用：virtual / interface / direct(private) / super
        self.emit("{")
        self.emit(f"jobject fd_recv = v[{receiver_reg}].l;", 8)
        if kind == "super":
            cls_name = internal_class_name(method["class"]).encode()
            self.emit(
                f"jclass fd_cls = (*env)->FindClass(env, {c_string_literal(cls_name)});", 8
            )
            self.emit(f"if (fd_cls == NULL) {{ {self.fail_stmt} }}", 8)
            self.emit(
                f"jmethodID fd_mid = (*env)->GetMethodID(env, fd_cls, "
                f"{c_string_literal(name.encode())}, {c_string_literal(sig.encode())});",
                8,
            )
            self.emit(f"if (fd_mid == NULL) {{ {self.fail_stmt} }}", 8)
        else:
            self.emit("jclass fd_cls = (*env)->GetObjectClass(env, fd_recv);", 8)
            self.emit(f"if (fd_cls == NULL) {{ {self.fail_stmt} }}", 8)
            self.emit(
                f"jmethodID fd_mid = (*env)->GetMethodID(env, fd_cls, "
                f"{c_string_literal(name.encode())}, {c_string_literal(sig.encode())});",
                8,
            )
            self.emit(f"if (fd_mid == NULL) {{ {self.fail_stmt} }}", 8)
        if arg_assigns:
            self.emit(f"jvalue fd_args[{len(params)}];", 8)
            for line in arg_assigns:
                self.emit(line, 8)
            args_expr = "fd_args"
        else:
            args_expr = "NULL"
        if kind == "super":
            call = (
                f"(*env)->CallNonvirtual{call_kind}MethodA(env, fd_recv, fd_cls, "
                f"fd_mid, {args_expr})"
            )
        else:
            call = f"(*env)->Call{call_kind}MethodA(env, fd_recv, fd_mid, {args_expr})"
        self.emit_call_result(call, ret_desc, 8)
        self.emit_fail_check(8)
        self.emit("}")

    def emit_call_result(self, call: str, ret_desc: str, indent: int):
        if ret_desc == "V":
            self.emit(call + ";", indent)
        elif is_object_desc(ret_desc):
            self.emit(f"ret.l = {call};", indent)
        elif ret_desc in ("Z", "B", "C", "S", "I"):
            self.emit(f"ret.i = (jint){call};", indent)
        elif ret_desc == "J":
            self.emit(f"ret.j = {call};", indent)
        elif ret_desc == "F":
            self.emit(f"ret.f = {call};", indent)
        elif ret_desc == "D":
            self.emit(f"ret.d = {call};", indent)
        else:
            raise TranslateError(f"未知返回类型: {ret_desc}")


def _class_modifiers(access_flags: int) -> str:
    parts = []
    if access_flags & 0x1:
        parts.append("public")
    elif access_flags & 0x4:
        parts.append("protected")
    elif access_flags & 0x2:
        parts.append("private")
    if access_flags & 0x400:
        parts.append("abstract")
    if access_flags & 0x10:
        parts.append("final")
    return (" ".join(parts) + " ") if parts else ""


def _method_modifiers(access_flags: int) -> str:
    parts = []
    if access_flags & 0x1:
        parts.append("public")
    elif access_flags & 0x4:
        parts.append("protected")
    elif access_flags & 0x2:
        parts.append("private")
    if access_flags & 0x8:
        parts.append("static")
    if access_flags & 0x10:
        parts.append("final")
    if access_flags & 0x20:
        parts.append("synchronized")
    if access_flags & 0x100:
        parts.append("native")
    return (" ".join(parts) + " ") if parts else ""


def _java_param_list(param_descs: Sequence[str], with_names: bool) -> str:
    items = []
    for index, desc in enumerate(param_descs):
        item = java_type(desc)
        if with_names:
            item += f" p{index}"
        items.append(item)
    return ", ".join(items)


def translate_methods(
    dex_bytes: bytes,
    protected_classes: Sequence[str],
    expected_methods: Dict[str, Sequence[str]],
) -> Tuple[DexFile, List[ProtectedClass], str]:
    dex = DexFile(dex_bytes)
    protected_set = set(protected_classes)
    expected_set = {d: set(names) for d, names in expected_methods.items()}
    classes_out: List[ProtectedClass] = []
    c_parts: List[str] = []
    seen_classes = set()
    seen_methods = set()

    for class_idx in range(dex.class_defs_size):
        def_off = dex.class_defs_off + class_idx * 32
        class_idx_raw, access_flags, superclass_idx, _interfaces_off, _source_file_idx, \
            _annotations_off, class_data_off, _static_values_off = struct.unpack_from(
                "<IIIIIIII", dex.data, def_off
            )
        descriptor = dex.type_descriptor(class_idx_raw)
        if descriptor not in protected_set:
            continue
        seen_classes.add(descriptor)
        if class_data_off == 0:
            raise TranslateError(f"受保护类没有 class_data: {descriptor}")

        superclass = None
        if superclass_idx != 0xFFFFFFFF:
            superclass = dex.type_descriptor(superclass_idx)

        method_rows = []
        for method_idx, method_flags, code_off in parse_class_data_methods(dex.data, class_data_off):
            method = dex.method_ref(method_idx)
            method_rows.append((method_idx, method_flags, code_off, method))

        constructors = []
        protected_methods: List[ProtectedMethod] = []

        for method_idx, method_flags, code_off, method in method_rows:
            name = method["name"]
            if method["class"] != descriptor:
                raise TranslateError(
                    f"{descriptor}: method_ref 声明类不一致: {method['class']}->{name}"
                )
            if name == "<init>":
                constructors.append((method_flags, method["params"]))
                continue
            if name == "<clinit>":
                raise TranslateError(f"{descriptor}: 不支持带 <clinit> 的受保护类")
            if name not in expected_set.get(descriptor, set()):
                raise TranslateError(
                    f"{descriptor}: 受保护类包含未受保护的普通方法 {name}，"
                    "DEX2C 样本暂不支持混合类"
                )
            if (descriptor, name) in seen_methods:
                raise TranslateError(f"{descriptor}->{name}: 不支持同名重载的受保护方法")
            seen_methods.add((descriptor, name))
            if code_off == 0:
                raise TranslateError(f"{descriptor}->{name}: 没有 code_item，无法翻译")
            if method_flags & 0x100:
                raise TranslateError(f"{descriptor}->{name}: 方法已是 native，无法翻译")
            if method_flags & 0x400:
                raise TranslateError(f"{descriptor}->{name}: 抽象方法无法翻译")
            if not (method_flags & 0x8):
                raise TranslateError(f"{descriptor}->{name}: 仅支持 static 受保护方法")
            code_info = parse_code_item(dex.data, code_off)
            if code_info["tries_size"] != 0:
                raise TranslateError(
                    f"{descriptor}->{name}: 不支持带 try/catch 的方法"
                )
            jni_symbol = jni_symbol_for(descriptor, name)
            generator = MethodCGenerator(
                dex=dex,
                class_desc=descriptor,
                method_name=name,
                access_flags=method_flags,
                code_info=code_info,
                return_desc=method["return"],
                param_descs=method["params"],
                jni_symbol=jni_symbol,
            )
            c_function = generator.generate()
            c_parts.append(c_function)
            protected_methods.append(
                ProtectedMethod(
                    class_desc=descriptor,
                    method_name=name,
                    method_idx=method_idx,
                    access_flags=method_flags,
                    code_off=code_off,
                    return_desc=method["return"],
                    param_descs=method["params"],
                    jni_symbol=jni_symbol,
                    c_function=c_function,
                )
            )

        expected = expected_set.get(descriptor, set())
        actual_names = {m.method_name for m in protected_methods}
        missing = expected - actual_names
        if missing:
            raise TranslateError(
                f"{descriptor}: 未找到受保护方法: {', '.join(sorted(missing))}"
            )

        # 生成 java native 桩源码
        package, simple_name = _split_descriptor(descriptor)
        lines = []
        if package:
            lines.append(f"package {package};")
            lines.append("")
        extends = ""
        if superclass and superclass != "Ljava/lang/Object;":
            extends = " extends " + java_type(superclass)
        lines.append(
            f"{_class_modifiers(access_flags)}class {simple_name}{extends} {{"
        )
        if not constructors:
            lines.append(f"    private {simple_name}() {{")
            lines.append("    }")
            lines.append("")
        else:
            for ctor_flags, ctor_params in constructors:
                mods = _method_modifiers(ctor_flags & ~0x8)
                if not mods.strip():
                    mods = "private "
                lines.append(
                    f"    {mods}{simple_name}({_java_param_list(ctor_params, True)}) {{"
                )
                lines.append("    }")
                lines.append("")
        for method in protected_methods:
            mods = _method_modifiers(method.access_flags | 0x100)
            lines.append(
                f"    {mods}{java_type(method.return_desc)} {method.method_name}("
                f"{_java_param_list(method.param_descs, True)});"
            )
            lines.append("")
        lines.append("}")
        stub_source = "\n".join(lines) + "\n"
        stub_rel = (
            (package.replace(".", "/") + "/" if package else "")
            + simple_name
            + ".java"
        )
        classes_out.append(
            ProtectedClass(
                descriptor=descriptor,
                access_flags=access_flags,
                superclass=superclass,
                methods=protected_methods,
                constructors=constructors,
                stub_source=stub_source,
                stub_path=stub_rel,
            )
        )

    missing_classes = protected_set - seen_classes
    if missing_classes:
        raise TranslateError(f"未找到受保护类: {', '.join(sorted(missing_classes))}")

    # 预检查：确保所有期望方法都已被翻译
    for descriptor, names in expected_methods.items():
        for name in names:
            if (descriptor, name) not in seen_methods:
                raise TranslateError(f"未翻译受保护方法: {descriptor}->{name}")

    header = (
        "/* Generated by dex2c.py; do not edit. */\n"
        "#include <jni.h>\n"
        "#include <stdint.h>\n"
        "#include <string.h>\n"
        "\n"
    )
    generated_c = header + "\n\n".join(c_parts) + "\n"
    return dex, classes_out, generated_c


def _split_descriptor(descriptor: str) -> Tuple[str, str]:
    internal = internal_class_name(descriptor)
    if "/" not in internal:
        return "", internal
    package, _, simple = internal.rpartition("/")
    return package.replace("/", "."), simple
