#!/usr/bin/env python3
"""FlagDemoLevel7 专用 VMP 编译器：Dalvik 字节码 -> 自定义寄存器 VM 字节码（FVMP blob）。

与 L6 的 DEX2C 不同，这里不生成每方法独立的 C 函数，而是：
  1. 把受保护方法的 Dalvik 指令编译成自定义 VM 指令流；
  2. 生成自描述的 FVMP blob（字符串/类/方法/字段引用池 + 方法表 + 字节码区）；
  3. 生成 native 声明桩源码与 JNI 入口 wrapper 源码；
  4. SO 内的通用解释器 vm_runtime.c 执行 blob，由 wrapper 把参数送入解释器。

支持的 Dalvik 指令子集：
  const/4, const/16, const, const/high16, const-string, const-string/jumbo,
  move / move-object 系列, move-result / move-result-object,
  return / return-object / return-void, nop, check-cast,
  new-instance, invoke-static / invoke-virtual / invoke-direct / invoke-interface
  （含 /range 解码）、sget-object。

不支持 try/catch、分支、算术、数组访问、字段写入、宽常量/宽参数。
"""

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


class DexParseError(Exception):
    pass


class VmpCompileError(Exception):
    pass


# ---------------------------------------------------------------------------
# DEX 基础解析（与 L6 dex2c.py 同一子集，仅标准库）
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
        _, pos = read_uleb128(data, pos)
        _, pos = read_uleb128(data, pos)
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
    return {
        "registers_size": registers_size,
        "ins_size": ins_size,
        "outs_size": outs_size,
        "tries_size": tries_size,
        "debug_info_off": debug_info_off,
        "insns_size": insns_size,
        "insns": list(struct.unpack_from(f"<{insns_size}H", data, insns_off)),
    }


# ---------------------------------------------------------------------------
# 指令解码（Dalvik 子集）
# ---------------------------------------------------------------------------


@dataclass
class Instr:
    offset: int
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
            raise VmpCompileError(f"{label}: 指令在 0x{pos:x} 处截断")

    while pos < size:
        u0 = insns[pos]
        op = u0 & 0xFF
        start = pos
        if u0 in (0x0100, 0x0200, 0x0300):
            raise VmpCompileError(f"{label}: 不支持 switch 伪指令 @0x{start:x}")
        if op == 0x00:
            result.append(Instr(start, op, "nop", width=1))
            pos += 1
        elif op in (0x01, 0x04, 0x07):
            name = {0x01: "move", 0x04: "move-wide", 0x07: "move-object"}[op]
            result.append(Instr(start, op, name, a=(u0 >> 8) & 0xF, b=(u0 >> 12) & 0xF, width=1))
            pos += 1
        elif op in (0x02, 0x05, 0x08):
            need(2)
            name = {0x02: "move/from16", 0x05: "move-wide/from16", 0x08: "move-object/from16"}[op]
            result.append(Instr(start, op, name, a=(u0 >> 8) & 0xFF, b=insns[pos + 1], width=2))
            pos += 2
        elif op in (0x03, 0x06, 0x09):
            need(3)
            name = {0x03: "move/16", 0x06: "move-wide/16", 0x09: "move-object/16"}[op]
            result.append(Instr(start, op, name, a=insns[pos + 1], b=insns[pos + 2], width=3))
            pos += 3
        elif op in (0x0A, 0x0B, 0x0C):
            need(1)
            name = {0x0A: "move-result", 0x0B: "move-result-wide", 0x0C: "move-result-object"}[op]
            result.append(Instr(start, op, name, a=(u0 >> 8) & 0xFF, width=1))
            pos += 1
        elif op == 0x0D:
            result.append(Instr(start, op, "move-exception", a=(u0 >> 8) & 0xFF, width=1))
            pos += 1
        elif op in (0x0E, 0x0F, 0x10, 0x11):
            name = {0x0E: "return-void", 0x0F: "return", 0x10: "return-wide", 0x11: "return-object"}[op]
            result.append(Instr(start, op, name, a=(u0 >> 8) & 0xFF if op != 0x0E else 0, width=1))
            pos += 1
        elif op == 0x12:
            result.append(Instr(start, op, "const/4", a=(u0 >> 8) & 0xF, lit=_signed(u0 >> 12, 4), width=1))
            pos += 1
        elif op == 0x13:
            need(2)
            result.append(Instr(start, op, "const/16", a=(u0 >> 8) & 0xFF, lit=_signed(insns[pos + 1], 16), width=2))
            pos += 2
        elif op == 0x14:
            need(3)
            raw = insns[pos + 1] | (insns[pos + 2] << 16)
            result.append(Instr(start, op, "const", a=(u0 >> 8) & 0xFF, lit=_signed(raw, 32), width=3))
            pos += 3
        elif op == 0x15:
            need(2)
            result.append(Instr(start, op, "const/high16", a=(u0 >> 8) & 0xFF, lit=_signed(insns[pos + 1] << 16, 32), width=2))
            pos += 2
        elif op == 0x1A:
            need(2)
            result.append(Instr(start, op, "const-string", a=(u0 >> 8) & 0xFF, ref_idx=insns[pos + 1], width=2))
            pos += 2
        elif op == 0x1B:
            need(3)
            idx = insns[pos + 1] | (insns[pos + 2] << 16)
            result.append(Instr(start, op, "const-string/jumbo", a=(u0 >> 8) & 0xFF, ref_idx=idx, width=3))
            pos += 3
        elif op == 0x1F:
            need(2)
            result.append(Instr(start, op, "check-cast", a=(u0 >> 8) & 0xFF, ref_idx=insns[pos + 1], width=2))
            pos += 2
        elif op == 0x22:
            need(2)
            result.append(Instr(start, op, "new-instance", a=(u0 >> 8) & 0xFF, ref_idx=insns[pos + 1], width=2))
            pos += 2
        elif op == 0x62:
            need(2)
            result.append(Instr(start, op, "sget-object", a=(u0 >> 8) & 0xFF, ref_idx=insns[pos + 1], width=2))
            pos += 2
        elif op in _INVOKE_OPS:
            name, _kind = _INVOKE_OPS[op]
            if op < 0x74:
                need(3)
                argc = (u0 >> 12) & 0xF
                g = (u0 >> 8) & 0xF
                u2 = insns[pos + 2]
                regs = [u2 & 0xF, (u2 >> 4) & 0xF, (u2 >> 8) & 0xF, (u2 >> 12) & 0xF, g][:argc]
                width = 3
            else:
                need(3)
                argc = (u0 >> 8) & 0xFF
                first = insns[pos + 2]
                regs = list(range(first, first + argc))
                width = 3
            result.append(
                Instr(start, op, name, ref_idx=insns[pos + 1], regs=regs, width=width)
            )
            pos += width
        else:
            raise VmpCompileError(
                f"{label}: 不支持的指令 opcode 0x{op:02x} @0x{start:x}（0x{u0:04x}）"
            )
    return result


# ---------------------------------------------------------------------------
# 类型 / Java 桩生成辅助
# ---------------------------------------------------------------------------

_PRIM_JAVA = {
    "Z": "boolean", "B": "byte", "C": "char", "S": "short",
    "I": "int", "J": "long", "F": "float", "D": "double", "V": "void",
}
_PRIM_C = {
    "Z": "jboolean", "B": "jbyte", "C": "jchar", "S": "jshort",
    "I": "jint", "J": "jlong", "F": "jfloat", "D": "jdouble",
}


def is_object_desc(desc: str) -> bool:
    return desc.startswith("L") or desc.startswith("[")


def internal_class_name(desc: str) -> str:
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1]
    raise VmpCompileError(f"不是类描述符: {desc}")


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
        raise VmpCompileError(f"无法转换为 Java 类型: {desc}")
    return base + "[]" * dims


def jni_method_signature(params: Sequence[str], ret: str) -> str:
    return "(" + "".join(params) + ")" + ret


def jni_mangled_escape(name: str) -> str:
    out = []
    for ch in name:
        if ch.isalnum():
            out.append(ch)
        elif ch in "/.":
            out.append("_")
        elif ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        else:
            out.append(f"_0{ord(ch):04x}")
    return "".join(out)


def jni_symbol_for(class_desc: str, method_name: str) -> str:
    return "Java_" + jni_mangled_escape(internal_class_name(class_desc)) + "_" + jni_mangled_escape(method_name)


def param_word_size(desc: str) -> int:
    return 2 if desc in ("J", "D") else 1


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


def _split_descriptor(descriptor: str) -> Tuple[str, str]:
    internal = internal_class_name(descriptor)
    if "/" not in internal:
        return "", internal
    package, _, simple = internal.rpartition("/")
    return package.replace("/", "."), simple


# ---------------------------------------------------------------------------
# FVMP 常量 / 指令编码
# ---------------------------------------------------------------------------

FVMP_MAGIC = b"FVMP"
FVMP_VERSION = 1

VM_OP_NOP = 0x00
VM_OP_CONST_STRING = 0x01
VM_OP_CONST_I32 = 0x02
VM_OP_SGET_OBJECT = 0x03
VM_OP_NEW_INSTANCE = 0x04
VM_OP_MOVE = 0x05
VM_OP_INVOKE_STATIC = 0x10
VM_OP_INVOKE_VIRTUAL = 0x11
VM_OP_INVOKE_DIRECT = 0x12
VM_OP_MOVE_RESULT_OBJECT = 0x20
VM_OP_MOVE_RESULT_I32 = 0x21
VM_OP_RETURN = 0x30
VM_OP_RETURN_VOID = 0x31


class VmpPools:
    def __init__(self):
        self.strings: List[bytes] = []
        self._string_index: Dict[bytes, int] = {}
        self.classes: List[int] = []
        self._class_index: Dict[str, int] = {}
        self.methods: List[Tuple[int, int, int]] = []
        self._method_index: Dict[Tuple[int, int, int], int] = {}
        self.fields: List[Tuple[int, int, int]] = []
        self._field_index: Dict[Tuple[int, int, int], int] = {}

    def intern_string(self, raw: bytes) -> int:
        existing = self._string_index.get(raw)
        if existing is not None:
            return existing
        if len(raw) > 0xFFFF:
            raise VmpCompileError("字符串过长")
        index = len(self.strings)
        self.strings.append(bytes(raw))
        self._string_index[bytes(raw)] = index
        return index

    def intern_class(self, internal: str) -> int:
        existing = self._class_index.get(internal)
        if existing is not None:
            return existing
        str_idx = self.intern_string(internal.encode("utf-8"))
        index = len(self.classes)
        self.classes.append(str_idx)
        self._class_index[internal] = index
        return index

    def intern_method_ref(self, dex: DexFile, method_idx: int) -> int:
        ref = dex.method_ref(method_idx)
        if ref["class"].startswith("["):
            raise VmpCompileError(f"不支持数组成员的 invoke: {ref['class']}->{ref['name']}")
        class_idx = self.intern_class(internal_class_name(ref["class"]))
        name_idx = self.intern_string(ref["name"].encode("utf-8"))
        sig = jni_method_signature(ref["params"], ref["return"])
        sig_idx = self.intern_string(sig.encode("utf-8"))
        key = (class_idx, name_idx, sig_idx)
        existing = self._method_index.get(key)
        if existing is not None:
            return existing
        index = len(self.methods)
        self.methods.append(key)
        self._method_index[key] = index
        return index

    def intern_field_ref(self, dex: DexFile, field_idx: int) -> int:
        ref = dex.field_ref(field_idx)
        class_idx = self.intern_class(internal_class_name(ref["class"]))
        name_idx = self.intern_string(ref["name"].encode("utf-8"))
        type_idx = self.intern_string(ref["type"].encode("utf-8"))
        key = (class_idx, name_idx, type_idx)
        existing = self._field_index.get(key)
        if existing is not None:
            return existing
        index = len(self.fields)
        self.fields.append(key)
        self._field_index[key] = index
        return index


@dataclass
class VmpMethod:
    class_desc: str
    method_name: str
    method_idx: int
    access_flags: int
    code_off: int
    return_desc: str
    param_descs: List[str]
    jni_symbol: str
    registers_size: int
    ins_size: int
    vm_index: int
    vm_code: bytes


@dataclass
class VmpClass:
    descriptor: str
    access_flags: int
    superclass: Optional[str]
    methods: List[VmpMethod]
    constructors: List[Tuple[int, List[str]]]
    stub_source: str
    stub_path: str


# ---------------------------------------------------------------------------
# Dalvik -> 自定义 VM 指令编译
# ---------------------------------------------------------------------------


def _emit_u8(raw: bytearray, text: str, value: int):
    if value < 0 or value > 0xFF:
        raise VmpCompileError(f"{text} 超出 u8 范围: {value}")
    raw.append(value)


def _emit_u16(raw: bytearray, value: int):
    if value < 0 or value > 0xFFFF:
        raise VmpCompileError(f"u16 越界: {value}")
    raw.extend(struct.pack("<H", value))


def _emit_i32(raw: bytearray, value: int):
    if value < -(1 << 31) or value >= (1 << 31):
        raise VmpCompileError(f"i32 越界: {value}")
    raw.extend(struct.pack("<i", value))


class MethodCompiler:
    def __init__(self, dex: DexFile, pools: VmpPools, class_desc: str, method: dict,
                 access_flags: int, code_info: dict, label: str):
        self.dex = dex
        self.pools = pools
        self.class_desc = class_desc
        self.method = method
        self.access_flags = access_flags
        self.code_info = code_info
        self.label = label
        self.registers_size = code_info["registers_size"]
        self.ins_size = code_info["ins_size"]
        self.pending_new: set = set()
        self.code = bytearray()
        self.saw_return = False

    def check_reg(self, reg: int):
        if reg < 0 or reg >= self.registers_size:
            raise VmpCompileError(
                f"{self.label}: 寄存器 v{reg} 越界（registers_size={self.registers_size}）"
            )
        if reg > 0xFF:
            raise VmpCompileError(f"{self.label}: 寄存器编号超过 u8: v{reg}")

    def emit(self, *parts):
        for part in parts:
            if isinstance(part, int):
                self.code.append(part)
            else:
                self.code.extend(part)

    def emit_const_string(self, dst: int, raw: bytes):
        self.check_reg(dst)
        idx = self.pools.intern_string(raw)
        self.emit(VM_OP_CONST_STRING, dst)
        _emit_u16(self.code, idx)

    def emit_const_i32(self, dst: int, value: int):
        self.check_reg(dst)
        self.emit(VM_OP_CONST_I32, dst)
        _emit_i32(self.code, value)

    def compile(self) -> bytes:
        if not (self.access_flags & 0x8):
            raise VmpCompileError(f"{self.label}: 仅支持 static 受保护方法")
        if self.registers_size > 0xFF or self.ins_size > 0xFF:
            raise VmpCompileError(f"{self.label}: 寄存器数/ins_size 超过 u8")
        if self.code_info["tries_size"] != 0:
            raise VmpCompileError(f"{self.label}: 不支持带 try/catch 的方法")
        for desc in [self.method["return"], *self.method["params"]]:
            if desc in ("J", "D"):
                raise VmpCompileError(f"{self.label}: MVP 不支持 wide 参数/返回值: {desc}")
        expected_words = sum(param_word_size(p) for p in self.method["params"])
        if self.ins_size != expected_words or self.ins_size != len(self.method["params"]):
            raise VmpCompileError(f"{self.label}: ins_size 与参数不一致")

        instrs = decode_instructions(self.code_info["insns"], self.label)
        for ins in instrs:
            self.compile_instruction(ins)
        if not self.saw_return:
            raise VmpCompileError(f"{self.label}: 方法没有 return 指令")
        return bytes(self.code)

    def compile_instruction(self, ins: Instr):
        op = ins.op
        if op == 0x00:
            self.emit(VM_OP_NOP)
            return
        if op in (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09):
            if op in (0x04, 0x05, 0x06):
                raise VmpCompileError(f"{self.label}: MVP 不支持 wide move")
            self.check_reg(ins.a)
            self.check_reg(ins.b)
            self.emit(VM_OP_MOVE, ins.a, ins.b)
            return
        if op in (0x0A, 0x0B, 0x0C):
            if op == 0x0B:
                raise VmpCompileError(f"{self.label}: MVP 不支持 move-result-wide")
            self.check_reg(ins.a)
            self.emit(VM_OP_MOVE_RESULT_OBJECT if op == 0x0C else VM_OP_MOVE_RESULT_I32, ins.a)
            return
        if op in (0x12, 0x13, 0x14, 0x15):
            self.emit_const_i32(ins.a, ins.lit)
            return
        if op in (0x1A, 0x1B):
            raw = self.dex.string_bytes(ins.ref_idx)
            self.emit_const_string(ins.a, raw)
            return
        if op == 0x1F:
            self.check_reg(ins.a)
            self.emit(VM_OP_NOP)
            return
        if op == 0x22:
            self.check_reg(ins.a)
            type_desc = self.dex.type_descriptor(ins.ref_idx)
            class_idx = self.pools.intern_class(internal_class_name(type_desc))
            self.emit(VM_OP_NEW_INSTANCE, ins.a)
            _emit_u16(self.code, class_idx)
            self.pending_new.add(ins.a)
            return
        if op == 0x62:
            self.check_reg(ins.a)
            field_idx = self.pools.intern_field_ref(self.dex, ins.ref_idx)
            self.emit(VM_OP_SGET_OBJECT, ins.a)
            _emit_u16(self.code, field_idx)
            return
        if op in _INVOKE_OPS:
            self.compile_invoke(ins)
            return
        if op == 0x0E:
            if self.method["return"] != "V":
                raise VmpCompileError(f"{self.label}: return-void 但返回类型非 void")
            self.saw_return = True
            self.emit(VM_OP_RETURN_VOID)
            return
        if op in (0x0F, 0x11):
            self.check_reg(ins.a)
            if self.method["return"] == "V":
                raise VmpCompileError(f"{self.label}: return 但方法返回 void")
            self.saw_return = True
            self.emit(VM_OP_RETURN, ins.a)
            return
        if op == 0x10:
            raise VmpCompileError(f"{self.label}: MVP 不支持 return-wide")
        raise VmpCompileError(f"{self.label}: 不支持的指令 {ins.name} @0x{ins.offset:x}")

    def compile_invoke(self, ins: Instr):
        method = self.dex.method_ref(ins.ref_idx)
        name = method["name"]
        kind = _INVOKE_OPS[ins.op][1]
        if kind in ("super",):
            raise VmpCompileError(f"{self.label}: MVP 不支持 invoke-super")
        if any(p in ("J", "D") for p in method["params"]):
            raise VmpCompileError(f"{self.label}: MVP 不支持 wide 参数调用: {name}")
        regs = list(ins.regs)
        if len(regs) > 0xFF:
            raise VmpCompileError(f"{self.label}: 参数过多")
        for r in regs:
            self.check_reg(r)
        expected = sum(param_word_size(p) for p in method["params"]) + (0 if kind == "static" else 1)
        if len(regs) != expected:
            raise VmpCompileError(
                f"{self.label}: invoke 参数寄存器数量不匹配: got {len(regs)}, want {expected}"
            )
        method_ref_idx = self.pools.intern_method_ref(self.dex, ins.ref_idx)
        if kind == "direct":
            if name != "<init>" or not regs:
                raise VmpCompileError(f"{self.label}: MVP 仅支持 invoke-direct 构造器 <init>")
            if regs[0] not in self.pending_new:
                raise VmpCompileError(f"{self.label}: invoke-direct <init> 前缺少 new-instance v{regs[0]}")
            self.pending_new.discard(regs[0])
            vm_op = VM_OP_INVOKE_DIRECT
        elif kind == "static":
            vm_op = VM_OP_INVOKE_STATIC
        elif kind in ("virtual", "interface"):
            vm_op = VM_OP_INVOKE_VIRTUAL
        else:
            raise VmpCompileError(f"{self.label}: 不支持的 invoke 类型: {kind}")
        self.emit(vm_op, len(regs))
        _emit_u16(self.code, method_ref_idx)
        self.code.extend(bytes(regs))


# ---------------------------------------------------------------------------
# Blob / 桩源码 / wrapper 源码生成
# ---------------------------------------------------------------------------


def serialize_blob(pools: VmpPools, methods: List[VmpMethod]) -> bytes:
    method_rows = []
    for method in methods:
        class_idx = pools.intern_class(internal_class_name(method.class_desc))
        name_idx = pools.intern_string(method.method_name.encode("utf-8"))
        sig_idx = pools.intern_string(
            jni_method_signature(method.param_descs, method.return_desc).encode("utf-8")
        )
        method_rows.append((class_idx, name_idx, sig_idx, method))

    strings_bytes = bytearray()
    for raw in pools.strings:
        if len(raw) > 0xFFFF:
            raise VmpCompileError("字符串过长")
        strings_bytes.extend(struct.pack("<H", len(raw)))
        strings_bytes.extend(raw)
        strings_bytes.append(0)
    classes_bytes = bytearray()
    for str_idx in pools.classes:
        classes_bytes.extend(struct.pack("<H", str_idx))
    method_refs_bytes = bytearray()
    for class_idx, name_idx, sig_idx in pools.methods:
        method_refs_bytes.extend(struct.pack("<HHH", class_idx, name_idx, sig_idx))
    field_refs_bytes = bytearray()
    for class_idx, name_idx, type_idx in pools.fields:
        field_refs_bytes.extend(struct.pack("<HHH", class_idx, name_idx, type_idx))

    header = struct.pack(
        "<4sBBHHHHHH",
        FVMP_MAGIC,
        FVMP_VERSION,
        0,
        len(methods),
        len(pools.strings),
        len(pools.classes),
        len(pools.methods),
        len(pools.fields),
        0,
    )
    table_size = len(methods) * 18
    code_base = (
        len(header)
        + len(strings_bytes)
        + len(classes_bytes)
        + len(method_refs_bytes)
        + len(field_refs_bytes)
        + table_size
    )
    table_bytes = bytearray()
    code_bytes = bytearray()
    for class_idx, name_idx, sig_idx, method in method_rows:
        code_off = code_base + len(code_bytes)
        table_bytes.extend(
            struct.pack(
                "<HHHHHII",
                class_idx,
                name_idx,
                sig_idx,
                method.registers_size,
                method.ins_size,
                code_off,
                len(method.vm_code),
            )
        )
        code_bytes.extend(method.vm_code)

    blob = (
        header
        + strings_bytes
        + classes_bytes
        + method_refs_bytes
        + field_refs_bytes
        + table_bytes
        + code_bytes
    )
    return bytes(blob)


def _method_macro_name(class_desc: str, method_name: str) -> str:
    _, simple = _split_descriptor(class_desc)
    base = f"FD_VMP_METHOD_{simple}_{method_name}"
    out = "".join(ch.upper() if ch.isalnum() else "_" for ch in base)
    return out


def generate_headers(blob: bytes, methods: List[VmpMethod]) -> Tuple[str, str]:
    program_lines = [
        "/* Generated by vmp.py; do not edit. */",
        "#ifndef FD_VMP_PROGRAM_H",
        "#define FD_VMP_PROGRAM_H",
        "",
        "#include <stdint.h>",
        "",
        f"#define FD_VMP_BLOB_LEN {len(blob)}u",
        "static const uint8_t fd_vmp_blob[FD_VMP_BLOB_LEN] = {",
    ]
    for start in range(0, len(blob), 12):
        chunk = blob[start:start + 12]
        program_lines.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
    program_lines.append("};")
    program_lines.append("")
    program_lines.append("#endif /* FD_VMP_PROGRAM_H */")
    program_lines.append("")

    method_lines = [
        "/* Generated by vmp.py; do not edit. */",
        "#ifndef FD_VMP_METHODS_H",
        "#define FD_VMP_METHODS_H",
        "",
        f"#define FD_VMP_METHOD_COUNT {len(methods)}u",
        "",
    ]
    used = set()
    for method in methods:
        macro = _method_macro_name(method.class_desc, method.method_name)
        if macro in used:
            macro += f"_{method.vm_index}"
        used.add(macro)
        method_lines.append(f"#define {macro} {method.vm_index}u")
    method_lines.append("")
    method_lines.append("#endif /* FD_VMP_METHODS_H */")
    method_lines.append("")
    return "\n".join(program_lines), "\n".join(method_lines)


def generate_wrappers(methods: List[VmpMethod]) -> str:
    lines = [
        "/* Generated by vmp.py; do not edit. */",
        "#include <jni.h>",
        "#include <string.h>",
        "",
        '#include "vm_runtime.h"',
        '#include "vmp_methods.h"',
        "",
    ]
    used_macros = set()
    for method in methods:
        macro = _method_macro_name(method.class_desc, method.method_name)
        if macro in used_macros:
            macro += f"_{method.vm_index}"
        used_macros.add(macro)
        ret = method.return_desc
        if is_object_desc(ret):
            c_ret = "jobject"
            fail_return = "return NULL;"
            success_return = "return result.l;"
        elif ret == "V":
            c_ret = "void"
            fail_return = "return;"
            success_return = "return;"
        elif ret in ("Z", "B", "C", "S", "I", "F"):
            c_ret = _PRIM_C[ret]
            fail_return = "return 0;"
            if ret == "F":
                success_return = "return result.f;"
            elif ret == "Z":
                success_return = "return (jboolean)result.i;"
            elif ret == "B":
                success_return = "return (jbyte)result.i;"
            elif ret == "C":
                success_return = "return (jchar)result.i;"
            elif ret == "S":
                success_return = "return (jshort)result.i;"
            else:
                success_return = "return result.i;"
        else:
            raise VmpCompileError(f"wrapper 不支持的返回类型: {ret}")
        params_c = []
        for index, desc in enumerate(method.param_descs):
            if is_object_desc(desc):
                params_c.append(f"jobject p{index}")
            elif desc in _PRIM_C:
                params_c.append(f"{_PRIM_C[desc]} p{index}")
            else:
                raise VmpCompileError(f"wrapper 不支持的参数类型: {desc}")
        header = f"JNIEXPORT {c_ret} JNICALL {method.jni_symbol}(JNIEnv *env, jclass clazz"
        if params_c:
            header += ", " + ", ".join(params_c)
        header += ") {"
        lines.append(header)
        lines.append("    (void)clazz;")
        if method.param_descs:
            lines.append(f"    jvalue args[{len(method.param_descs)}];")
            lines.append("    memset(args, 0, sizeof(args));")
            for index, desc in enumerate(method.param_descs):
                if is_object_desc(desc):
                    lines.append(f"    args[{index}].l = p{index};")
                elif desc == "Z":
                    lines.append(f"    args[{index}].z = p{index};")
                elif desc == "B":
                    lines.append(f"    args[{index}].b = p{index};")
                elif desc == "C":
                    lines.append(f"    args[{index}].c = p{index};")
                elif desc == "S":
                    lines.append(f"    args[{index}].s = p{index};")
                elif desc == "I":
                    lines.append(f"    args[{index}].i = p{index};")
                elif desc == "F":
                    lines.append(f"    args[{index}].f = p{index};")
        lines.append("    jvalue result;")
        lines.append("    memset(&result, 0, sizeof(result));")
        args_expr = "args" if method.param_descs else "NULL"
        lines.append(
            f"    if (fd_vm_execute(env, {macro}, {args_expr}, {len(method.param_descs)}, &result) != 0) {{"
        )
        lines.append(f"        {fail_return}")
        lines.append("    }")
        lines.append(f"    {success_return}")
        lines.append("}")
        lines.append("")
    return "\n".join(lines)


def _generate_stub_source(descriptor: str, access_flags: int, superclass: Optional[str],
                          constructors: List[Tuple[int, List[str]]],
                          methods: List[VmpMethod]) -> Tuple[str, str]:
    package, simple_name = _split_descriptor(descriptor)
    lines = []
    if package:
        lines.append(f"package {package};")
        lines.append("")
    extends = ""
    if superclass and superclass != "Ljava/lang/Object;":
        extends = " extends " + java_type(superclass)
    lines.append(f"{_class_modifiers(access_flags)}class {simple_name}{extends} {{")
    if not constructors:
        lines.append(f"    private {simple_name}() {{")
        lines.append("    }")
        lines.append("")
    else:
        for ctor_flags, ctor_params in constructors:
            mods = _method_modifiers(ctor_flags & ~0x8)
            if not mods.strip():
                mods = "private "
            lines.append(f"    {mods}{simple_name}({_java_param_list(ctor_params, True)}) {{")
            lines.append("    }")
            lines.append("")
    for method in methods:
        mods = _method_modifiers(method.access_flags | 0x100)
        lines.append(
            f"    {mods}{java_type(method.return_desc)} {method.method_name}("
            f"{_java_param_list(method.param_descs, True)});"
        )
        lines.append("")
    lines.append("}")
    source = "\n".join(lines) + "\n"
    rel = (package.replace(".", "/") + "/" if package else "") + simple_name + ".java"
    return source, rel


def compile_methods(dex_bytes: bytes, protected_classes: Sequence[str],
                    expected_methods: Dict[str, Sequence[str]]):
    dex = DexFile(dex_bytes)
    protected_set = set(protected_classes)
    expected_set = {d: set(names) for d, names in expected_methods.items()}
    pools = VmpPools()
    classes_out: List[VmpClass] = []
    all_methods: List[VmpMethod] = []
    seen_classes = set()
    seen_methods = set()

    for class_idx in range(dex.class_defs_size):
        def_off = dex.class_defs_off + class_idx * 32
        (class_idx_raw, access_flags, superclass_idx, _ifaces, _src, _ann,
         class_data_off, _sv) = struct.unpack_from("<IIIIIIII", dex.data, def_off)
        descriptor = dex.type_descriptor(class_idx_raw)
        if descriptor not in protected_set:
            continue
        seen_classes.add(descriptor)
        if class_data_off == 0:
            raise VmpCompileError(f"受保护类没有 class_data: {descriptor}")
        superclass = dex.type_descriptor(superclass_idx) if superclass_idx != 0xFFFFFFFF else None
        rows = []
        for method_idx, method_flags, code_off in parse_class_data_methods(dex.data, class_data_off):
            rows.append((method_idx, method_flags, code_off, dex.method_ref(method_idx)))
        constructors = []
        class_methods: List[VmpMethod] = []
        for method_idx, method_flags, code_off, method in rows:
            name = method["name"]
            if method["class"] != descriptor:
                raise VmpCompileError(f"{descriptor}: method_ref 声明类不一致: {method['class']}->{name}")
            if name == "<init>":
                constructors.append((method_flags, method["params"]))
                continue
            if name == "<clinit>":
                raise VmpCompileError(f"{descriptor}: 不支持带 <clinit> 的受保护类")
            if name not in expected_set.get(descriptor, set()):
                raise VmpCompileError(
                    f"{descriptor}: 受保护类包含未受保护的普通方法 {name}，MVP 不支持混合类"
                )
            if (descriptor, name) in seen_methods:
                raise VmpCompileError(f"{descriptor}->{name}: 不支持同名重载的受保护方法")
            seen_methods.add((descriptor, name))
            if code_off == 0:
                raise VmpCompileError(f"{descriptor}->{name}: 没有 code_item，无法编译")
            if method_flags & 0x100:
                raise VmpCompileError(f"{descriptor}->{name}: 方法已是 native")
            if method_flags & 0x400:
                raise VmpCompileError(f"{descriptor}->{name}: 抽象方法无法编译")
            if not (method_flags & 0x8):
                raise VmpCompileError(f"{descriptor}->{name}: 仅支持 static 受保护方法")
            code_info = parse_code_item(dex.data, code_off)
            label = f"{descriptor}->{name}"
            compiler = MethodCompiler(dex, pools, descriptor, method, method_flags, code_info, label)
            vm_code = compiler.compile()
            vm_index = len(all_methods)
            vm_method = VmpMethod(
                class_desc=descriptor,
                method_name=name,
                method_idx=method_idx,
                access_flags=method_flags,
                code_off=code_off,
                return_desc=method["return"],
                param_descs=list(method["params"]),
                jni_symbol=jni_symbol_for(descriptor, name),
                registers_size=code_info["registers_size"],
                ins_size=code_info["ins_size"],
                vm_index=vm_index,
                vm_code=vm_code,
            )
            all_methods.append(vm_method)
            class_methods.append(vm_method)

        expected = expected_set.get(descriptor, set())
        actual = {m.method_name for m in class_methods}
        if expected - actual:
            raise VmpCompileError(
                f"{descriptor}: 未找到受保护方法: {', '.join(sorted(expected - actual))}"
            )
        # 在生成 stub 前先确保 blob 序列化所需的 intern 都完成
        for method in class_methods:
            pools.intern_class(internal_class_name(descriptor))
            pools.intern_string(method.method_name.encode("utf-8"))
            pools.intern_string(
                jni_method_signature(method.param_descs, method.return_desc).encode("utf-8")
            )
        stub_source, stub_path = _generate_stub_source(
            descriptor, access_flags, superclass, constructors, class_methods
        )
        classes_out.append(
            VmpClass(
                descriptor=descriptor,
                access_flags=access_flags,
                superclass=superclass,
                methods=class_methods,
                constructors=constructors,
                stub_source=stub_source,
                stub_path=stub_path,
            )
        )

    if protected_set - seen_classes:
        raise VmpCompileError(f"未找到受保护类: {', '.join(sorted(protected_set - seen_classes))}")
    for descriptor, names in expected_methods.items():
        for name in names:
            if (descriptor, name) not in seen_methods:
                raise VmpCompileError(f"未编译受保护方法: {descriptor}->{name}")
    if len(all_methods) > 0xFFFF:
        raise VmpCompileError("受保护方法数量超过 u16")
    if len(pools.strings) > 0xFFFF or len(pools.classes) > 0xFFFF or \
            len(pools.methods) > 0xFFFF or len(pools.fields) > 0xFFFF:
        raise VmpCompileError("FVMP 池数量超过 u16")

    blob = serialize_blob(pools, all_methods)
    program_h, methods_h = generate_headers(blob, all_methods)
    wrappers_c = generate_wrappers(all_methods)
    return dex, classes_out, blob, program_h, methods_h, wrappers_c
