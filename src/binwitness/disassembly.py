"""Full Java class file disassembler for display, masking and local fact checks.

Reads a single class file with the standard library into structured fields, methods, instructions (with
resolved constant-pool operands, absolute branch targets and bootstrap methods) and RuntimeVisible
annotations. Never used on the scan's hot path (which uses :mod:`binwitness.classfile`). Malformed input
raises :class:`binwitness.classfile.Malformed`, never another exception and never hangs.
"""
from __future__ import annotations

import math
import struct
from collections.abc import Container, Iterator, Sequence
from dataclasses import dataclass
from typing import Any, NamedTuple

from binwitness import classfile
from binwitness.classfile import (
    MAGIC,
    Malformed,
    _ANNOTATION_DEPTH,
    _ARRAY,
    _CLASS,
    _DYNAMIC,
    _FIELD,
    _FIXED,
    _INTERFACE_METHOD,
    _INTERNAL,
    _INVOKE_DYNAMIC,
    _LENGTHS,
    _METHOD,
    _METHOD_HANDLE,
    _METHOD_TYPE,
    _NAME_AND_TYPE,
    _STRING,
    _UTF8,
    _WIDENED,
    argument_slots,
)

_INTEGER, _FLOAT, _LONG, _DOUBLE = 3, 4, 5, 6

# Opcode mnemonics indexed 0x00..0xC9; None for undefined opcodes.
_OPCODES: tuple[str | None, ...] = (
    # 0x00..0x0F
    "nop", "aconst_null", "iconst_m1", "iconst_0", "iconst_1", "iconst_2", "iconst_3", "iconst_4",
    "iconst_5", "lconst_0", "lconst_1", "fconst_0", "fconst_1", "fconst_2", "dconst_0", "dconst_1",
    # 0x10..0x1F
    "bipush", "sipush", "ldc", "ldc_w", "ldc2_w", "iload", "lload", "fload",
    "dload", "aload", "iload_0", "iload_1", "iload_2", "iload_3", "lload_0", "lload_1",
    # 0x20..0x2F
    "lload_2", "lload_3", "fload_0", "fload_1", "fload_2", "fload_3", "dload_0", "dload_1",
    "dload_2", "dload_3", "aload_0", "aload_1", "aload_2", "aload_3", "iaload", "laload",
    # 0x30..0x3F
    "faload", "daload", "aaload", "baload", "caload", "saload", "istore", "lstore",
    "fstore", "dstore", "astore", "istore_0", "istore_1", "istore_2", "istore_3", "lstore_0",
    # 0x40..0x4F
    "lstore_1", "lstore_2", "lstore_3", "fstore_0", "fstore_1", "fstore_2", "fstore_3", "dstore_0",
    "dstore_1", "dstore_2", "dstore_3", "astore_0", "astore_1", "astore_2", "astore_3", "iastore",
    # 0x50..0x5F
    "lastore", "fastore", "dastore", "aastore", "bastore", "castore", "sastore", "pop",
    "pop2", "dup", "dup_x1", "dup_x2", "dup2", "dup2_x1", "dup2_x2", "swap",
    # 0x60..0x6F
    "iadd", "ladd", "fadd", "dadd", "isub", "lsub", "fsub", "dsub",
    "imul", "lmul", "fmul", "dmul", "idiv", "ldiv", "fdiv", "ddiv",
    # 0x70..0x7F
    "irem", "lrem", "frem", "drem", "ineg", "lneg", "fneg", "dneg",
    "ishl", "lshl", "ishr", "lshr", "iushr", "lushr", "iand", "land",
    # 0x80..0x8F
    "ior", "lor", "ixor", "lxor", "iinc", "i2l", "i2f", "i2d",
    "l2i", "l2f", "l2d", "f2i", "f2l", "f2d", "d2i", "d2l",
    # 0x90..0x9F
    "d2f", "i2b", "i2c", "i2s", "lcmp", "fcmpl", "fcmpg", "dcmpl",
    "dcmpg", "ifeq", "ifne", "iflt", "ifge", "ifgt", "ifle", "if_icmpeq",
    # 0xA0..0xAF
    "if_icmpne", "if_icmplt", "if_icmpge", "if_icmpgt", "if_icmple", "if_acmpeq", "if_acmpne", "goto",
    "jsr", "ret", "tableswitch", "lookupswitch", "ireturn", "lreturn", "freturn", "dreturn",
    # 0xB0..0xBF
    "areturn", "return", "getstatic", "putstatic", "getfield", "putfield", "invokevirtual", "invokespecial",
    "invokestatic", "invokeinterface", "invokedynamic", "new", "newarray", "anewarray", "arraylength", "athrow",
    # 0xC0..0xC9
    "checkcast", "instanceof", "monitorenter", "monitorexit", "wide", "multianewarray", "ifnull", "ifnonnull",
    "goto_w", "jsr_w",
)

_ARRAY_TYPES = {
    4: "boolean", 5: "char", 6: "float", 7: "double",
    8: "byte", 9: "short", 10: "int", 11: "long",
}

HANDLE_KINDS = {
    1: "REF_getField", 2: "REF_getStatic", 3: "REF_putField", 4: "REF_putStatic",
    5: "REF_invokeVirtual", 6: "REF_invokeStatic", 7: "REF_invokeSpecial",
    8: "REF_newInvokeSpecial", 9: "REF_invokeInterface",
}

_BRANCH_2 = frozenset([*range(0x99, 0xA9), 0xC6, 0xC7])
_BRANCH_4 = frozenset((0xC8, 0xC9))
_LOCAL_U1 = frozenset([*range(0x15, 0x1A), *range(0x36, 0x3B), 0xA9])
_CLASS_OP = frozenset((0xBB, 0xBD, 0xC0, 0xC1))
_FIELD_OP = frozenset((0xB2, 0xB3, 0xB4, 0xB5))
_INVOKE_OP = frozenset((0xB6, 0xB7, 0xB8, 0xB9))
_WITH_CONSTANT = _CLASS_OP | _FIELD_OP | _INVOKE_OP | {0x12, 0x13, 0x14, 0xBA, 0xC5}

# Primitive-array store opcodes: a constant pushed immediately before one is masked at the masked level.
ARRAY_STORE_OPCODES = frozenset(("iastore", "lastore", "fastore", "dastore", "bastore", "castore", "sastore"))

_CLASS_FLAGS = (
    (0x0001, "public"), (0x0010, "final"), (0x0200, "interface"), (0x0400, "abstract"),
    (0x1000, "synthetic"), (0x2000, "annotation"), (0x4000, "enum"),
)
_FIELD_FLAGS = (
    (0x0001, "public"), (0x0002, "private"), (0x0004, "protected"), (0x0008, "static"),
    (0x0010, "final"), (0x0040, "volatile"), (0x0080, "transient"), (0x1000, "synthetic"),
    (0x4000, "enum"),
)
_METHOD_FLAGS = (
    (0x0001, "public"), (0x0002, "private"), (0x0004, "protected"), (0x0008, "static"),
    (0x0010, "final"), (0x0020, "synchronized"), (0x0040, "bridge"), (0x0080, "varargs"),
    (0x0100, "native"), (0x0400, "abstract"), (0x0800, "strict"), (0x1000, "synthetic"),
)


def format_flags(flags: int, kind: str) -> list[str]:
    table = {"class": _CLASS_FLAGS, "field": _FIELD_FLAGS, "method": _METHOD_FLAGS}[kind]
    return [name for mask, name in table if flags & mask]


@dataclass(slots=True)
class MemberRef:
    owner: str          # internal class name or array descriptor
    name: str
    descriptor: str
    is_field: bool = False


@dataclass(slots=True)
class MethodHandle:
    kind: int           # 1..9
    member: MemberRef


@dataclass(slots=True)
class DynamicConst:
    name: str
    descriptor: str
    bootstrap: MethodHandle
    static_args: tuple[ConstValue, ...]


@dataclass(slots=True)
class InvokeDynamic:
    name: str
    descriptor: str
    bootstrap: MethodHandle
    static_args: tuple[ConstValue, ...]


@dataclass(slots=True)
class ConstValue:
    # kind: "int" | "long" | "float" | "double" | "string" | "class" | "method_type" | "method_handle" | "dynamic"
    # | "masked" (used by masking)
    kind: str
    value: Any


@dataclass(slots=True)
class SwitchTable:
    default: int
    cases: tuple[tuple[int, int], ...]   # (match_value, absolute_target_offset)


@dataclass(slots=True)
class AnnotationValue:
    # kind: "primitive" | "string" | "enum" | "class" | "annotation" | "array" | "masked"
    # For "primitive": (tag_char, value); for "enum": (type_desc, const_name); for "class": descriptor;
    # for "annotation": Annotation; for "array": tuple[AnnotationValue, ...].
    kind: str
    value: Any


@dataclass(slots=True)
class Annotation:
    type_descriptor: str     # e.g. "Lorg/example/Foo;"
    elements: tuple[tuple[str, AnnotationValue], ...] = ()


class AnnotatedAt(NamedTuple):
    """What an annotation that is not shown is on, beside its member: a parameter, or a part of a type."""
    attribute: str
    target: int = 0                 # the target_type of a type annotation, or the number of the parameter
    path: str = ""                  # to the part of the type, in hexadecimal
    offsets: Sequence[int] = ()     # of instructions
    others: tuple[int, ...] = ()


@dataclass(slots=True)
class Instruction:
    offset: int
    opcode: str
    # Operand representation depends on opcode:
    #   None (no operand), int (bipush/sipush/local/branch target), (local, delta) for iinc,
    #   str (newarray type or class internal name), (class_name, dims) for multianewarray,
    #   MemberRef (get/put/invoke), ConstValue (ldc/ldc_w/ldc2_w), InvokeDynamic (invokedynamic),
    #   SwitchTable (tableswitch/lookupswitch), or ConstValue(kind="masked") after masking.
    operand: Any = None
    wide: bool = False


@dataclass(slots=True)
class FieldInfo:
    name: str
    descriptor: str
    flags: int
    constant_value: ConstValue | None = None
    annotations: tuple[Annotation, ...] = ()
    signature: str | None = None


@dataclass(slots=True)
class MethodInfo:
    name: str
    descriptor: str
    flags: int
    instructions: tuple[Instruction, ...] = ()
    has_code: bool = False
    annotations: tuple[Annotation, ...] = ()
    parameter_annotations: tuple[tuple[Annotation, ...], ...] = ()
    signature: str | None = None
    # (first offset, offset after the last, the handler's offset, the class caught or None for any), as the JVM tries them
    handlers: tuple[tuple[int, int, int, str | None], ...] = ()


@dataclass(slots=True)
class DisassembledClass:
    name: str
    super_name: str | None
    interfaces: tuple[str, ...]
    flags: int
    major_version: int
    minor_version: int
    fields: tuple[FieldInfo, ...] = ()
    methods: tuple[MethodInfo, ...] = ()
    annotations: tuple[Annotation, ...] = ()
    source_file: str | None = None
    signature: str | None = None
    named: tuple[MemberRef | ConstValue, ...] = ()      # with ``read(instructions=False)``: what its constant pool refers to
    # (member, its descriptor, annotation, what it is on) of the annotations that are searched and not shown, and how many are
    # unreadable
    unshown: tuple[tuple[str | None, str | None, Annotation, AnnotatedAt], ...] = ()
    unread_annotations: int = 0

    @property
    def supertypes(self) -> tuple[str, ...]:
        return tuple(s for s in (self.super_name, *self.interfaces) if s)


def read(data: bytes, instructions: bool = True, texts: Container[int] | None = None,
         unshown: bool = True) -> DisassembledClass:
    """Disassemble one class file; raises :class:`binwitness.classfile.Malformed` on invalid input. Without
    ``instructions`` its methods have none, and ``named`` has every name that they can use, in a fraction of the time.
    With ``texts``, indexes in its constant pool, the instructions that cannot refer to one of these are left out;
    without ``unshown`` the annotations that are not shown."""
    if data[:4] != MAGIC or len(data) < 10:
        raise Malformed("not a class file")
    try:
        return _read(data, instructions, texts, instructions and unshown)
    except Malformed:
        raise
    except (struct.error, IndexError, ValueError, RecursionError) as error:
        raise Malformed(f"unreadable class file: {error.__class__.__name__}: {error}") from None
    except KeyError as error:
        raise Malformed(f"unknown constant pool tag {error}") from None


_UNSHOWN = frozenset((
    "AnnotationDefault", "RuntimeInvisibleAnnotations", "RuntimeInvisibleParameterAnnotations",
    "RuntimeVisibleTypeAnnotations", "RuntimeInvisibleTypeAnnotations", "Code", "Record",
))
# How many bytes tell what a type annotation is on, by its target_type (JVMS 4.7.20.1); 0x40 and 0x41 have a table.
_TARGET_BYTES = {0x00: 1, 0x01: 1, 0x10: 2, 0x11: 2, 0x12: 2, 0x13: 0, 0x14: 0, 0x15: 0, 0x16: 1, 0x17: 2,
                 **dict.fromkeys(range(0x42, 0x47), 2), **dict.fromkeys(range(0x47, 0x4C), 3)}
_NAMING = frozenset((_CLASS, _STRING, _FIELD, _METHOD, _INTERFACE_METHOD, _METHOD_TYPE, _DYNAMIC, _INVOKE_DYNAMIC))


def _read(data: bytes, instructions: bool, texts: Container[int] | None, with_unshown: bool) -> DisassembledClass:
    unpack_u2 = struct.Struct(">H").unpack_from
    unpack_u2x2 = struct.Struct(">HH").unpack_from
    unpack_u4 = struct.Struct(">I").unpack_from
    unpack_s4 = struct.Struct(">i").unpack_from
    unpack_s2 = struct.Struct(">h").unpack_from
    unpack_s1 = struct.Struct(">b").unpack_from
    unpack_f4 = struct.Struct(">f").unpack_from
    unpack_s8 = struct.Struct(">q").unpack_from
    unpack_f8 = struct.Struct(">d").unpack_from

    minor_version, major_version, count = struct.unpack_from(">HHH", data, 4)
    if count < 1:
        raise Malformed("empty constant pool")
    tags = bytearray(count)
    offsets = [0] * count
    position, index = 10, 1
    while index < count:
        tag = data[position]
        tags[index] = tag
        offsets[index] = position + 1
        if tag == _UTF8:
            position += 3 + unpack_u2(data, position + 1)[0]
        else:
            position += 1 + _FIXED[tag]
        index += 2 if tag in (_LONG, _DOUBLE) else 1
    if position > len(data):
        raise Malformed("class file cut short in its constant pool")

    utf8_cache: dict[int, str] = {}
    class_cache: dict[int, str] = {}

    def entry(i: int, *wanted: int) -> int:
        if not 0 < i < count or tags[i] not in wanted:
            raise Malformed(f"constant {i} is not of tag {'/'.join(map(str, wanted))}")
        return offsets[i]

    def utf8(i: int) -> str:
        text = utf8_cache.get(i)
        if text is None:
            start = entry(i, _UTF8)
            length = unpack_u2(data, start)[0]
            if start + 2 + length > len(data):
                raise Malformed("utf8 constant runs past end of class file")
            text = utf8_cache[i] = classfile.decoded(data[start + 2:start + 2 + length])
        return text

    def class_name(i: int) -> str:
        text = class_cache.get(i)
        if text is None:
            text = utf8(unpack_u2(data, entry(i, _CLASS))[0])
            if not (_ARRAY if text.startswith("[") else _INTERNAL).fullmatch(text):
                raise Malformed(f"not a class name: {text[:80]!r}")
            class_cache[i] = text
        return text

    def own_type(i: int) -> str:
        text = class_name(i)
        if text.startswith("["):
            raise Malformed(f"an array type where a class is required: {text[:80]!r}")
        return text

    def member_ref(i: int, *wanted: int) -> MemberRef:
        start = entry(i, *wanted)
        owner_index, pair = unpack_u2x2(data, start)
        owner = class_name(owner_index)
        name_index, descriptor_index = unpack_u2x2(data, entry(pair, _NAME_AND_TYPE))
        return MemberRef(owner=owner, name=utf8(name_index), descriptor=utf8(descriptor_index),
                         is_field=(tags[i] == _FIELD))

    def method_handle(i: int) -> MethodHandle:
        start = entry(i, _METHOD_HANDLE)
        kind, target = data[start], unpack_u2(data, start + 1)[0]
        if not 1 <= kind <= 9:
            raise Malformed(f"method handle of kind {kind}")
        wanted = (_FIELD,) if kind <= 4 else (_METHOD, _INTERFACE_METHOD)
        return MethodHandle(kind=kind, member=member_ref(target, *wanted))

    bootstraps: list[tuple[int, tuple[int, ...]]] = []

    def constant_value(i: int, *allowed: int, seen_dynamic: frozenset[int] = frozenset()) -> ConstValue:
        start = entry(i, *allowed)
        tag = tags[i]
        if tag == _INTEGER:
            return ConstValue("int", unpack_s4(data, start)[0])
        if tag == _FLOAT:
            return ConstValue("float", unpack_f4(data, start)[0])
        if tag == _LONG:
            return ConstValue("long", unpack_s8(data, start)[0])
        if tag == _DOUBLE:
            return ConstValue("double", unpack_f8(data, start)[0])
        if tag == _STRING:
            return ConstValue("string", utf8(unpack_u2(data, start)[0]))
        if tag == _CLASS:
            return ConstValue("class", class_name(i))
        if tag == _METHOD_TYPE:
            return ConstValue("method_type", utf8(unpack_u2(data, start)[0]))
        if tag == _METHOD_HANDLE:
            return ConstValue("method_handle", method_handle(i))
        if tag == _DYNAMIC:
            if i in seen_dynamic:
                raise Malformed("cyclic dynamic constant")
            bsm_index, pair = unpack_u2x2(data, start)
            name_index, descriptor_index = unpack_u2x2(data, entry(pair, _NAME_AND_TYPE))
            bsm_handle, bsm_args = resolve_bootstrap(bsm_index, seen_dynamic | {i})
            return ConstValue("dynamic", DynamicConst(utf8(name_index), utf8(descriptor_index),
                                                      bsm_handle, bsm_args))
        raise Malformed(f"unexpected constant tag {tag}")

    _STATIC_ARG_TAGS = (_INTEGER, _FLOAT, _LONG, _DOUBLE, _STRING, _CLASS, _METHOD_TYPE, _METHOD_HANDLE, _DYNAMIC)
    _LDC_TAGS = (_INTEGER, _FLOAT, _STRING, _CLASS, _METHOD_TYPE, _METHOD_HANDLE, _DYNAMIC)
    _LDC2_TAGS = (_LONG, _DOUBLE, _DYNAMIC)

    def resolve_bootstrap(index: int, seen_dynamic: frozenset[int] = frozenset()
                          ) -> tuple[MethodHandle, tuple[ConstValue, ...]]:
        if not 0 <= index < len(bootstraps):
            raise Malformed(f"bootstrap method {index} that the class does not have")
        handle_index, arg_indices = bootstraps[index]
        handle = method_handle(handle_index)
        args = tuple(constant_value(arg, *_STATIC_ARG_TAGS, seen_dynamic=seen_dynamic) for arg in arg_indices)
        return handle, args

    def read_annotation(at: int, end: int, depth: int) -> tuple[Annotation, int]:
        if depth > _ANNOTATION_DEPTH:
            raise Malformed("annotations nested too deep")
        if at + 4 > end:
            raise Malformed("annotation cut short")
        type_desc = utf8(unpack_u2(data, at)[0])
        pairs = unpack_u2(data, at + 2)[0]
        at += 4
        elements: list[tuple[str, AnnotationValue]] = []
        for _ in range(pairs):
            if at + 2 > end:
                raise Malformed("annotation element pair cut short")
            elem_name = utf8(unpack_u2(data, at)[0])
            val, at = read_element_value(at + 2, end, depth)
            elements.append((elem_name, val))
        return Annotation(type_descriptor=type_desc, elements=tuple(elements)), at

    def read_element_value(at: int, end: int, depth: int) -> tuple[AnnotationValue, int]:
        if depth > _ANNOTATION_DEPTH:
            raise Malformed("annotations nested too deep")
        if at >= end:
            raise Malformed("annotation element cut short")
        tag = chr(data[at])
        if tag in "BCDFIJSZ":
            if at + 3 > end:
                raise Malformed("annotation primitive element cut short")
            cp_idx = unpack_u2(data, at + 1)[0]
            expected = {"D": (_DOUBLE,), "F": (_FLOAT,), "J": (_LONG,)}.get(tag, (_INTEGER,))
            cv = constant_value(cp_idx, *expected)
            val = bool(cv.value) if tag == "Z" else chr(cv.value & 0xFFFF) if tag == "C" else cv.value
            return AnnotationValue("primitive", (tag, val)), at + 3
        if tag == "s":
            if at + 3 > end:
                raise Malformed("annotation string element cut short")
            return AnnotationValue("string", utf8(unpack_u2(data, at + 1)[0])), at + 3
        if tag == "e":
            if at + 5 > end:
                raise Malformed("annotation enum element cut short")
            t_idx, c_idx = unpack_u2x2(data, at + 1)
            return AnnotationValue("enum", (utf8(t_idx), utf8(c_idx))), at + 5
        if tag == "c":
            if at + 3 > end:
                raise Malformed("annotation class element cut short")
            return AnnotationValue("class", utf8(unpack_u2(data, at + 1)[0])), at + 3
        if tag == "@":
            nested, at = read_annotation(at + 1, end, depth + 1)
            return AnnotationValue("annotation", nested), at
        if tag == "[":
            if at + 3 > end:
                raise Malformed("annotation array element cut short")
            num = unpack_u2(data, at + 1)[0]
            at += 3
            items: list[AnnotationValue] = []
            for _ in range(num):
                item, at = read_element_value(at, end, depth + 1)
                items.append(item)
            return AnnotationValue("array", tuple(items)), at
        raise Malformed(f"annotation element of tag {ord(tag):#x}")

    def read_annotations(start: int, end: int) -> tuple[Annotation, ...]:
        if start + 2 > end:
            raise Malformed("annotations attribute cut short")
        num = unpack_u2(data, start)[0]
        at = start + 2
        found: list[Annotation] = []
        for _ in range(num):
            ann, at = read_annotation(at, end, 0)
            found.append(ann)
        if at != end:
            raise Malformed("annotations that do not fill their attribute")
        return tuple(found)

    def read_parameter_annotations(start: int, end: int) -> tuple[tuple[Annotation, ...], ...]:
        if start + 1 > end:
            raise Malformed("parameter annotations attribute cut short")
        num_params = data[start]
        at = start + 1
        params: list[tuple[Annotation, ...]] = []
        for _ in range(num_params):
            if at + 2 > end:
                raise Malformed("parameter annotations cut short")
            num = unpack_u2(data, at)[0]
            at += 2
            anns: list[Annotation] = []
            for _ in range(num):
                ann, at = read_annotation(at, end, 0)
                anns.append(ann)
            params.append(tuple(anns))
        if at != end:
            raise Malformed("parameter annotations that do not fill their attribute")
        return tuple(params)

    def read_type_annotations(attribute: str, start: int, end: int) -> Iterator[tuple[Annotation, AnnotatedAt]]:
        at = start + 2
        for _ in range(unpack_u2(data, start)[0]):
            target, offsets, others = data[at], (), ()
            at += 1
            if target in (0x40, 0x41):      # a variable: from where to where in the code, and in which slot
                ranges = [struct.unpack_from(">HHH", data, at + 2 + 6 * k) for k in range(unpack_u2(data, at)[0])]
                offsets = tuple(offset for first, length, _ in ranges for offset in (first, first + length))
                others = tuple(slot for *_, slot in ranges)
                at += 2 + 6 * len(ranges)
            elif target in _TARGET_BYTES:
                others = tuple(data[at:at + _TARGET_BYTES[target]])
                if target >= 0x43:          # an instruction, and for some which of its type arguments
                    offsets, others = unpack_u2(data, at), others[2:]
                at += _TARGET_BYTES[target]
            else:
                raise Malformed(f"type annotation on a target of type {target:#x}")
            path = data[at + 1:at + 1 + 2 * data[at]]
            found, at = read_annotation(at + 1 + len(path), end, 0)
            yield found, AnnotatedAt(attribute, target, path.hex(), offsets, others)
        if at != end:
            raise Malformed("type annotations that do not fill their attribute")

    def attributes(at: int, end: int) -> Iterator[tuple[str, int, int]]:
        for _ in range(unpack_u2(data, at)[0]):
            attribute, length = utf8(unpack_u2(data, at + 2)[0]), unpack_u4(data, at + 4)[0]
            if at + 8 + length > end:
                raise Malformed("an attribute longer than what holds it")
            yield attribute, at + 8, at + 8 + length
            at += 6 + length

    def read_unshown(attribute: str, start: int, end: int) -> Iterator[tuple[Annotation, AnnotatedAt]]:
        if attribute == "AnnotationDefault":
            yield Annotation("", (("", read_element_value(start, end, 0)[0]),)), AnnotatedAt(attribute)
        elif attribute == "RuntimeInvisibleAnnotations":
            yield from ((one, AnnotatedAt(attribute)) for one in read_annotations(start, end))
        elif attribute == "RuntimeInvisibleParameterAnnotations":
            for number, group in enumerate(read_parameter_annotations(start, end)):
                yield from ((one, AnnotatedAt(attribute, number)) for one in group)
        elif attribute.endswith("TypeAnnotations"):
            yield from read_type_annotations(attribute, start, end)
        elif attribute == "Code":
            handlers = start + 8 + unpack_u4(data, start + 4)[0]
            for inner in attributes(handlers + 2 + 8 * unpack_u2(data, handlers)[0], end):
                if inner[0].endswith("TypeAnnotations"):
                    yield from read_type_annotations(*inner)
        elif attribute == "Record":
            at = start + 2
            for number in range(unpack_u2(data, start)[0]):
                at += 4
                after = at + 2
                for inner in attributes(at, end):
                    after = inner[2]
                    if inner[0] == "RuntimeVisibleAnnotations":
                        found = [(one, AnnotatedAt(inner[0])) for one in read_annotations(*inner[1:])]
                    else:
                        found = read_unshown(*inner) if inner[0] in _UNSHOWN else ()
                    yield from ((one, on._replace(attribute=f"{number} {on.attribute}")) for one, on in found)
                at = after

    unshown: list[tuple[str | None, str | None, Annotation, AnnotatedAt]] = []
    unread_annotations = 0

    def note_unshown(attribute: str, start: int, end: int, member: str | None = None, descriptor: str | None = None):
        nonlocal unread_annotations
        if not with_unshown or attribute not in _UNSHOWN:
            return
        try:
            unshown.extend((member, descriptor, one, on) for one, on in read_unshown(attribute, start, end))
        except (Malformed, struct.error, IndexError, ValueError, KeyError, RecursionError):
            unread_annotations += 1     # Java does not refuse the class for it

    def handlers_after(at: int, end: int) -> tuple[tuple[int, int, int, str | None], ...]:
        count = unpack_u2(data, at)[0]
        if at + 2 + 8 * count > end:
            raise Malformed("exception table longer than its attribute")
        return tuple((first, after, handler, class_name(caught) if caught else None) for first, after, handler, caught in
                     (struct.unpack_from(">HHHH", data, at + 2 + 8 * k) for k in range(count)))

    # First pass reads class header, fields, methods (deferring Code decoding until BootstrapMethods is read).
    flags, this_index, super_index, interface_count = struct.unpack_from(">HHHH", data, position)
    name = own_type(this_index)
    super_name = own_type(super_index) if super_index else None
    position += 8
    interfaces = tuple(own_type(unpack_u2(data, position + 2 * k)[0]) for k in range(interface_count))
    position += 2 * interface_count

    fields: list[FieldInfo] = []
    field_count = unpack_u2(data, position)[0]
    position += 2
    for _ in range(field_count):
        f_flags, f_name_idx, f_desc_idx, attr_count = struct.unpack_from(">HHHH", data, position)
        position += 8
        f_const: ConstValue | None = None
        f_anns: list[Annotation] = []
        f_sig: str | None = None
        for _ in range(attr_count):
            attr_name = utf8(unpack_u2(data, position)[0])
            attr_len = unpack_u4(data, position + 2)[0]
            start = position + 6
            end = start + attr_len
            if end > len(data):
                raise Malformed("class file cut short in a field attribute")
            note_unshown(attr_name, start, end, utf8(f_name_idx), utf8(f_desc_idx))
            if attr_name == "ConstantValue":
                if attr_len != 2:
                    raise Malformed("ConstantValue attribute must be 2 bytes")
                f_const = constant_value(unpack_u2(data, start)[0], _INTEGER, _FLOAT, _LONG, _DOUBLE, _STRING)
            elif attr_name == "RuntimeVisibleAnnotations":
                f_anns.extend(read_annotations(start, end))
            elif attr_name == "Signature":
                if attr_len != 2:
                    raise Malformed("Signature attribute must be 2 bytes")
                f_sig = utf8(unpack_u2(data, start)[0])
            position = end
        fields.append(FieldInfo(name=utf8(f_name_idx), descriptor=utf8(f_desc_idx), flags=f_flags,
                                constant_value=f_const, annotations=tuple(f_anns), signature=f_sig))

    raw_methods: list[tuple[int, str, str, tuple[int, int] | None, tuple[Annotation, ...],
                            tuple[tuple[Annotation, ...], ...], str | None, tuple]] = []
    method_count = unpack_u2(data, position)[0]
    position += 2
    for _ in range(method_count):
        m_flags, m_name_idx, m_desc_idx, attr_count = struct.unpack_from(">HHHH", data, position)
        position += 8
        code_span: tuple[int, int] | None = None
        m_anns: list[Annotation] = []
        m_param_anns: tuple[tuple[Annotation, ...], ...] = ()
        m_sig: str | None = None
        m_handlers: tuple = ()
        for _ in range(attr_count):
            attr_name = utf8(unpack_u2(data, position)[0])
            attr_len = unpack_u4(data, position + 2)[0]
            start = position + 6
            end = start + attr_len
            if end > len(data):
                raise Malformed("class file cut short in a method attribute")
            note_unshown(attr_name, start, end, utf8(m_name_idx), utf8(m_desc_idx))
            if attr_name == "Code":
                if attr_len < 12:
                    raise Malformed("Code attribute too short")
                code_len = unpack_u4(data, start + 4)[0]
                if start + 8 + code_len > end:
                    raise Malformed("code longer than its attribute")
                code_span = (start + 8, code_len)
                m_handlers = handlers_after(start + 8 + code_len, end)
            elif attr_name == "RuntimeVisibleAnnotations":
                m_anns.extend(read_annotations(start, end))
            elif attr_name == "RuntimeVisibleParameterAnnotations":
                m_param_anns = read_parameter_annotations(start, end)
            elif attr_name == "Signature":
                if attr_len != 2:
                    raise Malformed("Signature attribute must be 2 bytes")
                m_sig = utf8(unpack_u2(data, start)[0])
            position = end
        raw_methods.append((m_flags, utf8(m_name_idx), utf8(m_desc_idx), code_span, tuple(m_anns),
                            m_param_anns, m_sig, m_handlers))

    class_anns: list[Annotation] = []
    source_file: str | None = None
    class_sig: str | None = None
    class_attr_count = unpack_u2(data, position)[0]
    position += 2
    for _ in range(class_attr_count):
        attr_name = utf8(unpack_u2(data, position)[0])
        attr_len = unpack_u4(data, position + 2)[0]
        start = position + 6
        end = start + attr_len
        if end > len(data):
            raise Malformed("class file cut short in a class attribute")
        note_unshown(attr_name, start, end)
        if attr_name == "BootstrapMethods":
            bootstraps[:] = classfile._bootstrap_methods(data, start, end)
        elif attr_name == "RuntimeVisibleAnnotations":
            class_anns.extend(read_annotations(start, end))
        elif attr_name == "SourceFile":
            if attr_len != 2:
                raise Malformed("SourceFile attribute must be 2 bytes")
            source_file = utf8(unpack_u2(data, start)[0])
        elif attr_name == "Signature":
            if attr_len != 2:
                raise Malformed("Signature attribute must be 2 bytes")
            class_sig = utf8(unpack_u2(data, start)[0])
        position = end
    if position != len(data):
        raise Malformed("bytes after the end of the class file")

    def named() -> Iterator[MemberRef | ConstValue]:
        for i, tag in enumerate(tags):
            if tag == _UTF8 or tag not in _NAMING:
                continue
            try:
                if tag == _CLASS:
                    yield ConstValue("class", class_name(i))
                elif tag == _METHOD_TYPE:
                    yield ConstValue("method_type", utf8(unpack_u2(data, offsets[i])[0]))
                elif tag == _STRING:
                    yield ConstValue("string", utf8(unpack_u2(data, offsets[i])[0]))
                else:
                    first, pair = unpack_u2x2(data, offsets[i])
                    if tags[pair] != _NAME_AND_TYPE:
                        continue
                    name_index, descriptor_index = unpack_u2x2(data, offsets[pair])
                    member, descriptor = utf8(name_index), utf8(descriptor_index)
                    if tag not in (_DYNAMIC, _INVOKE_DYNAMIC):
                        yield MemberRef(class_name(first), member, descriptor, tag == _FIELD)
                        continue
                    yield ConstValue("method_type", descriptor)
                    made = descriptor.rpartition(")")[2]
                    # A lambda is called by the name that its interface has for the method.
                    if tag == _INVOKE_DYNAMIC and made.startswith("L"):
                        yield MemberRef(made[1:-1], member, "()V", False)
            except (Malformed, IndexError):
                continue        # an entry that nothing has to use, as obfuscators leave them

    def decode_code(start: int, length: int) -> tuple[Instruction, ...]:
        code = data[start:start + length]
        if len(code) < length:
            raise Malformed("class file cut short in a method's code")
        out: list[Instruction] = []
        pc = 0
        while pc < length:
            op = code[pc]
            step = _LENGTHS[op]
            if wanted is not None and step and (op not in _WITH_CONSTANT or (
                    code[pc + 1] if op == 0x12 else unpack_u2(code, pc + 1)[0]) not in wanted):
                pc += step
                continue
            if not step:
                if op == 0xC4:  # wide
                    if pc + 1 >= length or code[pc + 1] not in _WIDENED:
                        raise Malformed("wide of an instruction it cannot modify")
                    sub = code[pc + 1]
                    step = 6 if sub == 0x84 else 4
                    if pc + step > length:
                        raise Malformed("an instruction runs past the end of its code")
                    sub_name = _OPCODES[sub]
                    assert sub_name is not None
                    local_idx = unpack_u2(code, pc + 2)[0]
                    if sub == 0x84:
                        delta = unpack_s2(code, pc + 4)[0]
                        out.append(Instruction(pc, sub_name, (local_idx, delta), wide=True))
                    else:
                        out.append(Instruction(pc, sub_name, local_idx, wide=True))
                    pc += step
                    continue
                if op in (0xAA, 0xAB):
                    table = pc + 4 - pc % 4
                    if op == 0xAA:
                        if table + 12 > length:
                            raise Malformed("tableswitch runs past the end of its code")
                        default_off, low, high = struct.unpack_from(">iii", code, table)
                        if high < low:
                            raise Malformed("tableswitch whose high is below its low")
                        count_cases = high - low + 1
                        if table + 12 + 4 * count_cases > length:
                            raise Malformed("tableswitch jumps run past the end of its code")
                        cases = tuple(
                            (low + idx, pc + unpack_s4(code, table + 12 + 4 * idx)[0])
                            for idx in range(count_cases)
                        )
                        out.append(Instruction(pc, "tableswitch", SwitchTable(pc + default_off, cases)))
                        pc = table + 12 + 4 * count_cases
                        continue
                    if table + 8 > length:
                        raise Malformed("lookupswitch runs past the end of its code")
                    default_off, pairs = struct.unpack_from(">ii", code, table)
                    if pairs < 0:
                        raise Malformed("lookupswitch of fewer than no pairs")
                    if table + 8 + 8 * pairs > length:
                        raise Malformed("lookupswitch pairs run past the end of its code")
                    cases = tuple(
                        (unpack_s4(code, table + 8 + 8 * idx)[0],
                         pc + unpack_s4(code, table + 12 + 8 * idx)[0])
                        for idx in range(pairs)
                    )
                    out.append(Instruction(pc, "lookupswitch", SwitchTable(pc + default_off, cases)))
                    pc = table + 8 + 8 * pairs
                    continue
                raise Malformed(f"unknown instruction {op:#x}")

            if pc + step > length:
                raise Malformed("an instruction runs past the end of its code")

            mnemonic = _OPCODES[op]
            assert mnemonic is not None
            operand: Any = None
            if op == 0x10:  # bipush
                operand = unpack_s1(code, pc + 1)[0]
            elif op == 0x11:  # sipush
                operand = unpack_s2(code, pc + 1)[0]
            elif op == 0x12:  # ldc
                operand = constant_value(code[pc + 1], *_LDC_TAGS)
            elif op == 0x13:  # ldc_w
                operand = constant_value(unpack_u2(code, pc + 1)[0], *_LDC_TAGS)
            elif op == 0x14:  # ldc2_w
                operand = constant_value(unpack_u2(code, pc + 1)[0], *_LDC2_TAGS)
            elif op in _LOCAL_U1:
                operand = code[pc + 1]
            elif op == 0x84:  # iinc
                operand = (code[pc + 1], unpack_s1(code, pc + 2)[0])
            elif op in _BRANCH_2:
                operand = pc + unpack_s2(code, pc + 1)[0]
            elif op in _BRANCH_4:
                operand = pc + unpack_s4(code, pc + 1)[0]
            elif op in _FIELD_OP:
                operand = member_ref(unpack_u2(code, pc + 1)[0], _FIELD)
            elif op in _INVOKE_OP:
                cp_idx = unpack_u2(code, pc + 1)[0]
                if op == 0xB6:
                    operand = member_ref(cp_idx, _METHOD)
                elif op == 0xB9:
                    ref = member_ref(cp_idx, _INTERFACE_METHOD)
                    expected_slots = 1 + argument_slots(ref.descriptor)
                    if not code[pc + 3] or code[pc + 4] or code[pc + 3] != expected_slots:
                        raise Malformed("invokeinterface of wrong operands")
                    operand = ref
                else:
                    operand = member_ref(cp_idx, _METHOD, _INTERFACE_METHOD)
            elif op == 0xBA:  # invokedynamic
                if code[pc + 3] or code[pc + 4]:
                    raise Malformed("invokedynamic of wrong operands")
                cp_idx = unpack_u2(code, pc + 1)[0]
                bsm_index, pair = unpack_u2x2(data, entry(cp_idx, _INVOKE_DYNAMIC))
                m_name_idx, m_desc_idx = unpack_u2x2(data, entry(pair, _NAME_AND_TYPE))
                bsm_handle, bsm_args = resolve_bootstrap(bsm_index)
                operand = InvokeDynamic(utf8(m_name_idx), utf8(m_desc_idx), bsm_handle, bsm_args)
            elif op in _CLASS_OP:
                cp_idx = unpack_u2(code, pc + 1)[0]
                operand = own_type(cp_idx) if op == 0xBB else class_name(cp_idx)
            elif op == 0xBC:  # newarray
                atype = _ARRAY_TYPES.get(code[pc + 1])
                if atype is None:
                    raise Malformed(f"unknown newarray type {code[pc + 1]}")
                operand = atype
            elif op == 0xC5:  # multianewarray
                operand = (class_name(unpack_u2(code, pc + 1)[0]), code[pc + 3])
            out.append(Instruction(pc, mnemonic, operand))
            pc += step
        return tuple(out)

    def leading_to(texts: Container[int]) -> frozenset[int]:
        """The constants that code can name and that have one of these texts in them, with all the dynamic ones."""
        found, members, handles = set(), [], []
        for i, tag in enumerate(tags):
            if tag in (_CLASS, _STRING, _METHOD_TYPE):
                if unpack_u2(data, offsets[i])[0] in texts:
                    found.add(i)
            elif tag == _NAME_AND_TYPE:
                named_by, described_by = unpack_u2x2(data, offsets[i])
                if named_by in texts or described_by in texts:
                    found.add(i)
            elif tag in (_FIELD, _METHOD, _INTERFACE_METHOD):
                members.append(i)
            elif tag == _METHOD_HANDLE:
                handles.append(i)
            elif tag in (_DYNAMIC, _INVOKE_DYNAMIC):
                found.add(i)
        found.update([i for i in members if not found.isdisjoint(unpack_u2x2(data, offsets[i]))])
        found.update([i for i in handles if unpack_u2(data, offsets[i] + 1)[0] in found])
        return frozenset(i for i in found if tags[i] != _NAME_AND_TYPE)

    wanted = leading_to(texts) if instructions and texts is not None else None
    # As code names them: by two bytes, or by one after ldc.
    operands = [*(struct.pack(">H", i) for i in wanted or ()), *(bytes((0x12, i)) for i in wanted or () if i < 256)]

    def has_wanted(start: int, length: int) -> bool:
        if wanted is None:
            return instructions
        code = data[start:start + length]
        return any(operand in code for operand in operands)

    methods = tuple(
        MethodInfo(
            name=m_name, descriptor=m_desc, flags=m_flags,
            instructions=decode_code(*code_span) if code_span is not None and has_wanted(*code_span) else (),
            has_code=code_span is not None,
            annotations=m_anns, parameter_annotations=m_param_anns, signature=m_sig,
            handlers=m_handlers,
        )
        for m_flags, m_name, m_desc, code_span, m_anns, m_param_anns, m_sig, m_handlers in raw_methods
    )
    return DisassembledClass(
        name=name, super_name=super_name, interfaces=interfaces, flags=flags,
        major_version=major_version, minor_version=minor_version,
        fields=tuple(fields), methods=methods, annotations=tuple(class_anns),
        source_file=source_file, signature=class_sig, named=() if instructions else tuple(named()),
        unshown=tuple(unshown), unread_annotations=unread_annotations,
    )


# ---- rendering (javap-like) -----------------------------------------------------------------------------

def _dotted_owner(internal: str) -> str:
    return internal if internal.startswith("[") else internal.replace("/", ".")


def _quote_string(text: str) -> str:
    # Escape control characters cleanly while keeping readable Unicode text intact.
    escaped = (text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
               .replace("\r", "\\r").replace("\t", "\\t"))
    out = []
    for ch in escaped:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def render_member(ref: MemberRef) -> str:
    owner = _dotted_owner(ref.owner)
    if ref.is_field:
        return f"{owner}.{ref.name}:{ref.descriptor}"
    return f"{owner}.{ref.name}{ref.descriptor}"


def render_handle(handle: MethodHandle) -> str:
    return f"{HANDLE_KINDS.get(handle.kind, str(handle.kind))} {render_member(handle.member)}"


def _render_float(val: float, suffix: str) -> str:
    if math.isnan(val):
        return f"NaN{suffix}"
    if math.isinf(val):
        return f"{'-' if val < 0 else ''}Infinity{suffix}"
    return f"{val!r}{suffix}"


def render_constant(cv: ConstValue) -> str:
    if cv.kind == "masked":
        return str(cv.value)
    if cv.kind == "string":
        return _quote_string(cv.value)
    if cv.kind == "int":
        return str(cv.value)
    if cv.kind == "long":
        return f"{cv.value}L"
    if cv.kind == "float":
        return _render_float(cv.value, "f")
    if cv.kind == "double":
        return _render_float(cv.value, "d")
    if cv.kind == "class":
        return f"{_dotted_owner(cv.value)}.class"
    if cv.kind == "method_type":
        return str(cv.value)
    if cv.kind == "method_handle":
        return render_handle(cv.value)
    if cv.kind == "dynamic":
        dyn: DynamicConst = cv.value
        args = ", ".join(render_constant(a) for a in dyn.static_args)
        return f"dynamic {dyn.name}:{dyn.descriptor} [bsm={render_handle(dyn.bootstrap)}, args=[{args}]]"
    return str(cv.value)


def render_annotation_value(val: AnnotationValue) -> str:
    if val.kind == "masked":
        return str(val.value)
    if val.kind == "primitive":
        tag, raw = val.value
        if tag == "Z":
            return "true" if raw else "false"
        if tag == "C":
            return repr(raw)
        if tag == "J":
            return f"{raw}L"
        if tag == "F":
            return _render_float(raw, "f")
        if tag == "D":
            return _render_float(raw, "d")
        return str(raw)
    if val.kind == "string":
        return _quote_string(val.value)
    if val.kind == "enum":
        t_desc, c_name = val.value
        t_name = t_desc[1:-1].replace("/", ".") if t_desc.startswith("L") and t_desc.endswith(";") else t_desc
        return f"{t_name}.{c_name}"
    if val.kind == "class":
        desc = val.value
        if desc.startswith("L") and desc.endswith(";"):
            return desc[1:-1].replace("/", ".") + ".class"
        return f"{desc}.class"
    if val.kind == "annotation":
        return render_annotation(val.value)
    if val.kind == "array":
        return "{" + ", ".join(render_annotation_value(item) for item in val.value) + "}"
    return str(val.value)


def render_annotation(ann: Annotation) -> str:
    desc = ann.type_descriptor
    name = desc[1:-1].replace("/", ".") if desc.startswith("L") and desc.endswith(";") else desc
    if not ann.elements:
        return f"@{name}"
    body = ", ".join(f"{k}={render_annotation_value(v)}" for k, v in ann.elements)
    return f"@{name}({body})"


def render_instruction(ins: Instruction) -> str:
    prefix = f"{ins.offset}: {'wide ' if ins.wide else ''}{ins.opcode}"
    op = ins.operand
    if op is None:
        return prefix
    if isinstance(op, MemberRef):
        return f"{prefix} {render_member(op)}"
    if isinstance(op, ConstValue):
        return f"{prefix} {render_constant(op)}"
    if isinstance(op, InvokeDynamic):
        args = ", ".join(render_constant(a) for a in op.static_args)
        return f"{prefix} {op.name}{op.descriptor} [bsm={render_handle(op.bootstrap)}, args=[{args}]]"
    if isinstance(op, SwitchTable):
        parts = [f"{k}: {t}" for k, t in op.cases]
        parts.append(f"default: {op.default}")
        return f"{prefix} {{{', '.join(parts)}}}"
    if ins.opcode == "iinc":
        local_idx, delta = op
        return f"{prefix} {local_idx}, {delta}"
    if ins.opcode == "multianewarray":
        cls_name, dims = op
        return f"{prefix} {_dotted_owner(cls_name)}, {dims}"
    if ins.opcode in ("new", "anewarray", "checkcast", "instanceof"):
        return f"{prefix} {_dotted_owner(op)}"
    if ins.opcode in ("ifeq", "ifne", "iflt", "ifge", "ifgt", "ifle",
                      "if_icmpeq", "if_icmpne", "if_icmplt", "if_icmpge", "if_icmpgt", "if_icmple",
                      "if_acmpeq", "if_acmpne", "goto", "jsr", "ifnull", "ifnonnull", "goto_w", "jsr_w"):
        return f"{prefix} -> {op}"
    return f"{prefix} {op}"


def render_method(method: MethodInfo) -> list[str]:
    return [render_instruction(ins) for ins in method.instructions]
