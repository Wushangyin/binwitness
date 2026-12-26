"""Tests for structured JVM bytecode disassembly (binwitness.disassembly)."""
from __future__ import annotations

import dataclasses
import struct

import pytest

from binwitness import classfile, disassembly
from helpers import _Pool, make_class, make_constants_class


def _build_custom_class(
    name: str,
    pool: _Pool,
    *,
    fields_bytes: bytes = b"",
    fields_count: int = 0,
    methods_bytes: bytes = b"",
    methods_count: int = 0,
    attrs_bytes: bytes = b"",
    attrs_count: int = 0,
    flags: int = 0x0021,
) -> bytes:
    u2 = lambda n: n.to_bytes(2, "big")  # noqa: E731
    this = pool.cls(name)
    parent = pool.cls("java/lang/Object")
    return (
        b"\xca\xfe\xba\xbe" + u2(0) + u2(55)
        + pool.bytes()
        + u2(flags) + u2(this) + u2(parent) + u2(0)
        + u2(fields_count) + fields_bytes
        + u2(methods_count) + methods_bytes
        + u2(attrs_count) + attrs_bytes
    )


def test_disassembles_helper_class_with_switches_wide_lambdas_handles_and_annotations():
    data = make_class(
        "com/example/Demo",
        interfaces=("java/lang/Runnable",),
        calls=(("org/lib/Util", "go"),),
        virtual=(("org/lib/Service", "exec"),),
        interface_calls=(("org/lib/Api", "run"),),
        fields=(("org/lib/Config", "FLAG"),),
        new=("org/lib/Worker",),
        literals=("org/lib/Marker",),
        strings=("hello",),
        annotations=("Lorg/lib/Tag;",),
        lambdas=(("org/lib/Target", "work"),),
        handles=(("org/lib/HandleTarget", "call"),),
        nesting=2,
        main=True,
        declares=("abstract step", "static helper(I)V"),
    )
    cls = disassembly.read(data)
    assert cls.name == "com/example/Demo"
    assert cls.super_name == "java/lang/Object"
    assert cls.interfaces == ("java/lang/Runnable",)
    assert len(cls.annotations) == 1
    assert cls.annotations[0].type_descriptor == "Lorg/lib/Tag;"
    assert cls.annotations[0].elements[0][0] == "value"
    assert cls.annotations[0].elements[0][1].kind == "annotation"

    run_method = next(m for m in cls.methods if m.name == "run" and m.descriptor == "()V")
    opcodes = [ins.opcode for ins in run_method.instructions]
    assert "tableswitch" in opcodes
    assert "lookupswitch" in opcodes
    assert "iinc" in opcodes
    assert "iload" in opcodes
    assert "new" in opcodes
    assert "invokestatic" in opcodes
    assert "invokevirtual" in opcodes
    assert "invokeinterface" in opcodes
    assert "getstatic" in opcodes
    assert "invokedynamic" in opcodes

    wide_iinc = next(ins for ins in run_method.instructions if ins.opcode == "iinc")
    assert wide_iinc.wide is True
    assert wide_iinc.operand == (1, 5)

    wide_iload = next(ins for ins in run_method.instructions if ins.opcode == "iload")
    assert wide_iload.wide is True
    assert wide_iload.operand == 300

    indy = next(ins for ins in run_method.instructions if ins.opcode == "invokedynamic")
    assert isinstance(indy.operand, disassembly.InvokeDynamic)
    assert indy.operand.name == "run"
    assert indy.operand.bootstrap.member.owner == "java/lang/invoke/LambdaMetafactory"
    assert any(
        a.kind == "method_handle" and a.value.member.owner == "org/lib/Target"
        for a in indy.operand.static_args
    )

    rendered = "\n".join(disassembly.render_method(run_method))
    assert "tableswitch" in rendered
    assert "lookupswitch" in rendered
    assert "invokedynamic" in rendered
    assert "org.lib.Target.work" in rendered


def test_only_the_instructions_that_can_refer_to_a_text_are_taken_apart_when_asked():
    def words(operand):
        if isinstance(operand, tuple):
            for one in operand:
                yield from words(one)
        elif dataclasses.is_dataclass(operand):
            for one in dataclasses.fields(operand):
                if one.name != "kind":
                    yield from words(getattr(operand, one.name))
        else:
            yield operand

    data = make_class(
        "com/example/Demo", calls=(("org/lib/Util", "go"),), virtual=(("org/lib/Service", "exec"),),
        interface_calls=(("org/lib/Api", "run"),), fields=(("org/lib/Config", "FLAG"),), new=("org/lib/Worker",),
        literals=("org/lib/Marker",), strings=("hello",), lambdas=(("org/lib/Target", "work"),),
        handles=(("org/lib/HandleTarget", "call"),), nesting=2, main=True, declares=("static helper(I)V",),
    )
    whole, found = disassembly.read(data), {}
    for at, text in classfile.texts(data).items():
        part = disassembly.read(data, texts={at})
        assert [dataclasses.replace(method, instructions=()) for method in part.methods] == [
            dataclasses.replace(method, instructions=()) for method in whole.methods]
        for some, every in zip(part.methods, whole.methods):
            assert [one for one in every.instructions if one in some.instructions] == list(some.instructions)
            referring = [one for one in every.instructions if text in words(one.operand)]
            assert all(one in some.instructions for one in referring), text
            found.setdefault(text, []).extend(one.opcode for one in referring)
    for text, opcode in {"go": "invokestatic", "org/lib/Service": "invokevirtual", "run": "invokeinterface", "FLAG": "getstatic",
                         "org/lib/Worker": "new", "work": "invokedynamic"}.items():
        assert opcode in found[text]
    assert any(opcode.startswith("ldc") for opcode in found["hello"]) and any(opcode.startswith("ldc") for opcode in found["org/lib/Marker"])
    nothing = disassembly.read(data, texts=())
    assert not [one for method in nothing.methods for one in method.instructions if one.opcode in ("invokestatic", "new", "getstatic")]


def test_disassembles_constants_class_fields():
    data = make_constants_class(
        "com/example/Consts",
        constants=(("KEY", "secret-val"), ("MODE", "fast")),
        clinit=True,
    )
    cls = disassembly.read(data)
    by_name = {f.name: f for f in cls.fields}
    assert by_name["KEY"].constant_value == disassembly.ConstValue("string", "secret-val")
    assert by_name["MODE"].constant_value == disassembly.ConstValue("string", "fast")
    assert disassembly.render_constant(by_name["KEY"].constant_value) == '"secret-val"'


def test_disassembles_primitives_branches_arrays_and_param_annotations():
    pool = _Pool()
    u2 = lambda n: n.to_bytes(2, "big")  # noqa: E731
    u4 = lambda n: n.to_bytes(4, "big")  # noqa: E731

    # Add long (2-slot) and double (2-slot) constants to pool manually.
    long_idx = len(pool.entries) + 1
    pool.entries.append(b"\x05" + struct.pack(">q", 1234567890123))
    pool.entries.append(b"")  # placeholder for 2nd slot
    double_idx = len(pool.entries) + 1
    pool.entries.append(b"\x06" + struct.pack(">d", 3.5))
    pool.entries.append(b"")

    arr_cls = pool.cls("[[Ljava/lang/String;")
    ann_type = pool.utf8("Lorg/lib/Param;")
    enum_type = pool.utf8("Lorg/lib/Mode;")
    enum_val = pool.utf8("STRICT")
    str_val = pool.utf8("ok")

    # Bytecode: bipush -5, sipush 300, ldc2_w long, ldc2_w double, newarray byte(8),
    # multianewarray [[String 2, ifeq +6, goto_w +5, return
    code = bytearray()
    code += b"\x10\xfb"                                 # 0: bipush -5
    code += b"\x11" + struct.pack(">h", 300)            # 2: sipush 300
    code += b"\x14" + u2(long_idx)                      # 5: ldc2_w long
    code += b"\x14" + u2(double_idx)                    # 8: ldc2_w double
    code += b"\xbc\x08"                                 # 11: newarray byte
    code += b"\xc5" + u2(arr_cls) + b"\x02"             # 13: multianewarray
    code += b"\x99" + struct.pack(">h", 8)              # 17: ifeq -> 25
    code += b"\xc8" + struct.pack(">i", 5)              # 20: goto_w -> 25
    code += b"\xb1"                                     # 25: return

    code_attr_body = u2(4) + u2(2) + u4(len(code)) + bytes(code) + u2(0) + u2(0)
    # Parameter annotations: 1 param with 1 annotation @Param(mode=Mode.STRICT, label="ok")
    ann_body = (
        u2(ann_type) + u2(2)
        + u2(pool.utf8("mode")) + b"e" + u2(enum_type) + u2(enum_val)
        + u2(pool.utf8("label")) + b"s" + u2(str_val)
    )
    param_anns_body = b"\x01" + u2(1) + ann_body
    method_bytes = (
        u2(0x0001) + u2(pool.utf8("check")) + u2(pool.utf8("(Ljava/lang/String;)V")) + u2(2)
        + u2(pool.utf8("Code")) + u4(len(code_attr_body)) + code_attr_body
        + u2(pool.utf8("RuntimeVisibleParameterAnnotations")) + u4(len(param_anns_body)) + param_anns_body
    )
    sf_body = u2(pool.utf8("Test.java"))
    sig_body = u2(pool.utf8("Ljava/lang/Object;"))
    attrs = (
        u2(pool.utf8("SourceFile")) + u4(len(sf_body)) + sf_body
        + u2(pool.utf8("Signature")) + u4(len(sig_body)) + sig_body
    )
    data = _build_custom_class("com/example/Full", pool, methods_bytes=method_bytes, methods_count=1,
                               attrs_bytes=attrs, attrs_count=2)
    cls = disassembly.read(data)
    assert cls.source_file == "Test.java"
    assert cls.signature == "Ljava/lang/Object;"
    m = cls.methods[0]
    by_op = {ins.opcode: ins for ins in m.instructions}
    assert by_op["bipush"].operand == -5
    assert by_op["sipush"].operand == 300
    assert by_op["newarray"].operand == "byte"
    assert by_op["multianewarray"].operand == ("[[Ljava/lang/String;", 2)
    assert by_op["ifeq"].operand == 25
    assert by_op["goto_w"].operand == 25
    assert m.parameter_annotations[0][0].elements[0] == (
        "mode", disassembly.AnnotationValue("enum", ("Lorg/lib/Mode;", "STRICT"))
    )
    assert "L" in disassembly.render_constant(disassembly.ConstValue("long", 1234567890123))


def test_malformed_classfiles_raise_malformed():
    with pytest.raises(classfile.Malformed):
        disassembly.read(b"not a class file")

    # Truncated Code attribute.
    pool = _Pool()
    u2 = lambda n: n.to_bytes(2, "big")  # noqa: E731
    u4 = lambda n: n.to_bytes(4, "big")  # noqa: E731
    bad_code_body = u2(1) + u2(1) + u4(50) + b"\xb1"
    method_bytes = (
        u2(0x0001) + u2(pool.utf8("broken")) + u2(pool.utf8("()V")) + u2(1)
        + u2(pool.utf8("Code")) + u4(len(bad_code_body)) + bad_code_body
    )
    data = _build_custom_class("com/example/Bad", pool, methods_bytes=method_bytes, methods_count=1)
    with pytest.raises(classfile.Malformed):
        disassembly.read(data)


def test_an_annotation_that_is_not_shown_says_what_it_is_on():
    u2 = lambda n: n.to_bytes(2, "big")  # noqa: E731
    u4 = lambda n: n.to_bytes(4, "big")  # noqa: E731
    pool = _Pool()
    mark = u2(pool.utf8("Lcom/acme/Mark;")) + u2(0)
    attribute = lambda name, body: u2(pool.utf8(name)) + u4(len(body)) + body  # noqa: E731
    types = [
        b"\x16\x01" + b"\x00",                                             # the second parameter
        b"\x16\x01" + b"\x01\x03\x00",                                     # its first type argument
        b"\x40" + u2(2) + u2(0) + u2(1) + u2(4) + u2(1) + u2(1) + u2(5) + b"\x00",     # a variable, in two ranges
        b"\x44" + u2(1) + b"\x00",                                          # a new
        b"\x47" + u2(1) + b"\x02" + b"\x00",                                # the third part of a cast
    ]
    inner = attribute("RuntimeInvisibleTypeAnnotations", u2(3) + b"".join(one + mark for one in types[2:]))
    code = u2(1) + u2(6) + u4(2) + b"\x00\xb1" + u2(0) + u2(1) + inner
    method = (u2(1) + u2(pool.utf8("run")) + u2(pool.utf8("(II)V")) + u2(3) + attribute("Code", code)
              + attribute("RuntimeInvisibleParameterAnnotations", b"\x02" + u2(0) + u2(1) + mark)
              + attribute("RuntimeInvisibleTypeAnnotations", u2(2) + b"".join(one + mark for one in types[:2])))
    part = u2(pool.utf8("name")) + u2(pool.utf8("I")) + u2(1) + attribute("RuntimeVisibleAnnotations", u2(1) + mark)
    record = attribute("Record", u2(2) + u2(pool.utf8("id")) + u2(pool.utf8("I")) + u2(0) + part)
    parsed = disassembly.read(_build_custom_class("com/acme/Marked", pool, methods_bytes=method, methods_count=1,
                                                  attrs_bytes=record, attrs_count=1))
    assert not parsed.unread_annotations
    assert {on for member, _, _, on in parsed.unshown if member == "run"} == {
        ("RuntimeInvisibleParameterAnnotations", 1, "", (), ()), ("RuntimeInvisibleTypeAnnotations", 0x16, "", (), (1,)),
        ("RuntimeInvisibleTypeAnnotations", 0x16, "0300", (), (1,)), ("RuntimeInvisibleTypeAnnotations", 0x40, "", (0, 1, 1, 2), (4, 5)),
        ("RuntimeInvisibleTypeAnnotations", 0x44, "", (1,), ()), ("RuntimeInvisibleTypeAnnotations", 0x47, "", (1,), (2,))}
    assert [on for member, _, _, on in parsed.unshown if member != "run"] == [("1 RuntimeVisibleAnnotations", 0, "", (), ())]
