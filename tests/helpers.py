"""Synthetic artifacts and a scripted network for tests. No test touches the internet."""
from __future__ import annotations

import io
import json
import os
import tarfile
import zipfile

import pytest


def without_links() -> None:
    """For where a symbolic link could not be made: an account on Windows may have no right to. The machines that a release is
    tested on have it, and a test that is passed over there would be missed by nobody."""
    if os.environ.get("CI"):
        raise
    pytest.skip("this account may make no symbolic links")


def make_zip(entries: dict[str, bytes | str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            entry = zipfile.ZipInfo(name)       # of one date: the same content is the same file whenever it is made
            entry.external_attr = 0o600 << 16
            archive.writestr(entry, content.encode() if isinstance(content, str) else content)
    return buffer.getvalue()


def as_bnd_copies(data: bytes) -> bytes:
    """The zip with its entries as bnd 4 writes those it copies (Apache's Maven Bundle Plugin, for one): it takes their extra
    fields through UTF-8, after which these do not end where they say they do. Java minded only from July 2023 on."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as read, zipfile.ZipFile(buffer, "w") as written:
        for info in read.infolist():
            copy = zipfile.ZipInfo(info.filename)
            copy.extra = bytes.fromhex("5554050001efbfbd7eefbfbd5f")        # as in org.apache.karaf.features.core 4.3.6
            written.writestr(copy, read.read(info))
    return buffer.getvalue()


def encrypted(data: bytes) -> bytes:
    """A zip whose first entry is marked as encrypted."""
    data = bytearray(data)
    data[6] |= 1
    data[data.index(b"PK\x01\x02") + 8] |= 1
    return bytes(data)


def make_jar(group: str | None = None, artifact: str | None = None, version: str | None = None,
             extra: dict | None = None) -> bytes:
    entries = {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n"}
    if group:
        entries[f"META-INF/maven/{group}/{artifact}/pom.properties"] = (
            f"#Generated\ngroupId={group}\nartifactId={artifact}\nversion={version}\n")
    entries.update(extra or {})
    return make_zip(entries)


def make_tar(entries: dict[str, bytes | str | None]) -> bytes:
    """``None`` content makes a directory entry."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            if content is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
                continue
            data = content.encode() if isinstance(content, str) else content
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def make_image(layers: list[dict], tag: str = "example/app:1.0") -> bytes:
    entries = {f"layer{i}/layer.tar": make_tar(layer) for i, layer in enumerate(layers)}
    entries["manifest.json"] = json.dumps([{"Config": "config.json", "RepoTags": [tag],
                                            "Layers": [f"layer{i}/layer.tar" for i in range(len(layers))]}])
    entries["config.json"] = "{}"
    return make_tar(entries)


class Served(bytes):
    """A file served the way a static file server does: a ``Range`` request gets 206 and that slice."""

    def __new__(cls, data: bytes, ranges: bool = True):
        served = super().__new__(cls, data)
        served.ranges = ranges
        return served

    def respond(self, headers: dict):
        span = headers.get("Range", "")
        if not (self.ranges and span.startswith("bytes=")):
            return 200, bytes(self), {}
        start, _, end = span[len("bytes="):].partition("-")
        if not start:
            return 206, bytes(self[-int(end):]), {}
        return 206, bytes(self[int(start):int(end) + 1 if end else None]), {}


class ScriptedTransport:
    """Answers requests from a table of URL substrings; records every call."""

    def __init__(self, routes: dict[str, object] | None = None):
        self.routes = routes or {}
        self.calls: list[tuple[str, str, bytes | None]] = []

    def __call__(self, method, url, body, headers):
        self.calls.append((method, url, body))
        for pattern, answer in self.routes.items():
            if pattern in url:
                if isinstance(answer, Served):
                    return answer.respond(headers)
                if callable(answer):
                    answer = answer(method, url, body)
                if isinstance(answer, tuple):
                    return answer[0], answer[1], {}
                if answer is None:
                    return 404, b"", {}
                payload = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
                return 200, payload, {}
        return 404, b"", {}


class _Pool:
    """A class file's constant pool, built as entries are asked for."""

    def __init__(self):
        self.entries: list[bytes] = []
        self.known: dict[tuple, int] = {}

    def _add(self, key: tuple, payload: bytes) -> int:
        if key not in self.known:
            self.entries.append(payload)
            self.known[key] = len(self.entries)
        return self.known[key]

    def utf8(self, text: str) -> int:
        data = text.encode()
        return self._add(("utf8", text), b"\x01" + len(data).to_bytes(2, "big") + data)

    def cls(self, name: str) -> int:
        return self._add(("class", name), b"\x07" + self.utf8(name).to_bytes(2, "big"))

    def string(self, text: str) -> int:
        return self._add(("string", text), b"\x08" + self.utf8(text).to_bytes(2, "big"))

    def member(self, tag: int, owner: str, name: str, descriptor: str) -> int:
        pair = self._add(("nat", name, descriptor), b"\x0c" + self.utf8(name).to_bytes(2, "big")
                         + self.utf8(descriptor).to_bytes(2, "big"))
        return self._add(("member", tag, owner, name, descriptor),
                         bytes([tag]) + self.cls(owner).to_bytes(2, "big") + pair.to_bytes(2, "big"))

    def handle(self, kind: int, owner: str, name: str, descriptor: str) -> int:
        """A method handle (kind 6: invokestatic, 5: invokevirtual) of a method of a class."""
        target = self.member(11 if kind == 9 else 10, owner, name, descriptor)
        return self._add(("handle", kind, target), b"\x0f" + bytes([kind]) + target.to_bytes(2, "big"))

    def method_type(self, descriptor: str) -> int:
        return self._add(("type", descriptor), b"\x10" + self.utf8(descriptor).to_bytes(2, "big"))

    def dynamic_call(self, bootstrap: int, name: str, descriptor: str) -> int:
        pair = self._add(("nat", name, descriptor), b"\x0c" + self.utf8(name).to_bytes(2, "big")
                         + self.utf8(descriptor).to_bytes(2, "big"))
        return self._add(("indy", bootstrap, pair), b"\x12" + bootstrap.to_bytes(2, "big") + pair.to_bytes(2, "big"))

    def bytes(self) -> bytes:
        return (len(self.entries) + 1).to_bytes(2, "big") + b"".join(self.entries)


LAMBDA_FACTORY = ("java/lang/invoke/LambdaMetafactory", "metafactory",
                  "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                  "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)"
                  "Ljava/lang/invoke/CallSite;")


def make_class(name: str, super_name: str = "java/lang/Object", interfaces: tuple[str, ...] = (),
               calls: tuple[tuple[str, str], ...] = (), fields: tuple[tuple[str, str], ...] = (),
               new: tuple[str, ...] = (), literals: tuple[str, ...] = (), strings: tuple[str, ...] = (),
               annotations: tuple[str, ...] = (), main: bool = False, interface: bool = False,
               virtual: tuple[tuple[str, str], ...] = (), interface_calls: tuple[tuple[str, str], ...] = (),
               declares: tuple[str, ...] = (), unused: tuple[tuple[str, str], ...] = (), abstract: bool = False,
               prefix: bytes = b"", lambdas: tuple[tuple[str, str], ...] = (),
               handles: tuple[tuple[str, str], ...] = (), nesting: int = 0, extra_methods=(),
               marks: tuple[tuple[str, str], ...] = (), default: str | None = None, catches: str | None = None,
               first_line: int | None = None, synthetic: tuple[tuple[str, str], ...] = ()) -> bytes:
    """A class file whose one method creates ``new``, takes the class literals of ``literals``, calls the static
    methods ``calls`` (owner, name), the methods ``virtual`` through invokevirtual and ``interface_calls`` through
    invokeinterface, reads the static fields ``fields`` and loads ``strings``; ``prefix`` is code before all that.
    It declares the instance methods ``declares`` too ("name", "name(I)V" with a descriptor, "static name" for a
    static one, "abstract name" for an abstract one, "bridge name(I)V" for a bridge). Its constant pool holds references ``unused`` that no code
    makes. ``lambdas`` (owner, name): a lambda made of each static method. ``handles``: a method handle of each
    loaded and left unused. ``nesting``:
    the first annotation holds one in an element, that one another, so many deep. ``marks`` (type, text): annotations
    that the running program does not see, with a text each. ``default``: the class is an annotation's, whose element
    ``value`` has this default. ``catches``: the exception that ``run`` has a handler for. ``first_line``: the source line
    that debugging data gives for its first instruction. ``synthetic`` (name, text): static methods that the compiler made,
    as of a lambda's body, each loading a text. Its constructor calls its superclass's. The code is meant to be read, not run: it does not verify."""
    pool = _Pool()
    for owner, method_name in unused:
        pool.member(10, owner, method_name, "()V")
    u2 = lambda n: n.to_bytes(2, "big")  # noqa: E731
    u4 = lambda n: n.to_bytes(4, "big")  # noqa: E731
    # Every instruction whose length varies, before the ones read, so that a reader that miscounts them is caught.
    code = bytearray(prefix + b"\x03")                            # iconst_0
    code += b"\xaa" + b"\x00" * ((4 - (len(code) + 1) % 4) % 4)
    code += u4(0) + u4(0) + u4(1) + u4(0) + u4(0)                  # tableswitch: default, low 0, high 1, 2 offsets
    code += b"\x03\xab" + b"\x00" * ((4 - (len(code) + 2) % 4) % 4)
    code += u4(0) + u4(1) + u4(7) + u4(0)                          # lookupswitch: default, 1 pair
    code += b"\xc4\x84" + u2(1) + u2(5)                            # wide iinc
    code += b"\xc4\x15" + u2(300)                                  # wide iload
    for created in new:
        code += b"\xbb" + u2(pool.cls(created)) + b"\x59\xb7" + u2(pool.member(10, created, "<init>", "()V")) + b"\x57"
    for literal in literals:
        index = pool.cls(literal)
        code += (b"\x12" + bytes([index]) if index < 256 else b"\x13" + u2(index)) + b"\x57"
    for owner, method in calls:
        code += b"\xb8" + u2(pool.member(10, owner, method, "()V"))
    for owner, method in virtual:
        code += b"\x01\xb6" + u2(pool.member(10, owner, method, "()V"))
    for owner, method in interface_calls:
        code += b"\x01\xb9" + u2(pool.member(11, owner, method, "()V")) + b"\x01\x00"
    for owner, field in fields:
        code += b"\xb2" + u2(pool.member(9, owner, field, "I")) + b"\x57"
    for text in strings:
        code += b"\x13" + u2(pool.string(text)) + b"\x57"
    bootstraps = []
    for owner, method_name in lambdas:
        arguments = (pool.method_type("()V"), pool.handle(6, owner, method_name, "()V"), pool.method_type("()V"))
        bootstraps.append((pool.handle(6, *LAMBDA_FACTORY), arguments))
        code += b"\xba" + u2(pool.dynamic_call(len(bootstraps) - 1, "run", "()Ljava/lang/Runnable;")) + b"\x00\x00\x57"
    for owner, method_name in handles:
        code += b"\x13" + u2(pool.handle(6, owner, method_name, "()V")) + b"\x57"
    code += b"\xb1"

    def method(access: int, method_name: str, descriptor: str, body: bytes, handlers: bytes = b"", attributes: bytes = b"") -> bytes:
        attribute = (u2(2) + u2(2) + u4(len(body)) + body + u2(len(handlers) // 8) + handlers
                     + u2(1 if attributes else 0) + attributes)
        return (u2(access) + u2(pool.utf8(method_name)) + u2(pool.utf8(descriptor)) + u2(1)
                + u2(pool.utf8("Code")) + u4(len(attribute)) + attribute)

    methods = [method(0x0009, "run", "()V", bytes(code),
                      u2(0) + u2(len(code) - 1) + u2(len(code) - 1) + u2(pool.cls(catches)) if catches else b"",
                      u2(pool.utf8("LineNumberTable")) + u4(6) + u2(1) + u2(0) + u2(first_line) if first_line else b"")]
    for method_name, text in synthetic:
        methods.append(method(0x100A, method_name, "()V", b"\x13" + u2(pool.string(text)) + b"\x57\xb1"))
    # Sharing the pool lets two methods use the very same constant or call site.
    for index, build in enumerate(extra_methods):
        methods.append(method(0x0009, f"extra{index}", "()V", build(pool, bootstraps)))
    if not interface:
        methods.append(method(0x0001, "<init>", "()V",
                              b"\x2a\xb7" + u2(pool.member(10, super_name, "<init>", "()V")) + b"\xb1"))
    if main:
        methods.append(method(0x0009, "main", "([Ljava/lang/String;)V", b"\xb1"))
    for declared in declares:
        if declared.startswith("abstract "):
            method_name = declared.removeprefix("abstract ")
            methods.append(u2(0x0401) + u2(pool.utf8(method_name)) + u2(pool.utf8("()V")) + u2(0))
            continue
        # What the compiler adds for a method whose parameters are narrower than those of the one that it overrides.
        flags = 0x0009 if declared.startswith("static ") else 0x1041 if declared.startswith("bridge ") else 0x0001
        declared = declared.removeprefix("static ").removeprefix("bridge ")
        declared_name, _, descriptor = declared.partition("(")
        methods.append(method(flags, declared_name, f"({descriptor}" if descriptor else "()V",
                              b"\xb1"))

    if default is not None:
        value = b"s" + u2(pool.utf8(default))
        methods.append(u2(0x0401) + u2(pool.utf8("value")) + u2(pool.utf8("()Ljava/lang/String;")) + u2(1)
                       + u2(pool.utf8("AnnotationDefault")) + u4(len(value)) + value)

    def annotation(type_name: str, depth: int) -> bytes:
        body = u2(pool.utf8(type_name)) + u2(0)
        for _ in range(depth):
            body = u2(pool.utf8(type_name)) + u2(1) + u2(pool.utf8("value")) + b"@" + body
        return body
    attributes = []
    if annotations:
        body = u2(len(annotations)) + b"".join(annotation(a, nesting if i == 0 else 0)
                                               for i, a in enumerate(annotations))
        attributes.append(u2(pool.utf8("RuntimeVisibleAnnotations")) + u4(len(body)) + body)
    if marks:
        body = u2(len(marks)) + b"".join(u2(pool.utf8(type_name)) + u2(1) + u2(pool.utf8("value")) + b"s" + u2(pool.utf8(text))
                                         for type_name, text in marks)
        attributes.append(u2(pool.utf8("RuntimeInvisibleAnnotations")) + u4(len(body)) + body)
    if bootstraps:
        body = u2(len(bootstraps)) + b"".join(u2(handle) + u2(len(arguments)) + b"".join(u2(a) for a in arguments)
                                              for handle, arguments in bootstraps)
        attributes.append(u2(pool.utf8("BootstrapMethods")) + u4(len(body)) + body)
    attributes = u2(len(attributes)) + b"".join(attributes)
    this, parent = pool.cls(name), pool.cls(super_name)
    implemented = [pool.cls(i) for i in interfaces]
    flags = 0x0601 if interface else 0x0421 if abstract else 0x0021
    return (b"\xca\xfe\xba\xbe" + u2(0) + u2(52) + pool.bytes() + u2(flags) + u2(this) + u2(parent)
            + u2(len(implemented)) + b"".join(u2(i) for i in implemented) + u2(0)
            + u2(len(methods)) + b"".join(methods) + attributes)


def make_constants_class(name: str, constants: tuple[tuple[str, str], ...] = (("FLAG", "on"),),
                         extra_fields: tuple[tuple[int, str, str, bool], ...] = (),
                         super_name: str = "java/lang/Object", interfaces: tuple[str, ...] = (),
                         interface: bool = False, clinit: bool = False, clinit_calls: tuple[str, str] | None = None,
                         methods: tuple[tuple[int, str, str], ...] = (),
                         annotations: tuple[str, ...] = ()) -> bytes:
    """A class or interface file with static final ConstantValue fields, optional extra fields
    ``(access, field_name, descriptor, with_constant_value)``, and optional extra methods."""
    pool = _Pool()
    u2 = lambda n: n.to_bytes(2, "big")  # noqa: E731
    u4 = lambda n: n.to_bytes(4, "big")  # noqa: E731
    field_bytes = []
    for field_name, value in constants:
        value_index = pool.string(value)
        field_bytes.append(u2(0x0019) + u2(pool.utf8(field_name)) + u2(pool.utf8("Ljava/lang/String;"))
                           + u2(1) + u2(pool.utf8("ConstantValue")) + u4(2) + u2(value_index))
    for access, field_name, descriptor, with_cv in extra_fields:
        attrs = u2(1) + u2(pool.utf8("ConstantValue")) + u4(2) + u2(pool.string("v")) if with_cv else u2(0)
        field_bytes.append(u2(access) + u2(pool.utf8(field_name)) + u2(pool.utf8(descriptor)) + attrs)

    def method(access: int, method_name: str, descriptor: str, body: bytes) -> bytes:
        attribute = u2(2) + u2(2) + u4(len(body)) + body + u2(0) + u2(0)
        return (u2(access) + u2(pool.utf8(method_name)) + u2(pool.utf8(descriptor)) + u2(1)
                + u2(pool.utf8("Code")) + u4(len(attribute)) + attribute)

    method_bytes = []
    if not interface:
        method_bytes.append(method(0x0001, "<init>", "()V",
                                   b"\x2a\xb7" + u2(pool.member(10, super_name, "<init>", "()V")) + b"\xb1"))
    if clinit or clinit_calls:
        call = b"\xb8" + u2(pool.member(10, *clinit_calls, "()V")) if clinit_calls else b""
        method_bytes.append(method(0x0008, "<clinit>", "()V", call + b"\xb1"))
    for access, method_name, descriptor in methods:
        method_bytes.append(method(access, method_name, descriptor, b"\xb1"))

    attributes = []
    if annotations:
        body = u2(len(annotations)) + b"".join(u2(pool.utf8(a)) + u2(0) for a in annotations)
        attributes.append(u2(pool.utf8("RuntimeVisibleAnnotations")) + u4(len(body)) + body)
    this, parent = pool.cls(name), pool.cls(super_name)
    implemented = [pool.cls(i) for i in interfaces]
    flags = 0x0601 if interface else 0x0021
    return (b"\xca\xfe\xba\xbe" + u2(0) + u2(52) + pool.bytes() + u2(flags) + u2(this) + u2(parent)
            + u2(len(implemented)) + b"".join(u2(i) for i in implemented)
            + u2(len(field_bytes)) + b"".join(field_bytes)
            + u2(len(method_bytes)) + b"".join(method_bytes)
            + u2(len(attributes)) + b"".join(attributes))
