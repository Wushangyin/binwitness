"""What a compiled Java class refers to, read from its class file with the standard library.

Only what its code runs counts: the methods and fields its instructions call and use (invoke, get and put, and the
bootstrap methods of invokedynamic), the classes it creates ("new") and takes the class literal of, and the strings
it loads. A method handle is kept apart from these: the method a lambda or a method reference is made of runs only
when the function object made is called, and one that ldc loads, only when something calls it. Besides these, its
supertypes, the methods it declares, and the annotations on it and on its methods by which a framework calls it.
The constant pool alone proves nothing: an entry no instruction points at never runs.

What is read is checked as it is read (a class name or an array type in the wrong form, an instruction that runs
past its code, an operand that indexes the wrong kind of constant, an attribute that does not fill its length) and
raises Malformed, as the JVM would refuse such a class too. This is not the JVM's verification: what is not read
(the types an instruction works on, the stack, most attributes) is not checked."""
from __future__ import annotations

import heapq
import re
import struct
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import MappingProxyType

MAGIC = b"\xca\xfe\xba\xbe"
# Constant pool tags -> the bytes an entry of that tag takes after its tag. Utf8 (1) is sized by its own length.
_FIXED = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
_UTF8, _CLASS, _STRING, _FIELD, _METHOD, _INTERFACE_METHOD, _NAME_AND_TYPE = 1, 7, 8, 9, 10, 11, 12
_METHOD_HANDLE, _METHOD_TYPE, _DYNAMIC, _INVOKE_DYNAMIC = 15, 16, 17, 18
_SHORT, _TWO = struct.Struct(">H").unpack_from, struct.Struct(">HH").unpack_from
ACC_INTERFACE, ACC_ABSTRACT, ACC_STATIC, ACC_FINAL, ACC_PUBLIC, ACC_PRIVATE = 0x0200, 0x0400, 0x0008, 0x0010, 0x0001, 0x0002

# A string that may be a class name (org.example.Foo, org/example/Foo) or a resource path
# (META-INF/services/..., classpath:applicationContext.xml, /config/beans.xml), or several of them separated by
# commas, semicolons or whitespace ("struts-default.xml,struts-plugin.xml,struts.xml"): what Class.forName, a
# ClassLoader or a resource lookup is given. Prose, formats and messages are left out.
_NAME_LIKE = re.compile(r"/?[A-Za-z0-9_$][A-Za-z0-9_$.\-/:*]{2,255}")
_NAME_DELIMITERS = re.compile(r"[,;\s]+")
_NAME_LIST_MAX = 1024
_IDENTIFIER = r"(?:[^\W\d]|\$)[\w$]*"
_NAME_PREFIX = re.compile(rf"(?:{_IDENTIFIER}\.){{2,}}{_IDENTIFIER}\.?")
_NAME_SUFFIX = re.compile(rf"[.$]{_IDENTIFIER}")


def _is_name_like(text: str) -> bool:
    if ("." not in text and "/" not in text) or len(text) > _NAME_LIST_MAX:
        return False
    if _NAME_LIKE.fullmatch(text):
        return True
    if not any(delimiter in text for delimiter in ",; \t\n\r"):
        return False
    parts = [part for part in _NAME_DELIMITERS.split(text) if part]
    return len(parts) > 1 and all(("." in part or "/" in part) and _NAME_LIKE.fullmatch(part) for part in parts)
# A class's name in internal form: identifiers separated by "/", none holding ".", ";", "[" or "/" (JVMS 4.2.1).
_INTERNAL = re.compile(r"[^.;\[/]+(?:/[^.;\[/]+)*")
# An array type as a class constant names it: its descriptor (JVMS 4.4.1), of at most 255 dimensions.
_ARRAY = re.compile(r"\[{1,255}(?:[BCDFIJSZ]|L[^.;\[/]+(?:/[^.;\[/]+)*;)")

# Annotations by which a framework calls a class's methods from outside the application's own code: such a class
# is an entry point even when nothing in the delivery calls it.
ENTRY_ANNOTATIONS = {
    **{f"Lorg/springframework/web/bind/annotation/{name};": "Spring request mapping"
       for name in ("RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
                    "RestController", "ControllerAdvice", "RestControllerAdvice", "ExceptionHandler")},
    "Lorg/springframework/stereotype/Controller;": "Spring request mapping",
    **{f"Lorg/springframework/{name};": "Spring component"
       for name in ("stereotype/Component", "stereotype/Service", "stereotype/Repository",
                    "context/annotation/Configuration", "context/annotation/Bean",
                    "boot/autoconfigure/SpringBootApplication", "boot/autoconfigure/EnableAutoConfiguration",
                    "scheduling/annotation/Scheduled", "context/event/EventListener",
                    "messaging/handler/annotation/MessageMapping", "kafka/annotation/KafkaListener",
                    "amqp/rabbit/annotation/RabbitListener", "jms/annotation/JmsListener")},
    **{f"L{api}/ws/rs/{name};": "JAX-RS resource" for api in ("javax", "jakarta")
       for name in ("Path", "GET", "POST", "PUT", "DELETE", "ext/Provider")},
    **{f"L{api}/servlet/annotation/{name};": "servlet annotation" for api in ("javax", "jakarta")
       for name in ("WebServlet", "WebFilter", "WebListener")},
    **{f"L{api}/jws/WebService;": "web service" for api in ("javax", "jakarta")},
    "Lorg/apache/dubbo/config/annotation/DubboService;": "RPC service",
    "Lorg/apache/dubbo/config/annotation/Service;": "RPC service",
    "Lcom/alibaba/dubbo/config/annotation/Service;": "RPC service",
}
_MAIN = ("main", "([Ljava/lang/String;)V")
# The JDK's ways of loading or calling a class by a name or handle made at run time: what they reach is not known.
_LOAD_BY_NAME = {("java/lang/Class", "forName"), ("java/lang/ClassLoader", "loadClass")}
_CONCAT_METHODS = {("java/lang/StringBuilder", "append()"), ("java/lang/StringBuffer", "append()"),
                   ("java/lang/String", "concat()")}
_CONCAT_FACTORY = "java/lang/invoke/StringConcatFactory"
REFLECTION = {*_LOAD_BY_NAME, ("java/lang/Class", "newInstance"),
              ("java/lang/reflect/Method", "invoke"), ("java/lang/reflect/Constructor", "newInstance"),
              ("java/lang/reflect/Proxy", "newProxyInstance"), ("java/util/ServiceLoader", "load"),
              ("java/lang/invoke/MethodHandles$Lookup", "findVirtual"),
              ("java/lang/invoke/MethodHandles$Lookup", "findStatic"),
              ("java/lang/invoke/MethodHandles$Lookup", "findConstructor")}
_ANNOTATION_DEPTH = 32
_LAMBDA_FACTORY = "java/lang/invoke/LambdaMetafactory"


# Most classes make no lambda and load no method handle: one empty mapping for them all, which nothing adds to.
_NONE: Mapping[str, tuple[str, ...]] = MappingProxyType({})


class Malformed(Exception):
    pass


@dataclass(slots=True)
class ClassInfo:
    name: str                         # internal form: org/example/Foo
    super_name: str | None
    interfaces: tuple[str, ...]
    flags: int
    # class -> the members of it this class's instructions use: methods as "name()", fields as "name"
    refs: Mapping[str, tuple[str, ...]]
    names: tuple[str, ...]            # strings its code loads that may name a class or a resource
    marks: tuple[str, ...]            # why a framework calls it: ENTRY_ANNOTATIONS' values, "main"
    dynamic: bool = False             # it loads or calls classes by reflection (REFLECTION)
    made: tuple[str, ...] = ()        # the classes its code creates ("new", or a constructor's method handle)
    literals: tuple[str, ...] = ()    # the classes its code takes the class literal of (Foo.class)
    # the methods it calls through virtual or interface dispatch, where a subtype's override may run:
    # (class, name and descriptor, as "work(I)V")
    virtual: tuple[tuple[str, str], ...] = ()
    # the instance methods it declares that a call through dispatch may run (not abstract, static, private or a
    # constructor), by name and descriptor
    declared: tuple[str, ...] = ()
    # superclasses besides super_name: a multi-release jar's other versions of the class may extend another
    other_supers: tuple[str, ...] = ()
    # class -> the methods the lambdas and method references its code makes are made of (as refs keeps them):
    # they run when the function object made is called
    functions: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # class -> the methods and fields of the other method handles its code loads (ldc, a bootstrap method's
    # arguments): what calls them is not seen
    handles: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # holds only compile-time constant fields (static final with ConstantValue) and no methods beyond a trivial
    # initializer: javac copies such constants into callers, so no class refers to it at runtime
    constants_only: bool = False
    prefixes: tuple[str, ...] = ()
    suffixes: tuple[str, ...] = ()

    @property
    def is_interface(self) -> bool:
        return bool(self.flags & ACC_INTERFACE)

    @property
    def concrete(self) -> bool:
        """Whether ``new`` can make one: neither an interface nor abstract."""
        return not self.flags & (ACC_INTERFACE | ACC_ABSTRACT)

    @property
    def supertypes(self) -> tuple[str, ...]:
        return tuple(s for s in (self.super_name, *self.other_supers, *self.interfaces) if s)


# A method descriptor (JVMS 4.3.3): its parameters' field types, then the return type or V. A class is named in its
# internal form (4.2.1): names of no ".", ";", "[" or "/", joined by "/"; an array has at most 255 dimensions.
_CLASS_NAME = r"[^.;\[/]+(?:/[^.;\[/]+)*"
_FIELD_TYPE = rf"\[{{0,255}}(?:[BCDFIJSZ]|L{_CLASS_NAME};)"
_METHOD_DESCRIPTOR = re.compile(rf"\(((?:{_FIELD_TYPE})*)\)(?:V|{_FIELD_TYPE})")
# One parameter: its array dimensions, then a base or object type.
_PARAMETER = re.compile(rf"(\[*)(?:[BCFISZ]|([JD])|L{_CLASS_NAME};)")


def argument_slots(descriptor: str) -> int:
    """The local variable slots a method descriptor's parameters take: a long or a double two, any other one.
    Malformed when the descriptor is not one."""
    found = _METHOD_DESCRIPTOR.fullmatch(descriptor)
    if found is None:
        raise Malformed(f"method descriptor {descriptor!r}")
    return sum(2 if parameter.group(2) and not parameter.group(1) else 1
               for parameter in _PARAMETER.finditer(found.group(1)))


def read(data: bytes, known: dict | None = None) -> ClassInfo:
    """The references of one class file; Malformed when it is not one. ``known``: what the classes read with it have
    in common, so that they hold one copy of it: most of the names in one are in many others."""
    if data[:4] != MAGIC or len(data) < 10:
        raise Malformed("not a class file")
    try:
        return _read(data, {} if known is None else known)
    # ValueError covers UnicodeDecodeError; RecursionError, a nesting no bound caught.
    except (struct.error, IndexError, ValueError, RecursionError) as error:
        raise Malformed(f"unreadable class file: {error.__class__.__name__}: {error}") from None
    except KeyError as error:
        raise Malformed(f"unknown constant pool tag {error}") from None


def strings(data: bytes) -> list[str]:
    """The strings that a class file holds as constants; Malformed when it is not one."""
    if data[:4] != MAGIC or len(data) < 10:
        raise Malformed("not a class file")
    texts, wanted = {}, []
    try:
        count, position, index = struct.unpack_from(">H", data, 8)[0], 10, 1
        while index < count:
            tag = data[position]
            size = struct.unpack_from(">H", data, position + 1)[0]
            if tag == _UTF8:
                texts[index] = data[position + 3:position + 3 + size].decode("utf-8", "replace")
                position += 3 + size
            else:
                if tag == _STRING:
                    wanted.append(size)
                position += 1 + _FIXED[tag]
            index += 2 if tag in (5, 6) else 1
        return [texts[at] for at in wanted]
    except (struct.error, IndexError, KeyError) as error:
        raise Malformed(f"unreadable constant pool: {error.__class__.__name__}: {error}") from None


def decoded(raw: bytes) -> str:
    """Modified UTF-8 as text: a character beyond the BMP is two surrogates in it, and NUL two bytes."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        halves = raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", "surrogatepass" if b"\xed" in raw else "replace")
        return halves.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def encoded(text: str) -> bytes:
    """Text as a class file has it."""
    halves = text.encode("utf-16-be", "surrogatepass")
    return "".join(map(chr, struct.unpack(f">{len(halves) // 2}H", halves))).encode("utf-8", "surrogatepass").replace(
        b"\x00", b"\xc0\x80")


def text_constant(text: str) -> bytes:
    """What a class file has that uses exactly this text as a name."""
    raw = encoded(text)
    return struct.pack(">BH", _UTF8, len(raw)) + raw


@contextmanager
def _malformed():
    try:
        yield
    except (struct.error, IndexError, KeyError, ValueError) as error:
        raise Malformed(f"unreadable class file: {error.__class__.__name__}: {error}") from None


class _Constants:
    """Where the constants of a class file are; none is read before it is asked for."""
    __slots__ = ("data", "starts", "texts", "methods", "end", "_read")

    def __init__(self, data: bytes):
        if data[:4] != MAGIC or len(data) < 10:
            raise Malformed("not a class file")
        self.data = data
        # As many as like can name the same text: to hold it for each would take the square of the size.
        self._read: dict[int, str] = {}
        count, position, index = _SHORT(data, 8)[0], 10, 1
        self.starts = starts = [0] * count
        self.texts, self.methods = texts, methods = [], []
        while index < count:
            tag = data[position]
            starts[index] = position
            if tag == _UTF8:
                texts.append(index)
                position += 3 + _SHORT(data, position + 1)[0]
            else:
                if tag in (_METHOD, _INTERFACE_METHOD):
                    methods.append(index)
                position += 1 + _FIXED[tag]
                if tag in (5, 6):
                    index += 1
            index += 1
        if position > len(data):
            raise Malformed("class file cut short in its constant pool")
        self.end = position

    def _start(self, at: int, tag: int) -> int:
        start = self.starts[at]
        if self.data[start] != tag:
            raise Malformed(f"constant {at} is not of tag {tag}")
        return start + 1

    def text(self, at: int) -> str:
        if (text := self._read.get(at)) is None:
            start = self._start(at, _UTF8)
            text = self._read[at] = decoded(self.data[start + 2:start + 2 + _SHORT(self.data, start)[0]])
        return text

    def class_name(self, at: int) -> str:
        return self.text(_SHORT(self.data, self._start(at, _CLASS))[0])

    def pair(self, at: int, tag: int) -> tuple[int, int]:
        return _TWO(self.data, self._start(at, tag))


def texts(data: bytes) -> dict[int, str]:
    """Every text in the constant pool of a class file, by its index."""
    with _malformed():
        constants = _Constants(data)
        return {at: constants.text(at) for at in constants.texts}


def calls_of(data: bytes, name: str) -> tuple[set[tuple[str, str, str]], frozenset[int]]:
    """The class, name and descriptor of each method of this name that a class file refers to, and the indexes of the name."""
    with _malformed():
        constants, named = _Constants(data), text_constant(name)
        names = frozenset(at for at in constants.texts if data.startswith(named, constants.starts[at]))
        found = set()
        for at in constants.methods if names else ():
            owner, pair = constants.pair(at, data[constants.starts[at]])
            called, descriptor = constants.pair(pair, _NAME_AND_TYPE)
            if called in names:
                found.add((constants.class_name(owner), name, constants.text(descriptor)))
        return found, names


@dataclass(slots=True)
class Outline:
    """What a class file declares, without what its code does."""
    name: str
    super_name: str | None
    interfaces: tuple[str, ...]
    flags: int
    methods: tuple[tuple[str, str, int], ...]           # name, descriptor, flags

    @property
    def supertypes(self) -> tuple[str, ...]:
        return (*((self.super_name,) if self.super_name else ()), *self.interfaces)


def outline(data: bytes) -> Outline:
    """The outline of one class file; Malformed when it is not one."""
    with _malformed():
        constants = _Constants(data)
        flags, this_index, super_index, interface_count = struct.unpack_from(">HHHH", data, constants.end)
        position = constants.end + 8
        interfaces = tuple(constants.class_name(_SHORT(data, position + 2 * k)[0]) for k in range(interface_count))
        position += 2 * interface_count
        declared = []
        for methods in (False, True):
            member_count = _SHORT(data, position)[0]
            position += 2
            for _ in range(member_count):
                member_flags, name, descriptor, attribute_count = struct.unpack_from(">HHHH", data, position)
                position += 8
                for _ in range(attribute_count):
                    position += 6 + struct.unpack_from(">I", data, position + 2)[0]
                if methods:
                    declared.append((constants.text(name), constants.text(descriptor), member_flags))
        if position > len(data):
            raise Malformed("class file cut short")
        return Outline(constants.class_name(this_index), constants.class_name(super_index) if super_index else None, interfaces,
                       flags, tuple(declared))


def _read(data: bytes, known: dict) -> ClassInfo:
    unpack_short = struct.Struct(">H").unpack_from
    unpack_two = struct.Struct(">HH").unpack_from
    count = unpack_short(data, 8)[0]
    tags = bytearray(count)
    # Where each entry's payload starts (after the tag).
    offsets = [0] * count
    position, index = 10, 1
    fixed = _FIXED
    while index < count:
        tag = data[position]
        tags[index] = tag
        offsets[index] = position + 1
        if tag == _UTF8:
            position += 3 + unpack_short(data, position + 1)[0]
        else:
            position += 1 + fixed[tag]
        # A long or a double takes two slots.
        index += 2 if tag in (5, 6) else 1
    if position > len(data):
        raise Malformed("class file cut short in its constant pool")
    utf8_cache: dict[int, str] = {}

    def entry(i: int, *wanted: int) -> int:
        """Where constant ``i``'s payload starts, once it is known to be of one of the tags wanted."""
        if not 0 < i < count or tags[i] not in wanted:
            raise Malformed(f"constant {i} is not of tag {'/'.join(map(str, wanted))}")
        return offsets[i]

    def utf8(i: int) -> str:
        text = utf8_cache.get(i)
        if text is None:
            start = entry(i, _UTF8)
            length = unpack_short(data, start)[0]
            # Modified UTF-8 differs from UTF-8 only in NUL and characters beyond the BMP, which no class name
            # holds; "replace" keeps a string of them readable.
            text = utf8_cache[i] = data[start + 2:start + 2 + length].decode("utf-8", "replace")
        return text

    class_cache: dict[int, str] = {}

    def class_name(i: int) -> str:
        """A class constant's name: an array type's descriptor as it is, any other checked to be a class name."""
        text = class_cache.get(i)
        if text is None:
            text = utf8(unpack_short(data, entry(i, _CLASS))[0])
            if not (_ARRAY if text.startswith("[") else _INTERNAL).fullmatch(text):
                raise Malformed(f"not a class name: {text[:80]!r}")
            class_cache[i] = text
        return text

    def own_type(i: int) -> str:
        text = class_name(i)
        if text.startswith("["):
            raise Malformed(f"an array type where a class is required: {text[:80]!r}")
        return text

    flags, this_index, super_index, interface_count = struct.unpack_from(">HHHH", data, position)
    name = own_type(this_index)
    super_name = own_type(super_index) if super_index else None
    position += 8
    interfaces = tuple(own_type(unpack_short(data, position + 2 * k)[0]) for k in range(interface_count))
    position += 2 * interface_count

    refs: dict[str, set[str]] = {}
    functions: dict[str, set[str]] = {}
    handles: dict[str, set[str]] = {}
    virtual: set[tuple[str, str]] = set()
    made: set[str] = set()
    literals: set[str] = set()
    strings: dict[str, None] = {}
    marks: set[str] = set()
    declared: set[str] = set()
    dynamic = loads_by_name = False
    # The bootstrap methods invokedynamic and dynamic constants use, by index, each queued once: the lowest first.
    bootstraps_queued: list[int] = []
    bootstraps_seen: set[int] = set()
    bootstraps: list[tuple[int, tuple[int, ...]]] = []
    members: dict[int, tuple[str, str, str] | None] = {}
    interface_slots: dict[int, int] = {}
    handled: set[int] = set()
    code_ranges: list[tuple[int, int]] = []
    concat_bootstraps: set[int] = set()

    def bootstrap(index: int):
        if index not in bootstraps_seen:
            bootstraps_seen.add(index)
            heapq.heappush(bootstraps_queued, index)

    def member(i: int, *wanted: int) -> tuple[str, str, str] | None:
        """(owner, member as refs keeps it, descriptor) of a field or method constant; None for the class's own or
        an array's."""
        start = entry(i, *wanted)
        if i not in members:
            owner_index, pair = unpack_two(data, start)
            owner = class_name(owner_index)
            name_index, descriptor_index = unpack_two(data, entry(pair, _NAME_AND_TYPE))
            text = utf8(name_index)
            members[i] = None if owner == name or owner[0] == "[" else (
                owner, text if tags[i] == _FIELD else text + "()", utf8(descriptor_index))
        return members[i]

    def slots_taken(i: int) -> int:
        """The operand stack slots an invokeinterface of the interface method constant ``i`` takes, its count
        operand: the receiver's and its arguments'."""
        if i not in interface_slots:
            pair = unpack_two(data, entry(i, _INTERFACE_METHOD))[1]
            interface_slots[i] = 1 + argument_slots(utf8(unpack_two(data, entry(pair, _NAME_AND_TYPE))[1]))
        return interface_slots[i]

    def jdk(owner: str, text: str) -> bool:
        """Whether a member is the JDK's: those lead nowhere in a delivery (java.* cannot be loaded from it), but
        some of them load what they are told to."""
        nonlocal dynamic
        if owner.startswith("java/"):
            dynamic = dynamic or (owner, text.removesuffix("()")) in REFLECTION
            return True
        return False

    def use(i: int, *wanted: int, dispatched: bool = False) -> str | None:
        """Records the member constant ``i`` that code runs; the class it belongs to when that is recorded."""
        nonlocal loads_by_name
        found = member(i, *wanted)
        if found is None:
            return None
        owner, text, descriptor = found
        if jdk(owner, text):
            if text.endswith("()") and (owner, text[:-2]) in _LOAD_BY_NAME:
                loads_by_name = True
            return None
        refs.setdefault(owner, set()).add(text)
        if dispatched:
            virtual.add((owner, text[:-2] + descriptor))
        return owner

    def handle(i: int, role: str):
        """A method handle constant. ``role``: "call" for a bootstrap method, which the JVM calls; "function" for
        the method a lambda or a method reference is made of; "handle" for one code only loads."""
        start = entry(i, _METHOD_HANDLE)
        kind, target = data[start], unpack_short(data, start + 1)[0]
        if not 1 <= kind <= 9:
            raise Malformed(f"method handle of kind {kind}")
        wanted = (_FIELD,) if kind <= 4 else (_METHOD, _INTERFACE_METHOD)
        if role == "call":
            owner = use(target, *wanted, dispatched=kind in (5, 9))
            if kind == 8 and owner:
                made.add(owner)
            return
        found = member(target, *wanted)
        if found is None or jdk(*found[:2]):
            return
        owner, text, descriptor = found
        (functions if role == "function" else handles).setdefault(owner, set()).add(text)
        if role == "function" and kind in (5, 9):
            virtual.add((owner, text[:-2] + descriptor))

    def loaded(i: int, wide: bool):
        """A constant that ldc, ldc_w or ldc2_w pushes, or a bootstrap method is given."""
        start = entry(i, 5, 6, _DYNAMIC) if wide else entry(i, 3, 4, _STRING, _CLASS, _METHOD_TYPE, _METHOD_HANDLE,
                                                             _DYNAMIC)
        tag = tags[i]
        if tag == _CLASS:
            literal = class_name(i)
            if literal[0] != "[" and literal != name and not literal.startswith("java/"):
                literals.add(literal)
        elif tag == _STRING:
            strings[utf8(unpack_short(data, start)[0])] = None
        elif tag == _METHOD_HANDLE:
            handle(i, "handle")
        elif tag == _DYNAMIC:
            bootstrap(unpack_short(data, start)[0])

    def instructions(start: int, length: int, parts: dict[str, None] | None = None):
        code = data[start:start + length]
        if len(code) < length:
            raise Malformed("class file cut short in a method's code")
        if parts is not None:
            method_strings = []
            concatenates = False
        lengths = _LENGTHS
        pc = 0
        while pc < length:
            op = code[pc]
            step = lengths[op]
            if not step:
                if op == 0xC4:    # wide: iinc takes four more bytes, the loads, the stores and ret two
                    if pc + 1 >= length or code[pc + 1] not in _WIDENED:
                        raise Malformed("wide of an instruction it cannot modify")
                    step = 6 if code[pc + 1] == 0x84 else 4
                elif op in (0xAA, 0xAB):
                    table = pc + 4 - pc % 4    # the operands are aligned to four bytes from the code's start
                    if op == 0xAA:
                        low, high = struct.unpack_from(">ii", code, table + 4)
                        if high < low:
                            raise Malformed("tableswitch whose high is below its low")
                        step = table + 12 + 4 * (high - low + 1) - pc
                    else:
                        pairs = struct.unpack_from(">i", code, table + 4)[0]
                        if pairs < 0:
                            raise Malformed("lookupswitch of fewer than no pairs")
                        step = table + 8 + 8 * pairs - pc
                else:
                    raise Malformed(f"unknown instruction {op:#x}")
            # Checked before its operands are read: past the code they are the attribute's next bytes.
            if pc + step > length:
                raise Malformed("an instruction runs past the end of its code")
            if op in _POOLED:
                operand = code[pc + 1] if op == _LDC else code[pc + 1] << 8 | code[pc + 2]
                # Class-wide deduplication loses which methods share a literal or a concatenation call.
                if parts is not None:
                    if op < _LDC2_W and tags[operand] == _STRING:
                        method_strings.append(utf8(unpack_short(data, offsets[operand])[0]))
                    elif 0xB6 <= op <= 0xB9:
                        found = members[operand]
                        if found and found[:2] in _CONCAT_METHODS:
                            concatenates = True
                    elif op == 0xBA and unpack_short(data, offsets[operand])[0] in concat_bootstraps:
                        concatenates = True
                    pc += step
                    continue
                # invokeinterface's count is the slots its arguments take and its last byte is zero; invokedynamic's
                # last two are zero.
                if op == 0xB9 and (not code[pc + 3] or code[pc + 4] or code[pc + 3] != slots_taken(operand)) \
                        or op == 0xBA and (code[pc + 3] or code[pc + 4]):
                    raise Malformed(f"{'invokeinterface' if op == 0xB9 else 'invokedynamic'} of wrong operands")
                # The same call or constant recurs all through a class: what it says is recorded the first time.
                seen = op << 16 | operand
                if seen in handled:
                    pc += step
                    continue
                handled.add(seen)
                if op <= _LDC2_W:
                    loaded(operand, op == _LDC2_W)
                elif op <= 0xB5:                                  # getstatic, putstatic, getfield, putfield
                    use(operand, _FIELD)
                elif op == 0xB6:                                  # invokevirtual
                    use(operand, _METHOD, dispatched=True)
                elif op == 0xB9:                                  # invokeinterface
                    use(operand, _INTERFACE_METHOD, dispatched=True)
                elif op <= 0xB8:                                  # invokespecial, invokestatic
                    use(operand, _METHOD, _INTERFACE_METHOD)
                elif op == 0xBA:                                  # invokedynamic
                    bootstrap(unpack_short(data, entry(operand, _INVOKE_DYNAMIC))[0])
                elif op == _NEW:
                    created = own_type(operand)
                    if created != name and not created.startswith("java/"):
                        made.add(created)
                else:     # anewarray, checkcast, instanceof, multianewarray: a type named, none of its code run
                    class_name(operand)
            pc += step
        if parts is not None and concatenates:
            for text in method_strings:
                parts[text] = None

    def annotations(start: int, end: int):
        """The framework marks among the annotations of a RuntimeVisibleAnnotations attribute."""
        at = start + 2
        for _ in range(unpack_short(data, start)[0]):
            kind = ENTRY_ANNOTATIONS.get(utf8(unpack_short(data, at)[0]))
            if kind:
                marks.add(kind)
            at = _skip_annotation(data, at, 0)
        if at != end:
            raise Malformed("annotations that do not fill their attribute")

    def attributes(at: int, owner: str) -> tuple[int, bool]:
        """Reads the attributes that start at ``at`` of a "class", "field" or "method"; returns where they end
        and whether a ConstantValue attribute was present."""
        total = unpack_short(data, at)[0]
        at += 2
        has_constant_value = False
        for _ in range(total):
            attribute = utf8(unpack_short(data, at)[0])
            start = at + 6
            at = start + struct.unpack_from(">I", data, at + 2)[0]
            if at > len(data):
                raise Malformed("class file cut short in an attribute")
            if attribute == "Code" and owner == "method":
                code_length = struct.unpack_from(">I", data, start + 4)[0]
                if start + 8 + code_length > at:
                    raise Malformed("code longer than its attribute")
                code_ranges.append((start + 8, code_length))
                instructions(start + 8, code_length)
            # A field's annotations do not make a framework call the class (@Autowired is injection, not a call).
            elif attribute == "RuntimeVisibleAnnotations" and owner != "field":
                annotations(start, at)
            elif attribute == "BootstrapMethods" and owner == "class":
                bootstraps[:] = _bootstrap_methods(data, start, at)
            elif attribute == "ConstantValue" and owner == "field":
                has_constant_value = True
        return at, has_constant_value

    field_count = 0
    all_constant_fields = True
    all_initializer_methods = True
    for owner in ("field", "method"):
        member_count = unpack_short(data, position)[0]
        position += 2
        if owner == "field":
            field_count = member_count
        for _ in range(member_count):
            access, name_index, descriptor_index = struct.unpack_from(">HHH", data, position)
            position, has_constant_value = attributes(position + 6, owner)
            if owner == "field":
                if not (access & ACC_STATIC and access & ACC_FINAL and has_constant_value):
                    all_constant_fields = False
            else:
                method = utf8(name_index)
                descriptor = utf8(descriptor_index)
                if method not in ("<init>", "<clinit>") or descriptor != "()V":
                    all_initializer_methods = False
                if access & ACC_STATIC and access & ACC_PUBLIC and (method, descriptor) == _MAIN:
                    marks.add("main")
                if not method.startswith("<") and not access & (ACC_STATIC | ACC_PRIVATE | ACC_ABSTRACT):
                    declared.add(method + descriptor)
    position, _ = attributes(position, "class")
    if position != len(data):
        raise Malformed("bytes after the end of the class file")

    while bootstraps_queued:
        used = heapq.heappop(bootstraps_queued)
        if used >= len(bootstraps):
            raise Malformed(f"bootstrap method {used} that the class does not have")
        method_handle, arguments = bootstraps[used]
        start = entry(method_handle, _METHOD_HANDLE)
        factory = member(unpack_short(data, start + 1)[0], _METHOD, _INTERFACE_METHOD) if data[start] > 4 else None
        if factory and factory[0] == _CONCAT_FACTORY:
            concat_bootstraps.add(used)
        handle(method_handle, "call")
        for position, argument in enumerate(arguments):
            if not 0 < argument < count:
                raise Malformed(f"bootstrap argument {argument} out of range")
            # A lambda's or a method reference's own method is LambdaMetafactory's second static argument.
            if position == 1 and factory and factory[0] == _LAMBDA_FACTORY and tags[argument] == _METHOD_HANDLE:
                handle(argument, "function")
            else:
                loaded(argument, tags[argument] in (5, 6))

    # Subclasses (e.g. Serializable exceptions with only serialVersionUID and constructors), annotated framework
    # classes (@Configuration with constant names), and initializers that call other classes carry behavior beyond
    # compile-time constants and are not constants-only.
    constants_only = (field_count > 0 and all_constant_fields and all_initializer_methods
                      and super_name in ("java/lang/Object", None) and not interfaces and not marks
                      and not (refs or made or functions or handles or dynamic))

    # javac can leave an unused package literal beside a folded class name. Only loaders need a second
    # pass, once the bootstrap table identifies which invokedynamic instructions concatenate strings.
    prefixes = suffixes = ()
    if loads_by_name and strings:
        parts: dict[str, None] = {}
        for start, length in code_ranges:
            instructions(start, length, parts)
        prefixes = tuple(text for text in parts if _NAME_PREFIX.fullmatch(text))
        suffixes = tuple(text for text in parts if _NAME_SUFFIX.fullmatch(text))
    once = known.setdefault

    def kept(texts: Iterable[str]) -> tuple[str, ...]:
        texts = tuple(texts)
        return tuple(map(once, texts, texts))

    def members_kept(members: dict[str, set[str]]) -> dict[str, tuple[str, ...]]:
        return {once(owner, owner): once(texts := kept(sorted(used)), texts) for owner, used in members.items()} or _NONE

    return ClassInfo(name=once(name, name), super_name=super_name and once(super_name, super_name),
                     interfaces=kept(interfaces), flags=flags, refs=members_kept(refs),
                     names=kept(text for text in strings if _is_name_like(text)), marks=tuple(sorted(marks)),
                     dynamic=dynamic, prefixes=kept(prefixes), suffixes=kept(suffixes),
                     made=kept(sorted(made)), literals=kept(sorted(literals)),
                     virtual=tuple(once(call := kept(pair), call) for pair in sorted(virtual)),
                     declared=kept(sorted(declared)), functions=members_kept(functions), handles=members_kept(handles),
                     constants_only=constants_only)


def _skip_annotation(data: bytes, at: int, depth: int) -> int:
    """Where the annotation that starts at ``at`` ends."""
    if depth > _ANNOTATION_DEPTH:
        raise Malformed("annotations nested too deep")
    pairs = struct.unpack_from(">H", data, at + 2)[0]
    at += 4
    for _ in range(pairs):
        at = _skip_element(data, at + 2, depth)
    return at


def _skip_element(data: bytes, at: int, depth: int) -> int:
    if depth > _ANNOTATION_DEPTH:
        raise Malformed("annotations nested too deep")
    tag = data[at]
    if tag in b"BCDFIJSZsc":
        return at + 3
    if tag == ord("e"):
        return at + 5
    if tag == ord("@"):
        return _skip_annotation(data, at + 1, depth + 1)
    if tag == ord("["):
        at, values = at + 3, struct.unpack_from(">H", data, at + 1)[0]
        for _ in range(values):
            at = _skip_element(data, at, depth + 1)
        return at
    raise Malformed(f"annotation element of tag {tag:#x}")


def _bootstrap_methods(data: bytes, start: int, end: int) -> list[tuple[int, tuple[int, ...]]]:
    """(method handle, arguments) of each entry of a BootstrapMethods attribute."""
    entries = []
    at = start + 2
    for _ in range(struct.unpack_from(">H", data, start)[0]):
        method_handle, argument_count = struct.unpack_from(">HH", data, at)
        entries.append((method_handle, struct.unpack_from(f">{argument_count}H", data, at + 4)))
        at += 4 + 2 * argument_count
    if at != end:
        raise Malformed("bootstrap methods that do not fill their attribute")
    return entries


# The length of each instruction by its opcode; 0 for the three whose length varies (tableswitch, lookupswitch,
# wide) and for opcodes that are not defined.
_LENGTHS = bytes([1] * 16 + [2, 3, 2, 3, 3] + [2] * 5 + [1] * 28 + [2] * 5 + [1] * 73 + [3] + [1] * 20 + [3] * 16
                 + [2, 0, 0] + [1] * 6 + [3] * 7 + [5, 5, 3, 2, 3, 1, 1, 3, 3, 1, 1, 0, 4, 3, 3, 5, 5] + [0] * 54)
_NEW, _LDC, _LDC2_W = 0xBB, 0x12, 0x14
# The instructions whose operand indexes the constant pool: ldc, ldc_w, ldc2_w; get, put and invoke; new, anewarray,
# checkcast, instanceof, multianewarray.
_POOLED = frozenset([0x12, 0x13, 0x14, *range(0xB2, 0xBC), 0xBD, 0xC0, 0xC1, 0xC5])
# What wide may modify: the loads, the stores, ret and iinc.
_WIDENED = frozenset([*range(0x15, 0x1A), *range(0x36, 0x3B), 0xA9, 0x84])
