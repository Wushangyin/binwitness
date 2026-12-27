"""Local security-relevant predicates computed from a scan's code store (SPEC section 8).

Everything here runs locally against raw bytecode and resources in ``<scan>/code/`` and returns
predicates plus locations — never secrets, keys, or custom configuration values.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, replace
import functools
import json
import re
from typing import Any
import xml.etree.ElementTree as ET

from . import codestore, disassembly, masking
from .versions import compare

# Publicly listed Apache Shiro rememberMe AES keys from SPEC section 8.1.
# Each entry is verified to decode to exactly 16 bytes; any entry that does not is dropped.
_RAW_SHIRO_PUBLIC_KEYS = (
    "kPH+bIxk5D2deZiIxcaaaA==",
    "4AvVhmFLUs0KTA3Kprsdag==",
    "Z3VucwAAAAAAAAAAAAAAAA==",
    "U3ByaW5nQmxhZGUAAAAAAA==",
    "wGiHplamyXlVB11UXWol8g==",
    "2AvVhdsgUs0FSA3SDFAdag==",
    "3AvVhmFLUs0KTA3Kprsdag==",
    "fCq+/xW488hMTCD+cmJ3aQ==",
    "1QWLxg+NYmxraMoxAXu/Iw==",
    "6ZmI6I2j5Y+R5aSn5ZOlAA==",
    "5aaC5qKm5oqA5pyvAAAAAA==",
    "r0e3c16IdVkouZgk1TKVMg==",
    "ZUdsaGJuSmxibVI2ZHc9PQ==",
    "L7RioUULEFhRyxM7a2R/Yg==",
    "a2VlcE9uR29pbmdBbmRGaQ==",
    "WcfHGU25gNnTxTlmJMeSpw==",
    "bWljcm9zAAAAAAAAAAAAAA==",
    "MTIzNDU2Nzg5MGFiY2RlZg==",
    "5AvVhmFLUs0KTA3Kprsdag==",
    "bWluZS1hc3NldC1rZXk6QQ==",
    "a3dvbmcAAAAAAAAAAAAAAA==",
    "OUHYQzxQ/W9e/UjiAGu6rg==",
)


def _decode_valid_shiro_keys() -> frozenset[bytes]:
    valid: set[bytes] = set()
    for text in _RAW_SHIRO_PUBLIC_KEYS:
        try:
            raw = base64.b64decode(text, validate=True)
        except Exception:
            continue
        if len(raw) == 16:
            valid.add(raw)
    return frozenset(valid)


SHIRO_PUBLIC_KEYS: frozenset[bytes] = _decode_valid_shiro_keys()

_SHIRO_SETTER_NAMES = frozenset({"setCipherKey", "setEncryptionCipherKey", "setDecryptionCipherKey"})
_SHIRO_B64_DECODERS = frozenset({
    ("org/apache/shiro/codec/Base64", "decode"),
    ("java/util/Base64$Decoder", "decode"),
})
_SHIRO_KEY_SUFFIXES = ("cipherkey", "cipher-key", "cipher_key")
_SPEL_B64 = re.compile(
    r"#\{\s*T\s*\(\s*(?:org\.apache\.shiro\.codec\.Base64|java\.util\.Base64)\s*\)"
    r"(?:\.getDecoder\s*\(\s*\))?\.decode\s*\(\s*['\"]([^'\"]+)['\"]\s*\)\s*\}"
)
_B64_CANDIDATE = re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$")
_VALID_AES_KEY_BYTES = frozenset({16, 24, 32})

_LOG4J_PROP_KEYS = frozenset({"log4j2.formatmsgnolookups", "log4j.formatmsgnolookups"})
_LOG4J_NOLOOKUPS_PATTERN = re.compile(r"%(?:[-.\d]+)?(?:m|msg|message)\{[^}]*\bnolookups\b[^}]*\}", re.IGNORECASE)
_SHIRO_RELEASE = re.compile(r"[0-9]+(?:\.[0-9]+){1,2}(?:-incubating|-alpha-?[0-9]+|-beta-?[0-9]+|-RC-?[0-9]+)?", re.IGNORECASE)
_SHIRO_NOT_KNOWN = ("That no configured key was recognised does not mean that there is none: it can be set when the application runs. "
                    "Whether rememberMe is enabled was not checked.")
_LOG4J_NOTE = "JVM options (-D...) and environment variables are not visible in the delivery."

_JACKSON_METHODS = frozenset({
    "enableDefaultTyping",
    "enableDefaultTypingAsProperty",
    "activateDefaultTyping",
    "activateDefaultTypingAsProperty",
    "setDefaultTyping",
})
_JACKSON_TYPE_INFO_DESCS = frozenset({
    "Lcom/fasterxml/jackson/annotation/JsonTypeInfo;",
    "Lorg/codehaus/jackson/annotate/JsonTypeInfo;",
})
_JACKSON_DANGEROUS_USES = frozenset({"CLASS", "MINIMAL_CLASS"})

_FASTJSON_PARSER_CONFIG = "com/alibaba/fastjson/parser/ParserConfig"
_FASTJSON2_FEATURE = "com/alibaba/fastjson2/JSONReader$Feature"
_FASTJSON_PROP_KEYS = frozenset({"fastjson.parser.autotypesupport", "fastjson.parser.safemode"})

_XML_DOCTYPE = re.compile(r"<!DOCTYPE\b(?:\[[^\]]*\]|[^>])*>", re.IGNORECASE | re.DOTALL)
_XML_ENTITY = re.compile(r"<!ENTITY\b[^>]*>", re.IGNORECASE | re.DOTALL)
_XML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


@dataclass(frozen=True, slots=True)
class RawFact:
    """Internal raw fact before stable ID assignment and access-level formatting."""
    kind: str
    location_kind: str                 # "class" | "resource" | "none"
    unit: str | None = None
    internal_class: str | None = None
    method: str | None = None
    descriptor: str | None = None
    method_flags: int | None = None
    field: str | None = None
    resource: str | None = None
    line: int | None = None
    details: tuple[tuple[str, Any], ...] = ()

    def sort_key(self) -> tuple:
        return (
            self.kind,
            self.location_kind,
            self.internal_class or "",
            self.method or "",
            self.descriptor or "",
            self.field or "",
            self.resource or "",
            self.line or 0,
            repr(self.details),
        )


def _decode_aes_base64(value: str) -> bytes | None:
    text = value.strip()
    if not text:
        return None
    m = _SPEL_B64.search(text)
    if m:
        text = m.group(1).strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1].strip()
    if not _B64_CANDIDATE.fullmatch(text):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        return None
    return raw if len(raw) in _VALID_AES_KEY_BYTES else None


def _parse_bool_literal(value: str) -> bool | str:
    low = value.strip().strip("'\"").lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return "unknown"


def _simple_name(internal_class: str) -> str:
    return internal_class.rsplit("/", 1)[-1]


def _is_jackson_mapper_owner(owner: str) -> bool:
    if owner.startswith(("com/fasterxml/jackson/databind/", "com/fasterxml/jackson/dataformat/",
                         "org/codehaus/jackson/map/")):
        return True
    simple = _simple_name(owner)
    return simple.endswith(("ObjectMapper", "MapperBuilder"))


def _is_log4j2_config(logical_path: str) -> bool:
    base = logical_path.rsplit("/", 1)[-1].lower()
    return base.startswith("log4j2") and base.endswith((".xml", ".properties", ".yml", ".yaml", ".json"))


def _has_shiro_versions(result: dict) -> list[str]:
    versions: set[str] = set()
    for comp in result.get("components") or ():
        purl = (comp.get("purl") or "").lower()
        name = (comp.get("name") or "").lower()
        if purl.startswith("pkg:maven/org.apache.shiro/") or name.startswith("org.apache.shiro:"):
            ver = comp.get("version")
            if isinstance(ver, str) and ver:
                versions.add(ver)
    return sorted(versions)


def _shiro_note(result: dict) -> str | None:
    """What shiro-core does where no key is configured, by its version; None where that cannot be read. A vendor's build may
    have another key than the release it is named after, so only the releases of Apache are told about."""
    versions = {component.get("version") or "" for component in result.get("components") or ()
                if (component.get("name") or "").lower() == "org.apache.shiro:shiro-core"}
    versions = sorted((version for version in versions if _SHIRO_RELEASE.fullmatch(version)),
                      key=functools.cmp_to_key(lambda left, right: compare("maven", left, right)))
    if not versions:
        return None
    public = [version for version in versions if compare("maven", version, "1.2.5") < 0]
    random = [version for version in versions if version not in public]
    said = []
    if public:
        said.append(f"shiro-core {', '.join(public)}: without a configured key, the default key of the library is used, which is public.")
    if random:
        said.append(f"shiro-core {', '.join(random)}: without a configured key, a random one is generated at each start.")
    return " ".join((*said, _SHIRO_NOT_KNOWN))


def _has_log4j_core(result: dict) -> bool:
    for comp in result.get("components") or ():
        purl = (comp.get("purl") or "").lower()
        name = (comp.get("name") or "").lower()
        if "org.apache.logging.log4j/log4j-core" in purl or "org.apache.logging.log4j:log4j-core" in name:
            return True
    return False


# ---- bytecode detectors ---------------------------------------------------------------------------------

def _scan_class_facts(unit_id: str, cls: disassembly.DisassembledClass, out: list[RawFact]):
    # Class-level @JsonTypeInfo(use = CLASS | MINIMAL_CLASS)
    for ann in cls.annotations:
        use_val = _dangerous_json_type_info(ann)
        if use_val is not None:
            out.append(RawFact(
                kind="jackson_default_typing",
                location_kind="class",
                unit=unit_id,
                internal_class=cls.name,
                details=(("source", "annotation"), ("annotation", "JsonTypeInfo"), ("use", use_val)),
            ))

    # Field-level @JsonTypeInfo(use = CLASS | MINIMAL_CLASS)
    for f in cls.fields:
        for ann in f.annotations:
            use_val = _dangerous_json_type_info(ann)
            if use_val is not None:
                out.append(RawFact(
                    kind="jackson_default_typing",
                    location_kind="class",
                    unit=unit_id,
                    internal_class=cls.name,
                    field=f.name,
                    details=(("source", "field_annotation"), ("annotation", "JsonTypeInfo"), ("use", use_val)),
                ))

    for m in cls.methods:
        # Method-level @JsonTypeInfo
        for ann in m.annotations:
            use_val = _dangerous_json_type_info(ann)
            if use_val is not None:
                out.append(RawFact(
                    kind="jackson_default_typing",
                    location_kind="class",
                    unit=unit_id,
                    internal_class=cls.name,
                    method=m.name,
                    descriptor=m.descriptor,
                    method_flags=m.flags,
                    details=(("source", "method_annotation"), ("annotation", "JsonTypeInfo"), ("use", use_val)),
                ))
        if not m.instructions:
            continue
        _scan_method_instructions(unit_id, cls.name, m, out)


def _dangerous_json_type_info(ann: disassembly.Annotation) -> str | None:
    if ann.type_descriptor not in _JACKSON_TYPE_INFO_DESCS:
        return None
    for elem_name, elem_val in ann.elements:
        if elem_name == "use" and elem_val.kind == "enum":
            _, const_name = elem_val.value
            if const_name in _JACKSON_DANGEROUS_USES:
                return const_name
    return None


def _scan_method_instructions(unit_id: str, internal_class: str, m: disassembly.MethodInfo, out: list[RawFact]):
    ins_list = m.instructions
    string_constants: list[str] = []
    has_shiro_setter = False
    shiro_setter_name: str | None = None
    has_b64_decode = False

    jackson_calls: set[str] = set()
    fastjson_set_autotype: list[bool | str] = []
    fastjson_add_accept_count = 0
    fastjson2_autotype_refs = 0

    for idx, ins in enumerate(ins_list):
        op = ins.operand
        if isinstance(op, disassembly.ConstValue) and op.kind == "string" and isinstance(op.value, str):
            string_constants.append(op.value)
        elif isinstance(op, disassembly.MemberRef):
            # 1. Shiro rememberMe cipher key setter
            if not op.is_field and op.name in _SHIRO_SETTER_NAMES and _simple_name(op.owner).endswith("RememberMeManager"):
                has_shiro_setter = True
                shiro_setter_name = op.name
            if not op.is_field and (op.owner, op.name) in _SHIRO_B64_DECODERS:
                has_b64_decode = True

            # 2 & 4. System.setProperty for log4j / fastjson
            if (
                not op.is_field
                and op.owner == "java/lang/System"
                and op.name == "setProperty"
                and op.descriptor == "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"
            ):
                _check_system_set_property(unit_id, internal_class, m, ins_list, idx, out)

            # 3. Jackson default typing
            if not op.is_field and op.name in _JACKSON_METHODS and _is_jackson_mapper_owner(op.owner):
                jackson_calls.add(op.name)

            # 4. Fastjson autoTypeSupport / addAccept / fastjson2 Feature.SupportAutoType
            if not op.is_field and op.owner == _FASTJSON_PARSER_CONFIG and op.name == "setAutoTypeSupport":
                val: bool | str = "unknown"
                if idx > 0:
                    prev_op = ins_list[idx - 1].opcode
                    if prev_op == "iconst_1":
                        val = True
                    elif prev_op == "iconst_0":
                        val = False
                fastjson_set_autotype.append(val)
            elif not op.is_field and op.owner == _FASTJSON_PARSER_CONFIG and op.name == "addAccept":
                fastjson_add_accept_count += 1
            elif op.is_field and op.owner == _FASTJSON2_FEATURE and op.name == "SupportAutoType":
                fastjson2_autotype_refs += 1

    # Finalize Shiro bytecode fact (requires RememberMeManager setter + Base64.decode + Base64 key string in same method)
    if has_shiro_setter and has_b64_decode:
        seen_keys: set[bytes] = set()
        for s in string_constants:
            raw = _decode_aes_base64(s)
            if raw is None or raw in seen_keys:
                continue
            seen_keys.add(raw)
            out.append(RawFact(
                    kind="shiro_cipher_key",
                    location_kind="class",
                    unit=unit_id,
                    internal_class=internal_class,
                    method=m.name,
                    descriptor=m.descriptor,
                    method_flags=m.flags,
                    details=(
                        ("source", "bytecode"),
                        ("setter", shiro_setter_name or "setCipherKey"),
                        ("hardcoded", True),
                        ("publicly_listed", raw in SHIRO_PUBLIC_KEYS),
                        ("key_bits", len(raw) * 8),
                    ),
                ))

    for jcall in sorted(jackson_calls):
        out.append(RawFact(
            kind="jackson_default_typing",
            location_kind="class",
            unit=unit_id,
            internal_class=internal_class,
            method=m.name,
            descriptor=m.descriptor,
            method_flags=m.flags,
            details=(("source", "bytecode"), ("call", jcall)),
        ))

    if fastjson_set_autotype:
        # Deduplicate preserving order
        seen_vals: list[bool | str] = []
        for v in fastjson_set_autotype:
            if v not in seen_vals:
                seen_vals.append(v)
        for v in seen_vals:
            out.append(RawFact(
                kind="fastjson_autotype",
                location_kind="class",
                unit=unit_id,
                internal_class=internal_class,
                method=m.name,
                descriptor=m.descriptor,
                method_flags=m.flags,
                details=(("source", "bytecode"), ("call", "ParserConfig.setAutoTypeSupport"), ("value", v)),
            ))

    if fastjson_add_accept_count > 0:
        out.append(RawFact(
            kind="fastjson_autotype",
            location_kind="class",
            unit=unit_id,
            internal_class=internal_class,
            method=m.name,
            descriptor=m.descriptor,
            method_flags=m.flags,
            details=(("source", "bytecode"), ("call", "ParserConfig.addAccept"), ("count", fastjson_add_accept_count)),
        ))

    if fastjson2_autotype_refs > 0:
        out.append(RawFact(
            kind="fastjson_autotype",
            location_kind="class",
            unit=unit_id,
            internal_class=internal_class,
            method=m.name,
            descriptor=m.descriptor,
            method_flags=m.flags,
            details=(("source", "bytecode"), ("reference", "JSONReader$Feature.SupportAutoType")),
        ))


def _check_system_set_property(
    unit_id: str,
    internal_class: str,
    m: disassembly.MethodInfo,
    ins_list: tuple[disassembly.Instruction, ...],
    call_idx: int,
    out: list[RawFact],
):
    # Look back at most 6 instructions for the key string literal (typically idx-2 key, idx-1 value).
    # Also scan earlier string constants in the method if the key wasn't adjacent.
    key_str: str | None = None
    val_str: str | None = None

    if call_idx >= 2:
        k_op = ins_list[call_idx - 2].operand
        v_op = ins_list[call_idx - 1].operand
        if isinstance(k_op, disassembly.ConstValue) and k_op.kind == "string":
            key_str = k_op.value
            if isinstance(v_op, disassembly.ConstValue) and v_op.kind == "string":
                val_str = v_op.value
    if key_str is None:
        # Check up to 6 instructions back for a matching property key constant
        for back in range(1, min(7, call_idx + 1)):
            op = ins_list[call_idx - back].operand
            if isinstance(op, disassembly.ConstValue) and op.kind == "string" and isinstance(op.value, str):
                low = op.value.lower()
                if low in _LOG4J_PROP_KEYS or low in _FASTJSON_PROP_KEYS:
                    key_str = op.value
                    # If the next instruction pushed a string constant, capture it as value
                    if back >= 2:
                        nxt = ins_list[call_idx - back + 1].operand
                        if isinstance(nxt, disassembly.ConstValue) and nxt.kind == "string":
                            val_str = nxt.value
                    break
    if not key_str:
        return
    low_key = key_str.lower()
    if low_key in _LOG4J_PROP_KEYS:
        val_bool = _parse_bool_literal(val_str) if val_str is not None else "unknown"
        out.append(RawFact(
            kind="log4j_lookups",
            location_kind="class",
            unit=unit_id,
            internal_class=internal_class,
            method=m.name,
            descriptor=m.descriptor,
            method_flags=m.flags,
            details=(
                ("source", "System.setProperty"),
                ("property", key_str),
                ("value", val_bool),
                ("note", _LOG4J_NOTE),
            ),
        ))
    elif low_key in _FASTJSON_PROP_KEYS:
        val_bool = _parse_bool_literal(val_str) if val_str is not None else "unknown"
        out.append(RawFact(
            kind="fastjson_autotype",
            location_kind="class",
            unit=unit_id,
            internal_class=internal_class,
            method=m.name,
            descriptor=m.descriptor,
            method_flags=m.flags,
            details=(
                ("source", "System.setProperty"),
                ("property", key_str),
                ("value", val_bool),
            ),
        ))


# ---- resource detectors ---------------------------------------------------------------------------------

def _key_matches_shiro(key: str) -> bool:
    last = key.rsplit(".", 1)[-1].strip().lower()
    return any(last.endswith(suf) for suf in _SHIRO_KEY_SUFFIXES)


def _scan_resource_facts(logical_path: str, text: str, out: list[RawFact]):
    lower = logical_path.lower()
    base = lower.rsplit("/", 1)[-1]
    is_log4j_cfg = _is_log4j2_config(logical_path)

    # Line-level {nolookups} check for log4j2 configuration files
    if is_log4j_cfg:
        for lineno, line in enumerate(masking.lines_of(text), 1):
            if _LOG4J_NOLOOKUPS_PATTERN.search(line):
                out.append(RawFact(
                    kind="log4j_lookups",
                    location_kind="resource",
                    resource=logical_path,
                    line=lineno,
                    details=(
                        ("source", "pattern_layout"),
                        ("setting", "nolookups"),
                        ("value", True),
                        ("note", _LOG4J_NOTE),
                    ),
                ))

    if lower.endswith((".properties", ".ini", ".conf", ".cfg")):
        _scan_kv_resource(logical_path, base, text, ini_comments=not lower.endswith(".properties"), out=out)
    elif lower.endswith((".yml", ".yaml")):
        _scan_yaml_resource(logical_path, text, out=out)
    elif lower.endswith(".json"):
        _scan_json_resource(logical_path, text, out=out)
    elif lower.endswith(".xml"):
        _scan_xml_resource(logical_path, text, out=out)


def _emit_kv_fact(logical_path: str, base: str, key: str, value: str, lineno: int, out: list[RawFact]):
    low_key = key.strip().lower()
    if _key_matches_shiro(key):
        raw = _decode_aes_base64(value)
        if raw is not None:
            out.append(RawFact(
                kind="shiro_cipher_key",
                location_kind="resource",
                resource=logical_path,
                line=lineno,
                details=(
                    ("source", "configuration"),
                    ("hardcoded", True),
                    ("publicly_listed", raw in SHIRO_PUBLIC_KEYS),
                    ("key_bits", len(raw) * 8),
                ),
            ))
    if low_key in _LOG4J_PROP_KEYS and (base == "log4j2.component.properties" or base.startswith("log4j")):
        out.append(RawFact(
            kind="log4j_lookups",
            location_kind="resource",
            resource=logical_path,
            line=lineno,
            details=(
                ("source", "configuration"),
                ("property", key.strip()),
                ("value", _parse_bool_literal(value)),
                ("note", _LOG4J_NOTE),
            ),
        ))
    if low_key in _FASTJSON_PROP_KEYS:
        out.append(RawFact(
            kind="fastjson_autotype",
            location_kind="resource",
            resource=logical_path,
            line=lineno,
            details=(
                ("source", "configuration"),
                ("property", key.strip()),
                ("value", _parse_bool_literal(value)),
            ),
        ))


def _scan_kv_resource(logical_path: str, base: str, text: str, ini_comments: bool, out: list[RawFact]):
    for lineno, raw in enumerate(masking.lines_of(text), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "!")) or (ini_comments and stripped.startswith(";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            continue
        sep = masking._find_kv_sep(stripped)
        if sep <= 0:
            continue
        key = stripped[:sep].strip()
        val = stripped[sep + 1:].strip()
        _emit_kv_fact(logical_path, base, key, val, lineno, out)


def _scan_yaml_resource(logical_path: str, text: str, out: list[RawFact]):
    base = logical_path.lower().rsplit("/", 1)[-1]
    stack: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate(masking.lines_of(text), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            if stripped in ("---", "..."):
                stack.clear()
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        body = masking._strip_yaml_comment(raw_line).strip()
        if not body:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if body.startswith("- "):
            continue
        colon = masking._find_yaml_colon(body)
        if colon <= 0:
            continue
        key_raw = body[:colon].strip().strip("'\"")
        val_raw = body[colon + 1:].strip()
        full_key = ".".join([*(s for _, s in stack), key_raw])
        stack.append((indent, key_raw))
        if val_raw and val_raw not in ("|", ">", "|-", ">-", "|+", ">+"):
            _emit_kv_fact(logical_path, base, full_key, val_raw, lineno, out)


def _scan_json_resource(logical_path: str, text: str, out: list[RawFact]):
    base = logical_path.lower().rsplit("/", 1)[-1]
    try:
        parsed = json.loads(text)
    except ValueError:
        return
    lines = masking.lines_of(text)

    def find_line(needle: str) -> int:
        quoted = f'"{needle}"'
        for idx, ln in enumerate(lines, 1):
            if quoted in ln:
                return idx
        return 1

    def walk(node: Any, prefix: str):
        if isinstance(node, dict):
            for k, v in node.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v, (str, bool)):
                    val_str = "true" if v is True else ("false" if v is False else v)
                    _emit_kv_fact(logical_path, base, path, val_str, find_line(str(k)), out)
                else:
                    walk(v, path)
        elif isinstance(node, list):
            for item in node:
                walk(item, prefix)

    walk(parsed, "")


def _scan_xml_resource(logical_path: str, text: str, out: list[RawFact]):
    cleaned = _XML_DOCTYPE.sub("", text)
    cleaned = _XML_ENTITY.sub("", cleaned)
    cleaned = _XML_COMMENT.sub("", cleaned)
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError:
        return

    raw_lines = masking.lines_of(text)

    def find_line(needle: str, fallback: str = "") -> int:
        low = needle.lower()
        for idx, ln in enumerate(raw_lines, 1):
            if low in ln.lower():
                return idx
        if fallback:
            low_fb = fallback.lower()
            for idx, ln in enumerate(raw_lines, 1):
                if low_fb in ln.lower():
                    return idx
        return 1

    def walk(elem: ET.Element):
        tag_lower = elem.tag.rsplit("}", 1)[-1].lower()
        if tag_lower == "property":
            prop_name = None
            prop_val = None
            for k, v in elem.attrib.items():
                lk = k.rsplit("}", 1)[-1].lower()
                if lk == "name":
                    prop_name = v.strip()
                elif lk == "value":
                    prop_val = v.strip()
            if prop_val is None:
                for child in elem:
                    if child.tag.rsplit("}", 1)[-1].lower() == "value" and child.text:
                        prop_val = child.text.strip()
                        break
            if prop_name and prop_val is not None:
                if _key_matches_shiro(prop_name):
                    raw = _decode_aes_base64(prop_val)
                    if raw is not None:
                        out.append(RawFact(
                            kind="shiro_cipher_key",
                            location_kind="resource",
                            resource=logical_path,
                            line=find_line(prop_name, "cipherKey"),
                            details=(
                                ("source", "xml_property"),
                                ("hardcoded", True),
                                ("publicly_listed", raw in SHIRO_PUBLIC_KEYS),
                                ("key_bits", len(raw) * 8),
                            ),
                        ))
                low_prop = prop_name.lower()
                if low_prop in _FASTJSON_PROP_KEYS:
                    out.append(RawFact(
                        kind="fastjson_autotype",
                        location_kind="resource",
                        resource=logical_path,
                        line=find_line(prop_name),
                        details=(
                            ("source", "xml_property"),
                            ("property", prop_name),
                            ("value", _parse_bool_literal(prop_val)),
                        ),
                    ))
        for child in elem:
            walk(child)

    walk(root)


# Every fact of a class comes from one of these names, and each stands as it is in the bytes of a class that has it. Reading a class
# in full takes some fifty times as long.
_TELLING = re.compile(b"|".join(sorted(re.escape(name.encode()) for name in (
    *_SHIRO_SETTER_NAMES, *_JACKSON_METHODS, *_JACKSON_TYPE_INFO_DESCS, "setProperty", "setAutoTypeSupport", "addAccept",
    "SupportAutoType"))))


# ---- public API -----------------------------------------------------------------------------------------

def compute_facts(store: codestore.CodeStore, result: dict, unread: list[tuple[str, str]] | None = None) -> list[tuple[str, RawFact]]:
    """Compute all facts from ``store`` and ``result`` with deterministic IDs ``F1``, ``F2``, ... ``unread`` is given the
    application's classes that may have one and cannot be read."""
    raw_facts: list[RawFact] = []
    with store.reader() as reader:
        for unit_id, internal_name in store.iter_application_classes():
            if store.units[unit_id].get("shadowed"):
                continue        # Java loads another class of this name
            try:
                if not _TELLING.search(reader.class_bytes(unit_id, internal_name)):
                    continue
                cls = store.disassemble(unit_id, internal_name, reader)
            except codestore.StoreError:
                if unread is not None:
                    unread.append((unit_id, internal_name))
                continue
            _scan_class_facts(unit_id, cls, raw_facts)

    for resource_key, logical_path, text in store.iter_resources():
        found: list[RawFact] = []
        _scan_resource_facts(logical_path, text, found)
        # Two jars can hold a file of the same path: a fact names the one it is of.
        raw_facts += (replace(fact, resource=store.resource_name(resource_key)) for fact in found)

    # Deduplicate identical raw facts before ordering.
    unique = sorted(set(raw_facts), key=lambda f: f.sort_key())

    # If Shiro is a component and no cipher key was found, emit a found: false fact with versions.
    shiro_versions = _has_shiro_versions(result)
    if shiro_versions and not any(f.kind == "shiro_cipher_key" for f in unique):
        unique.append(RawFact(
            kind="shiro_cipher_key",
            location_kind="none",
            details=(("found", False), ("versions", tuple(shiro_versions)), *((("note", note),) if (note := _shiro_note(result)) else ())),
        ))

    # If log4j-core is a component and no lookup setting was found, emit a found: false fact with the JVM/env note.
    if _has_log4j_core(result) and not any(f.kind == "log4j_lookups" for f in unique):
        unique.append(RawFact(
            kind="log4j_lookups",
            location_kind="none",
            details=(("found", False), ("note", _LOG4J_NOTE)),
        ))

    unique.sort(key=lambda f: f.sort_key())
    return [(f"F{i}", fact) for i, fact in enumerate(unique, 1)]


def format_fact(
    fact_id: str,
    fact: RawFact,
    masker: masking.Masker,
    effective: str,
    scrub: bool,
) -> dict[str, Any]:
    """Format a single ``RawFact`` for an MCP response at ``effective`` access level."""
    entry: dict[str, Any] = {"id": fact_id, "kind": fact.kind}
    if fact.location_kind == "class" and fact.internal_class:
        loc: dict[str, Any] = {
            "class": masker.mask_class(fact.internal_class, dotted=True) if scrub
            else fact.internal_class.replace("/", "."),
        }
        # Method (+ descriptor) or field shown only at masked/full (SPEC section 8).
        if effective in ("masked", "full"):
            if fact.method is not None:
                loc["method"] = (
                    masker.mask_method_name(fact.internal_class, fact.method, fact.method_flags)
                    if scrub else fact.method
                )
                if fact.descriptor is not None:
                    loc["descriptor"] = (
                        masker.mask_descriptor(fact.descriptor) if scrub else fact.descriptor
                    )
            if fact.field is not None:
                loc["field"] = (
                    masker.mask_field_name(fact.internal_class, fact.field) if scrub else fact.field
                )
        entry["location"] = loc
    elif fact.location_kind == "resource" and fact.resource:
        loc = {
            "resource": masker.mask_resource_name(fact.resource) if scrub else fact.resource,
        }
        if fact.line is not None:
            loc["line"] = fact.line
        entry["location"] = loc

    for k, v in fact.details:
        entry[k] = list(v) if isinstance(v, tuple) else v
    return entry
