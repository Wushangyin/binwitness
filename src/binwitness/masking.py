"""Name, literal and resource masking for the ``masked`` MCP code-access level.

At ``masked``, no application class name, member name, literal or configuration value leaves the machine
except by explicit allowlists: platform and library names, framework callback method names, small numeric
constants, safe string literals (format strings, log levels, HTTP methods, charsets, MIME types, crypto
algorithms, date formats) and well-known framework configuration keys. When unsure, mask.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from binwitness import classfile, disassembly

NAMES_FORMAT = 1

# Platform class prefixes whose names are public (never application code unless overridden in an app unit).
PLATFORM_PREFIXES = (
    "java/", "javax/", "jakarta/", "jdk/", "sun/", "com/sun/",
    "org/w3c/", "org/xml/", "org/ietf/", "org/omg/",
)
# Top-level / parent prefixes owned by the platform, so they never become application-only packages.
_PLATFORM_ROOTS = frozenset({
    "java", "javax", "jakarta", "jdk", "sun", "com", "com/sun",
    "org", "org/w3c", "org/xml", "org/ietf", "org/omg",
})

# Non-private methods on a masked class whose names describe how a framework or the JDK invokes the method.
CALLBACK_METHODS = frozenset({
    "run", "call", "main", "toString", "equals", "hashCode", "compareTo",
    "readObject", "writeObject", "readResolve", "writeReplace", "readExternal", "writeExternal",
    "doGet", "doPost", "doPut", "doDelete", "doHead", "doOptions", "service", "init", "destroy",
    "doFilter", "doFilterInternal", "contextInitialized", "contextDestroyed", "onStartup",
    "preHandle", "postHandle", "afterCompletion", "afterPropertiesSet", "handleRequest",
    "invoke", "apply", "accept", "get", "test", "getObject",
    "loadUserByUsername", "doGetAuthenticationInfo", "doGetAuthorizationInfo",
    "onApplicationEvent", "execute", "configure",
})

# Configuration key first segments whose keys are framework-defined rather than application-private.
FRAMEWORK_CONFIG_PREFIXES = frozenset({
    "spring", "server", "management", "logging", "log4j", "log4j2", "logback", "shiro",
    "jackson", "fastjson", "mybatis", "mybatis-plus", "druid", "hikari", "hibernate", "jdbc",
    "redis", "dubbo", "nacos", "eureka", "feign", "sentinel", "kafka", "rocketmq", "rabbitmq",
    "elasticsearch", "swagger", "springdoc", "quartz",
})

# Known text resource extensions (used so R<n>.<ext> never leaks a class name from a service file path).
RESOURCE_EXTENSIONS = (
    ".xml", ".properties", ".yml", ".yaml", ".json", ".conf", ".cfg", ".ini", ".factories", ".imports",
)

# Well-known configuration file names under classpath root, WEB-INF/ or META-INF/ that keep their names.
_WELL_KNOWN_FILE = re.compile(
    r"^(?:"
    r"application[^/]*\.(?:properties|yml|yaml)"
    r"|bootstrap[^/]*\.(?:properties|yml|yaml|xml)"
    r"|log4j2[^/]*\.xml"
    r"|log4j[^/]*\.properties"
    r"|logback[^/]*\.xml"
    r"|web\.xml"
    r"|shiro[^/]*\.ini"
    r"|applicationContext[^/]*\.xml"
    r"|spring[^/]*\.xml"
    r"|struts[^/]*\.xml"
    r"|mybatis-config\.xml"
    r")$",
    re.IGNORECASE,
)

# ---- literal allowlists (section 5.2) -------------------------------------------------------------------

_CHARSETS = frozenset({
    "utf-8", "utf8", "utf-16", "utf-16be", "utf-16le", "utf-32",
    "us-ascii", "ascii", "iso-8859-1", "latin1", "windows-1252",
    "gbk", "gb2312", "gb18030", "big5", "shift_jis", "euc-jp", "euc-kr",
})

_LOG_LEVELS = frozenset({"TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL", "OFF", "ALL"})

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"})

_MIME_TYPES = frozenset({
    "application/json", "application/xml", "application/octet-stream",
    "application/x-www-form-urlencoded", "application/pdf", "application/zip",
    "application/javascript", "application/gzip", "multipart/form-data",
    "text/plain", "text/html", "text/xml", "text/css", "text/csv",
    "text/javascript", "text/event-stream",
    "image/png", "image/jpeg", "image/gif", "image/svg+xml", "image/webp",
    "*/*",
})

_CRYPTO_NAMES = frozenset({
    "AES", "DES", "DESede", "3DES", "RSA", "DSA", "EC", "ECDSA", "Ed25519", "EdDSA",
    "ChaCha20", "ChaCha20-Poly1305", "Blowfish", "RC4", "ARCFOUR",
    "MD5", "SHA-1", "SHA1", "SHA-224", "SHA-256", "SHA256", "SHA-384", "SHA384",
    "SHA-512", "SHA512", "SHA3-256", "SHA3-384", "SHA3-512",
    "HmacMD5", "HmacSHA1", "HmacSHA224", "HmacSHA256", "HmacSHA384", "HmacSHA512",
    "PBKDF2WithHmacSHA1", "PBKDF2WithHmacSHA256", "PBKDF2WithHmacSHA512",
    "SHA1withRSA", "SHA256withRSA", "SHA384withRSA", "SHA512withRSA",
    "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA",
    "TLS", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "SSL", "SSLv3",
    "X.509", "PKCS12", "JKS", "JCEKS", "BCFKS", "SHA1PRNG", "NativePRNG",
})
_CRYPTO_ALGS = frozenset({"AES", "DES", "DESede", "RSA", "Blowfish", "ChaCha20", "RC4", "PBEWithMD5AndDES"})
_CRYPTO_MODES = frozenset({"ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "CCM", "CTS", "PCBC", "NONE"})
_CRYPTO_PADDINGS = frozenset({
    "NoPadding", "PKCS5Padding", "PKCS7Padding", "PKCS1Padding", "ISO10126Padding",
    "OAEPPadding", "OAEPWithSHA-1AndMGF1Padding", "OAEPWithSHA-256AndMGF1Padding",
    "OAEPWithSHA-384AndMGF1Padding", "OAEPWithSHA-512AndMGF1Padding",
})

# Format/punctuation-only string up to 32 chars (e.g. "%s", "%-5d", "{}", "{0}", ", ", "\n").
_FORMAT_ONLY = re.compile(
    r"^(?:[\s\W]|%(?:[0-9]+\$)?[-#+ 0,(]*[0-9]*(?:\.[0-9]+)?[a-zA-Z%]|\{[0-9]*\})+$"
)

# Date format tokens (requires a separator or repeated standard pattern letters so plain words never match).
_DATE_TOKEN = r"(?:yyyy|yy|YYYY|MM|M|dd|d|HH|H|hh|h|mm|m|ss|s|SSS|SS|S|EEE|EE|E|XXX|XX|X|ZZZ|Z|z|a|G)"
_DATE_WITH_SEP = re.compile(rf"^{_DATE_TOKEN}(?:[-/:., T]+{_DATE_TOKEN})+$")
_DATE_COMPACT = re.compile(r"^(?:yyyyMMdd|yyyyMM|HHmmss|yyyyMMddHHmmss|yyyyMMddHHmmssSSS)$")

_URL_PREFIX = re.compile(r"^(?:https?|ftp|ftps|ws|wss|ldaps?|rmi|file|iiop|corba)://", re.IGNORECASE)
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}\.[^@\s]{2,}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SQL = re.compile(
    r"^\s*(?:SELECT\b.+\bFROM\b|INSERT\s+INTO\b|UPDATE\b.+\bSET\b|DELETE\s+FROM\b"
    r"|CREATE\s+(?:TABLE|INDEX|VIEW)\b|ALTER\s+TABLE\b|DROP\s+(?:TABLE|INDEX|VIEW)\b|MERGE\s+INTO\b)",
    re.IGNORECASE | re.DOTALL,
)
_PATH = re.compile(r"^(?:/|\./|\.\./|~/|[A-Za-z]:\\|classpath\*?:)[A-Za-z0-9_.\-/\\:*?]+$")
_HEX = re.compile(r"^(?:0x)?[0-9a-fA-F]{16,}$")
_BASE64 = re.compile(r"^[A-Za-z0-9+/_-]{16,}={0,2}$")
_CJK = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
_IDENTIFIER = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$.\-]*$")
_XML_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$")

# Structured JVM descriptors (JVMS §4.2.1 only forbids '.', ';', '[', '/' in an unqualified name).
_DESCRIPTOR_CLASS = re.compile(r"L([^.;\[/]+(?:/[^.;\[/]+)*);")

# Free-text descriptor patterns: accept Unicode letters/digits, '_', '$', '-' while excluding whitespace/punctuation.
_TEXT_NAME_PART = r"[\w$\-]+"
_TEXT_INTERNAL_NAME = rf"{_TEXT_NAME_PART}(?:/{_TEXT_NAME_PART})*"
_TEXT_DESCRIPTOR_CLASS = re.compile(rf"L({_TEXT_INTERNAL_NAME});")
_TEXT_DESC_FIELD_ELEM = rf"\[*(?:[BCDFIJSZ]|L{_TEXT_INTERNAL_NAME};)"
_FIELD_DESCRIPTOR_FULL = re.compile(rf"^\[*L{_TEXT_INTERNAL_NAME};$")
_METHOD_DESCRIPTOR_FULL = re.compile(
    rf"^\((?:{_TEXT_DESC_FIELD_ELEM})*\)(?:V|{_TEXT_DESC_FIELD_ELEM})$"
)
_JVM_SIGNATURE_FULL = re.compile(r"^[\w$/();\[\]<>:+\-*^.]+$")
_METHOD_DESCRIPTOR_IN_TEXT = re.compile(
    rf"\((?:{_TEXT_DESC_FIELD_ELEM})*\)(?:V|{_TEXT_DESC_FIELD_ELEM})(?![\w$/])"
)
_DESCRIPTOR_ELEM_IN_TEXT = re.compile(
    rf"(?:^|(?<=[()\[\];])|(?<=[\w$>]:))L({_TEXT_INTERNAL_NAME});"
)
_DESCRIPTOR_KNOWN_IN_TEXT = re.compile(
    rf"(?<=[\s\"'=,:])L({_TEXT_INTERNAL_NAME});"
)


def _is_descriptor_or_signature(text: str) -> bool:
    if not text or any(ch.isspace() for ch in text):
        return False
    if _FIELD_DESCRIPTOR_FULL.fullmatch(text) or _METHOD_DESCRIPTOR_FULL.fullmatch(text):
        return True
    if ("<" in text or "(" in text) and _JVM_SIGNATURE_FULL.fullmatch(text) and _TEXT_DESCRIPTOR_CLASS.search(text):
        return True
    return False


def _purl_variants(real_purl: str, masked_purl: str) -> list[str]:
    """Return real_purl plus partially token-substituted forms so scrub_text still catches masked versions."""
    out = [real_purl]
    if not real_purl.startswith("pkg:") or not masked_purl.startswith("pkg:"):
        return out
    r_body, r_sep, r_ver = real_purl.partition("@")
    m_body, _, _ = masked_purl.partition("@")
    r_parts = r_body.split("/")
    m_parts = m_body.split("/")
    if len(r_parts) == len(m_parts) and len(r_parts) >= 3 and r_parts[0] == m_parts[0]:
        r_grp, r_art = "/".join(r_parts[1:-1]), r_parts[-1]
        m_grp, m_art = "/".join(m_parts[1:-1]), m_parts[-1]
        ver_tail = f"@{r_ver}" if r_sep else ""
        for grp in (r_grp, m_grp):
            for art in (r_art, m_art):
                cand = f"{r_parts[0]}/{grp}/{art}{ver_tail}"
                if cand != masked_purl and cand not in out:
                    out.append(cand)
    return out
_CONST_PUSH_OPCODES = frozenset({
    "iconst_m1", "iconst_0", "iconst_1", "iconst_2", "iconst_3", "iconst_4", "iconst_5",
    "lconst_0", "lconst_1", "fconst_0", "fconst_1", "fconst_2", "dconst_0", "dconst_1",
    "bipush", "sipush", "ldc", "ldc_w", "ldc2_w",
})
_NARROW_CONVERT_OPCODES = frozenset({"i2b", "i2c", "i2s"})

_XML_DOCTYPE = re.compile(r"<!DOCTYPE\b(?:\[[^\]]*\]|[^>])*>", re.IGNORECASE | re.DOTALL)
_XML_ENTITY = re.compile(r"<!ENTITY\b[^>]*>", re.IGNORECASE | re.DOTALL)
_XML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_XML_CDATA = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.DOTALL)

_XML_ID_ATTRS = frozenset({"id", "name", "ref", "bean"})
_XML_CLASS_ATTRS = frozenset({
    "class", "type", "interface", "parent", "resulttype", "parametertype",
    "oftype", "javatype", "servlet-class", "filter-class", "listener-class",
})
_XML_CLASS_TAGS = frozenset({"servlet-class", "filter-class", "listener-class", "class"})

_ARCHIVE_EXTS = (".jar", ".war", ".ear", ".zip", ".hpi", ".jpi", ".aar", ".nar", ".kar")


class UnknownToken(ValueError):
    """Raised when a caller passes a masking token that does not exist in this store."""


def _sha256_key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_well_known_resource(path: str) -> bool:
    """Whether ``path`` keeps its name at ``masked`` (well-known filename at classpath root, WEB-INF or META-INF)."""
    clean = path.lstrip("/")
    if "/" not in clean:
        return bool(_WELL_KNOWN_FILE.fullmatch(clean))
    parent, filename = clean.rsplit("/", 1)
    if parent in ("WEB-INF", "META-INF"):
        return bool(_WELL_KNOWN_FILE.fullmatch(filename))
    return False


def _resource_extension(path: str) -> str:
    lower = path.lower()
    for ext in RESOURCE_EXTENSIONS:
        if lower.endswith(ext):
            return ext
    if "meta-inf/services/" in lower:
        return ".service"
    return ".res"


def _archive_extension(filename: str) -> str:
    lower = filename.lower()
    for ext in _ARCHIVE_EXTS:
        if lower.endswith(ext):
            return ext
    return ".jar"


def _package_of(internal_class: str) -> str:
    return internal_class.rsplit("/", 1)[0] if "/" in internal_class else ""


def _package_prefixes(pkg: str) -> list[str]:
    if not pkg:
        return []
    parts = pkg.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]


def _is_number_small(value: int | float) -> bool:
    if isinstance(value, bool):
        return True
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return False
    return abs(value) <= 1024


def _is_crypto_transformation(text: str) -> bool:
    if text in _CRYPTO_NAMES:
        return True
    parts = text.split("/")
    if len(parts) == 3 and parts[0] in _CRYPTO_ALGS and parts[1] in _CRYPTO_MODES and parts[2] in _CRYPTO_PADDINGS:
        return True
    return False


def _is_mime_type(text: str) -> bool:
    lower = text.strip().lower()
    if lower in _MIME_TYPES:
        return True
    if ";" in lower:
        media, _, params = lower.partition(";")
        if media.strip() in _MIME_TYPES:
            param = params.strip()
            if param.startswith("charset="):
                return param[len("charset="):].strip().strip('"') in _CHARSETS
    return False


def _is_date_pattern(text: str) -> bool:
    if not text or len(text) > 32:
        return False
    return bool(_DATE_WITH_SEP.fullmatch(text) or _DATE_COMPACT.fullmatch(text))


def _is_ip_literal(text: str) -> bool:
    candidate = text.strip()
    if not candidate:
        return False
    # Strip optional :port for IPv4 or /prefixlen
    host = candidate.split("/", 1)[0]
    if ":" in host and host.count(":") == 1 and "." in host:
        host, port = host.split(":", 1)
        if not port.isdigit():
            return False
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_base64_blob(text: str) -> bool:
    if len(text) < 16 or not _BASE64.fullmatch(text):
        return False
    # Avoid classifying plain snake/kebab identifiers without padding or mixed character classes as base64.
    has_pad = text.endswith("=")
    has_digit = any(c.isdigit() for c in text)
    has_upper = any(c.isupper() for c in text)
    has_lower = any(c.islower() for c in text)
    has_sym = any(c in "+/" for c in text)
    if not (has_pad or has_sym or (has_digit and has_upper and has_lower)):
        return False
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    try:
        raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
    except Exception:  # noqa: BLE001
        return False
    return len(raw) >= 12


def classify_string(text: str) -> str:
    """Compute KIND for ``<string:KIND>`` locally."""
    if text == "":
        return "empty"
    if text.lower().startswith("jdbc:"):
        return "jdbc"
    if _URL_PREFIX.match(text):
        return "url"
    if _EMAIL.fullmatch(text):
        return "email"
    if _is_ip_literal(text):
        return "ip"
    if _UUID.fullmatch(text):
        return "uuid"
    if _SQL.match(text):
        return "sql"
    if _PATH.fullmatch(text):
        return "path"
    if _HEX.fullmatch(text) and (len(text.removeprefix("0x")) % 2 == 0):
        return "hex"
    if _is_base64_blob(text):
        return "base64"
    if _CJK.search(text):
        return "cjk_text"
    try:
        val = float(text.strip())
        if not (math.isnan(val) or math.isinf(val)):
            return "number"
    except ValueError:
        pass
    if _IDENTIFIER.fullmatch(text):
        return "identifier"
    return "text"


@dataclass
class Masker:
    """Deterministic masking and scrubbing/unscrubbing engine backed by a store's ``names.json``."""
    application_classes: frozenset[str]
    library_packages: frozenset[str]
    classes: dict[str, str] = field(default_factory=dict)          # internal name -> C<n>
    packages: dict[str, str] = field(default_factory=dict)         # internal app-only pkg -> P<n>
    methods: dict[str, dict[str, str]] = field(default_factory=dict)  # internal class -> {method -> m<n>}
    fields: dict[str, dict[str, str]] = field(default_factory=dict)   # internal class -> {field -> f<n>}
    jars: dict[str, str] = field(default_factory=dict)             # archive filename -> J<n>.<ext>
    resources: dict[str, str] = field(default_factory=dict)        # logical resource path -> R<n>.<ext>
    config_keys: dict[str, str] = field(default_factory=dict)      # dotted config key -> K<n>
    purls: dict[str, str] = field(default_factory=dict)            # application/first-party purl -> masked purl
    public_purls: frozenset[str] = field(default_factory=frozenset, repr=False)
    # Reverse maps for unscrubbing (built in __post_init__).
    _rev_classes: dict[str, str] = field(default_factory=dict, repr=False)
    _rev_packages: dict[str, str] = field(default_factory=dict, repr=False)
    _rev_methods: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)
    _rev_fields: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)
    _rev_jars: dict[str, str] = field(default_factory=dict, repr=False)
    _rev_resources: dict[str, str] = field(default_factory=dict, repr=False)
    _rev_config_keys: dict[str, str] = field(default_factory=dict, repr=False)
    _rev_purls: dict[str, str] = field(default_factory=dict, repr=False)
    _lib_prefixes: frozenset[str] = field(default_factory=frozenset, repr=False)
    _scrub_purls_re: re.Pattern | None = field(default=None, repr=False)
    _public_coords_re: re.Pattern | None = field(default=None, repr=False)
    _scrub_jars_re: re.Pattern | None = field(default=None, repr=False)
    _scrub_res_re: re.Pattern | None = field(default=None, repr=False)
    _scrub_class_path_re: re.Pattern | None = field(default=None, repr=False)

    def __post_init__(self):
        self._rev_classes = {tok: real for real, tok in self.classes.items()}
        self._rev_packages = {tok: real for real, tok in self.packages.items()}
        self._rev_methods = {cls: {tok: real for real, tok in m.items()} for cls, m in self.methods.items()}
        self._rev_fields = {cls: {tok: real for real, tok in f.items()} for cls, f in self.fields.items()}
        self._rev_jars = {tok: real for real, tok in self.jars.items()}
        self._rev_resources = {tok: real for real, tok in self.resources.items()}
        self._rev_config_keys = {tok: real for real, tok in self.config_keys.items()}
        self._rev_purls = {tok: real for real, tok in self.purls.items()}
        prefixes = set(_PLATFORM_ROOTS)
        for pkg in self.library_packages:
            prefixes.update(_package_prefixes(pkg))
        self._lib_prefixes = frozenset(prefixes)
        self._rebuild_regexes()

    def _rebuild_regexes(self):
        self._scrub_purl_map: dict[str, str] = {}
        if self.purls:
            for real_p, masked_p in self.purls.items():
                for variant in _purl_variants(real_p, masked_p):
                    self._scrub_purl_map.setdefault(variant, masked_p)
                if real_p.startswith("pkg:maven/") and masked_p.startswith("pkg:maven/"):
                    r_body, r_sep, r_ver = real_p[len("pkg:maven/"):].partition("@")
                    m_body, m_sep, m_ver = masked_p[len("pkg:maven/"):].partition("@")
                    if "/" in r_body and "/" in m_body:
                        r_grp, r_art = r_body.rsplit("/", 1)
                        m_grp, m_art = m_body.rsplit("/", 1)
                        self._scrub_purl_map.setdefault(f"pkg:maven/{r_grp}/{r_art}", f"pkg:maven/{m_grp}/{m_art}")
                        if r_sep and m_sep:
                            self._scrub_purl_map.setdefault(f"{r_grp}:{r_art}:{r_ver}", f"{m_grp}:{m_art}:{m_ver}")
                        self._scrub_purl_map.setdefault(f"{r_grp}:{r_art}", f"{m_grp}:{m_art}")
            ordered = sorted(self._scrub_purl_map, key=len, reverse=True)
            self._scrub_purls_re = re.compile("|".join(re.escape(p) for p in ordered))
        else:
            self._scrub_purls_re = None
        public_tokens: set[str] = set()
        for pub in self.public_purls:
            if not isinstance(pub, str) or not pub.startswith("pkg:") or pub in self.purls:
                continue
            public_tokens.add(pub)
            body = pub[4:]
            ver = None
            if "@" in body:
                body, ver = body.rsplit("@", 1)
                public_tokens.add(f"pkg:{body}")
            segs = body.split("/")
            if len(segs) >= 3 and segs[0] == "maven":
                ns = "/".join(segs[1:-1])
                art = segs[-1]
                if ns and art:
                    public_tokens.add(f"{ns}:{art}")
                    if ver:
                        public_tokens.add(f"{ns}:{art}:{ver}")
        if public_tokens:
            ordered = sorted(public_tokens, key=len, reverse=True)
            self._public_coords_re = re.compile(
                r"(?<![\w$./\-:])(?:" + "|".join(re.escape(p) for p in ordered) + r")(?![\w$./\-:])"
            )
        else:
            self._public_coords_re = None
        if self.jars:
            ordered = sorted(self.jars, key=len, reverse=True)
            self._scrub_jars_re = re.compile(
                r"(?<![\w.\-])(?:" + "|".join(re.escape(j) for j in ordered) + r")(?![\w.\-])"
            )
        else:
            self._scrub_jars_re = None
        if self.resources:
            ordered = sorted(self.resources, key=len, reverse=True)
            self._scrub_res_re = re.compile(
                r"(?<![\w.\-])(?:" + "|".join(re.escape(r) for r in ordered) + r")(?![\w./\-])"
            )
        else:
            self._scrub_res_re = None
        if self.classes:
            # Match internal class paths ending in .class (e.g. WEB-INF/classes/com/acme/App.class).
            ordered = sorted(self.classes, key=len, reverse=True)
            self._scrub_class_path_re = re.compile(
                r"(?<![\w$])(?:" + "|".join(re.escape(c) for c in ordered) + r")\.class\b"
            )
        else:
            self._scrub_class_path_re = None

    def to_json(self) -> dict:
        return {
            "format": NAMES_FORMAT,
            "classes": dict(self.classes),
            "packages": dict(self.packages),
            "methods": {k: dict(v) for k, v in self.methods.items()},
            "fields": {k: dict(v) for k, v in self.fields.items()},
            "jars": dict(self.jars),
            "resources": dict(self.resources),
            "config_keys": dict(self.config_keys),
            "purls": dict(self.purls),
        }

    @classmethod
    def from_json(cls, data: dict, application_classes: frozenset[str],
                  library_packages: frozenset[str],
                  public_purls: frozenset[str] = frozenset()) -> Masker:
        if not isinstance(data, dict) or data.get("format") != NAMES_FORMAT:
            raise ValueError(f"unsupported names.json format: {data.get('format') if isinstance(data, dict) else None}")
        return cls(
            application_classes=application_classes,
            library_packages=library_packages,
            classes=dict(data.get("classes") or {}),
            packages=dict(data.get("packages") or {}),
            methods={k: dict(v) for k, v in (data.get("methods") or {}).items()},
            fields={k: dict(v) for k, v in (data.get("fields") or {}).items()},
            jars=dict(data.get("jars") or {}),
            resources=dict(data.get("resources") or {}),
            config_keys=dict(data.get("config_keys") or {}),
            purls=dict(data.get("purls") or {}),
            public_purls=frozenset(public_purls),
        )

    # ---- name classification & mapping ------------------------------------------------------------------

    def is_kept_class(self, internal_name: str) -> bool:
        """Whether ``internal_name`` (without leading array brackets) is public and kept raw."""
        if internal_name in self.application_classes:
            return False
        if internal_name.startswith(PLATFORM_PREFIXES):
            return True
        pkg = _package_of(internal_name)
        return bool(pkg and pkg in self.library_packages)

    def is_kept_package(self, internal_pkg: str) -> bool:
        pkg = internal_pkg.strip("/")
        if not pkg or pkg in self.packages:
            return False
        if any(pkg == p.rstrip("/") or pkg.startswith(p) for p in PLATFORM_PREFIXES):
            return True
        return pkg in self.library_packages or pkg in self._lib_prefixes

    def _ensure_class(self, internal_name: str) -> str:
        tok = self.classes.get(internal_name)
        if tok is None:
            # Deterministic fallback for a masked class not seen when names.json was built.
            tok = f"C{len(self.classes) + 1}"
            while tok in self._rev_classes:
                tok = f"C{int(tok[1:]) + 1}"
            self.classes[internal_name] = tok
            self._rev_classes[tok] = internal_name
        return tok

    def _ensure_method(self, internal_class: str, method_name: str) -> str:
        table = self.methods.setdefault(internal_class, {})
        tok = table.get(method_name)
        if tok is None:
            rev = self._rev_methods.setdefault(internal_class, {})
            idx = len(table) + 1
            while f"m{idx}" in rev:
                idx += 1
            tok = f"m{idx}"
            table[method_name] = tok
            rev[tok] = method_name
        return tok

    def _ensure_field(self, internal_class: str, field_name: str) -> str:
        table = self.fields.setdefault(internal_class, {})
        tok = table.get(field_name)
        if tok is None:
            rev = self._rev_fields.setdefault(internal_class, {})
            idx = len(table) + 1
            while f"f{idx}" in rev:
                idx += 1
            tok = f"f{idx}"
            table[field_name] = tok
            rev[tok] = field_name
        return tok

    def _ensure_config_key(self, dotted_key: str) -> str:
        tok = self.config_keys.get(dotted_key)
        if tok is None:
            idx = len(self.config_keys) + 1
            while f"K{idx}" in self._rev_config_keys:
                idx += 1
            tok = f"K{idx}"
            self.config_keys[dotted_key] = tok
            self._rev_config_keys[tok] = dotted_key
        return tok

    def mask_class(self, internal_name: str, dotted: bool = False) -> str:
        """Mask an internal class name or array type descriptor."""
        if internal_name.startswith("["):
            return self.mask_descriptor(internal_name)
        if self.is_kept_class(internal_name):
            return internal_name.replace("/", ".") if dotted else internal_name
        return self._ensure_class(internal_name)

    def mask_descriptor(self, descriptor: str) -> str:
        """Mask every class name inside a JVM field or method descriptor."""
        def repl(match: re.Match) -> str:
            cls = match.group(1)
            return f"L{self.mask_class(cls, dotted=False)};"
        return _DESCRIPTOR_CLASS.sub(repl, descriptor)

    def mask_method_name(self, internal_class: str, method_name: str, flags: int | None = None) -> str:
        if internal_class.startswith("[") or self.is_kept_class(internal_class):
            return method_name
        if method_name in ("<init>", "<clinit>"):
            return method_name
        # If the class is known to declare this method private, it is already recorded in self.methods.
        if method_name in (self.methods.get(internal_class) or ()):
            return self.methods[internal_class][method_name]
        if method_name in CALLBACK_METHODS and not (flags is not None and (flags & classfile.ACC_PRIVATE)):
            return method_name
        return self._ensure_method(internal_class, method_name)

    def mask_field_name(self, internal_class: str, field_name: str) -> str:
        if internal_class.startswith("[") or self.is_kept_class(internal_class):
            return field_name
        if field_name == "serialVersionUID":
            return field_name
        return self._ensure_field(internal_class, field_name)

    def mask_jar(self, filename: str) -> str:
        """Mask an application or unidentified archive filename as ``J<n>.<ext>``."""
        base = filename.rsplit("/", 1)[-1]
        tok = self.jars.get(filename) or self.jars.get(base)
        if tok is not None:
            return tok
        ext = _resource_extension(base)
        idx = len(self.jars) + 1
        while f"J{idx}{ext}" in self._rev_jars:
            idx += 1
        tok = f"J{idx}{ext}"
        self.jars[base] = tok
        self._rev_jars[tok] = base
        self._rebuild_regexes()
        return tok

    def mask_resource_path(self, logical_path: str) -> str:
        if is_well_known_resource(logical_path):
            return logical_path
        tok = self.resources.get(logical_path)
        if tok is not None:
            return tok
        ext = _resource_extension(logical_path)
        idx = len(self.resources) + 1
        while f"R{idx}{ext}" in self._rev_resources:
            idx += 1
        tok = f"R{idx}{ext}"
        self.resources[logical_path] = tok
        self._rev_resources[tok] = logical_path
        return tok

    def mask_config_key(self, dotted_key: str) -> str:
        first = dotted_key.split(".", 1)[0].split("[", 1)[0].strip().lower()
        if first in FRAMEWORK_CONFIG_PREFIXES:
            return dotted_key
        return self._ensure_config_key(dotted_key)

    def mask_config_segment(self, full_dotted_path: str, segment: str) -> str:
        """Mask a single YAML/JSON key segment based on its full dotted path's first segment."""
        first = full_dotted_path.split(".", 1)[0].split("[", 1)[0].strip().lower()
        if first in FRAMEWORK_CONFIG_PREFIXES:
            return segment
        return self._ensure_config_key(full_dotted_path)

    # ---- literal masking (section 5.2) ------------------------------------------------------------------

    def mask_number(self, value: int | float) -> int | float | str:
        if _is_number_small(value):
            return value
        return "<number>"

    def mask_string(self, text: str) -> str:
        """Apply section 5.2 string masking rules."""
        if text == "":
            return "<string:empty>"
        # 1. Exact application class name or application-only package (dotted, slashed, or with .class).
        mapped = self._match_class_or_package_literal(text)
        if mapped is not None:
            return mapped
        # 2. Allowlist (shown raw).
        if self._is_allowlisted_string(text):
            return text
        # 3. Otherwise <string:KIND>.
        return f"<string:{classify_string(text)}>"

    def _match_class_or_package_literal(self, text: str) -> str | None:
        stripped = text.strip()
        if not stripped or any(ch.isspace() for ch in stripped):
            return None
        has_class_suffix = stripped.endswith(".class")
        core = stripped[:-6] if has_class_suffix else stripped
        # Handle JVM descriptor form Lpkg/Class;
        if core.startswith("L") and core.endswith(";") and "/" in core and not has_class_suffix:
            inner = core[1:-1]
            if inner in self.classes or inner in self.application_classes:
                return f"L{self.mask_class(inner)};"
            if self.is_kept_class(inner):
                return text
        internal = core.replace(".", "/")
        if internal in self.classes or internal in self.application_classes:
            tok = self.mask_class(internal)
            return f"{tok}.class" if has_class_suffix else tok
        # Trailing dot/slash package prefix: e.g. "com.acme." or "org.apache.logging.log4j."
        trimmed = internal.rstrip("/")
        if trimmed in self.packages:
            tok = self.packages[trimmed]
            if core.endswith("."):
                return f"{tok}."
            if core.endswith("/"):
                return f"{tok}/"
            return tok
        # Unknown class under an application-only package: mask it!
        if "/" in trimmed:
            for prefix in reversed(_package_prefixes(trimmed)):
                if prefix in self.packages:
                    tok = self._ensure_class(trimmed)
                    return f"{tok}.class" if has_class_suffix else tok
        return None

    def _is_allowlisted_string(self, text: str) -> bool:
        if text in ("true", "false"):
            return True
        # Format / punctuation / whitespace only up to 32 chars.
        if len(text) <= 32 and _FORMAT_ONLY.fullmatch(text):
            return True
        # Numeric text with |n| <= 1024.
        stripped = text.strip()
        if stripped and stripped == text:
            try:
                num = float(stripped)
                if not (math.isnan(num) or math.isinf(num)) and abs(num) <= 1024:
                    # Reject "nan"/"inf" or hex-like strings; require digits.
                    if any(ch.isdigit() for ch in stripped):
                        return True
            except ValueError:
                pass
        if text.lower() in _CHARSETS:
            return True
        if text in _LOG_LEVELS or text in _HTTP_METHODS:
            return True
        if _is_mime_type(text):
            return True
        if _is_crypto_transformation(text):
            return True
        if _is_date_pattern(text):
            return True
        # Kept class / package names (also as pkg. prefixes and with $... / .class).
        if not any(ch.isspace() for ch in text) and ("." in text or "/" in text):
            core = text[:-6] if text.endswith(".class") else text
            trailing_sep = core.endswith((".", "/"))
            internal = core.rstrip("./").replace(".", "/")
            if internal and all(part for part in internal.split("/")):
                if trailing_sep:
                    if self.is_kept_package(internal):
                        return True
                else:
                    # Could be a kept class or a kept package.
                    if self.is_kept_class(internal) and _INTERNAL_OR_NESTED.fullmatch(internal):
                        return True
                    if self.is_kept_package(internal) and "/" in internal:
                        return True
        return False

    # ---- disassembly masking (sections 5.1 & 5.2) -------------------------------------------------------

    def mask_constant(self, cv: disassembly.ConstValue) -> disassembly.ConstValue:
        if cv.kind == "masked":
            return cv
        if cv.kind == "string":
            masked = self.mask_string(cv.value)
            # Represent <string:KIND> directly as a masked placeholder so it renders without confusing double quotes,
            # while allowlisted strings and class tokens remain clear.
            if masked.startswith("<string:") and masked.endswith(">"):
                return disassembly.ConstValue("masked", masked)
            return disassembly.ConstValue("string", masked)
        if cv.kind in ("int", "long", "float", "double"):
            if _is_number_small(cv.value):
                return cv
            return disassembly.ConstValue("masked", "<number>")
        if cv.kind == "class":
            return disassembly.ConstValue("class", self.mask_class(cv.value))
        if cv.kind == "method_type":
            return disassembly.ConstValue("method_type", self.mask_descriptor(cv.value))
        if cv.kind == "method_handle":
            return disassembly.ConstValue("method_handle", self.mask_handle(cv.value))
        if cv.kind == "dynamic":
            dyn: disassembly.DynamicConst = cv.value
            return disassembly.ConstValue(
                "dynamic",
                disassembly.DynamicConst(
                    name=dyn.name,
                    descriptor=self.mask_descriptor(dyn.descriptor),
                    bootstrap=self.mask_handle(dyn.bootstrap),
                    static_args=tuple(self.mask_constant(a) for a in dyn.static_args),
                ),
            )
        return disassembly.ConstValue("masked", "<masked>")

    def mask_member_ref(self, ref: disassembly.MemberRef) -> disassembly.MemberRef:
        owner = self.mask_class(ref.owner)
        if ref.is_field:
            name = self.mask_field_name(ref.owner, ref.name)
        else:
            name = self.mask_method_name(ref.owner, ref.name)
        return disassembly.MemberRef(
            owner=owner, name=name, descriptor=self.mask_descriptor(ref.descriptor), is_field=ref.is_field
        )

    def mask_handle(self, handle: disassembly.MethodHandle) -> disassembly.MethodHandle:
        return disassembly.MethodHandle(kind=handle.kind, member=self.mask_member_ref(handle.member))

    def mask_annotation_value(self, val: disassembly.AnnotationValue) -> disassembly.AnnotationValue:
        if val.kind == "masked":
            return val
        if val.kind == "primitive":
            tag, raw = val.value
            if tag == "Z":
                return val
            if tag == "C":
                if isinstance(raw, str) and len(raw) == 1 and (raw.isspace() or not raw.isalnum()):
                    return val
                return disassembly.AnnotationValue("masked", "<masked>")
            if _is_number_small(raw):
                return val
            return disassembly.AnnotationValue("masked", "<number>")
        if val.kind == "string":
            masked = self.mask_string(val.value)
            if masked.startswith("<string:") and masked.endswith(">"):
                return disassembly.AnnotationValue("masked", masked)
            return disassembly.AnnotationValue("string", masked)
        if val.kind == "enum":
            t_desc, c_name = val.value
            inner = t_desc[1:-1] if t_desc.startswith("L") and t_desc.endswith(";") else t_desc
            masked_desc = self.mask_descriptor(t_desc)
            masked_const = c_name if self.is_kept_class(inner) else self.mask_field_name(inner, c_name)
            return disassembly.AnnotationValue("enum", (masked_desc, masked_const))
        if val.kind == "class":
            return disassembly.AnnotationValue("class", self.mask_descriptor(val.value))
        if val.kind == "annotation":
            return disassembly.AnnotationValue("annotation", self.mask_annotation(val.value))
        if val.kind == "array":
            return disassembly.AnnotationValue("array", tuple(self.mask_annotation_value(x) for x in val.value))
        return disassembly.AnnotationValue("masked", "<masked>")

    def mask_annotation(self, ann: disassembly.Annotation) -> disassembly.Annotation:
        desc = self.mask_descriptor(ann.type_descriptor)
        inner = ann.type_descriptor[1:-1] if (ann.type_descriptor.startswith("L")
                                              and ann.type_descriptor.endswith(";")) else ann.type_descriptor
        kept_ann = self.is_kept_class(inner)
        elements = []
        for elem_name, elem_val in ann.elements:
            masked_name = elem_name if kept_ann else self.mask_method_name(inner, elem_name)
            elements.append((masked_name, self.mask_annotation_value(elem_val)))
        return disassembly.Annotation(type_descriptor=desc, elements=tuple(elements))

    def mask_instructions(self, instructions: tuple[disassembly.Instruction, ...]) -> tuple[disassembly.Instruction, ...]:
        # Mark indices of constants pushed immediately before an array store (always <masked>).
        array_store_consts: set[int] = set()
        for idx, ins in enumerate(instructions):
            if ins.opcode in disassembly.ARRAY_STORE_OPCODES and idx > 0:
                prev = idx - 1
                if instructions[prev].opcode in _NARROW_CONVERT_OPCODES and prev > 0:
                    prev -= 1
                if instructions[prev].opcode in _CONST_PUSH_OPCODES:
                    array_store_consts.add(prev)

        out: list[disassembly.Instruction] = []
        for idx, ins in enumerate(instructions):
            if idx in array_store_consts:
                out.append(disassembly.Instruction(ins.offset, "const", disassembly.ConstValue("masked", "<masked>")))
                continue
            op = ins.operand
            if ins.opcode in ("bipush", "sipush"):
                if not _is_number_small(op):
                    out.append(disassembly.Instruction(ins.offset, ins.opcode,
                                                       disassembly.ConstValue("masked", "<number>")))
                    continue
                out.append(ins)
            elif isinstance(op, disassembly.ConstValue):
                out.append(disassembly.Instruction(ins.offset, ins.opcode, self.mask_constant(op), wide=ins.wide))
            elif isinstance(op, disassembly.MemberRef):
                out.append(disassembly.Instruction(ins.offset, ins.opcode, self.mask_member_ref(op), wide=ins.wide))
            elif isinstance(op, disassembly.InvokeDynamic):
                # For StringConcatFactory or any invokedynamic, mask bootstrap handle, descriptor, and static args.
                # Mask the call site name too unless it is a standard method/callback name or StringConcatFactory.
                bsm_owner = op.bootstrap.member.owner
                call_name = op.name
                if bsm_owner != "java/lang/invoke/StringConcatFactory" and call_name not in CALLBACK_METHODS:
                    # LambdaMetafactory call site name is the SAM method name of the target interface (from return type).
                    ret_desc = op.descriptor.rsplit(")", 1)[-1]
                    ret_cls = ret_desc[1:-1] if ret_desc.startswith("L") and ret_desc.endswith(";") else ""
                    if ret_cls and not self.is_kept_class(ret_cls):
                        call_name = self.mask_method_name(ret_cls, call_name)
                masked_indy = disassembly.InvokeDynamic(
                    name=call_name,
                    descriptor=self.mask_descriptor(op.descriptor),
                    bootstrap=self.mask_handle(op.bootstrap),
                    static_args=tuple(self.mask_constant(a) for a in op.static_args),
                )
                out.append(disassembly.Instruction(ins.offset, ins.opcode, masked_indy, wide=ins.wide))
            elif ins.opcode in ("new", "anewarray", "checkcast", "instanceof"):
                out.append(disassembly.Instruction(ins.offset, ins.opcode, self.mask_class(op), wide=ins.wide))
            elif ins.opcode == "multianewarray":
                cls_name, dims = op
                out.append(disassembly.Instruction(ins.offset, ins.opcode, (self.mask_class(cls_name), dims),
                                                   wide=ins.wide))
            else:
                out.append(ins)
        return tuple(out)

    def mask_class_ast(self, cls: disassembly.DisassembledClass) -> disassembly.DisassembledClass:
        """Return a masked copy of ``cls`` (drops SourceFile and Signature per section 5.1)."""
        masked_fields = tuple(
            disassembly.FieldInfo(
                name=self.mask_field_name(cls.name, f.name),
                descriptor=self.mask_descriptor(f.descriptor),
                flags=f.flags,
                constant_value=self.mask_constant(f.constant_value) if f.constant_value is not None else None,
                annotations=tuple(self.mask_annotation(a) for a in f.annotations),
                signature=None,
            )
            for f in cls.fields
        )
        masked_methods = tuple(
            disassembly.MethodInfo(
                name=self.mask_method_name(cls.name, m.name, m.flags),
                descriptor=self.mask_descriptor(m.descriptor),
                flags=m.flags,
                instructions=self.mask_instructions(m.instructions),
                has_code=m.has_code,
                annotations=tuple(self.mask_annotation(a) for a in m.annotations),
                parameter_annotations=tuple(
                    tuple(self.mask_annotation(a) for a in p_anns) for p_anns in m.parameter_annotations
                ),
                signature=None,
            )
            for m in cls.methods
        )
        return disassembly.DisassembledClass(
            name=self.mask_class(cls.name),
            super_name=self.mask_class(cls.super_name) if cls.super_name else None,
            interfaces=tuple(self.mask_class(i) for i in cls.interfaces),
            flags=cls.flags,
            major_version=cls.major_version,
            minor_version=cls.minor_version,
            fields=masked_fields,
            methods=masked_methods,
            annotations=tuple(self.mask_annotation(a) for a in cls.annotations),
            source_file=None,
            signature=None,
        )

    # ---- resource masking (section 5.3) -----------------------------------------------------------------

    def mask_resource_content(self, logical_path: str, text: str) -> str:
        lower = logical_path.lower()
        if "meta-inf/services/" in lower or lower.endswith(".imports"):
            return self._mask_class_list(text)
        if lower.endswith(".factories"):
            return self._mask_factories(text)
        if lower.endswith((".properties", ".ini", ".conf", ".cfg")):
            return self._mask_properties_like(text, ini_comments=not lower.endswith(".properties"))
        if lower.endswith((".yml", ".yaml")):
            return self._mask_yaml(text)
        if lower.endswith(".xml"):
            return self._mask_xml(text)
        if lower.endswith(".json"):
            return self._mask_json(text)
        # Unknown text type: mask every non-empty line via section 5.2.
        return "\n".join(self.mask_string(line.strip()) for line in text.splitlines() if line.strip())

    def _mask_class_name_text(self, raw: str) -> str:
        cleaned = raw.strip()
        if not cleaned:
            return ""
        internal = cleaned.replace(".", "/")
        if self.is_kept_class(internal):
            return cleaned
        return self.mask_class(internal, dotted=True)

    def _mask_class_list(self, text: str) -> str:
        out = []
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            out.append(self._mask_class_name_text(line))
        return "\n".join(out)

    def _mask_factories(self, text: str) -> str:
        # Join backslash-continued lines, drop comments, mask keys and comma-separated class names.
        joined: list[str] = []
        current = ""
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "!")):
                if current:
                    joined.append(current)
                    current = ""
                continue
            if stripped.endswith("\\"):
                current += stripped[:-1]
            else:
                current += stripped
                joined.append(current)
                current = ""
        if current:
            joined.append(current)
        out = []
        for entry in joined:
            if "=" not in entry:
                out.append(self._mask_class_name_text(entry))
                continue
            key, val = entry.split("=", 1)
            masked_key = self._mask_class_name_text(key)
            vals = [self._mask_class_name_text(part) for part in val.split(",") if part.strip()]
            out.append(f"{masked_key} = {', '.join(vals)}")
        return "\n".join(out)

    def _mask_properties_like(self, text: str, ini_comments: bool = False) -> str:
        out: list[str] = []
        lines = text.splitlines()
        idx = 0
        while idx < len(lines):
            raw = lines[idx]
            idx += 1
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", "!")) or (ini_comments and stripped.startswith(";")):
                continue
            # Handle trailing backslash continuation in .properties
            while not ini_comments and stripped.endswith("\\") and idx < len(lines):
                stripped = stripped[:-1] + lines[idx].lstrip()
                idx += 1
            if stripped.startswith("[") and stripped.endswith("]"):
                inner = stripped[1:-1].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]*", inner):
                    out.append(f"[{inner}]")
                else:
                    out.append(f"[{self._ensure_config_key(inner)}]")
                continue
            sep = _find_kv_sep(stripped)
            if sep < 0:
                out.append(self.mask_string(stripped))
                continue
            key = stripped[:sep].strip()
            val = stripped[sep + 1:].strip()
            masked_key = self.mask_config_key(key)
            masked_val = self.mask_string(val) if val != "" else "<string:empty>"
            out.append(f"{masked_key} = {masked_val}")
        return "\n".join(out)

    def _mask_yaml(self, text: str) -> str:
        out: list[str] = []
        stack: list[tuple[int, str]] = []  # (indent, raw_key_segment)
        block_indent: int | None = None
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped in ("---", "..."):
                stack.clear()
                block_indent = None
                out.append(stripped)
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            # Inside a block scalar (| or >)
            if block_indent is not None:
                if indent > block_indent:
                    out.append(" " * indent + self.mask_string(stripped))
                    continue
                block_indent = None
            line_no_comment = _strip_yaml_comment(raw_line)
            body = line_no_comment.strip()
            if not body:
                continue
            # Pop stack entries at >= current indent
            while stack and stack[-1][0] >= indent:
                stack.pop()
            if body.startswith("- ") or body == "-":
                item = body[1:].strip()
                item_colon = _find_yaml_colon(item) if item and not item.startswith(("'", '"', "{", "[")) else -1
                if not item:
                    out.append(" " * indent + "-")
                elif item_colon > 0:
                    k_part = item[:item_colon]
                    v_part = item[item_colon + 1:]
                    k_clean = k_part.strip().strip("'\"")
                    if k_clean:
                        full_path = ".".join([*(s for _, s in stack), k_clean])
                        mk = self.mask_config_segment(full_path, k_clean)
                        stack.append((indent + 2, k_clean))
                        v_clean = v_part.strip()
                        if v_clean in ("|", ">", "|-", ">-", "|+", ">+"):
                            block_indent = indent + 2
                            out.append(" " * indent + f"- {mk}: {v_clean}")
                        elif v_clean == "":
                            out.append(" " * indent + f"- {mk}:")
                        else:
                            out.append(" " * indent + f"- {mk}: {self._mask_yaml_scalar(v_clean)}")
                    else:
                        out.append(" " * indent + f"- {self._mask_yaml_scalar(item)}")
                else:
                    out.append(" " * indent + f"- {self._mask_yaml_scalar(item)}")
                continue
            colon = _find_yaml_colon(body)
            if colon < 0:
                out.append(" " * indent + self._mask_yaml_scalar(body))
                continue
            key_raw = body[:colon].strip().strip("'\"")
            val_raw = body[colon + 1:].strip()
            full_path = ".".join([*(s for _, s in stack), key_raw])
            masked_key = self.mask_config_segment(full_path, key_raw)
            stack.append((indent, key_raw))
            if val_raw == "":
                out.append(" " * indent + f"{masked_key}:")
            elif val_raw in ("|", ">", "|-", ">-", "|+", ">+"):
                block_indent = indent
                out.append(" " * indent + f"{masked_key}: {val_raw}")
            else:
                out.append(" " * indent + f"{masked_key}: {self._mask_yaml_scalar(val_raw)}")
        return "\n".join(out)

    def _mask_yaml_scalar(self, raw: str) -> str:
        s = raw.strip()
        if s in ("null", "~", "Null", "NULL"):
            return "null"
        if s.startswith("[") and s.endswith("]"):
            inner = s[1:-1].strip()
            if not inner:
                return "[]"
            items = [self._mask_yaml_scalar(p) for p in inner.split(",")]
            return "[" + ", ".join(items) + "]"
        if s.startswith("{") and s.endswith("}"):
            return self.mask_string(s)
        if (s.startswith('"') and s.endswith('"') and len(s) >= 2) or (
            s.startswith("'") and s.endswith("'") and len(s) >= 2
        ):
            s = s[1:-1]
        return self.mask_string(s)

    def _mask_xml(self, text: str) -> str:
        # Drop DOCTYPE, ENTITY declarations and comments; replace CDATA sections with masked placeholders.
        cleaned = _XML_DOCTYPE.sub("", text)
        cleaned = _XML_ENTITY.sub("", cleaned)
        cleaned = _XML_COMMENT.sub("", cleaned)

        def _cdata_repl(match: re.Match) -> str:
            masked = self.mask_string(match.group(1).strip())
            return masked.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

        cleaned = _XML_CDATA.sub(_cdata_repl, cleaned)
        try:
            root = ET.fromstring(cleaned)
        except ET.ParseError:
            return "<masked:malformed-xml>"
        self._mask_xml_element(root)
        return ET.tostring(root, encoding="unicode")

    def _mask_xml_element(self, elem: ET.Element, in_kept_bean: bool = False):
        local_tag = elem.tag.rsplit("}", 1)[-1]
        local_tag_lower = local_tag.lower()
        child_in_kept_bean = False
        if local_tag_lower == "bean":
            for attr_name, attr_val in elem.attrib.items():
                if attr_name.rsplit("}", 1)[-1].lower() == "class":
                    stripped = attr_val.strip()
                    if stripped and self.is_kept_class(stripped.replace(".", "/")):
                        child_in_kept_bean = True
                    break
        new_attrib: dict[str, str] = {}
        for attr_name, attr_val in elem.attrib.items():
            local_attr = attr_name.rsplit("}", 1)[-1].lower()
            if local_attr in _XML_CLASS_ATTRS or local_attr.endswith(("class", "type")):
                new_attrib[attr_name] = self._mask_xml_class_value(attr_val)
            elif local_attr in _XML_ID_ATTRS:
                if local_tag_lower == "property" and local_attr == "name" and in_kept_bean:
                    new_attrib[attr_name] = attr_val if _XML_IDENT.fullmatch(attr_val) else self.mask_string(attr_val)
                elif attr_val.strip():
                    new_attrib[attr_name] = self._ensure_config_key(attr_val.strip())
                else:
                    new_attrib[attr_name] = "<string:empty>"
            else:
                new_attrib[attr_name] = self.mask_string(attr_val)
        elem.attrib.clear()
        elem.attrib.update(new_attrib)
        if elem.text and elem.text.strip():
            raw = elem.text.strip()
            if local_tag_lower in _XML_CLASS_TAGS:
                elem.text = self._mask_xml_class_value(raw)
            elif raw.startswith("<string:") and raw.endswith(">"):
                elem.text = raw
            else:
                elem.text = self.mask_string(raw)
        for child in elem:
            self._mask_xml_element(child, in_kept_bean=child_in_kept_bean)
            if child.tail and child.tail.strip():
                child.tail = self.mask_string(child.tail.strip())

    def _mask_xml_class_value(self, raw: str) -> str:
        stripped = raw.strip()
        if not stripped:
            return "<string:empty>"
        if "." in stripped or "/" in stripped:
            internal = stripped.replace(".", "/")
            if self.is_kept_class(internal):
                return stripped
            if not any(ch.isspace() for ch in stripped) and _INTERNAL_OR_NESTED.fullmatch(internal):
                return self.mask_class(internal, dotted=True)
        return self.mask_string(stripped)

    def _mask_json(self, text: str) -> str:
        try:
            parsed = json.loads(text)
        except ValueError:
            return "<masked:malformed-json>"
        masked = self._mask_json_value(parsed, "")
        return json.dumps(masked, ensure_ascii=False, indent=2)

    def _mask_json_value(self, value: Any, prefix: str) -> Any:
        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                mk = self.mask_config_segment(path, str(k))
                out[mk] = self._mask_json_value(v, path)
            return out
        if isinstance(value, list):
            return [self._mask_json_value(item, prefix) for item in value]
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, (int, float)):
            return self.mask_number(value)
        if isinstance(value, str):
            return self.mask_string(value)
        return "<masked>"

    # ---- output scrubbing & input unscrubbing (sections 3 & 5.1) ----------------------------------------

    def _shield_public_coords(self, text: str) -> tuple[str, list[tuple[str, str]]]:
        if self._public_coords_re is None:
            return text, []
        sentinel = "\x00#"
        while sentinel in text:
            sentinel += "#"
        saved: list[tuple[str, str]] = []

        def repl(match: re.Match) -> str:
            placeholder = f"{sentinel}{len(saved)}\x00"
            saved.append((placeholder, match.group(0)))
            return placeholder

        return self._public_coords_re.sub(repl, text), saved

    @staticmethod
    def _restore_shielded(text: str, saved: list[tuple[str, str]]) -> str:
        for placeholder, original in saved:
            text = text.replace(placeholder, original)
        return text

    def scrub_text(self, text: str) -> str:
        """Rewrite any application class, member, package, jar or resource name in ``text``."""
        if not text:
            return text
        out = text
        # 0. Replace application / first-party component purls before name-run scrubbing.
        if self._scrub_purls_re is not None:
            out = self._scrub_purls_re.sub(lambda m: self._scrub_purl_map[m.group(0)], out)
        # 0b. Keep known public coordinates (e.g. published: differs or vulnerable unverified jars) intact.
        out, shielded = self._shield_public_coords(out)
        # 1. Replace class file paths like com/acme/App.class before general path/name matching.
        if self._scrub_class_path_re is not None:
            out = self._scrub_class_path_re.sub(lambda m: self.classes[m.group(0)[:-6]] + ".class", out)
        # 2. Replace application jar / archive filenames.
        if self._scrub_jars_re is not None:
            out = self._scrub_jars_re.sub(lambda m: self.jars[m.group(0)], out)
        # 3. Replace non-well-known application resource paths.
        if self._scrub_res_re is not None:
            out = self._scrub_res_re.sub(lambda m: self.resources[m.group(0)], out)
        # 4. Replace JVM descriptors L...; only where a descriptor can legally appear.
        out = self._scrub_descriptors_in_text(out)
        # 5. Replace name-like runs (dotted, slashed, with optional $nested and .member).
        out = _NAME_RUN_RE.sub(self._scrub_name_run, out)
        return self._restore_shielded(out, shielded)

    def _is_known_app_internal(self, internal: str) -> bool:
        if internal in self.classes:
            return True
        parts = internal.split("/")
        for cut in range(len(parts) - 1, 0, -1):
            if "/".join(parts[:cut]) in self.packages:
                return True
        return False

    def _scrub_descriptors_in_text(self, text: str) -> str:
        def repl_strict(match: re.Match) -> str:
            inner = match.group(1)
            if _CLASS_TOKEN_FULL.fullmatch(inner) and inner not in self.classes:
                return match.group(0)
            return f"L{self.mask_class(inner)};"

        if _is_descriptor_or_signature(text):
            if _FIELD_DESCRIPTOR_FULL.fullmatch(text) and not text.startswith("[") and "/" not in text:
                inner = text[1:-1]
                if inner not in self.classes:
                    return text
            return _TEXT_DESCRIPTOR_CLASS.sub(repl_strict, text)

        out = _METHOD_DESCRIPTOR_IN_TEXT.sub(
            lambda m: _TEXT_DESCRIPTOR_CLASS.sub(repl_strict, m.group(0)),
            text,
        )

        def repl_elem(match: re.Match) -> str:
            inner = match.group(1)
            if _CLASS_TOKEN_FULL.fullmatch(inner) and inner not in self.classes:
                return match.group(0)
            preceded_by_bracket = match.start() > 0 and out[match.start() - 1] == "["
            if "/" in inner or preceded_by_bracket or inner in self.classes:
                return f"L{self.mask_class(inner)};"
            return match.group(0)

        out = _DESCRIPTOR_ELEM_IN_TEXT.sub(repl_elem, out)

        def repl_known(match: re.Match) -> str:
            inner = match.group(1)
            if self._is_known_app_internal(inner):
                return f"L{self.mask_class(inner)};"
            return match.group(0)

        return _DESCRIPTOR_KNOWN_IN_TEXT.sub(repl_known, out)

    def _scrub_name_run(self, match: re.Match) -> str:
        run = match.group(0)
        # Fast path: skip pure digits, URLs or already-masked tokens.
        if run[0].isdigit():
            return run
        sep = "/" if "/" in run and "." not in run else "."
        # Check exact class match (dotted or slashed).
        internal = run.replace(".", "/")
        if internal in self.classes:
            return self.classes[internal]
        if internal in self.packages:
            return self.packages[internal]
        # Check <class>.<member> (e.g. com.acme.Foo.secretMethod or com.acme.Foo.secretField).
        if "." in run:
            head, tail = run.rsplit(".", 1)
            head_internal = head.replace(".", "/")
            if head_internal in self.classes:
                cls_tok = self.classes[head_internal]
                if tail == "class":
                    return f"{cls_tok}.class"
                mem_tok = self._mask_any_member(head_internal, tail)
                return f"{cls_tok}.{mem_tok}"
            # Check longest application class prefix (e.g. com.acme.Outer.Inner or com.acme.Foo.bar.baz)
            parts = run.split(".")
            for cut in range(len(parts) - 1, 0, -1):
                cand = "/".join(parts[:cut])
                if cand in self.classes:
                    cls_tok = self.classes[cand]
                    if cut == len(parts) - 1:
                        return f"{cls_tok}.{self._mask_any_member(cand, parts[-1])}"
                    return f"{cls_tok}.<masked>"
        # Check longest application-only package prefix (covers unseen classes under app packages).
        parts = internal.split("/")
        for cut in range(len(parts), 0, -1):
            pkg = "/".join(parts[:cut])
            if pkg in self.packages:
                if cut == len(parts):
                    return self.packages[pkg]
                # Something under an application-only package: mask the whole class/path!
                return self._ensure_class(internal)
        # Check trailing dot on a package prefix (e.g. "com.acme.")
        if sep == "." and run.endswith("."):
            trimmed = internal.rstrip("/")
            if trimmed in self.packages:
                return self.packages[trimmed] + "."
        return run

    def _mask_any_member(self, internal_class: str, member: str) -> str:
        if member in ("<init>", "<clinit>", "serialVersionUID"):
            return member
        if member in (self.methods.get(internal_class) or ()):
            return self.methods[internal_class][member]
        if member in (self.fields.get(internal_class) or ()):
            return self.fields[internal_class][member]
        if member in CALLBACK_METHODS:
            return member
        return self._ensure_method(internal_class, member)

    def scrub_chain_step(self, step: dict, prev_real_class: str | None = None) -> dict:
        """Scrub a single reachability chain step with knowledge of its real class."""
        real_dotted = step.get("class") or ""
        real_internal = real_dotted.replace(".", "/")
        is_masked = not self.is_kept_class(real_internal)
        out = dict(step)
        if real_dotted:
            out["class"] = self.mask_class(real_internal, dotted=True)
        if "in" in out and isinstance(out["in"], str):
            out["in"] = self.scrub_text(out["in"])
        if "unit" in out and isinstance(out["unit"], str):
            out["unit"] = self.scrub_text(out["unit"])
        if "also_in" in out and isinstance(out["also_in"], list):
            out["also_in"] = [self.scrub_text(x) for x in out["also_in"]]
        if "how" in out and isinstance(out["how"], str):
            out["how"] = self._scrub_how(out["how"], real_internal, is_masked, prev_real_class)
        return out

    def _scrub_how(self, how: str, target_internal: str, target_masked: bool,
                   prev_real_class: str | None) -> str:
        # Handle reachability._uses / _listed_members / literals / names / resources / dispatched.
        # Split off optional multi-copy suffix first.
        suffix = ""
        marker = ", in its copy"
        if marker in how:
            head, _, tail = how.partition(marker)
            how = head
            suffix = marker + self.scrub_text(tail)

        # 1. "its class literal (SimpleName.class) is taken"
        if how.startswith("its class literal (") and how.endswith(".class) is taken"):
            shown = self.mask_class(target_internal, dotted=True).rsplit(".", 1)[-1]
            return f"its class literal ({shown}.class) is taken{suffix}"

        # 2. 'is named by its string constant "..."'
        if how.startswith('is named by its string constant "') and how.endswith('"'):
            inner = how[len('is named by its string constant "'):-1]
            return f'is named by its string constant "{self.mask_string(inner)}"{suffix}'

        # 3. 'is named in <jar>!/<resource>, which it reads by the name "..."'
        m_res = re.match(r'^is named in (.+), which it reads by the name "(.+)"$', how)
        if m_res:
            where = self.scrub_text(m_res.group(1))
            read_as = self.mask_resource_path(m_res.group(2)) if m_res.group(2) in self.resources else (
                self.mask_string(m_res.group(2)))
            return f'is named in {where}, which it reads by the name "{read_as}"{suffix}'

        # 4. 'its name is inferred from its string constant...'
        if how.startswith("its name is inferred from its string constant"):
            scrubbed = re.sub(r'"([^"]*)"', lambda m: f'"{self.mask_string(m.group(1))}"', how)
            return scrubbed + suffix

        # 5. 'is registered as its implementation in ...'
        if how.startswith("is registered as its implementation in "):
            where = self.scrub_text(how[len("is registered as its implementation in "):])
            return f"is registered as its implementation in {where}{suffix}"

        # 6. lambda / method handle: "makes a lambda or method reference of its ..." / "loads a method handle of its ..."
        for prefix in ("makes a lambda or method reference of its ", "loads a method handle of its "):
            if how.startswith(prefix):
                rest = how[len(prefix):]
                for tail_marker in (", which runs when", "; no call of it is seen"):
                    if tail_marker in rest:
                        mem_part, _, end_part = rest.partition(tail_marker)
                        return prefix + self._scrub_member_list(mem_part, target_internal, target_masked) + tail_marker + end_part + suffix
                return prefix + self._scrub_member_list(rest, target_internal, target_masked) + suffix

        # 7. _dispatched: "calls OwnerSimple.method through dispatch, which this subtype overrides; ..."
        if how.startswith("calls ") and " through dispatch, which this subtype overrides" in how:
            # Simple class names in _dispatched cannot be safely attributed without the full hierarchy:
            # replace them when target or caller is masked so no application simple name leaks.
            prev_masked = bool(prev_real_class and not self.is_kept_class(prev_real_class))
            if target_masked or prev_masked:
                return f"calls <masked> through dispatch, which this subtype overrides{suffix}"
            return self.scrub_text(how) + suffix

        # 8. _uses: semicolon-separated clauses: "creates it", "calls a, b and N more", "uses its field(s) x, y"
        if target_masked:
            clauses = []
            for clause in how.split("; "):
                if clause in ("creates it", "calls its constructor", "extends it", "implements it", "refers to it"):
                    clauses.append(clause)
                elif clause.startswith("calls "):
                    clauses.append("calls " + self._scrub_member_list(clause[6:], target_internal, True, kind="method"))
                elif clause.startswith("uses its fields "):
                    clauses.append("uses its fields " + self._scrub_member_list(clause[16:], target_internal, True, kind="field"))
                elif clause.startswith("uses its field "):
                    clauses.append("uses its field " + self._scrub_member_list(clause[15:], target_internal, True, kind="field"))
                else:
                    # Unattributable text on a masked step must not carry an application member name through.
                    clauses.append("refers to it")
            return "; ".join(clauses) + suffix

        return self.scrub_text(how) + suffix

    def _scrub_member_list(self, text: str, internal_class: str, is_masked: bool, kind: str = "any") -> str:
        if not is_masked:
            return self.scrub_text(text)
        # Handles "foo, bar and 2 more" or "foo(), constructor"
        tail = ""
        m_more = re.search(r"( and \d+ more)$", text)
        if m_more:
            tail = m_more.group(1)
            text = text[:m_more.start()]
        items = []
        for raw in text.split(", "):
            part = raw.strip()
            if part == "constructor":
                items.append("constructor")
                continue
            has_parens = part.endswith("()")
            bare = part[:-2] if has_parens else part
            if kind == "method" or has_parens:
                tok = self.mask_method_name(internal_class, bare)
            elif kind == "field":
                tok = self.mask_field_name(internal_class, bare)
            else:
                tok = self._mask_any_member(internal_class, bare)
            items.append(f"{tok}()" if has_parens else tok)
        return ", ".join(items) + tail

    def scrub_reachability(self, reach: dict | None) -> dict | None:
        if not isinstance(reach, dict):
            return reach
        out = dict(reach)
        if isinstance(out.get("application"), str):
            out["application"] = self.scrub_text(out["application"])
        if isinstance(out.get("target"), str):
            out["target"] = self.mask_class(out["target"].replace(".", "/"), dotted=True)
        for key in ("targets", "shadowed_targets", "constants_only_targets", "serializable_targets"):
            if isinstance(out.get(key), list):
                out[key] = [self.mask_class(c.replace(".", "/"), dotted=True) for c in out[key]]
        if isinstance(out.get("reached"), list):
            out["reached"] = [
                {**item, "class": self.mask_class(item["class"].replace(".", "/"), dotted=True)}
                if isinstance(item, dict) and isinstance(item.get("class"), str) else item
                for item in out["reached"]
            ]
        if isinstance(out.get("chain"), list):
            scrubbed_chain = []
            prev_cls: str | None = None
            for step in out["chain"]:
                if isinstance(step, dict):
                    scrubbed_chain.append(self.scrub_chain_step(step, prev_cls))
                    prev_cls = (step.get("class") or "").replace(".", "/") or None
                else:
                    scrubbed_chain.append(step)
            out["chain"] = scrubbed_chain
        if isinstance(out.get("entry"), dict):
            entry = dict(out["entry"])
            if isinstance(entry.get("class"), str):
                entry["class"] = self.mask_class(entry["class"].replace(".", "/"), dotted=True)
            if isinstance(entry.get("in"), str):
                entry["in"] = self.scrub_text(entry["in"])
            if isinstance(entry.get("inferred_from"), str):
                entry["inferred_from"] = self.scrub_text(entry["inferred_from"])
            out["entry"] = entry
        if isinstance(out.get("applications"), dict):
            apps = dict(out["applications"])
            for k in ("with_path", "without_path"):
                if isinstance(apps.get(k), list):
                    apps[k] = [self.scrub_text(a) for a in apps[k]]
            if isinstance(apps.get("not_searched"), list):
                apps["not_searched"] = [
                    {**x, "application": self.scrub_text(x["application"])} if isinstance(x, dict) and "application" in x else x
                    for x in apps["not_searched"]
                ]
            out["applications"] = apps
        if isinstance(out.get("if_created"), dict):
            ic = dict(out["if_created"])
            if isinstance(ic.get("target"), str):
                ic["target"] = self.mask_class(ic["target"].replace(".", "/"), dotted=True)
            if isinstance(ic.get("application"), str):
                ic["application"] = self.scrub_text(ic["application"])
            if isinstance(ic.get("assumes"), list):
                ic["assumes"] = [
                    [self.mask_class(c.replace(".", "/"), dotted=True) for c in group]
                    for group in ic["assumes"]
                ]
            if isinstance(ic.get("chain"), list):
                ic_chain = []
                prev_cls = None
                for step in ic["chain"]:
                    ic_chain.append(self.scrub_chain_step(step, prev_cls))
                    prev_cls = (step.get("class") or "").replace(".", "/") or None
                ic["chain"] = ic_chain
            if isinstance(ic.get("entry"), dict):
                e = dict(ic["entry"])
                if isinstance(e.get("class"), str):
                    e["class"] = self.mask_class(e["class"].replace(".", "/"), dotted=True)
                if isinstance(e.get("in"), str):
                    e["in"] = self.scrub_text(e["in"])
                if isinstance(e.get("inferred_from"), str):
                    e["inferred_from"] = self.scrub_text(e["inferred_from"])
                ic["entry"] = e
            out["if_created"] = ic
        if isinstance(out.get("text"), str):
            out["text"] = self.scrub_text(out["text"])
        return out

    def scrub_value(self, value: Any) -> Any:
        """Recursively scrub a JSON-serializable tool response."""
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, list):
            return [self.scrub_value(item) for item in value]
        if isinstance(value, dict):
            return {k: self.scrub_value(v) for k, v in value.items()}
        return value

    # ---- unscrubbing (tokens -> real names) -------------------------------------------------------------

    def unscrub_class(self, text: str) -> str:
        """Unscrub a class argument (``C1`` -> ``com/acme/App``, or dotted/slashed kept name)."""
        cleaned = text.strip()
        if _CLASS_TOKEN_FULL.fullmatch(cleaned):
            real = self._rev_classes.get(cleaned)
            if real is None:
                raise UnknownToken(f"unknown class token {cleaned!r}")
            return real
        return self.unscrub_text(cleaned).replace(".", "/")

    def unscrub_method(self, real_internal_class: str, method_name: str) -> str:
        """Unscrub a method name in the context of ``real_internal_class``."""
        cleaned = method_name.strip()
        if _METHOD_TOKEN_FULL.fullmatch(cleaned):
            real = (self._rev_methods.get(real_internal_class) or {}).get(cleaned)
            if real is None:
                raise UnknownToken(f"unknown method token {cleaned!r} for class")
            return real
        return cleaned

    def unscrub_descriptor(self, descriptor: str) -> str:
        """Unscrub class tokens inside a JVM descriptor (e.g. ``(LC1;)V`` -> ``(Lcom/acme/App;)V``)."""
        return self._unscrub_descriptors_in_text(descriptor)

    def _unscrub_descriptors_in_text(self, text: str) -> str:
        def repl(match: re.Match) -> str:
            token = match.group(1)
            if _CLASS_TOKEN_FULL.fullmatch(token):
                return f"L{self._resolve_class_token(token)};"
            return match.group(0)

        if _is_descriptor_or_signature(text):
            return _TEXT_DESCRIPTOR_CLASS.sub(repl, text)
        out = _METHOD_DESCRIPTOR_IN_TEXT.sub(
            lambda m: _TEXT_DESCRIPTOR_CLASS.sub(repl, m.group(0)),
            text,
        )
        return _DESCRIPTOR_ELEM_IN_TEXT.sub(repl, out)

    def _iter_descriptor_tokens_in_text(self, text: str) -> list[str]:
        tokens: list[str] = []
        if _is_descriptor_or_signature(text):
            for m in _TEXT_DESCRIPTOR_CLASS.finditer(text):
                if _CLASS_TOKEN_FULL.fullmatch(m.group(1)):
                    tokens.append(m.group(1))
            return tokens
        for m_desc in _METHOD_DESCRIPTOR_IN_TEXT.finditer(text):
            for m in _TEXT_DESCRIPTOR_CLASS.finditer(m_desc.group(0)):
                if _CLASS_TOKEN_FULL.fullmatch(m.group(1)):
                    tokens.append(m.group(1))
        for m in _DESCRIPTOR_ELEM_IN_TEXT.finditer(text):
            if _CLASS_TOKEN_FULL.fullmatch(m.group(1)):
                tokens.append(m.group(1))
        return tokens

    def unscrub_resource(self, resource: str) -> str:
        cleaned = resource.strip()
        if "!/" in cleaned:
            unit_part, _, res_part = cleaned.partition("!/")
            return f"{self.unscrub_text(unit_part)}!/{self.unscrub_resource(res_part)}"
        if _RESOURCE_TOKEN_FULL.fullmatch(cleaned):
            real = self._rev_resources.get(cleaned)
            if real is None:
                raise UnknownToken(f"unknown resource token {cleaned!r}")
            return real
        return self.unscrub_text(cleaned)

    def unscrub_text(self, text: str) -> str:
        """Replace tokens in an arbitrary string argument; raises UnknownToken on any unknown token."""
        if not text:
            return text
        out = self._unscrub_descriptors_in_text(text)
        # C<n>.m<k> or C<n>.f<k>
        out = _CLASS_MEMBER_TOKEN_RE.sub(self._replace_class_member_token, out)
        # Jar tokens: J<n>.<ext>
        out = _JAR_TOKEN_RE.sub(self._replace_jar_token, out)
        # Resource tokens: R<n>.<ext>
        out = _RES_TOKEN_RE.sub(self._replace_resource_token, out)
        # Standalone C<n>, P<n>, K<n>
        out = _SIMPLE_TOKEN_RE.sub(self._replace_simple_token, out)
        return out

    def _resolve_class_token(self, token: str) -> str:
        real = self._rev_classes.get(token)
        if real is None:
            raise UnknownToken(f"unknown class token {token!r}")
        return real

    def _replace_class_member_token(self, match: re.Match) -> str:
        cls_tok, mem_tok = match.group(1), match.group(2)
        real_cls = self._resolve_class_token(cls_tok)
        if mem_tok.startswith("m"):
            real_mem = (self._rev_methods.get(real_cls) or {}).get(mem_tok)
            if real_mem is None:
                raise UnknownToken(f"unknown method token {cls_tok}.{mem_tok}")
        else:
            real_mem = (self._rev_fields.get(real_cls) or {}).get(mem_tok)
            if real_mem is None:
                raise UnknownToken(f"unknown field token {cls_tok}.{mem_tok}")
        return f"{real_cls.replace('/', '.')}.{real_mem}"

    def _replace_jar_token(self, match: re.Match) -> str:
        tok = match.group(0)
        real = self._rev_jars.get(tok)
        if real is None:
            raise UnknownToken(f"unknown jar token {tok!r}")
        return real

    def _replace_resource_token(self, match: re.Match) -> str:
        tok = match.group(0)
        real = self._rev_resources.get(tok)
        if real is None:
            raise UnknownToken(f"unknown resource token {tok!r}")
        return real

    def _replace_simple_token(self, match: re.Match) -> str:
        tok = match.group(0)
        prefix = tok[0]
        if prefix == "C":
            real = self._rev_classes.get(tok)
            if real is None:
                raise UnknownToken(f"unknown class token {tok!r}")
            return real.replace("/", ".")
        if prefix == "P":
            real = self._rev_packages.get(tok)
            if real is None:
                raise UnknownToken(f"unknown package token {tok!r}")
            return real.replace("/", ".")
        if prefix == "K":
            real = self._rev_config_keys.get(tok)
            if real is None:
                raise UnknownToken(f"unknown config key token {tok!r}")
            return real
        return tok

    def collect_unscrubbed_pairs(self, value: Any) -> list[tuple[str, str]]:
        """Collect ``(real_value, original_token)`` pairs for known tokens present in call arguments."""
        pairs: dict[str, str] = {}
        seen_classes: set[str] = set()
        bare_members: set[str] = set()

        def note(real: str, tok: str):
            if real and real != tok and real not in pairs:
                pairs[real] = tok

        def walk(obj: Any):
            if isinstance(obj, str):
                s = obj.strip()
                if not s:
                    return
                for tok in self._iter_descriptor_tokens_in_text(s):
                    if tok in self._rev_classes:
                        real = self._rev_classes[tok]
                        seen_classes.add(real)
                        note(real, tok)
                        note(real.replace("/", "."), tok)
                for m in _CLASS_MEMBER_TOKEN_RE.finditer(s):
                    cls_tok, mem_tok = m.group(1), m.group(2)
                    real_cls = self._rev_classes.get(cls_tok)
                    if real_cls is None:
                        continue
                    seen_classes.add(real_cls)
                    dotted = real_cls.replace("/", ".")
                    note(dotted, cls_tok)
                    note(real_cls, cls_tok)
                    table = self._rev_methods if mem_tok.startswith("m") else self._rev_fields
                    real_mem = (table.get(real_cls) or {}).get(mem_tok)
                    if real_mem:
                        note(f"{dotted}.{real_mem}", f"{cls_tok}.{mem_tok}")
                        note(real_mem, mem_tok)
                for m in _JAR_TOKEN_RE.finditer(s):
                    tok = m.group(0)
                    real = self._rev_jars.get(tok)
                    if real:
                        note(real, tok)
                for m in _RES_TOKEN_RE.finditer(s):
                    tok = m.group(0)
                    real = self._rev_resources.get(tok)
                    if real:
                        note(real, tok)
                for m in _SIMPLE_TOKEN_RE.finditer(s):
                    tok = m.group(0)
                    prefix = tok[0]
                    if prefix == "C" and tok in self._rev_classes:
                        real = self._rev_classes[tok]
                        seen_classes.add(real)
                        note(real.replace("/", "."), tok)
                        note(real, tok)
                    elif prefix == "P" and tok in self._rev_packages:
                        real = self._rev_packages[tok]
                        note(real.replace("/", "."), tok)
                        note(real, tok)
                    elif prefix == "K" and tok in self._rev_config_keys:
                        real_k = self._rev_config_keys[tok]
                        note(real_k, tok)
                        if "." in real_k:
                            note(real_k.replace(".", "/"), tok)
                if _METHOD_TOKEN_FULL.fullmatch(s) or _FIELD_TOKEN_FULL.fullmatch(s):
                    bare_members.add(s)
                # Also record the whole unscrubbed string if it expanded cleanly (e.g. a masked purl).
                try:
                    expanded = self.unscrub_text(s)
                except UnknownToken:
                    expanded = s
                if expanded != s:
                    note(expanded, s)
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    walk(k)
                    walk(v)
            elif isinstance(obj, (list, tuple, set)):
                for item in obj:
                    walk(item)

        walk(value)
        if bare_members and seen_classes:
            for real_cls in seen_classes:
                for mem_tok in bare_members:
                    table = self._rev_methods if mem_tok.startswith("m") else self._rev_fields
                    real_mem = (table.get(real_cls) or {}).get(mem_tok)
                    if real_mem:
                        note(real_mem, mem_tok)
        return sorted(pairs.items(), key=lambda kv: len(kv[0]), reverse=True)

    def scrub_error_text(self, text: str, unscrubbed: Iterable[tuple[str, str]] = ()) -> str:
        """Scrub a refusal or error message so no application name, path or config key leaks."""
        if not text:
            return text
        out = text
        # 1. Replace the call's own (real, token) pairs first, before any other step can split a real name.
        ordered_pairs = sorted(
            ((real, tok) for real, tok in unscrubbed if real and real != tok),
            key=lambda kv: len(kv[0]),
            reverse=True,
        )
        for real, tok in ordered_pairs:
            out = _replace_bounded(out, real, tok, ignore_case=len(real) >= 2)
        # 2. Standard full-name/purl/jar/resource/class-path/descriptor scrubbing.
        out = self.scrub_text(out)
        # 3. Fallback sweep for application config keys, simple class names, and bare member names that
        #    may appear inside unexpected exception messages without having come from call arguments.
        out, shielded = self._shield_public_coords(out)
        fallback: dict[str, str] = {}
        for real, tok in self.config_keys.items():
            if len(real) >= 3 and real.lower() not in _ERROR_SAFE_WORDS:
                fallback.setdefault(real, tok)
        for internal, tok in self.classes.items():
            simple = internal.rsplit("/", 1)[-1]
            if len(simple) >= 3 and simple.lower() not in _ERROR_SAFE_WORDS:
                fallback.setdefault(simple, tok)
            if "$" in simple:
                for part in simple.split("$"):
                    if len(part) >= 3 and part.lower() not in _ERROR_SAFE_WORDS:
                        fallback.setdefault(part, tok)
        for members in self.methods.values():
            for real_m in members:
                if len(real_m) >= 3 and real_m.lower() not in _ERROR_SAFE_WORDS:
                    fallback.setdefault(real_m, "<masked>")
        for members in self.fields.values():
            for real_f in members:
                if len(real_f) >= 3 and real_f.lower() not in _ERROR_SAFE_WORDS:
                    fallback.setdefault(real_f, "<masked>")
        for real, repl in sorted(fallback.items(), key=lambda kv: len(kv[0]), reverse=True):
            if real in out:
                out = _replace_bounded(out, real, repl, ignore_case=False)
        return self._restore_shielded(out, shielded)


def _replace_bounded(text: str, needle: str, replacement: str, *, ignore_case: bool) -> str:
    prefix = r"(?<![\w$])" if (needle[0].isalnum() or needle[0] in "_$") else ""
    suffix = r"(?![\w$])" if (needle[-1].isalnum() or needle[-1] in "_$") else ""
    flags = re.IGNORECASE if ignore_case else 0
    return re.sub(prefix + re.escape(needle) + suffix, lambda _: replacement, text, flags=flags)


_ERROR_SAFE_WORDS = frozenset({
    "access", "affect", "affects", "all", "allows", "among", "and", "are", "ask", "aspect",
    "available", "below", "binwitness", "but", "call", "can", "candidate", "candidates", "cannot",
    "chain", "checked", "choose", "class", "code", "component", "components", "config", "contain",
    "contains", "could", "descriptor", "directory", "does", "each", "enable", "entry", "error",
    "evidence", "exist", "fact", "failed", "file", "files", "find", "finding", "findings", "for",
    "from", "full", "get", "give", "has", "have", "higher", "input", "instruction", "into", "jar",
    "jars", "json", "keep", "kept", "key", "level", "levels", "library", "limit", "line", "list",
    "local", "lookup", "lookups", "masked", "match", "matches", "max", "maximum", "may", "mcp",
    "method", "missing", "more", "must", "name", "names", "need", "needs", "none", "non", "not",
    "object", "offset", "one", "only", "open", "other", "out", "overload", "part", "pass", "path",
    "paths", "positive", "potential", "purl", "range", "read", "reason", "record", "ref",
    "required", "requires", "resource", "resources", "result", "results", "review", "reviews",
    "root", "roots", "run", "running", "runs", "scan", "scans", "search", "server", "set",
    "severity", "show", "shows", "start", "state", "status", "still", "store", "string", "target",
    "targets", "text", "that", "the", "them", "these", "this", "time", "token", "tool", "type",
    "unexpected", "unknown", "unreadable", "unsure", "use", "valid", "value", "verdict", "version",
    "vuln", "when", "which", "with", "yes",
})

_INTERNAL_OR_NESTED = re.compile(r"[^.;\[/\s]+(?:/[^.;\[/\s]+)*")
_NAME_RUN_RE = re.compile(r"(?<![\w$/])(?:[^\W\d]|\$)[\w$]*(?:[./][\w$]+)*(?![\w$/])")
_CLASS_TOKEN_FULL = re.compile(r"^C[0-9]+$")
_METHOD_TOKEN_FULL = re.compile(r"^m[0-9]+$")
_FIELD_TOKEN_FULL = re.compile(r"^f[0-9]+$")
_RESOURCE_TOKEN_FULL = re.compile(r"^R[0-9]+\.[a-z0-9]+$")
_CLASS_MEMBER_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_$])(C[0-9]+)\.([mf][0-9]+)(?![A-Za-z0-9_$])")
_JAR_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_$\-])J[0-9]+\.(?:jar|war|ear|zip|hpi|jpi|aar|nar|kar)(?![A-Za-z0-9_$\-])")
_RES_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_$\-])R[0-9]+\.[a-z0-9]+(?![A-Za-z0-9_$\-])")
_SIMPLE_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_$\-])(?:C|P|K)[0-9]+(?![A-Za-z0-9_$\-])")


def _find_kv_sep(line: str) -> int:
    for idx, ch in enumerate(line):
        if ch in ("=", ":") and (idx == 0 or line[idx - 1] != "\\"):
            return idx
    return -1


def _strip_yaml_comment(line: str) -> str:
    in_single = in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (idx == 0 or line[idx - 1] != "\\"):
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _find_yaml_colon(body: str) -> int:
    in_single = in_double = False
    for idx, ch in enumerate(body):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (idx == 0 or body[idx - 1] != "\\"):
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(body) or body[idx + 1].isspace():
                return idx
    return -1


# ---- deterministic names.json builder -------------------------------------------------------------------

def build_masker(
    application_classes: set[str],
    library_packages: set[str],
    disassembled_classes: Iterable[disassembly.DisassembledClass],
    application_jars: set[str],
    resource_entries: Iterable[tuple[str, str]],   # (logical_path, text_content)
    extra_classes: Iterable[str] = (),
    application_purls: Iterable[str] = (),
) -> Masker:
    """Build a deterministic :class:`Masker` for a code store, ordered by SHA-256 of each real name."""
    app_classes = frozenset(application_classes)
    lib_pkgs = frozenset(library_packages)

    lib_prefixes = set(_PLATFORM_ROOTS)
    for pkg in lib_pkgs:
        lib_prefixes.update(_package_prefixes(pkg))

    def is_kept(internal_name: str) -> bool:
        if internal_name in app_classes:
            return False
        if internal_name.startswith(PLATFORM_PREFIXES):
            return True
        pkg = _package_of(internal_name)
        return bool(pkg and pkg in lib_pkgs)

    masked_classes: set[str] = set(app_classes)
    # class -> set of method names to mask; class -> set of field names to mask
    masked_methods: dict[str, set[str]] = {}
    masked_fields: dict[str, set[str]] = {}
    # Track declared private methods on masked classes so private callbacks are masked even if referenced.
    private_methods: dict[str, set[str]] = {}

    def note_class(internal: str):
        if not internal:
            return
        if internal.startswith("["):
            for m in _DESCRIPTOR_CLASS.finditer(internal):
                note_class(m.group(1))
            return
        if not is_kept(internal):
            masked_classes.add(internal)

    def note_descriptor(desc: str):
        for m in _DESCRIPTOR_CLASS.finditer(desc):
            note_class(m.group(1))

    def note_method(owner: str, name: str, flags: int | None = None):
        if not owner or owner.startswith("[") or is_kept(owner):
            return
        note_class(owner)
        if name in ("<init>", "<clinit>"):
            return
        if flags is not None and (flags & classfile.ACC_PRIVATE):
            private_methods.setdefault(owner, set()).add(name)
            masked_methods.setdefault(owner, set()).add(name)
            return
        if name in CALLBACK_METHODS and name not in private_methods.get(owner, ()):
            return
        masked_methods.setdefault(owner, set()).add(name)

    def note_field(owner: str, name: str):
        if not owner or owner.startswith("[") or is_kept(owner):
            return
        note_class(owner)
        if name == "serialVersionUID":
            return
        masked_fields.setdefault(owner, set()).add(name)

    def note_annotation(ann: disassembly.Annotation):
        note_descriptor(ann.type_descriptor)
        inner = ann.type_descriptor[1:-1] if (ann.type_descriptor.startswith("L")
                                              and ann.type_descriptor.endswith(";")) else ann.type_descriptor
        for elem_name, elem_val in ann.elements:
            if not is_kept(inner):
                note_method(inner, elem_name)
            note_annotation_value(elem_val)

    def note_annotation_value(val: disassembly.AnnotationValue):
        if val.kind == "enum":
            t_desc, c_name = val.value
            note_descriptor(t_desc)
            inner = t_desc[1:-1] if t_desc.startswith("L") and t_desc.endswith(";") else t_desc
            if not is_kept(inner):
                note_field(inner, c_name)
        elif val.kind == "class":
            note_descriptor(val.value)
        elif val.kind == "annotation":
            note_annotation(val.value)
        elif val.kind == "array":
            for item in val.value:
                note_annotation_value(item)

    def note_constant(cv: disassembly.ConstValue):
        if cv.kind == "class":
            note_class(cv.value)
        elif cv.kind == "method_type":
            note_descriptor(cv.value)
        elif cv.kind == "method_handle":
            h: disassembly.MethodHandle = cv.value
            note_member(h.member)
        elif cv.kind == "dynamic":
            d: disassembly.DynamicConst = cv.value
            note_descriptor(d.descriptor)
            note_member(d.bootstrap.member)
            for a in d.static_args:
                note_constant(a)

    def note_member(ref: disassembly.MemberRef):
        note_class(ref.owner)
        note_descriptor(ref.descriptor)
        if ref.is_field:
            note_field(ref.owner, ref.name)
        else:
            note_method(ref.owner, ref.name)

    for extra in extra_classes:
        note_class(extra)

    # Single pass over disassembled classes so large deliveries never hold every AST in memory at once.
    for cls in disassembled_classes:
        note_class(cls.name)
        if cls.super_name:
            note_class(cls.super_name)
        for iface in cls.interfaces:
            note_class(iface)
        for ann in cls.annotations:
            note_annotation(ann)
        for f in cls.fields:
            note_field(cls.name, f.name)
            note_descriptor(f.descriptor)
            if f.constant_value is not None:
                note_constant(f.constant_value)
            for ann in f.annotations:
                note_annotation(ann)
        for m in cls.methods:
            note_method(cls.name, m.name, m.flags)
            note_descriptor(m.descriptor)
            for ann in m.annotations:
                note_annotation(ann)
            for p_anns in m.parameter_annotations:
                for ann in p_anns:
                    note_annotation(ann)
            for ins in m.instructions:
                op = ins.operand
                if isinstance(op, disassembly.MemberRef):
                    note_member(op)
                elif isinstance(op, disassembly.ConstValue):
                    note_constant(op)
                elif isinstance(op, disassembly.InvokeDynamic):
                    note_descriptor(op.descriptor)
                    note_member(op.bootstrap.member)
                    if op.bootstrap.member.owner != "java/lang/invoke/StringConcatFactory":
                        ret_desc = op.descriptor.rsplit(")", 1)[-1]
                        ret_cls = ret_desc[1:-1] if ret_desc.startswith("L") and ret_desc.endswith(";") else ""
                        if ret_cls:
                            note_method(ret_cls, op.name)
                    for a in op.static_args:
                        note_constant(a)
                elif ins.opcode in ("new", "anewarray", "checkcast", "instanceof"):
                    note_class(op)
                elif ins.opcode == "multianewarray":
                    note_class(op[0])

    # Application-only packages: packages (and parent prefixes) of application classes that hold no library class.
    app_only_pkgs: set[str] = set()
    for cls_name in app_classes:
        pkg = _package_of(cls_name)
        for prefix in _package_prefixes(pkg):
            if prefix not in lib_prefixes:
                app_only_pkgs.add(prefix)

    # Application/first-party component purls: collect their namespaces & artifact names so purls mask cleanly.
    app_purl_list = sorted({p for p in application_purls if isinstance(p, str) and p.startswith("pkg:")},
                           key=_sha256_key)
    purl_parts: list[tuple[str, str, str | None, str, str | None]] = []
    _STD_VER = re.compile(r"^[0-9]+(?:\.[0-9]+)*(?:[.-](?:SNAPSHOT|RELEASE|Final|GA|RC\d*|M\d*|alpha\d*|beta\d*|sp\d*))?$")

    # Collect resource paths and configuration keys from resources so names.json is deterministic up front.
    non_well_known_res: set[str] = set()
    config_keys: set[str] = set()
    for purl in app_purl_list:
        body = purl[4:]
        ver = None
        if "@" in body:
            body, ver = body.rsplit("@", 1)
        segs = body.split("/")
        ptype = segs[0] if segs else "generic"
        ns = "/".join(segs[1:-1]) if len(segs) >= 3 else None
        art = segs[-1] if len(segs) >= 2 else body
        if ns:
            ns_internal = ns.replace(".", "/")
            if ns_internal not in lib_prefixes:
                for prefix in _package_prefixes(ns_internal):
                    if prefix not in lib_prefixes:
                        app_only_pkgs.add(prefix)
            else:
                config_keys.add(ns)
        if art:
            config_keys.add(art)
        if ver and not _STD_VER.fullmatch(ver):
            config_keys.add(ver)
        purl_parts.append((purl, ptype, ns, art, ver))
    for logical_path, text in resource_entries:
        if not is_well_known_resource(logical_path):
            non_well_known_res.add(logical_path)
        lower = logical_path.lower()
        if lower.endswith((".properties", ".ini", ".conf", ".cfg")):
            _collect_properties_keys(text, config_keys, ini_comments=not lower.endswith(".properties"))
        elif lower.endswith((".yml", ".yaml")):
            _collect_yaml_keys(text, config_keys)
        elif lower.endswith(".json"):
            _collect_json_keys(text, config_keys)
        elif lower.endswith(".xml"):
            _collect_xml_keys(text, config_keys, note_class, is_kept)
        elif "meta-inf/services/" in lower or lower.endswith((".imports", ".factories")):
            _collect_service_classes(text, lower.endswith(".factories"), note_class)

    # Deterministic SHA-256 ordering (never alphabetical).
    class_map = {name: f"C{i}" for i, name in enumerate(sorted(masked_classes, key=_sha256_key), 1)}
    pkg_map = {name: f"P{i}" for i, name in enumerate(sorted(app_only_pkgs, key=_sha256_key), 1)}
    method_map = {
        cls_name: {m_name: f"m{i}" for i, m_name in enumerate(sorted(names, key=_sha256_key), 1)}
        for cls_name, names in sorted(masked_methods.items(), key=lambda kv: _sha256_key(kv[0]))
        if names
    }
    field_map = {
        cls_name: {f_name: f"f{i}" for i, f_name in enumerate(sorted(names, key=_sha256_key), 1)}
        for cls_name, names in sorted(masked_fields.items(), key=lambda kv: _sha256_key(kv[0]))
        if names
    }
    jar_map = {
        name: f"J{i}{_archive_extension(name)}"
        for i, name in enumerate(sorted(application_jars, key=_sha256_key), 1)
    }
    res_map = {
        path: f"R{i}{_resource_extension(path)}"
        for i, path in enumerate(sorted(non_well_known_res, key=_sha256_key), 1)
    }
    key_map = {
        key: f"K{i}"
        for i, key in enumerate(sorted(config_keys, key=_sha256_key), 1)
    }
    purl_map: dict[str, str] = {}
    for purl, ptype, ns, art, ver in purl_parts:
        if ns:
            ns_tok = pkg_map.get(ns.replace(".", "/")) or key_map.get(ns) or ns
            art_tok = key_map.get(art, art)
            masked = f"pkg:{ptype}/{ns_tok}/{art_tok}"
        else:
            art_tok = key_map.get(art, art)
            masked = f"pkg:{ptype}/{art_tok}"
        if ver is not None:
            ver_tok = key_map.get(ver, ver)
            masked = f"{masked}@{ver_tok}"
        purl_map[purl] = masked
    return Masker(
        application_classes=app_classes,
        library_packages=lib_pkgs,
        classes=class_map,
        packages=pkg_map,
        methods=method_map,
        fields=field_map,
        jars=jar_map,
        resources=res_map,
        config_keys=key_map,
        purls=purl_map,
    )


def _collect_properties_keys(text: str, keys: set[str], ini_comments: bool):
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "!")) or (ini_comments and stripped.startswith(";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            continue
        sep = _find_kv_sep(stripped)
        if sep > 0:
            key = stripped[:sep].strip()
            first = key.split(".", 1)[0].split("[", 1)[0].strip().lower()
            if key and first not in FRAMEWORK_CONFIG_PREFIXES:
                keys.add(key)


def _collect_yaml_keys(text: str, keys: set[str]):
    stack: list[tuple[int, str]] = []
    block_indent: int | None = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in ("---", "..."):
            stack.clear()
            block_indent = None
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None
        body = _strip_yaml_comment(raw_line).strip()
        if not body:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if body.startswith("- "):
            item = body[2:].strip()
            item_colon = _find_yaml_colon(item) if item and not item.startswith(("'", '"', "{", "[")) else -1
            if item_colon > 0:
                k_clean = item[:item_colon].strip().strip("'\"")
                if k_clean:
                    full_path = ".".join([*(s for _, s in stack), k_clean])
                    if full_path.split(".", 1)[0].lower() not in FRAMEWORK_CONFIG_PREFIXES:
                        keys.add(full_path)
                    stack.append((indent + 2, k_clean))
            continue
        colon = _find_yaml_colon(body)
        if colon > 0:
            key_raw = body[:colon].strip().strip("'\"")
            val_raw = body[colon + 1:].strip()
            full_path = ".".join([*(s for _, s in stack), key_raw])
            if full_path.split(".", 1)[0].lower() not in FRAMEWORK_CONFIG_PREFIXES:
                keys.add(full_path)
            stack.append((indent, key_raw))
            if val_raw in ("|", ">", "|-", ">-", "|+", ">+"):
                block_indent = indent


def _collect_json_keys(text: str, keys: set[str]):
    try:
        parsed = json.loads(text)
    except ValueError:
        return

    def walk(node: Any, prefix: str):
        if isinstance(node, dict):
            for k, v in node.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                if path.split(".", 1)[0].lower() not in FRAMEWORK_CONFIG_PREFIXES:
                    keys.add(path)
                walk(v, path)
        elif isinstance(node, list):
            for item in node:
                walk(item, prefix)

    walk(parsed, "")


def _collect_xml_keys(text: str, keys: set[str], note_class, is_kept):
    cleaned = _XML_DOCTYPE.sub("", text)
    cleaned = _XML_ENTITY.sub("", cleaned)
    cleaned = _XML_COMMENT.sub("", cleaned)
    cleaned = _XML_CDATA.sub("", cleaned)
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError:
        return

    def walk(elem: ET.Element, in_kept_bean: bool = False):
        tag_lower = elem.tag.rsplit("}", 1)[-1].lower()
        child_in_kept_bean = False
        if tag_lower == "bean":
            for attr_name, attr_val in elem.attrib.items():
                if attr_name.rsplit("}", 1)[-1].lower() == "class":
                    stripped = attr_val.strip()
                    if stripped and is_kept(stripped.replace(".", "/")):
                        child_in_kept_bean = True
                    break
        for attr_name, attr_val in elem.attrib.items():
            local_attr = attr_name.rsplit("}", 1)[-1].lower()
            stripped = attr_val.strip()
            if not stripped:
                continue
            if local_attr in _XML_CLASS_ATTRS or local_attr.endswith(("class", "type")):
                if ("." in stripped or "/" in stripped) and not any(ch.isspace() for ch in stripped):
                    internal = stripped.replace(".", "/")
                    if _INTERNAL_OR_NESTED.fullmatch(internal):
                        note_class(internal)
            elif local_attr in _XML_ID_ATTRS:
                if not (tag_lower == "property" and local_attr == "name" and in_kept_bean):
                    keys.add(stripped)
        if elem.text and elem.text.strip() and tag_lower in _XML_CLASS_TAGS:
            raw = elem.text.strip()
            if ("." in raw or "/" in raw) and not any(ch.isspace() for ch in raw):
                internal = raw.replace(".", "/")
                if _INTERNAL_OR_NESTED.fullmatch(internal):
                    note_class(internal)
        for child in elem:
            walk(child, child_in_kept_bean)

    walk(root, False)


def _collect_service_classes(text: str, factories: bool, note_class):
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().rstrip("\\")
        if not line:
            continue
        parts = [p.strip() for p in re.split(r"[=,]", line)] if factories else [line]
        for part in parts:
            if part and ("." in part or "/" in part):
                note_class(part.replace(".", "/"))
