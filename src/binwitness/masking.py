"""Name, literal and resource masking for the ``masked`` MCP code-access level.

At ``masked``, no application class name, member name, literal or configuration value leaves the machine
except by explicit allowlists: platform and library names, framework callback method names, small numeric
constants, safe string literals (format strings, log levels, HTTP methods, charsets, MIME types, crypto
algorithms, date formats) and the words that frameworks define for their configuration. When unsure, mask.
"""
from __future__ import annotations

import base64
import bisect
import functools
import hashlib
import ipaddress
import json
import math
import pkgutil
import re
import secrets
import string
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from types import CodeType
from typing import Any
from urllib.parse import unquote
from xml.parsers import expat

import binwitness
from binwitness import classfile, disassembly
from binwitness.archive import CONFIG_FOLDERS, as_written, printable
from binwitness.places import ARCHIVE_TOKEN, PLACE_TOKEN, Places, archive_suffix
from binwitness.public_names import (
    JAVA_CLASSES, JAVA_EE_PACKAGES, KEY_WORDS, NAMESPACE_WORDS, PLATFORM_PACKAGES, XML_PREFIXES, XML_WORDS,
)

NAMES_FORMAT = 1


def _platform_prefixes() -> tuple[str, ...]:
    prefixes, root = ["java/"], ""      # below which the JVM lets nobody else define a class
    for word in PLATFORM_PACKAGES.split():
        if word.endswith(":"):
            root = word[:-1]
        else:
            prefixes.append(f"{root}/{word}/")
    return tuple(prefixes)


# What the names begin with that are public (never application code unless overridden in an app unit).
PLATFORM_PREFIXES = _platform_prefixes()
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
    ".xml", ".properties", ".yml", ".yaml", ".json", ".conf", ".cfg", ".ini", ".factories", ".imports", ".sh", ".bat", ".cmd", ".ps1",
)

# Names of the frameworks, none that an application chose. They are kept at the classpath root, in WEB-INF, META-INF and
# configuration folders, and are what a client may ask for at ``masked``.
PUBLIC_FILES = frozenset("""
    web.xml web-fragment.xml application.properties application.yml application.yaml bootstrap.properties bootstrap.yml
    bootstrap.yaml log4j.properties log4j.xml log4j2.xml log4j2.properties log4j2.yml log4j2.json log4j2-spring.xml
    logback.xml logback-spring.xml logging.properties shiro.ini applicationcontext.xml struts.xml struts-default.xml
    mybatis-config.xml spring.factories spring.handlers spring.schemas persistence.xml beans.xml faces-config.xml
    ehcache.xml hibernate.cfg.xml quartz.properties jolokia-access.xml manifest.mf ejb-jar.xml context.xml server.xml
    velocity.properties freemarker.properties hazelcast.xml jboss-web.xml jboss-deployment-structure.xml weblogic.xml
    fastjson.properties jackson.properties commons-logging.properties dubbo.properties seata.conf
""".split())
# The same with what many add to them: application-prod.yml. Anything else behind the hyphen may be the client's name.
_FILES_WITH_SUFFIX = {
    "application": ("properties", "yml", "yaml"), "bootstrap": ("properties", "yml", "yaml", "xml"),
    "log4j": ("xml", "properties"), "log4j2": ("xml", "properties", "yml", "yaml", "json"), "logback": ("xml",),
    "applicationcontext": ("xml",), "spring": ("xml",), "struts": ("xml",), "shiro": ("ini",),
    "requirements": ("txt", "in"),
}
_FILE_SUFFIXES = frozenset("""
    dev development test testing uat sit qa stage staging pre prd prod production release local docker k8s kubernetes default
    cloud spring security mvc servlet web dao service jpa jdbc mybatis redis kafka datasource db common base core config context
    sample example demo main all tx aop cache bean beans mq rabbitmq rocketmq dubbo nacos eureka quartz job task shiro swagger
    logging log mail mysql oracle postgresql h2 ssl native
""".split())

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

_XML_START_TAG = re.compile(rb"""<[^\s/>]+((?:\s+[^\s=]+\s*=\s*(?:"[^"]*"|'[^']*'))*)""")
_XML_ATTRIBUTE = re.compile(rb"""\s([^\s=]+)\s*=\s*(?:"[^"]*"|'[^']*')""")
_XML_NAMESPACE_HOST = re.compile(r"(?:https?://|urn:)([^/:\s]+)")
# Who publishes the XML formats found in Java deliveries. A namespace of anyone else may name the client.
_XML_PUBLIC_HOSTS = frozenset({
    "www.springframework.org", "springframework.org", "www.w3.org", "java.sun.com", "xmlns.jcp.org", "jakarta.ee",
    "maven.apache.org", "logging.apache.org", "jakarta.apache.org", "camel.apache.org", "activemq.apache.org", "cxf.apache.org",
    "axis.apache.org", "ant.apache.org", "struts.apache.org", "tomcat.apache.org", "shiro.apache.org",
    "ws.apache.org", "xml.apache.org", "code.alibabatech.com", "dubbo.apache.org", "mybatis.org", "www.hibernate.org",
    "hibernate.org", "www.ehcache.org", "www.eclipse.org", "schemas.xmlsoap.org", "docs.oasis-open.org",
    "www.oasis-open.org", "www.jboss.org", "jboss", "www.osgi.org", "oasis", "www.mulesoft.org", "www.quartz-scheduler.org",
})
# Root elements of the public configuration formats that are written without a namespace.
_XML_PUBLIC_ROOTS = frozenset({
    "beans", "web-app", "web-fragment", "ejb-jar", "application", "persistence", "faces-config", "taglib", "configuration",
    "mapper", "sqlmap", "sqlmapconfig", "hibernate-configuration", "hibernate-mapping", "ehcache", "config", "project",
    "server", "context", "struts", "struts-config", "validators", "job-scheduling-data",
    "generatorconfiguration", "blueprint", "routes", "camelcontext", "definitions", "infinispan", "hazelcast",
    "jboss-web", "jboss-deployment-structure", "weblogic-web-app", "glassfish-web-app", "sun-web-app", "included", "urlrewrite",
    "module", "document", "properties", "tiles-definitions", "decorators",
})
_JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s"{}\[\]:,]+')
_PLACEHOLDER = re.compile(r"<(?:string:[a-z0-9_:\-]+|number|masked(?::[a-z\-]+)?)>")

_XML_ID_ATTRS = frozenset({"id", "name", "ref", "bean"})
_XML_CLASS_ATTRS = frozenset({
    "class", "type", "interface", "parent", "resulttype", "parametertype",
    "oftype", "javatype", "servlet-class", "filter-class", "listener-class",
})
_XML_CLASS_TAGS = frozenset({"servlet-class", "filter-class", "listener-class", "class"})
_XML_CONFIGURED_CLASS = frozenset({"servlet-class", "filter-class"})
_XML_WEB_NAMESPACES = frozenset({
    "http://java.sun.com/xml/ns/j2ee", "http://java.sun.com/xml/ns/javaee", "http://xmlns.jcp.org/xml/ns/javaee",
    "https://jakarta.ee/xml/ns/jakartaee"})
_XML_LOGGERS = frozenset({"logger", "asynclogger", "category"})
_INI_SECTIONS = frozenset({"main", "users", "roles", "urls", "filters", "general", "default", "global"})

# Keys that go on with the name of a logger, which is one name however many dots it has.
_LOGGER_KEYS = re.compile(r"(?:logging\.level|log4j\.(?:logger|category|additivity))(?:\.\[?|\[)(.*?)\]?", re.IGNORECASE)
_KEY_PARTS = re.compile(r"\[[^\]]*\]?|[^\[]+")
# Behind one of these a key goes on with somebody's domain, turned around.
_DOMAINS = frozenset({"com", "org", "net", "cn", "io", "edu", "gov", "me", "top"})
_KEY_DEPTH = 24


class UnknownToken(ValueError):
    """Raised when a caller passes a masking token that does not exist in this store."""


def _sha256_key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


_LINE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")


def lines_of(text: str, keepends: bool = False) -> list[str]:
    """The lines as an editor numbers them: ``str.splitlines`` also ends one at a form feed and at other separators."""
    lines = _LINE.findall(text)
    return lines if keepends else [line.rstrip("\r\n") for line in lines]


def is_well_known_resource(path: str) -> bool:
    """Whether ``path`` keeps its name at ``masked`` (a well-known file name at the classpath root, in WEB-INF,
    META-INF or a configuration folder)."""
    clean = path.lstrip("/")
    if "/" not in clean:
        return _is_public_file(clean)
    parent, filename = clean.rsplit("/", 1)
    return parent in ("WEB-INF", "META-INF", *CONFIG_FOLDERS) and _is_public_file(filename)


def is_masked_by_kind(outside: str) -> bool:
    """Whether a file outside any jar is one that a framework defines. Of the others there can be thousands, of any tool: their
    settings get no tokens."""
    return _is_public_file(as_written(outside.rpartition("/")[2]))


def _is_public_file(filename: str) -> bool:
    stem, _, extension = filename.lower().rpartition(".")
    name, *suffixes = stem.split("-")
    return filename.lower() in PUBLIC_FILES or (
        extension in _FILES_WITH_SUFFIX.get(name, ()) and _FILE_SUFFIXES.issuperset(suffixes))


@functools.cache
def java_names() -> tuple[frozenset[str], frozenset[str]]:
    """The classes of the Java platform, and its packages with those above them."""
    classes, packages, package = set(), set(JAVA_EE_PACKAGES), ""
    for word in JAVA_CLASSES.split():
        if word.endswith(":"):
            package = word[:-1]
            packages.add(package)
        else:
            classes.add(f"{package}/{word}")
    return frozenset(classes), frozenset(above for name in packages for above in _package_prefixes(name))


def _is_public_word(word: str, words: frozenset[str]) -> bool:
    if word.isdecimal():
        return len(word) <= 4 and int(word) <= 1024
    return word in words or not any(character.isalnum() for character in word)


def _holds_none(_internal_name: str) -> bool:
    return False


def _names_none(_internal_name: str) -> frozenset[str]:
    return frozenset()


def _resource_extension(path: str) -> str:
    lower = path.lower()
    of_what = as_written(lower)
    for ext in RESOURCE_EXTENSIONS:
        if of_what.endswith(ext):
            return ext + lower[len(of_what):]       # that it is a sample is told as well
    if "meta-inf/services/" in lower:
        return ".service"
    return ".res"


def _package_of(internal_class: str) -> str:
    return internal_class.rsplit("/", 1)[0] if "/" in internal_class else ""


_COMMON_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*(?:[.-](?:SNAPSHOT|RELEASE|Final|GA|RC\d*|M\d*|alpha\d*|beta\d*|sp\d*))?")


def _purl_parts(purl: str) -> tuple[str, str | None, str, str | None]:
    """The ecosystem of a coordinate, its group or scope, its name and its version."""
    body, version = purl[4:], None
    if "@" in body:
        body, version = body.rsplit("@", 1)
    segments = body.split("/")
    return (segments[0], "/".join(segments[1:-1]) if len(segments) >= 3 else None,
            segments[-1] if len(segments) >= 2 else body, version)


def _names_in_purls(parts: Iterable[tuple[str, str | None, str, str | None]], public: Collection[str]) -> tuple[set[str], set[str]]:
    """What gets a token of coordinates of the application's own: as a package, and as a word."""
    packages: set[str] = set()
    words: set[str] = set()
    for _, group, name, version in parts:
        if group:
            internal = group.replace(".", "/")
            if internal in public:
                words.add(group)
            else:
                packages.update(prefix for prefix in _package_prefixes(internal) if prefix not in public)
        if name:
            words.add(name)
        if version and not _COMMON_VERSION.fullmatch(version):
            words.add(version)
    return packages, words


def _masked_purl(ecosystem: str, group: str | None, name: str, version: str | None, packages: Mapping[str, str],
                 words: Mapping[str, str]) -> str:
    masked = f"pkg:{ecosystem}/"
    if group:
        masked += f"{packages.get(group.replace('.', '/')) or words.get(group) or group}/"
    masked += words.get(name, name)
    return masked if version is None else f"{masked}@{words.get(version, version)}"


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
    if ":" not in host and host.count(".") != 3:
        return False        # what the parser would say after a few microseconds, for every text of a large file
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


_BEGINNING = 8


@functools.cache
def _own_words() -> dict[str, list[str]]:
    """What binwitness's own source says, whole sentences and the parts of them between what they name, by how each begins, the
    longest first. From the code itself: what is in memory may have come from a scan."""
    said: set[str] = set()

    def read(constant: Any):
        if isinstance(constant, str):
            said.update(part for part in (constant, *re.split(r"\{[^{}]*\}", constant)) if len(part.split()) > 1)
        elif isinstance(constant, CodeType):
            read(constant.co_consts)
        elif isinstance(constant, (tuple, frozenset)):
            for item in constant:
                read(item)
            if isinstance(constant, tuple) and all(isinstance(item, str) for item in constant):
                read(", ".join(constant))       # as a refusal lists what it takes

    for module in pkgutil.iter_modules(binwitness.__path__, "binwitness."):
        read(module.module_finder.find_spec(module.name).loader.get_code(module.name))
    index: dict[str, list[str]] = {}
    for part in sorted(said, key=len, reverse=True):
        index.setdefault(part[:_BEGINNING], []).append(part)
    return index


def _own_words_in(text: str) -> Iterable[tuple[int, int]]:
    """Where ``text`` has words of binwitness's own. A name replaced in one of its sentences could be read in the source."""
    if " " not in text:
        return
    index, at = _own_words(), 0
    while at < len(text):
        for part in index.get(text[at:at + _BEGINNING], ()):
            end = at + len(part)
            if text.startswith(part, at) and not (_joined(text, at) or _joined(text, end)):
                yield at, end
                at = end
                break
        else:
            at += 1


def _joined(text: str, at: int) -> bool:
    """Whether a name may run across ``at``."""
    return 0 < at < len(text) and all(c.isalnum() or c in "_$./-" for c in text[at - 1:at + 1])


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
    # Whether a library of the delivery has a class. Bytecode names only what it was compiled against; in a text anything can
    # stand behind the package of a library.
    holds_library_class: Callable[[str], bool] = field(default=_holds_none, repr=False, compare=False)
    # The names that the published jar with a class has as strings and as properties. Without the jars, none.
    names_beside_class: Callable[[str], Collection[str]] = field(default=_names_none, repr=False, compare=False)
    # The resources that are called by where they are in the delivery: they are shown as any other place is, and of what is in
    # them only what is public as a whole line, unless their name says how they are read.
    outside: frozenset[str] = field(default_factory=frozenset, repr=False, compare=False)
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
    places: Places = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        self.places = Places(self)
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

    def learn_purls(self, purls: Iterable[str]):
        """Coordinates of the application's own that the names were written without. Before ``places`` learn of the scan: they
        are made anew. What of a coordinate has a token keeps it, and what has none gets the same one in every session."""
        parts = {purl: _purl_parts(purl) for purl in sorted(purls, key=_sha256_key) if purl not in self.purls}
        if not parts:
            return
        packages, config_keys = _names_in_purls(parts.values(), self._lib_prefixes)
        for names, letter, held in ((packages, "P", self.packages), (config_keys, "K", self.config_keys)):
            number = max((int(token[1:]) for token in held.values()), default=0)
            for number, name in enumerate(sorted(names - held.keys(), key=_sha256_key), number + 1):
                held[name] = f"{letter}{number}"
        self.purls |= {purl: _masked_purl(*of, self.packages, self.config_keys) for purl, of in parts.items()}
        self.__post_init__()

    @functools.cached_property
    def _scrub_class_path_re(self) -> re.Pattern | None:
        """Matches internal class paths ending in .class (e.g. WEB-INF/classes/com/acme/App.class). Made on first use: with
        thousands of classes it takes a second, which a scan that only writes the names need not spend."""
        if not self.classes:
            return None
        ordered = sorted(self.classes, key=len, reverse=True)
        return re.compile(r"(?<![\w$])(?:" + "|".join(re.escape(c) for c in ordered) + r")\.class\b")

    def _rebuild_regexes(self):
        self._scrub_purl_map: dict[str, str] = {}
        self._scrub_packages_map: dict[str, str] = {}       # as the way that brings one in is written: name@version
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
                elif real_p.startswith(("pkg:npm/", "pkg:pypi/")):
                    self._scrub_packages_map[unquote(real_p.partition("/")[2])] = masked_p.partition("/")[2]
            ordered = sorted(self._scrub_purl_map, key=len, reverse=True)
            self._scrub_purls_re = re.compile("|".join(re.escape(p) for p in ordered))
        else:
            self._scrub_purls_re = None
        self._scrub_packages_re = re.compile(
            r"(?<![\w@/.\-])(?:" + "|".join(re.escape(name) for name in sorted(self._scrub_packages_map, key=len, reverse=True))
            + r")(?![\w.+\-])") if self._scrub_packages_map else None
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
        self.__dict__.pop("_scrub_class_path_re", None)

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
                  public_purls: frozenset[str] = frozenset(),
                  holds_library_class: Callable[[str], bool] = _holds_none,
                  outside: frozenset[str] = frozenset()) -> Masker:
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
            holds_library_class=holds_library_class,
            outside=outside,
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
        if f"{pkg}/".startswith(PLATFORM_PREFIXES):
            return True
        return pkg in self.library_packages or pkg in self._lib_prefixes

    def _is_public_in_text(self, internal_name: str) -> bool:
        """Whether a text may show ``internal_name``: a class or a package that is there for anybody to look up."""
        java_classes, java_packages = java_names()
        if internal_name in self.application_classes or internal_name in self.packages:
            return False
        return internal_name in java_classes or internal_name in self._lib_prefixes or internal_name in java_packages or (
            self.is_kept_class(internal_name) and self.holds_library_class(internal_name))

    def is_public_code(self, internal_name: str) -> bool:
        return self._is_public_in_text(internal_name)

    @staticmethod
    def is_public_file_name(filename: str) -> bool:
        return _is_public_file(filename)

    @staticmethod
    def is_public_addition(word: str) -> bool:
        return word in _FILE_SUFFIXES

    @staticmethod
    def has_own_words(text: str) -> bool:
        """Whether binwitness says a part of ``text``."""
        return next(iter(_own_words_in(text)), None) is not None

    def package_roots(self) -> frozenset[str]:
        """What the name of a class or a package that is known can begin with."""
        return frozenset(name.partition("/")[0] for names in (
            self.classes, self.packages, self._lib_prefixes, java_names()[1]) for name in names)

    def mask_name(self, name: str) -> str:
        """A token for a name of no other kind."""
        return self._ensure_config_key(name)

    def _mask_named_class(self, name: str) -> str:
        """A class as a file names it. One that only pretends to be of a public package is no class, but a name of the file's own."""
        internal = name.replace(".", "/")
        if self.is_kept_class(internal):
            return name if self._is_public_in_text(internal) else self._ensure_config_key(name)
        return self.mask_class(internal, dotted=True)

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
        tok = self.add_archive(base, archive_suffix(base))
        self._rebuild_regexes()
        return tok

    def add_archive(self, filename: str, suffix: str) -> str:
        """A new token for ``filename``. ``archives_were_added`` has to follow the last of them."""
        idx = len(self.jars) + 1
        while f"J{idx}{suffix}" in self._rev_jars:
            idx += 1
        tok = f"J{idx}{suffix}"
        self.jars[filename] = tok
        self._rev_jars[tok] = filename
        return tok

    def archives_were_added(self):
        self._rebuild_regexes()

    def mask_resource_path(self, logical_path: str) -> str:
        if logical_path in self.outside:
            return self.places.shown(logical_path, certain=True) or self.places.place(logical_path)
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

    def mask_resource_name(self, name: str) -> str:
        """A name of ``CodeStore.resource_name``, whose path may have its jar before it."""
        unit, separator, path = name.rpartition("!/")
        if name in self.outside or not separator:
            return self.mask_resource_path(name)
        return f"{self.scrub_text(unit)}{separator}{self.mask_resource_path(path)}"

    def mask_config_key(self, key: str, above: str = "") -> str:
        """``key`` as its file has it, below the path ``above``. Of a framework's key the words that frameworks define are
        shown and any other is a token of its own; a key of the application's is one token for its whole path."""
        path = f"{above}.{key}" if above else key
        if path.split(".", 1)[0].split("[", 1)[0].strip().lower() not in FRAMEWORK_CONFIG_PREFIXES:
            return self._ensure_config_key(path)
        if logger := _LOGGER_KEYS.fullmatch(path):
            start = max(0, logger.start(1) - (len(path) - len(key)))
            name = logger.group(1)
            shown = self._mask_logger(name)
            return key if shown == name else f"{key[:start]}{shown}{']' if key.endswith(']') and not name.endswith(']') else ''}"
        return "".join(f"[{self._mask_key_names(part.strip('[]'))}]" if part.startswith("[") else self._mask_key_names(part)
                       for part in _KEY_PARTS.findall(key))

    def _mask_logger(self, name: str) -> str:
        if name.lower() in ("", "root", "web", "sql") or self._is_public_in_text(name.replace(".", "/")):
            return name
        return self._match_class_or_package_literal(name) or self._ensure_config_key(name)

    def _mask_key_names(self, names: str) -> str:
        left, shown = names.split("."), []
        while left:
            for end in range(min(len(left), _KEY_DEPTH), 0, -1):
                internal = "/".join(left[:end])
                if token := self.classes.get(internal) or self.packages.get(internal):
                    break
                if end > 1 and self._is_public_in_text(internal):
                    token = ".".join(left[:end])
                    break
            else:
                if left[0].lower() in _DOMAINS and len(left) > 1:
                    end = len(left)
                    token = self._ensure_config_key(".".join(left))
                else:
                    word = left[0].strip()
                    known = _is_public_word(word.lower().replace("-", "").replace("_", ""), KEY_WORDS)
                    token = left[0] if known else self._ensure_config_key(word)
            shown.append(token)
            del left[:end]
        return ".".join(shown)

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
            if self._is_public_in_text(inner):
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
            if core.endswith((".*", "/*")):
                internal, trailing_sep = core[:-2].replace(".", "/"), True
            # Behind a public package anything can follow: type arguments, a query, a password.
            if _PLAIN_NAME.fullmatch(internal):
                if self._is_public_in_text(internal):
                    return trailing_sep or "/" in internal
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
        return "\n".join(line for _, line in self.mask_resource_lines(logical_path, text))

    def mask_resource_lines(self, logical_path: str, text: str) -> list[tuple[int, str]]:
        """The masked view as ``(line of the file, masked text)``: comments and blank lines are left out and continued
        lines joined, so the lines are numbered as in the file, which is what evidence and facts cite."""
        lower = as_written(logical_path.lower())
        if logical_path in self.outside and not is_masked_by_kind(logical_path):
            lower = ""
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
        # A start script and any other kind: names and passwords may be anywhere in a line, so that each is masked whole
        # unless all of it is public.
        return [(number, self.mask_string(line.strip())) for number, line in enumerate(lines_of(text), 1) if line.strip()]

    def _mask_class_name_text(self, raw: str) -> str:
        cleaned = raw.strip()
        if not cleaned:
            return ""
        return self._mask_named_class(cleaned)

    def _mask_class_list(self, text: str) -> list[tuple[int, str]]:
        out = []
        for number, raw_line in enumerate(lines_of(text), 1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            out.append((number, self._mask_class_name_text(line)))
        return out

    def _mask_factories(self, text: str) -> list[tuple[int, str]]:
        """One line per class name, as the file has them after a continuation, so that each keeps its line."""
        out: list[tuple[int, str]] = []
        in_value = False
        for number, raw_line in enumerate(lines_of(text), 1):
            stripped = raw_line.strip()
            if not stripped or (not in_value and stripped.startswith(("#", "!"))):
                in_value = False
                continue
            continued = stripped.endswith("\\")
            body = stripped[:-1].strip() if continued else stripped
            shown = ""
            if not in_value and "=" in body:
                key, body = body.split("=", 1)
                shown = f"{self._mask_class_name_text(key)} = "
            names = [self._mask_class_name_text(part) for part in body.split(",") if part.strip()]
            more = "," if body.rstrip().endswith(",") else ""
            shown = (shown + ", ".join(names) + more).rstrip()
            if shown:
                out.append((number, shown if not in_value else f"  {shown}"))
            in_value = continued
        return out

    def _mask_properties_like(self, text: str, ini_comments: bool = False) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        lines = lines_of(text)
        idx = 0
        while idx < len(lines):
            raw = lines[idx]
            idx += 1
            number = idx
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", "!")) or (ini_comments and stripped.startswith(";")):
                continue
            # Handle trailing backslash continuation in .properties
            while not ini_comments and stripped.endswith("\\") and idx < len(lines):
                stripped = stripped[:-1] + lines[idx].lstrip()
                idx += 1
            if stripped.startswith("[") and stripped.endswith("]"):
                inner = stripped[1:-1].strip()
                out.append((number, f"[{inner if inner.lower() in _INI_SECTIONS else self._ensure_config_key(inner)}]"))
                continue
            sep = _find_kv_sep(stripped)
            if sep < 0:
                out.append((number, self.mask_string(stripped)))
                continue
            key = stripped[:sep].strip()
            val = stripped[sep + 1:].strip()
            masked_key = self.mask_config_key(key)
            masked_val = self.mask_string(val) if val != "" else "<string:empty>"
            out.append((number, f"{masked_key} = {masked_val}"))
        return out

    def _mask_yaml(self, text: str) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        stack: list[tuple[int, str]] = []  # (indent, raw_key_segment)
        block_indent: int | None = None
        for number, raw_line in enumerate(lines_of(text), 1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped in ("---", "..."):
                stack.clear()
                block_indent = None
                out.append((number, stripped))
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            # Inside a block scalar (| or >)
            if block_indent is not None:
                if indent > block_indent:
                    out.append((number, " " * indent + self.mask_string(stripped)))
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
                    out.append((number, " " * indent + "-"))
                elif item_colon > 0:
                    k_part = item[:item_colon]
                    v_part = item[item_colon + 1:]
                    k_clean = k_part.strip().strip("'\"")
                    if k_clean:
                        mk = self.mask_config_key(k_clean, ".".join(s for _, s in stack))
                        stack.append((indent + 2, k_clean))
                        v_clean = v_part.strip()
                        if v_clean in ("|", ">", "|-", ">-", "|+", ">+"):
                            block_indent = indent + 2
                            out.append((number, " " * indent + f"- {mk}: {v_clean}"))
                        elif v_clean == "":
                            out.append((number, " " * indent + f"- {mk}:"))
                        else:
                            out.append((number, " " * indent + f"- {mk}: {self._mask_yaml_scalar(v_clean)}"))
                    else:
                        out.append((number, " " * indent + f"- {self._mask_yaml_scalar(item)}"))
                else:
                    out.append((number, " " * indent + f"- {self._mask_yaml_scalar(item)}"))
                continue
            colon = _find_yaml_colon(body)
            if colon < 0:
                out.append((number, " " * indent + self._mask_yaml_scalar(body)))
                continue
            key_raw = body[:colon].strip().strip("'\"")
            val_raw = body[colon + 1:].strip()
            masked_key = self.mask_config_key(key_raw, ".".join(s for _, s in stack))
            stack.append((indent, key_raw))
            if val_raw == "":
                out.append((number, " " * indent + f"{masked_key}:"))
            elif val_raw in ("|", ">", "|-", ">-", "|+", ">+"):
                block_indent = indent
                out.append((number, " " * indent + f"{masked_key}: {val_raw}"))
            else:
                out.append((number, " " * indent + f"{masked_key}: {self._mask_yaml_scalar(val_raw)}"))
        return out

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

    def _mask_xml(self, text: str, with_parameters: bool = True) -> list[tuple[int, str]]:
        """``with_parameters``: show the names of init parameters that are those of a published library's class."""
        cleaned = text
        for unwanted in (_XML_DOCTYPE, _XML_ENTITY, _XML_COMMENT):
            cleaned = unwanted.sub(_line_breaks_only, cleaned)
        data = cleaned.encode("utf-8", "replace")
        line_at = _line_finder(lines_of(cleaned, keepends=True))
        view = _LineView()
        parser = expat.ParserCreate("UTF-8")
        parser.ordered_attributes = True
        opened: list[_XmlElement] = []
        pending: list[str] = []
        pending_line = 0
        doubtful = False        # a servlet or filter does not say as the format has it which class it is

        def flush_text():
            nonlocal pending_line, doubtful
            raw = "".join(pending).strip()
            pending.clear()
            if raw and opened:
                parent = opened[-1]
                is_class = parent.name in _XML_CLASS_TAGS and not parent.has_child
                if len(opened) > 1 and parent.name in _XML_CONFIGURED_CLASS:
                    owner = opened[-2]
                    doubtful = doubtful or not is_class or bool(owner.configures) or not _is_web_app(opened, f"{owner.name}-class")
                    owner.configures = raw.replace(".", "/")
                if with_parameters and self._is_library_parameter(opened, raw):
                    masked = raw
                else:
                    masked = self._mask_xml_class_value(raw) if is_class else self.mask_string(raw)
                view.add(pending_line, _xml_shown(masked), len(opened))
            pending_line = 0

        def start(tag: str, attributes: list[str]):
            flush_text()
            parent = opened[-1] if opened else None
            if parent:
                parent.has_child = True
            pairs = list(zip(attributes[::2], attributes[1::2]))
            element = _XmlElement(tag, parent)
            element.read_namespaces(pairs)
            shown_tag = element.shown = self._mask_xml_name(element, tag)
            index = parser.CurrentByteIndex
            lines = _attribute_lines(data, index, len(pairs), line_at)
            view.add(line_at(index), f"<{shown_tag}", len(opened))
            in_kept_bean = parent is not None and parent.is_kept_bean
            for (name, value), line in zip(pairs, lines):
                local = name.rsplit(":", 1)[-1].lower()
                if element.name == "bean" and local == "class" and value.strip():
                    element.is_kept_bean = self._is_public_in_text(value.strip().replace(".", "/"))
                shown = self._mask_xml_attribute(element, name, value, in_kept_bean)
                view.add(line, f' {self._mask_xml_name(element, name)}="{_xml_shown(shown)}"', len(opened) + 1)
            view.add(lines[-1] if lines else line_at(index), ">", len(opened))
            opened.append(element)

        def end(_tag: str):
            flush_text()
            element = opened.pop()
            index = parser.CurrentByteIndex
            if data[index:index + 2] == b"</":
                view.add(line_at(index), f"</{element.shown}>", len(opened))
            else:  # an empty element: its end is reported behind the "/>"
                view.close_empty()

        def characters(chunk: str):
            nonlocal pending_line
            if not pending_line and chunk.strip():
                pending_line = line_at(parser.CurrentByteIndex)
            pending.append(chunk)

        parser.StartElementHandler, parser.EndElementHandler, parser.CharacterDataHandler = start, end, characters
        try:
            parser.Parse(data, True)
        except expat.ExpatError:
            return [(1, "<masked:malformed-xml>")]
        return self._mask_xml(text, with_parameters=False) if doubtful and with_parameters else view.lines()

    def _is_library_parameter(self, opened: list[_XmlElement], name: str) -> bool:
        """Whether ``name`` is an init parameter that the servlet or filter of a published library is known to have. Its class
        alone does not say so: an application can give any name to a servlet that is not its own."""
        if not _is_web_app(opened, "init-param", "param-name"):
            return False
        internal = opened[1].configures
        return bool(internal) and self._is_public_in_text(internal) and name in self.names_beside_class(internal) and \
            name not in self.config_keys and self._match_class_or_package_literal(name) is None

    def _mask_xml_name(self, element: _XmlElement, name: str) -> str:
        """The name of a tag or an attribute: a public format may be carried on with names, and a prefix be anything."""
        prefix, colon, local = name.rpartition(":")
        if name == "xmlns":
            return name
        if prefix == "xmlns":
            return f"xmlns:{local if element.is_public_prefix(local) else self._ensure_config_key(local)}"
        shown = local if element.is_public(name) and _is_public_word(local.lower(), XML_WORDS) else self._ensure_config_key(local)
        if not colon:
            return shown
        return f"{prefix if element.is_public_prefix(prefix) else self._ensure_config_key(prefix)}:{shown}"

    def _mask_xml_attribute(self, element: _XmlElement, name: str, value: str, in_kept_bean: bool) -> str:
        local = name.rsplit(":", 1)[-1].lower()
        if name == "xmlns" or name.startswith("xmlns:"):
            return value if _is_public_namespace(value) else self.mask_string(value)
        if local in _XML_CLASS_ATTRS or local.endswith(("class", "type")):
            return self._mask_xml_class_value(value)
        if local in _XML_ID_ATTRS:
            if element.name == "property" and local == "name" and in_kept_bean:
                return self._mask_key_names(value.strip())
            if element.name in _XML_LOGGERS and local == "name":
                return self._mask_logger(value.strip())
            return self._ensure_config_key(value.strip()) if value.strip() else "<string:empty>"
        return self.mask_string(value)

    def _mask_xml_class_value(self, raw: str) -> str:
        stripped = raw.strip()
        if not stripped:
            return "<string:empty>"
        if "." in stripped or "/" in stripped:
            if not any(ch.isspace() for ch in stripped) and _INTERNAL_OR_NESTED.fullmatch(stripped.replace(".", "/")):
                return self._mask_named_class(stripped)
        return self.mask_string(stripped)

    def _mask_json(self, text: str) -> list[tuple[int, str]]:
        try:
            json.loads(text)
        except (ValueError, RecursionError):
            return [(1, "<masked:malformed-json>")]
        view = _LineView()
        line_at = _line_finder(lines_of(text, keepends=True), encoded=False)
        # One entry per open object or array: the path of what it holds, and for an object whether a key comes next.
        opened: list[list] = []
        path = ""
        for token in _JSON_TOKEN.finditer(text):
            raw, line = token.group(0), line_at(token.start())
            depth = len(opened)
            if raw in ("{", "["):
                opened.append([path, raw == "{"])
                view.add(line, raw, depth)
            elif raw in ("}", "]"):
                path = opened.pop()[0]
                view.add(line, raw, depth - 1)
            elif raw == ",":
                holder, _ = opened[-1]
                path = holder
                opened[-1][1] = opened[-1][1] is not False
                view.add(line, ", ", depth)
            elif raw == ":":
                opened[-1][1] = None
                view.add(line, ": ", depth)
            elif opened and opened[-1][1]:
                key = printable(json.loads(raw))
                holder = opened[-1][0]
                path = f"{holder}.{key}" if holder else key
                view.add(line, json.dumps(self.mask_config_key(key, holder), ensure_ascii=False), depth)
            else:
                value = printable(json.loads(raw))
                if isinstance(value, str):
                    value = self.mask_string(value)
                elif isinstance(value, (int, float)) and not isinstance(value, bool):
                    value = self.mask_number(value)
                view.add(line, json.dumps(value, ensure_ascii=False), depth)
        return view.lines()

    # ---- output scrubbing & input unscrubbing (sections 3 & 5.1) ----------------------------------------

    def shield(self, text: str) -> tuple[str, list[tuple[str, str]]]:
        """``text`` with what is public in it set aside: published coordinates, and what binwitness itself says."""
        sentinel = "\x00#"
        while sentinel in text:
            sentinel += "#"
        saved: list[tuple[str, str]] = []

        def set_aside(said: str) -> str:
            placeholder = f"{sentinel}{len(saved)}\x00"
            saved.append((placeholder, said))
            return placeholder

        out, start = [], 0
        for begin, end in _own_words_in(text):
            out += [text[start:begin], set_aside(text[begin:end])]
            start = end
        text = "".join(out) + text[start:]
        if self._public_coords_re is not None:
            text = self._public_coords_re.sub(lambda match: set_aside(match.group(0)), text)
        return text, saved

    @staticmethod
    def unshield(text: str, saved: list[tuple[str, str]]) -> str:
        for placeholder, original in saved:
            text = text.replace(placeholder, original)
        return text

    def scrub_text(self, text: str) -> str:
        """Rewrite any application class, member, package, jar or resource name in ``text``."""
        if not text:
            return text
        if (place := self.places.shown(text)) is not None:
            return place
        # Before the folders are replaced: the scope of an npm package is one of them.
        out = self._scrub_packages_re.sub(lambda m: self._scrub_packages_map[m.group(0)], text) if self._scrub_packages_re else text
        out = self.places.odd_in_text(out)
        # 0. Replace application / first-party component purls before name-run scrubbing.
        if self._scrub_purls_re is not None:
            out = self._scrub_purls_re.sub(lambda m: self._scrub_purl_map[m.group(0)], out)
        # 0b. Keep known public coordinates (e.g. published: differs or vulnerable unverified jars) intact.
        out, shielded = self.shield(out)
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
        # 6. Folders come last: an unpacked com/acme/web is a package before it is three of them.
        return self.unshield(self.places.in_text(out), shielded)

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

    def scrub_value(self, value: Any, public: frozenset[str] = frozenset()) -> Any:
        """Recursively scrub a JSON-serializable tool response. ``public``: texts of advisories and CVE records. Who reads
        one with a name replaced looks the record up and knows the name."""
        if isinstance(value, str):
            return value if value in public else self.scrub_text(value)
        if isinstance(value, list):
            return [self.scrub_value(item, public) for item in value]
        if isinstance(value, dict):
            # Of what comes from outside only a place is a key.
            return {self.scrub_text(k) if isinstance(k, str) and "/" in k else k: self.scrub_value(v, public)
                    for k, v in value.items()}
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
        if cleaned in self._rev_resources:
            return self._rev_resources[cleaned]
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
        # Folders and files: <folder<n>>, <file<n>>.<ext>
        return _PLACE_TOKEN_RE.sub(self._replace_place_token, out)

    def _replace_place_token(self, match: re.Match) -> str:
        tok = match.group(0)
        real = self.places.real.get(tok)
        if real is None:
            raise UnknownToken(f"unknown token {tok!r}")
        return real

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

    def names_private(self, text: str) -> bool:
        """Whether ``text`` holds a name of the application's own, as it is and not as a token. Gives out no token for it."""
        left, _ = self.shield(text)
        if self.places.holds_name(text) or any(known is not None and known.search(left) for known in (
                self._scrub_purls_re, self._scrub_class_path_re, self._scrub_jars_re, self._scrub_res_re)):
            return True
        return any(self._is_known_app_internal(name.replace(".", "/").strip("/")) or name.replace(".", "/") in self.packages
                   for name in (*_NAME_RUN_RE.findall(left), *_TEXT_DESCRIPTOR_CLASS.findall(left)))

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
                for m in _PLACE_TOKEN_RE.finditer(s):
                    note(self.places.real.get(m.group(0), ""), m.group(0))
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
        out, shielded = self.shield(out)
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
        return self.unshield(out, shielded)


def _replace_bounded(text: str, needle: str, replacement: str, *, ignore_case: bool) -> str:
    prefix = r"(?<![\w$])" if (needle[0].isalnum() or needle[0] in "_$") else ""
    suffix = r"(?![\w$])" if (needle[-1].isalnum() or needle[-1] in "_$") else ""
    flags = re.IGNORECASE if ignore_case else 0
    return re.sub(prefix + re.escape(needle) + suffix, lambda _: replacement, text, flags=flags)


# The words of binwitness's own refusals, which an application's name may be too: a test holds the list against their texts.
_ERROR_SAFE_WORDS = frozenset({
    "about", "above", "absent", "access", "advisory", "affect", "affects", "again", "all", "allow", "allows",
    "among", "and", "anew", "another", "answer", "application", "archive", "are", "artifact", "ask", "asks", "aspect", "assumes", "available", "bar",
    "below", "binary", "binwitness", "brings", "brought", "but", "bytes", "call", "called", "calls", "can", "candidate",
    "candidates", "cannot", "central", "chain", "changed", "character", "characters", "check", "checked", "choose", "cite",
    "cited", "cites", "class", "class_name", "classes", "client", "clinit", "code", "complete", "component",
    "components", "config", "contain", "contains", "could", "crosscheck", "csv", "cyclonedx", "damaged", "database",
    "declares", "define", "delivery", "descriptor", "did", "digit", "digests", "digits", "dir", "directly", "directories",
    "directory", "disagree", "does", "done", "each", "effective", "either", "else", "empty", "enable", "entry", "error",
    "evidence", "evidence_now", "exact", "exactly", "example", "exceeds", "exist", "expected", "fact", "failed", "false",
    "field", "file", "files", "find", "finding", "findings", "finds", "flag", "flags", "flaw", "foo", "for",
    "format", "found", "frameworks", "from", "from_at", "full", "get", "get_candidate", "get_component",
    "get_vulnerability", "github", "give", "given", "goes", "gone", "group", "has", "have", "here", "higher", "hold", "holds", "how",
    "ids", "imported", "index", "initializes", "input", "inside", "instead", "instruction", "integer", "into", "item",
    "items", "its", "jar", "jars", "java", "json", "judges", "keep", "keeps", "kept", "key", "keys", "kind",
    "kinds", "known", "lacks", "lang", "large", "leads", "least", "left", "letter", "letters", "level", "levels", "libraries",
    "library", "license_family", "lie", "limit", "line", "lines", "link", "list", "list_candidates", "list_components",
    "list_resources", "list_scans", "lists", "ljava", "local", "locked", "look", "looked", "lookup", "lookups", "made",
    "malformed", "masked", "match", "matches", "maven", "max", "maximum", "may", "mcp", "meanwhile", "merged", "method",
    "min_severity", "missing", "modules", "more", "most", "must", "name", "named", "names", "narrow", "need", "needs", "negative",
    "node_modules", "non", "none", "not", "not_checked", "nothing", "now", "object", "objects", "occurs", "off",
    "offered", "offset", "older", "one", "ones", "only", "open", "optional", "org", "osv", "other", "others", "out",
    "outside", "overload", "own", "package", "packages", "part", "pass", "path", "paths", "places", "platform",
    "positive", "potential", "potential_path", "process", "project", "public", "purl", "query", "quote", "quotes", "range",
    "reachability", "read", "reads", "reason", "record", "ref", "required", "requires", "rescan", "resource",
    "resources", "rests", "result", "results", "review", "reviews", "root", "roots", "run", "running", "runs", "same",
    "say", "says", "scan", "scanned", "scan_status", "scans", "search", "search_code", "send", "sends", "sentence",
    "served", "server", "set", "shown", "severity", "show", "shows", "site", "something", "source", "start", "started",
    "starting", "state", "status", "still", "store", "string", "such", "take", "takes", "target", "targets", "tell", "tells",
    "text", "than", "that", "the", "them", "there", "these", "thing", "this", "those", "through", "time", "token", "too",
    "tool", "tools", "true", "try", "turned", "two", "type", "under", "unexpected", "unit", "units", "unknown",
    "unreadable", "unsupported", "unsure", "use", "used", "user", "valid", "value", "verdict", "verified", "version",
    "vuln", "vuln_id", "vulnerability", "was", "well", "were", "what", "when", "whether", "which", "while", "whole", "with",
    "within", "without", "word", "would", "write", "written", "writes", "wrote", "yes", "yet", "your", "zip",
})

_PLAIN_NAME = re.compile(r"[\w$\-]+(?:/[\w$\-]+)*")
_INTERNAL_OR_NESTED = re.compile(r"[^.;\[/\s]+(?:/[^.;\[/\s]+)*")
_NAME_RUN_RE = re.compile(r"(?<![\w$/])(?:[^\W\d]|\$)[\w$]*(?:[./][\w$]+)*(?![\w$/])")
_CLASS_TOKEN_FULL = re.compile(r"^C[0-9]+$")
_METHOD_TOKEN_FULL = re.compile(r"^m[0-9]+$")
_FIELD_TOKEN_FULL = re.compile(r"^f[0-9]+$")
_RESOURCE_TOKEN_FULL = re.compile(r"^R[0-9]+\.[a-z0-9]+$")
_CLASS_MEMBER_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_$])(C[0-9]+)\.([mf][0-9]+)(?![A-Za-z0-9_$])")
_ANY_TOKEN = re.compile(r"(?<![A-Za-z0-9_$\-])(?:[CPKJRmf]|folder|file)[0-9]+(?![A-Za-z0-9_$\-])")
# The L that starts a class in a descriptor is no part of the name.
_TYPED_WORD = re.compile(r"(?:(?<=[(\[;)])|(?<=^))L(?=\w[\w$]*(?:/[\w$]+)*;)|(?<=[(\[;)]L)\w+|(?<=^L)\w+(?=[\w$/]*;)|\w+")
_CLASS_IN_IT = re.compile(r"(?<=L)[^\s;,\[()<>]+(?=;)")
_DESCRIPTOR = re.compile(r"\((?:\[*(?:[BCDFIJSZ]|L[^\s;,\[()<>]+;))*\)(?:V|\[*(?:[BCDFIJSZ]|L[^\s;,\[()<>]+;))?")
_WORDS_OF_FORM = frozenset("l pkg maven npm pypi jar war ear zip hpi jpi aar nar kar tar gz tgz class xml properties yml yaml json conf cfg "
                           "ini factories imports meta inf web boot lib classes config etc".split())
_JAR_TOKEN_RE = re.compile(rf"(?<![A-Za-z0-9_$\-]){ARCHIVE_TOKEN}(?![A-Za-z0-9_$\-])")
_PLACE_TOKEN_RE = re.compile(PLACE_TOKEN)
_RES_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_$\-])R[0-9]+\.[a-z0-9]+(?![A-Za-z0-9_$\-])")
_SIMPLE_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_$\-])(?:C|P|K)[0-9]+(?![A-Za-z0-9_$\-])")


def _echoed_parts(text: str) -> tuple[str, ...]:
    """A method is looked up by its owner, its name and its descriptor, each of which a refusal can name."""
    name, opened, descriptor = text.strip().partition("(")
    name = name.removesuffix(".class")
    return text.strip(), name, *name.rpartition(".")[::2], opened + descriptor


class Typed:
    """What a client typed in one call, so that a name it guesses right gets the answer of one it guesses wrong.

    A name of the application's own is replaced, before the call sees it, by one that there is not. What else is echoed in
    a refusal is held back from the scrubbing, which would turn a right guess into a token and leave a wrong one."""

    def __init__(self, masker: Masker | None):
        self._masker = masker
        self._words: dict[str, str] = {}        # stand-in -> what was typed
        self._echoes: dict[str, str] = {}       # what a refusal may echo -> as it is shown

    def taken(self, value: Any) -> Any:
        """The argument to call with."""
        if isinstance(value, str):
            if self._masker is not None and self._masker.names_private(value):
                value = self._without_names(value)
            self.echoes(value)
            return value
        if isinstance(value, dict):
            return {self.taken(k): v if k == "text" and "search" not in value else self.taken(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return type(value)(self.taken(item) for item in value)
        return value

    def _without_names(self, text: str) -> str:
        """Of a method with what it takes, one is replaced without the other: a parameter that is guessed right must not get
        another answer than one guessed wrong, for a method that there is."""
        method, opened, parameters = text.partition("(")
        parameters = opened + parameters
        if not opened or method and self._masker.names_private(method):
            return _TYPED_WORD.sub(self._stand_in, text)
        if _DESCRIPTOR.fullmatch(parameters):
            return method + _CLASS_IN_IT.sub(lambda name: re.sub(r"\w+", self._stand_in, name.group(0)), parameters)
        return method + _TYPED_WORD.sub(self._stand_in, parameters)

    def _stand_in(self, match: re.Match) -> str:
        word = match.group(0)
        if word.lower() in _WORDS_OF_FORM or word.isdigit() or _ANY_TOKEN.fullmatch(word):
            return word
        for known, typed in self._words.items():
            if typed == word:
                return known
        made = "".join(secrets.choice(string.ascii_lowercase) for _ in range(max(14, len(word))))
        self._words[made] = word
        return made

    def echoes(self, value: Any):
        """Text that is used as it is and may come back in a refusal."""
        for text in [value] if isinstance(value, str) else value if isinstance(value, (list, tuple)) else ():
            if not isinstance(text, str):
                continue
            typed = _echoed_parts(text)
            for part in typed:
                self._echo(part, part)
            # The call has the names in place of the tokens, and so has a refusal: also of what was guessed beside one.
            if self._masker is not None and (_ANY_TOKEN.search(text) or _PLACE_TOKEN_RE.search(text)):
                try:
                    named = _echoed_parts(self._masker.unscrub_text(text))
                except UnknownToken:
                    continue
                for part, shown in zip(named, typed):
                    self._echo(part, shown)

    def _echo(self, part: str, shown: str):
        for form, as_shown in ((part, shown), (part.replace("/", "."), shown.replace("/", ".")), (part.replace(".", "/"), shown)):
            if len(form) >= 3:
                self._echoes.setdefault(form, as_shown)

    def hold(self, message: str, settled: Iterable[str] = ()) -> str:
        """A refusal with what it echoes of the client's own words, and what is as it may be shown already, put out of
        the scrubbing's reach."""
        for shown in settled:
            made = "".join(secrets.choice(string.ascii_lowercase) for _ in range(20))
            self._words[made] = shown
            message = message.replace(shown, made, 1)
        for echo in sorted(self._echoes, key=len, reverse=True):
            if echo in message:
                made = "".join(secrets.choice(string.ascii_lowercase) for _ in range(20))
                message, number = re.subn(rf"(?<![^\s'\"(\[]){re.escape(echo)}(?=[\s'\"),;:\]]|\.\s|\.?$)", made, message)
                if number:
                    self._words[made] = self._echoes[echo]
        return message

    def restored(self, value: Any) -> Any:
        if not self._words:
            return value
        if isinstance(value, str):
            for made, typed in reversed(self._words.items()):      # what was put aside may hold a stand-in itself
                value = value.replace(made, typed).replace(made.upper(), typed.upper())
            return value
        if isinstance(value, dict):
            return {self.restored(k): self.restored(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.restored(item) for item in value]
        return value


class _LineView:
    """Pieces of a masked view put together by the line of the file they come from."""

    def __init__(self):
        self._pieces: list[list] = []

    def add(self, line: int, piece: str, depth: int):
        if self._pieces and self._pieces[-1][0] == line:
            self._pieces[-1][1] += piece
        else:
            self._pieces.append([line, "  " * depth + piece.lstrip()])

    def close_empty(self):
        self._pieces[-1][1] = self._pieces[-1][1][:-1] + "/>"

    def lines(self) -> list[tuple[int, str]]:
        return [(line, text.rstrip()) for line, text in self._pieces if text.strip()]


class _XmlElement:
    def __init__(self, tag: str, parent: _XmlElement | None):
        self.tag = tag
        self.name = name = tag.rpartition(":")[2].lower()
        self.shown = ""
        self.has_child = False
        self.is_kept_bean = False
        self.configures = ""        # the class of a servlet or filter, once it was read
        self._namespaces: dict[str, str] = parent._namespaces if parent else {}
        # Without a namespace only the root says whose format it is: a format of the application's own has tags of its own.
        self._is_public_format = parent._is_public_format if parent else name in _XML_PUBLIC_ROOTS

    def read_namespaces(self, attributes: list[tuple[str, str]]):
        declared = {name.partition(":")[2]: value for name, value in attributes
                    if name == "xmlns" or name.startswith("xmlns:")}
        if declared:
            self._namespaces = {**self._namespaces, **declared}

    def is_public(self, name: str) -> bool:
        """Whether a tag or attribute name belongs to a public format."""
        prefix, colon, _ = name.rpartition(":")
        if prefix == "xml":
            return True
        namespace = self._namespaces.get(prefix)
        if namespace is not None:
            return _is_public_namespace(namespace)
        return not colon and self._is_public_format

    def is_of_web_app(self) -> bool:
        """Whether its tag is one of the servlet API's, or without a namespace."""
        namespace = self._namespaces.get(self.tag.rpartition(":")[0])
        return namespace in _XML_WEB_NAMESPACES or not namespace and ":" not in self.tag

    def is_public_prefix(self, prefix: str) -> bool:
        return prefix == "xml" or (prefix in XML_PREFIXES and _is_public_namespace(self._namespaces.get(prefix, "")))


def _is_web_app(opened: list[_XmlElement], *below: str) -> bool:
    """Whether ``opened`` leads in a deployment descriptor through a servlet or filter to ``below``, as Java reads it."""
    tags = [element.tag.rpartition(":")[2] for element in opened]
    return len(tags) == 2 + len(below) and tags[0] in ("web-app", "web-fragment") and tags[1] in ("servlet", "filter") \
        and tags[2:] == [*below] and all(element.is_of_web_app() for element in opened)


def _is_public_namespace(namespace: str) -> bool:
    match = _XML_NAMESPACE_HOST.match(namespace.strip())
    if not match or match.group(1).lower() not in _XML_PUBLIC_HOSTS:
        return False
    words = re.split(r"[/.#:\-]+", namespace.strip()[match.end():].lower())
    return all(re.fullmatch(r"v?\d{0,6}", word) or word in NAMESPACE_WORDS or word in XML_PREFIXES or word in XML_WORDS for word in words)


def _xml_shown(value: str) -> str:
    """A placeholder stays readable; anything else that is shown is escaped as in a file."""
    if _PLACEHOLDER.fullmatch(value):
        return value
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _line_breaks_only(match: re.Match) -> str:
    return "".join(line[len(line.rstrip("\r\n")):] for line in lines_of(match.group(0), keepends=True))


def _line_finder(lines: list[str], encoded: bool = True):
    """From an offset (in bytes of UTF-8, or in characters) to the number of the line it is in."""
    starts, offset = [], 0
    for line in lines:
        starts.append(offset)
        offset += len(line.encode("utf-8", "replace")) if encoded else len(line)
    return lambda position: max(1, bisect.bisect_right(starts, position))


def _attribute_lines(data: bytes, index: int, expected: int, line_at) -> list[int]:
    tag = _XML_START_TAG.match(data, index)
    found = [line_at(tag.start(1) + m.start(1)) for m in _XML_ATTRIBUTE.finditer(tag.group(1))] if tag else []
    return found if len(found) == expected else [line_at(index)] * expected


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
    holds_library_class: Callable[[str], bool] = _holds_none,
    outside: frozenset[str] = frozenset(),
) -> Masker:
    """Build a deterministic :class:`Masker` for a code store, ordered by SHA-256 of each real name."""
    app_classes = frozenset(application_classes)
    lib_pkgs = frozenset(library_packages)

    lib_prefixes = set(_PLATFORM_ROOTS)
    for pkg in lib_pkgs:
        lib_prefixes.update(_package_prefixes(pkg))

    @functools.cache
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
    strings: set[str] = set()

    def note_class(internal: str):
        if not internal:
            return
        if internal.startswith("["):
            for m in _DESCRIPTOR_CLASS.finditer(internal):
                note_class(m.group(1))
            return
        if not is_kept(internal):
            masked_classes.add(internal)

    @functools.cache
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
        elif val.kind == "string":
            note_constant(disassembly.ConstValue("string", val.value))
        elif val.kind == "class":
            note_descriptor(val.value)
        elif val.kind == "annotation":
            note_annotation(val.value)
        elif val.kind == "array":
            for item in val.value:
                note_annotation_value(item)

    def note_constant(cv: disassembly.ConstValue):
        if cv.kind == "string":
            if "." in cv.value or "/" in cv.value:
                strings.add(cv.value)
        elif cv.kind == "class":
            note_class(cv.value)
        elif cv.kind == "method_type":
            note_descriptor(cv.value)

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
        for ref in cls.named:
            if isinstance(ref, disassembly.MemberRef):
                note_member(ref)
            else:
                note_constant(ref)

    # Application-only packages: packages (and parent prefixes) of application classes that hold no library class.
    app_only_pkgs: set[str] = set()
    for cls_name in app_classes:
        pkg = _package_of(cls_name)
        for prefix in _package_prefixes(pkg):
            if prefix not in lib_prefixes:
                app_only_pkgs.add(prefix)

    # Application/first-party component purls: collect their namespaces & artifact names so purls mask cleanly.
    purl_parts = {purl: _purl_parts(purl) for purl in sorted(
        {p for p in application_purls if isinstance(p, str) and p.startswith("pkg:")}, key=_sha256_key)}
    packages_in_purls, config_keys = _names_in_purls(purl_parts.values(), lib_prefixes)
    app_only_pkgs |= packages_in_purls

    # Masking the files and strings once names whatever in them gets a token, so that it is the same token in every session.
    packages = {name: f"P{i}" for i, name in enumerate(sorted(app_only_pkgs, key=_sha256_key), 1)}
    met = Masker(application_classes=app_classes, library_packages=lib_pkgs, packages=packages,
                 classes={name: f"C{i}" for i, name in enumerate(masked_classes, 1)},
                 config_keys={key: f"K{i}" for i, key in enumerate(config_keys, 1)}, holds_library_class=holds_library_class,
                 outside=outside)
    for logical_path, text in resource_entries:
        if logical_path not in outside:
            met.mask_resource_path(logical_path)
        met.mask_resource_lines(logical_path, text)
    for text in strings:
        met.mask_string(text)

    # Deterministic SHA-256 ordering (never alphabetical).
    class_map = {name: f"C{i}" for i, name in enumerate(sorted(met.classes, key=_sha256_key), 1)}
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
        name: f"J{i}{archive_suffix(name)}"
        for i, name in enumerate(sorted(application_jars, key=_sha256_key), 1)
    }
    res_map = {
        path: f"R{i}{_resource_extension(path)}"
        for i, path in enumerate(sorted(met.resources, key=_sha256_key), 1)
    }
    key_map = {
        key: f"K{i}"
        for i, key in enumerate(sorted(met.config_keys, key=_sha256_key), 1)
    }
    purl_map = {purl: _masked_purl(*parts, packages, key_map) for purl, parts in purl_parts.items()}
    return Masker(
        application_classes=app_classes,
        library_packages=lib_pkgs,
        classes=class_map,
        packages=packages,
        methods=method_map,
        fields=field_map,
        jars=jar_map,
        resources=res_map,
        config_keys=key_map,
        purls=purl_map,
        holds_library_class=holds_library_class,
        outside=outside,
    )
