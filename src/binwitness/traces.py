"""Version numbers that a library leaves in what it was merged into.

A jar with other jars merged into it, renamed or not, and a script that a bundler packed libraries into match no
published file. Some libraries say in their own code or resources what release they are, and that goes in with them:
Jackson's ``PackageVersion``, HttpClient's ``version.properties``, the ``version`` that DOMPurify sets on itself.

A number alone is of anything. Each rule here asks for a second sign beside it that is the library's own, and what is
found this way is kept apart (``trace``) from what a hash or a declaration shows: it says that code of that release is in
there, not that all of it is, nor that nobody changed it.
"""
from __future__ import annotations

import posixpath
import re
from collections.abc import Callable

from binwitness import classfile

ENTRY_MAX_SIZE = 256 << 10
_RELEASE = re.compile(r"\d+\.\d+[\w.+-]*")
# Others name theirs in the same way: these are Jackson's own, by the last part of their groupId.
_JACKSON = {f"jackson-{prefix}{name}": group for group, prefix, names in (
    ("core", "", "core databind"),
    ("dataformat", "dataformat-", "avro cbor csv hocon ion properties protobuf smile toml xml yaml"),
    ("datatype", "datatype-", "eclipse-collections guava hibernate3 hibernate4 hibernate5 hibernate5-jakarta hibernate6 hibernate7 "
                              "hppc jakarta-jsonp javax-money joda joda-money json-org jsr310 jsr353 jdk7 jdk8 moneta pcollections"),
    ("module", "module-", "afterburner android-record blackbird guice guice7 jakarta-xmlbind-annotations jaxb-annotations jsonSchema "
                          "jsonSchema-jakarta kotlin mrbean no-ctor-deser osgi parameter-names"),
    ("jaxrs", "jaxrs-", "base cbor-provider json-provider smile-provider xml-provider yaml-provider"),
    ("jakarta.rs", "jakarta-rs-", "base cbor-provider json-provider smile-provider xml-provider yaml-provider"),
    ("jr", "jr-", "all annotation-support extension-javatime objects retrofit2 stree")) for name in names.split()}


def _jackson(strings: list[str]) -> tuple[str, str] | None:
    """What renames packages renames the groupId too, for it reads like one: the end of it is left."""
    versions = [text for text in strings if _RELEASE.fullmatch(text)]
    names = [text for text in strings if text in _JACKSON]
    if not len(versions) == len(names) == 1 or not any(text.endswith(f"jackson.{_JACKSON[names[0]]}") for text in strings):
        return None
    family = "com.fasterxml.jackson" if versions[0].startswith("2.") else "tools.jackson"
    return f"{family}.{_JACKSON[names[0]]}:{names[0]}", versions[0]


def _okhttp(name: str) -> Callable[[list[str]], tuple[str, str] | None]:
    def told(strings: list[str]) -> tuple[str, str] | None:
        # From 5.0 on there is one for the JVM and one for Android, with the same text.
        versions = {found[1] for text in strings if (found := re.fullmatch(r"okhttp/([234]\.\d+[\w.+-]*)", text))}
        return (name, versions.pop()) if len(versions) == 1 else None
    return told


# What later releases say as well: 1.2.77 to 1.2.80 still say 1.2.76. Which of them it is, the number does not tell.
_FASTJSON_SAID_BY_OTHERS = {"1.1.15", "1.1.22", "1.1.25", "1.1.30", "1.1.35", "1.1.37", "1.2.51", "1.2.76", "1.2.83", "2.0.61", "2.0.64"}


def _fastjson(strings: list[str]) -> tuple[str, str] | None:
    versions = {text for text in strings if re.fullmatch(r"[12]\.\d+\.\d+[\w.+-]*", text)}
    return ("com.alibaba:fastjson", versions.pop()) if len(versions) == 1 and versions.isdisjoint(_FASTJSON_SAID_BY_OTHERS) else None


def _http_components(name: str) -> Callable[[str], tuple[str, str] | None]:
    def told(text: str) -> tuple[str, str] | None:
        stated = dict(re.findall(r"^[ \t]*(info\.\w+)[ \t]*[=:][ \t]*(.*?)[ \t\r]*$", text, re.M))
        version = stated.get("info.release", "")
        # What the module is called there changed over the releases, "HttpCore" and "Httpcore-nio": the path tells it.
        return (name, version) if stated.get("info.module", "").lower().startswith("http") and _RELEASE.fullmatch(version) else None
    return told


def _version_text(name: str | None = None) -> Callable[[str], tuple[str, str] | None]:
    """The file of Jackson before 2.2: the version, and from 2.0 on the groupId and the artifactId below it."""
    def told(text: str) -> tuple[str, str] | None:
        lines = text.split()
        if name and len(lines) in (1, 3) and _RELEASE.fullmatch(lines[0]):
            return name, lines[0]
        return _jackson(lines) if not name and len(lines) == 3 else None
    return told


# What an entry's path ends with -> what it tells. In front of it may be whatever the packages were moved below.
_ENTRIES: dict[str, Callable] = {
    "PackageVersion.class": _jackson,
    "okhttp3/internal/Version.class": _okhttp("com.squareup.okhttp3:okhttp"),
    "okhttp3/internal/Util.class": _okhttp("com.squareup.okhttp3:okhttp"),
    "com/squareup/okhttp/internal/Version.class": _okhttp("com.squareup.okhttp:okhttp"),
    "com/alibaba/fastjson/JSON.class": _fastjson,
    # They say what they are themselves; what moved the packages may have dropped the "org" too.
    "apache/http/version.properties": _http_components("org.apache.httpcomponents:httpcore"),
    "apache/http/nio/version.properties": _http_components("org.apache.httpcomponents:httpcore-nio"),
    "apache/http/client/version.properties": _http_components("org.apache.httpcomponents:httpclient"),
    "apache/http/entity/mime/version.properties": _http_components("org.apache.httpcomponents:httpmime"),
    "apache/http/nio/client/version.properties": _http_components("org.apache.httpcomponents:httpasyncclient"),
    "apache/hc/core5/version.properties": _http_components("org.apache.httpcomponents.core5:httpcore5"),
    "apache/hc/client5/version.properties": _http_components("org.apache.httpcomponents.client5:httpclient5"),
    "org/codehaus/jackson/impl/VERSION.txt": _version_text("org.codehaus.jackson:jackson-core-asl"),
    "org/codehaus/jackson/map/VERSION.txt": _version_text("org.codehaus.jackson:jackson-mapper-asl"),
    "VERSION.txt": _version_text(),
}
_NAMES = {posixpath.basename(path) for path in _ENTRIES}


def _rule(entry: str) -> Callable | None:
    # The longest that fits: a VERSION.txt of Jackson 1 says less than that of 2.
    return next((_ENTRIES[path] for path in _LONGEST_FIRST if entry == path or entry.endswith("/" + path)), None)


_LONGEST_FIRST = sorted(_ENTRIES, key=len, reverse=True)


def wants(entry: str, size: int) -> bool:
    """Whether an entry of a jar may tell the version of a library merged into it."""
    return size <= ENTRY_MAX_SIZE and posixpath.basename(entry) in _NAMES and _rule(entry) is not None


def of_entry(entry: str, data: bytes) -> tuple[str, str] | None:
    """The library (groupId:artifactId) and its version that an entry of a jar tells."""
    if (rule := _rule(entry)) is None:
        return None
    if not entry.endswith(".class"):
        return rule(data.decode("utf-8", "replace"))
    try:
        return rule(classfile.strings(data))
    except classfile.Malformed:
        return None


# Of a script. NAME is what a minifier may have made of any name, VALUE a version or the name of what holds it, SKIP the
# blanks and comments between two statements.
_NAME = r"[\w$]+"
_VERSION = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?"
# What was left out of a build of jQuery is said behind its version: "3.5.0 -ajax,-effects", "4.0.0+slim".
_TEXT = rf"[\"'`](?P<version>{_VERSION})(?:\+\w+)?(?: -[^\"'`\n]{{0,400}})?[\"'`]"
_OF_DATA = r"""\{\s*["']?version["']?\s*:\s*"""
_VALUE = rf"(?:{_TEXT}|(?P<held>{_NAME})(?P<of_data>\.version)?)"
# Comments of some length only: in a script of one line of megabytes, "//" is in many an address.
_SKIP = r"(?:\s|/\*(?:[^*]|\*(?!/)){0,500}\*/|//[^\n]{0,500}\n)*"
_END = rf"{_SKIP}[,;]{_SKIP}"
_SET = r"\s*=\s*"
# From the first letter on: a search that begins anew at each letter of a long word would take forever.
_OWN = rf"(?<![\w$])(?P<own>{_NAME})"


def _manifest(package: str) -> str:
    """The package.json of a library that reads its version from there, packed as it is."""
    return rf"""name["']?\s*:\s*["'`]{package}["'`]\s*,\s*["']?version["']?\s*:\s*["'`](?P<version>{_VERSION})["'`]"""


def _script_rule(pattern: str, *signs: str) -> tuple[re.Pattern[bytes], tuple[bytes, ...]]:
    """``signs``: what has to be in the script besides, wherever; looked for first, for it is quick."""
    return re.compile(pattern.encode()), tuple(sign.encode() for sign in signs)


# Not "exports": any module may give its version away like that.
_D3 = r"(?<![\w$.])" + _NAME + _SET + r"""\{{\s*version\s*:\s*["'`](?P<version>3\.{}\.\d+)["'`]\s*\}}\s*[,;]"""
_SCRIPTS: list[tuple[str, re.Pattern[bytes], tuple[bytes, ...]]] = [(name, *_script_rule(*rule)) for name, *rule in (
    ("dompurify", rf"{_OWN}\.version{_SET}{_VALUE}{_END}(?P=own)\.removed{_SET}\[", ".removed"),
    ("dompurify", rf"@license DOMPurify (?P<version>{_VERSION})", "@license DOMPurify"),
    ("highlight.js", rf"\.versionString{_SET}{_VALUE}", ".versionString", "highlightAuto", "registerLanguage"),
    ("moment", rf"{_OWN}\.version{_SET}{_VALUE}{_END}(?:[^\"'`;,]{{1,80}}[;,]{_SKIP})?(?P=own)\.(?:fn|ISO_8601|defaultFormat){_SET}",
     "_isAMomentObject"),
    ("jquery", rf"[{{,]{_SKIP}jquery\s*:\s*{_VALUE}{_SKIP},{_SKIP}(?:constructor|length|size|selector)\s*:", ".fn.init"),
    ("jquery-ui", rf"\.ui\.version{_SET}{_VALUE}", ".ui.version", ".widget"),
    ("jquery-ui", rf"\.extend\(\s*{_NAME}\.ui\s*,\s*\{{{_SKIP}version\s*:\s*{_VALUE}\s*,{_SKIP}(?:plugin|keyCode)\s*:", "keyCode"),
    ("lodash", rf"{_OWN}\.VERSION{_SET}{_VALUE}{_END}(?:{_NAME}\(\s*(?:\[\s*[\"'`]bind[\"'`]\s*,\s*[\"'`]bindKey[\"'`]|[\"'`]bind bindKey curry)"
               r"|(?P=own)\.prototype\.chain\s*=)", "bindKey"),
    ("axios", rf"{_OWN}\.isCancel{_SET}{_NAME}{_END}(?P=own)\.VERSION{_SET}{_VALUE}{_END}(?P=own)\.toFormData{_SET}", ".toFormData"),
    # The older ones have it from a file of its own, which a bundler makes a module that says nothing else.
    ("axios", rf"{_OWN}\.isCancel{_SET}[^;,]{{1,200}}{_END}(?P=own)\.VERSION{_SET}[^;,()]{{1,80}}\((?P<module>[^;,()]{{1,200}})\)\.version{_SKIP}[,;]",
     ".isAxiosError"),
    ("axios", _manifest("axios"), "axios"),
    ("elliptic", _manifest("elliptic"), "elliptic"),
    ("handlebars", rf"{_OWN}\.VERSION{_SET}{_VALUE}{_END}(?:(?:var|let|const)\s+{_NAME}\s*=\s*\d+{_END})?"
                   rf"(?P=own)\.COMPILER_REVISION{_SET}", ".COMPILER_REVISION"),
    ("angular", rf"full\s*:\s*{_VALUE}\s*,{_SKIP}major\s*:\s*\d+\s*,{_SKIP}minor\s*:\s*\d+\s*,{_SKIP}dot\s*:\s*\d+\s*,{_SKIP}codeName\s*:",
     "codeName"),
    ("pdfjs-dist", rf"apiVersion\s*:\s*{_VALUE}\s*,", "GetDocRequest"),
    # HugeRTE has gone on from it with numbers of its own, and has the old name nowhere.
    ("tinymce", rf"majorVersion\s*:\s*[\"'`](?P<major>\d+)[\"'`]\s*,{_SKIP}minorVersion\s*:\s*[\"'`](?P<minor>\d+\.\d+)[\"'`]\s*,{_SKIP}"
                r"releaseDate\s*:", "releaseDate", "tinymce"),
    ("ckeditor4", rf"timestamp\s*:\s*[\"'`][0-9A-Z]*[\"'`]\s*,{_SKIP}"
                  rf"version\s*:\s*[\"'`](?P<version>4\.\d+\.\d+)(?:-lts)?(?: \([^)]{{1,60}}\))?[\"'`]\s*,{_SKIP}revision\s*:", "CKEDITOR"),
    ("d3", _D3.format("[0-5]"), ".behavior", ".ascending", ".layout"),
    # Goes on from there where the other ends, at 3.5.17.
    ("@plotly/d3", _D3.format("[6-9]"), ".behavior", ".ascending", ".layout"),
    ("d3", rf"{_OWN}\.version{_SET}{_VALUE}{_END}(?P=own)\.(?:bisect|voronoi|window|zip){_SET}", ".bisectRight", ".variance"),
)]
_AXIOS_DATA = re.compile(rf"\.exports{_SET}{_OF_DATA}[\"'`](0\.2[2-7]\.\d+)[\"'`]\s*\}}".encode())
# The same of scripts: 3.0.8 of Handlebars still says 3.0.1, and 0.27.0 of axios 0.26.1. 3.10.2 is there of lodash-compat only.
_SAID_BY_OTHERS = {("lodash", "3.10.2"), ("tinymce", "4.3.4"), ("handlebars", "1.0.0-rc.3"), ("handlebars", "3.0.1"), ("handlebars", "4.0.5"), ("axios", "0.26.1")}
# How far before the place where a library is given its version what holds it is looked for. A minifier gives the same
# short name to many things; one of six letters it has left alone.
_NEAR = 200_000


def _held(data: bytes, name: bytes, of_data: bool, at: int) -> str | None:
    """The version that a name holds: the only one that it is given before the place where it is used."""
    given = re.compile(rb"(?<![\w$.])" + re.escape(name) + (_SET + (_OF_DATA if of_data else "") + _TEXT).encode())
    found = {match["version"] for match in given.finditer(data, 0 if len(name) >= 6 else max(at - _NEAR, 0), at)}
    return found.pop().decode() if len(found) == 1 else None


def of_script(data: bytes) -> frozenset[tuple[str, str]]:
    """The npm packages and versions that libraries packed into a script tell of themselves."""
    told, modules = set(), set()
    for name, pattern, signs in _SCRIPTS:
        if not all(sign in data for sign in signs):
            continue
        for found in pattern.finditer(data):
            parts = found.groupdict()
            if parts.get("major"):
                version = f"{parts['major'].decode()}.{parts['minor'].decode()}"
            elif parts.get("version"):
                version = parts["version"].decode()
            elif parts.get("module"):
                modules.add(parts["module"])
                continue
            else:
                version = _held(data, parts["held"], bool(parts["of_data"]), found.start("held")) if parts.get("held") else None
            if version:
                told.add((name, version))
    # More versions than there are of axios: some are of others, and which, the modules do not say.
    if modules and len(said := set(_AXIOS_DATA.findall(data))) <= len(modules):
        told |= {("axios", version.decode()) for version in said}
    return frozenset(told - _SAID_BY_OTHERS)
