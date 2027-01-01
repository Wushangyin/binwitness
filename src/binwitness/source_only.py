"""Source code that came without what is built from it: no build file or list of packages says what it asks for, and none of its
own classes is among those scanned. What it imports is read from it to say that its libraries are not in the result. An import names
no library and no version, so it is never made a component, and no service is asked about it."""
from __future__ import annotations

import bisect
import posixpath
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field

from binwitness.archive import TO_BE_BUILT
from binwitness.uncovered import nearest_first
from binwitness.wording import coded, first_few, said

JAVA, NPM = "Java", "npm"

# Folders of code that others wrote or a program did, which the delivery's own is built with.
_AT_HAND = frozenset("""
    generated-sources third_party third-party thirdparty vendor bower_components node_modules site-packages dist-packages
""".split())
# Folders of examples and tests, and of what code is generated from: none of it is in what is built.
_NOT_BUILT = frozenset("""
    archetype-resources demos doc docs example examples fixtures __fixtures__ __mocks__ resources sample samples template templates test
    testdata tests __tests__
""".split())

# What a Java runtime brings, those of earlier releases too. Others under javax and com.sun are of libraries (javax.mail, com.sun.jna).
# Android's are on the device.
_OF_THE_RUNTIME = re.compile(r"""(?:java|jdk|sun|javafx|android(?!\.(?:arch|support)\.)|dalvik|netscape\.javascript|org\.(?:ietf\.jgss|w3c\.dom|xml\.sax|omg)
    |javax\.(?:accessibility|activation|activity|annotation(?:\.processing)?(?=\.$)|crypto|imageio|jws|lang\.model|management|naming|net|print|rmi|script
        |security\.(?:auth|cert|sasl)|smartcardio|sound|sql|swing|tools|transaction\.xa|xml)
    |com\.sun\.(?:awt|beans|image|imageio|java|javadoc|javafx|jdi|jmx|jndi|management|media\.sound|naming|net|nio|org|rmi|rowset|security|source
        |swing|tools(?!\.(?:xjc|jxc|ws))|tracing|xml\.internal)
    )\.""", re.VERBOSE)
# An application server or the compiler has these, so that a complete delivery can lack them.
_OF_A_SERVER = ("javax.", "jakarta.")

_JAVA_COMMENT = re.compile(r"/\*.*?(?:\*/|\Z)|//[^\n]*", re.S)
_BETWEEN = re.compile(r"[\s;]*")
_PACKAGE = re.compile(r"package\s+([\w$]+(?:\s*\.\s*[\w$]+)*)\s*;")
_IMPORT = re.compile(r"import\s+(static\s+)?([\w$]+(?:\s*\.\s*[\w$]+)*)(\s*\.\s*\*)?\s*;")
# The comments, templates and strings of a script, and what is escaped outside them. A string without an end is over with its line: each of these
# ends somewhere, or to look for it again from the next would take the square of their number.
_NO_STATEMENT = re.compile(r"""/\*.*?(?:\*/|\Z)|//[^\n]*|`[^`\\]*(?:\\.[^`\\]*)*`|'(?:[^'\\\n]|\\.)*(?:'|(?=\n)|\\?\Z)|"(?:[^"\\\n]|\\.)*(?:"|(?=\n)|\\?\Z)|\\.""", re.S)
_MARKUP_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
_SCRIPT_BLOCK = re.compile(r"<script\b[^>]*>(.*?)(?:</script\s*>|\Z)", re.S | re.I)
# One that has no end is over where the next begins: to look for it further on would take the square of their number.
_UP_TO_FROM = r"""(?:[^'"`;()=\n]|\n(?![ \t]*(?:import|export)\b))*?\bfrom\s*"""
_STATIC_IMPORT = re.compile(rf"""(?:^|;)[ \t]*(?:import\s*(?:[\w$*{{]{_UP_TO_FROM})?|export\s*[*{{]{_UP_TO_FROM})(['"])([^'"\n]+)\1""", re.M)
_SEEMS_TO_IMPORT = re.compile(r";[ \t]*(?:import|export)\b")
# Translations are called .ts as well, and so are videos.
_TRANSLATIONS = re.compile(r"\s*<(?:\?xml|!DOCTYPE|TS\s+\w+\s*=)")
# A name that npm takes, and what in the package is asked for.
_BARE = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*(?=/|$)")
# Tests, and declarations of types, which are beside what they are for.
_BESIDE = re.compile(r"(?:^|/)__(?:tests|mocks|fixtures)__/|\.(?:spec|test|stories|d)\.[a-z]+$", re.I)
# What Node.js has itself.
_OF_NODE = frozenset("""
    assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events fs http http2 https
    inspector module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls trace_events tty
    url util v8 vm wasi worker_threads zlib
""".split())


@dataclass
class _File:
    at: str
    package: str | None                 # of Java: the one it says that it is in
    imports: dict[str, int]             # what each of its imports names, a package of Java or what a script asks for, with its line


@dataclass
class Sources:
    """The source code among what is scanned."""
    java: list[_File] = field(default_factory=list)
    scripts: list[_File] = field(default_factory=list)
    # The packages of the Java code of others that is there: what imports one has it at hand.
    _beside: set[str] = field(default_factory=set)

    def take(self, location: str, head: bytes) -> None:
        """``head``: the beginning of the file (see archive.SOURCE_HEAD)."""
        text, lower = head.decode("utf-8", "replace").removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n"), location.lower()
        if lower.endswith(".java"):
            file = _File(location, *_read_java(text))
            if _is_in(root := _root(file), _NOT_BUILT):
                return
            if not _is_in(root, _AT_HAND):
                self.java.append(file)
            elif file.package:
                self._beside.add(file.package)
        elif not (_BESIDE.search(location) or _is_in(_project(posixpath.dirname(location), whole=True), _NOT_BUILT | _AT_HAND)
                  or lower.endswith(".ts") and _TRANSLATIONS.match(text)):
            imports = _read_script(text, lower.endswith(".vue"))
            if imports or lower.endswith(TO_BE_BUILT) and not (lower.endswith(".ts") and "\0" in text):
                self.scripts.append(_File(location, None, imports))

    def found(self, built_in: Iterable[str], listed_in: Iterable[str], packages: Callable[[], Iterable[str]]) -> dict[str, dict]:
        """By the ecosystem, the folders that have such code, each with its number of files, and what these import that is not there: in how
        many files, and the first place. ``built_in``, ``listed_in``: the folders with a build file, and with a package.json, a lock file or
        installed packages. ``packages``: of all classes that are there."""
        out = {JAVA: self._java(_in_one_of(built_in), packages), NPM: self._npm(_in_one_of(listed_in))}
        return {ecosystem: told for ecosystem, told in out.items() if told}

    def _java(self, is_built: Callable[[str], bool], packages: Callable[[], Iterable[str]]) -> dict | None:
        roots: dict[str, list[_File]] = defaultdict(list)
        for file in self.java:
            roots[_root(file)].append(file)
        # Of code that is in no package, nothing tells whether its classes are there.
        roots = {root: files for root, files in roots.items() if any(file.package for file in files) and not is_built(root)}
        if not roots:
            return None
        own = {name for file in self.java if file.package for name in (file.package, _above_classes(file.package.split(".")))}
        asked = {name for files in roots.values() for file in files for name in file.imports} - own - self._beside
        there = {name for package in packages() for name in (package, _above_classes(package.split("."))) if name in own or name in asked}
        missing = asked - there
        # A single package of its own there says that it was built, and what it uses is looked for where that is.
        return _told({root: files for root, files in roots.items() if not there.intersection(file.package for file in files if file.package)
                      and any(name in missing and not name.startswith(_OF_A_SERVER) for file in files for name in file.imports)}, missing)

    def _npm(self, is_listed: Callable[[str], bool]) -> dict | None:
        folders_of: dict[str, list[_File]] = defaultdict(list)
        for file in self.scripts:
            folders_of[posixpath.dirname(file.at)].append(file)
        projects: dict[str, list[_File]] = defaultdict(list)
        for folder, files in folders_of.items():
            if not is_listed(folder):
                projects[_project(folder)] += files
        roots = {}
        for root, files in projects.items():
            if not any(file.at.lower().endswith(TO_BE_BUILT) for file in files):
                continue
            folders = {part for file in files for part in posixpath.dirname(file.at)[len(root):].split("/")} | {posixpath.basename(root)}
            files = [_File(file.at, None, _packages(file.imports, folders)) for file in files]
            if any(file.imports for file in files):
                roots[posixpath.commonpath([posixpath.dirname(file.at) for file in files])] = files
        return _told(roots, None)


def _read_java(text: str) -> tuple[str | None, dict[str, int]]:
    """The package that a file says it is in, and those that its imports name. Both come before anything else in it."""
    text = _JAVA_COMMENT.sub(_blank, text)
    at, package, imports, line, counted_to = _BETWEEN.match(text).end(), None, {}, 1, 0
    if stated := _PACKAGE.match(text, at):
        package, at = re.sub(r"\s", "", stated[1]), _BETWEEN.match(text, stated.end()).end()
    while stated := _IMPORT.match(text, at):
        line, counted_to = line + text.count("\n", counted_to, at), at
        parts = re.sub(r"\s", "", stated[2]).split(".")
        # What is imported is a class, or a member of one where it says static.
        parts = parts[:len(parts) - (stated[3] is None) - (stated[1] is not None)]
        name = _above_classes(parts)
        if name and not _OF_THE_RUNTIME.match(f"{name}."):
            imports.setdefault(name, line)
        at = _BETWEEN.match(text, stated.end()).end()
    return package, imports


def _above_classes(parts: Sequence[str]) -> str:
    """What is above the first part that is written as a class is: one can be in another. A package that is written so is not told from it, and
    is known by what is above it everywhere."""
    return ".".join(parts[:next((number for number, part in enumerate(parts) if part[:1].isupper()), len(parts))])


def _read_script(text: str, has_markup: bool) -> dict[str, int]:
    """What the static imports of a script ask for that is no path."""
    if has_markup:
        text = _MARKUP_COMMENT.sub(_blank, text)
        blocks = [block.span(1) for block in _SCRIPT_BLOCK.finditer(text)]
        text = "".join(_blank(text[end:begin]) + text[begin:until] for (_, end), (begin, until) in zip([(0, 0), *blocks], blocks))
    # Pages that show code have it in a template. What an import asks for is a string as well, so that of these only those are left out in which
    # an import seems to begin.
    text = _NO_STATEMENT.sub(lambda found: found[0] if found[0][0] in "'\"\\" and not _SEEMS_TO_IMPORT.search(found[0]) else _blank(found), text)
    imports, line, counted_to = {}, 1, 0
    for stated in _STATIC_IMPORT.finditer(text):
        line, counted_to = line + text.count("\n", counted_to, stated.start(1)), stated.start(1)
        name = _BARE.match(stated[2])
        if name and name[0] not in _OF_NODE:
            imports.setdefault(stated[2], line)
    return imports


def _blank(text: str | re.Match) -> str:
    """As many lines with nothing on them. A comment parts what is before it from what is after."""
    return " " + "\n" * (text if isinstance(text, str) else text[0]).count("\n")


def _packages(imports: dict[str, int], folders: Collection[str]) -> dict[str, int]:
    """Those of ``imports`` that are packages. ``utils/request`` and ``@api/user`` can be the project's own folders under a name that only its
    build knows."""
    out: dict[str, int] = {}
    for stated, line in imports.items():
        if "/" not in stated or stated.partition("/")[0].removeprefix("@") not in folders:
            out.setdefault(_BARE.match(stated)[0], line)
    return out


def _root(file: _File) -> str:
    """The folder that the packages of a Java file begin in."""
    folders, package = posixpath.dirname(file.at).split("/"), (file.package or "").split(".")
    while package and len(folders) > 1 and folders[-1] == package[-1]:
        folders.pop()
        package.pop()
    return "/".join(folders)


def _project(folder: str, whole: bool = False) -> str:
    """The folder of scripts that are built together: as far as one called src, which is laid out for Java if main or test follows, or all of
    the input or the archive. ``whole``: the folder itself then."""
    parts = folder.split("/")
    for at, part in enumerate(parts):
        if at and part == "src" and parts[at + 1:at + 2] not in (["main"], ["test"]):
            return "/".join(parts[:at + 1])
    return folder if whole else "/".join(parts[:max((number for number, part in enumerate(parts) if part.endswith("!")), default=0) + 1])


def _is_in(folder: str, names: frozenset[str]) -> bool:
    """Whether a folder is called so, or one that it is in. The first part is what the input is called."""
    return not names.isdisjoint(part.lower() for part in folder.split("/")[1:])


def _in_one_of(folders: Iterable[str]) -> Callable[[str], bool]:
    """Whether a folder is one of these or below one. The folders above it are not listed for that: a path can have tens of thousands."""
    known = frozenset(folders)
    lengths = sorted({len(folder) for folder in known})
    return lambda folder: "" in known or any(
        folder[:length] in known for length in lengths[:bisect.bisect_right(lengths, len(folder))] if folder[length:length + 1] in ("", "/"))


def _told(roots: dict[str, list[_File]], missing: Collection[str] | None) -> dict | None:
    """``missing``: of what they import, what is not there; None: all of it."""
    first, numbers = {}, Counter()
    for file in sorted((file for files in roots.values() for file in files), key=lambda file: file.at):
        for name, line in file.imports.items():
            if missing is None or name in missing:
                first.setdefault(name, f"{file.at}:{line}")
                numbers[name] += 1
    return {"folders": {root: len(roots[root]) for root in nearest_first(roots)},
            "imports": {name: {"files": numbers[name], "first": first[name]} for name in sorted(first)}} if first else None


# ---- what is said of it ----

def of(result: dict) -> dict[str, dict]:
    """Results of versions before 1.22.0 do not have it."""
    return result.get("source_only") or {}


def files(told: dict) -> int:
    return sum(told["folders"].values())


def names(told: dict) -> list[str]:
    """What is imported, that of the most files first."""
    return sorted(told["imports"], key=lambda name: (-told["imports"][name]["files"], name))


def what(ecosystem: str, told: dict) -> str:
    return said(("the libraries of {n} Java source file whose own class was not found", "the libraries of {n} Java source files whose own classes were not found")
                if ecosystem == JAVA else
                ("the packages of {n} front-end source file without a package.json or a lock file",
                 "the packages of {n} front-end source files without a package.json or a lock file"), n=files(told))


def warnings(source_only: dict[str, dict]) -> list[str]:
    return [_warning(ecosystem, list(told["folders"]), names(told)) for ecosystem, told in source_only.items()]


def _warning(ecosystem: str, folders: Sequence[str], imported: Sequence[str]) -> str:
    if ecosystem == JAVA:
        return coded("java-source-only", (
            "Java source code found ({listed}) without a build file, and none of its own classes among those scanned. It imports packages that are "
            "not there either: {names}. The libraries that have these, their versions and their vulnerabilities are not in this result; scan the war "
            "or the jar that is built from it, with its libraries in it. Where the build renames packages, the classes can be there under other names"),
            listed=first_few(folders), names=first_few(imported))
    return coded("npm-source-only", (
        "front-end source code found ({listed}) without a package.json, a lock file or installed packages. It imports packages, and nothing beside "
        "it states their versions: {names}. Which versions it is built with is not known, nor what vulnerabilities these have; scan the source with "
        "its package.json and the lock file that it is built with"), listed=first_few(folders), names=first_few(imported))
