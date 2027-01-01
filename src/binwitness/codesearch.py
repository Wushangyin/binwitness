"""Searches of a scan's code store: what calls a method, refers to a type or holds a string, which classes, files and
lines of configuration there are, and where a script or a page has a text.

An answer says what was read and what was not. ``complete`` means that all of the scope was read, and no more: CANNOT_SEE
names what no reading of it shows. Below ``full`` access an answer is of what that level may see: it holds nothing that
get_class, get_method and read_resource would refuse, except that a jar holds a hit.
"""
from __future__ import annotations

import re
import threading
import time
from collections import Counter
from collections.abc import Callable, Container, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from binwitness import classfile, codestore, disassembly, masking, pages
from binwitness.archive import NOT_ARCHIVES, START_FILES, as_written, names_read
from binwitness.context import digest

# Raised when a query that was understood can get another answer: a stored review says by which it was made. One that was
# misread and is understood now is not such a query: made again, it shows that the review's answer was wrong.
VERSION = 3
LEVELS = ("library", "masked", "full")
KINDS = ("call", "type", "string", "class", "config", "file", "script")
SECONDS = 60
SEARCHES_KEPT = 64      # a review can cite 50
QUERY_MAX = 300
LENGTH = f"query is a text of 1 to {QUERY_MAX} characters"
TEXT_SHOWN = 300
HITS_LISTED = 5000            # of a search in scripts, where a query of one letter has millions
NAMES_SHOWN = 20
LIBRARIES = "libraries"         # as a unit: all of them
MASKED_VIEW = "the masked view was searched, which leaves out names and values"
NOT_DECODED = "configuration files in an encoding that is not known"
NO_SCRIPTS = ("this code store has no scripts: an older version of binwitness wrote it, and a new scan with --keep-code "
              "keeps them")
_NO_LAUNCHER = ("the classes that start a Spring Boot jar (org.springframework.boot.loader) were not searched: the version of "
                "binwitness that wrote this code store did not keep them")
NOT_HELD = "is not in the code store, so what it extends is not known"
NOTHING_READ = "there is nothing here of what a search of this kind reads"
_SETTINGS_FEWER = ("an older version of binwitness wrote this code store: start scripts and the configuration files outside the usual "
                   "folders are not in it; a new scan with --keep-code has all")
_NAMES_FEWER = ("an older version of binwitness wrote this code store: the names of classes, jars and what is in no jar are not in "
                "it; a new scan with --keep-code has all")
_ARCHIVES_UNTOLD = ("the scan did not read all of the delivery, and an older version of binwitness wrote this code store, which does not "
                    "say what kind of file that was; a new scan with --keep-code does")
_VERSIONS_FEWER = ("an older version of binwitness wrote this code store: the classes that a jar has for a later Java only, or the same "
                   "as for the others, are with the jar's own; a new scan with --keep-code tells them")
SHADOWED = "the jar or folder has this class more than once, and this is not the copy that Java is taken to load"
AT_MASKED = ("call", "type", "config", "file")

CANNOT_SEE = {
    "call": "calls by reflection, through a dynamic proxy, a method handle looked up at run time or native code, calls in "
            "code generated at run time, what the bootstrap method of an invokedynamic calls itself, calls through a "
            "supertype's method with other parameters than the one asked about, and calls that a script, a template or an "
            "expression makes",
    "type": "class names put together at run time, and classes only reached through a framework's own rules",
    "string": "strings put together at run time or kept encoded",
    "class": "classes generated at run time or loaded from outside the delivery",
    "config": "values from the environment, the command line or a configuration service, defaults in a library's code, and "
              "what a placeholder (${...}) stands for; and files of other kinds than those that are read "
              f"({', '.join(sorted({*codestore.RESOURCE_EXTENSIONS, *START_FILES}))}, .env.*, Dockerfile, Procfile, "
              "META-INF/services, files without an extension that begin with #!, and samples of all these, such as "
              "application.yml.example), so that texts, style sheets and pages are not, nor what a scan was told to leave out",
    "file": "files outside the delivery and those that the scan was told to leave out, folders of version control and of caches, "
            "and what is in the jars of a Java runtime that is delivered as well",
    "script": "the same thing written in another way: a name put together at run time or read from an array, a method called "
              "through another name for its object, names that a packer made short; and scripts loaded from elsewhere",
}
# Kinds of files that hold no settings as a rule. Those of a page or a script are what kind script searches.
_NO_SETTINGS = frozenset(f".{extension}" for extension in """
    md markdown rst adoc txt text log csv tsv html htm xhtml jsp jspx jspf tag tagx ftl ftlh vm vue svelte js mjs cjs jsx ts tsx map css
    scss sass less styl svg png jpg jpeg gif bmp ico icns webp tif tiff psd mp3 mp4 wav ogg webm avi mov flv woff woff2 ttf otf eot
    pdf doc docx xls xlsx ppt pptx odt ods odp epub java kt kts scala c h cc cpp hpp go rs swift pyc pyo so dll dylib exe o a lib
    obj node wasm sf rsa dsa ec asc sig sha1 sha256 md5 gitignore gitattributes gitkeep npmignore editorconfig license notice xsd dtd wsdl
""".split())
_KINDS_NAMED = 8
_UNOPENED = ("archive", "python-archive")       # as in Walker.not_opened
_PLATFORM_ONLY = ("java/", "jdk/", "sun/", "com/sun/beans/", "com/sun/crypto/", "com/sun/imageio/", "com/sun/java/",
                  "com/sun/jdi/", "com/sun/jmx/", "com/sun/jndi/", "com/sun/management/", "com/sun/naming/", "com/sun/net/",
                  "com/sun/nio/", "com/sun/org/apache/", "com/sun/rmi/", "com/sun/rowset/", "com/sun/security/",
                  "com/sun/tools/javac/", "com/sun/xml/internal/", "javax/crypto/", "javax/management/", "javax/naming/", "javax/net/",
                  "javax/script/", "javax/security/auth/", "javax/sql/", "javax/xml/parsers/", "javax/xml/transform/",
                  "javax/xml/stream/", "javax/xml/xpath/", "javax/xml/validation/", "org/w3c/dom/", "org/xml/sax/")
_OBJECT = "java/lang/Object"
_STAND_IN_AT_THE_END = re.compile(r"(?:\b[CJKPR]|\.[mf])[1-9]\d*$", re.IGNORECASE)
# As Java, javadoc, javap and a method reference write it.
_METHOD = re.compile(r"(?P<owner>[^\s()#:]+)(?:#|\.|::)(?P<name>\"?<(?:cl)?init>\"?|[^\s().#/;\[\]:<>*?,\"']+)"
                     r"(?::?\s*\((?P<parameters>[^()]*)\)(?P<returned>\S*))?")
_CALL_WRITTEN = ("a query of kind call is class.method, with what it takes or without: org.example.Foo.bar, "
                 "org.example.Foo.bar(java.lang.String, int) or the whole descriptor, org.example.Foo.bar(Ljava/lang/String;I)V; "
                 "org.example.Foo.<init> is a call of the class itself, with new")
_TYPE_WRITTEN = "a query of kind type is the full name of one class: org.example.Foo, or org.example.Foo$Bar"
_FIELD_TYPE = r"\[*(?:[BCDFIJSZ]|L[^\s;,\[()<>/]+(?:/[^\s;,\[()<>/]+)*;)"
_JAVA_TYPE = re.compile(r"(?:final\s+)?(?P<name>[\w$]+(?:\.[\w$]+)*)(?P<arrays>(?:\s*\[\s*\])*)(?P<more>\s*\.\.\.)?"
                        r"(?:\s+[\w$]+(?P<behind>(?:\s*\[\s*\])*))?")
_PRIMITIVES = {"byte": "B", "char": "C", "double": "D", "float": "F", "int": "I", "long": "J", "short": "S", "boolean": "Z"}
# What a class's name has in front where it is given as the file it is in: these may be packages as well ...
_PLACE_OF_CLASSES = re.compile(r"(?:(?:^|(?<=/))(?:(?:WEB|BOOT)-INF/)?(?:classes|java|kotlin|groovy|scala)|!|(?<=/)versions/\d+)/")
# ... and these are not.
_NO_PACKAGE = re.compile(r".*(?:(?:^|/)(?:(?:WEB|BOOT)-INF/classes|src/\w+/(?:java|kotlin|groovy|scala))|!|/versions/\d+)/(?=.*/)")
_A_NAME = re.compile(r"[^\W\d][\w$]*(?:\.[^\W\d][\w$]*)+")
_WORD_OR_MARK = re.compile(r"\w+|[^\w\s]")
_OWN_CLASSES = ("the application's own classes, and those of jars that are not verified as published: a search of kind class takes "
                "them in at 'full' access only")
_NOT_PUBLIC = ("this query is not offered at this access level: it takes a class of a library that is verified as published, "
               "or of the Java platform; anything else needs 'full'")


class SearchRefused(ValueError):
    settled: tuple[str, ...] = ()

    def __init__(self, message: str, *settled: str):
        """``settled``: parts of the message that name nothing but what is public."""
        super().__init__(message)
        self.settled = settled


class NotPublic(SearchRefused):
    """The query is not of what this access level may be told of."""


class RefusedAtFull(SearchRefused):
    """Raised only where nothing is masked: its words need not be among those that a masked answer may have."""


@dataclass
class Answer:
    kind: str
    query: str
    scope: str
    units: tuple[str, ...]
    hits: list[dict] = field(default_factory=list)      # with the real names, whatever the level
    place: str = ""                                     # of a search in scripts: the file, folder or archive searched
    classes: int = 0
    files: int = 0
    gaps: Counter = field(default_factory=Counter)      # (unit, why) -> how many
    names: dict[tuple[str, str], set[str]] = field(default_factory=dict)       # of a gap: which files and classes, where that is known
    unresolved: set[str] = field(default_factory=set)   # the classes that may, or may not, be related to the queried one
    notes: list[str] = field(default_factory=list)
    other_files: dict[str, Any] = field(default_factory=dict)       # of a search in settings: see other_files_told
    late: bool = False                                  # stopped at its time limit

    @property
    def found(self) -> bool:
        return bool(self.hits)

    @property
    def complete(self) -> bool:
        return not self.gaps and not self.unresolved


# Of the kinds that take the classes of the libraries apart, one search at a time: together none is done before the last, and each
# meets its time limit.
_ONE_AT_A_TIME = threading.Lock()


def is_of_a_length(query: str) -> bool:
    return 0 < len(query.strip()) <= QUERY_MAX


def search(store: codestore.CodeStore, kind: str, query: str, unit: str | None = None, level: str = "full",
           seconds: float = SECONDS, waited: Callable[[float], None] | None = None) -> Answer:
    """``seconds`` counts from when the search begins, and ``waited`` is told how long that took where others were before it."""
    if kind not in KINDS:
        raise SearchRefused(f"kind is one of {', '.join(KINDS)}")
    # How long it is mcp_server checks as it was typed: below full the names in it were replaced since, by longer ones.
    if not query.strip():
        raise SearchRefused(LENGTH)
    if kind != "script":
        query = query.strip()       # in a line of a script what stands before a word may be meant
    key = (kind, query, unit, level)
    if (answer := store.searches.get(key)) is not None:
        return answer
    if kind not in ("call", "type", "string") or not (unit or "").strip():
        return _searched(store, key, seconds)
    came = time.monotonic()
    with _ONE_AT_A_TIME:
        if waited is not None:
            waited(time.monotonic() - came)
        return store.searches.get(key) or _searched(store, key, seconds)


def _searched(store: codestore.CodeStore, key: tuple[str, str, str | None, str], seconds: float) -> Answer:
    answer = _Search(store, *key, time.monotonic() + seconds).run()
    if not answer.late:         # with more time it finds more
        if len(store.searches) >= SEARCHES_KEPT:
            store.searches.clear()
        store.searches[key] = answer
    return answer


class _ClassFile(NamedTuple):
    unit: str
    entry: str                  # in its jar, where that is known
    application: bool
    data: bytes
    shadowed: bool = False


def other_files_shown(others: dict[str, Any], public_only: bool) -> dict[str, Any]:
    """``others`` with the extensions that are known, where a reader may not have the names of the application's own files."""
    if not public_only:
        return others
    kinds: Counter[str] = Counter()
    for extension, number in others.get("kinds", {}).items():
        kinds[extension if not extension or extension in _NO_SETTINGS or extension[1:] in NOT_ARCHIVES else "other"] += number
    return {**others, **({"kinds": dict(kinds)} if kinds else {})}


def other_files_told(others: dict[str, Any]) -> str:
    """What a search of settings did not read: ``others`` has "kinds", an extension -> how many files, and "installed", the
    number of configuration files that belong to a system, a runtime or a package."""
    kinds = others.get("kinds") or {}
    told = []
    for are_known, meaning in ((False, "that may hold settings and that it does not know"), (True, "that hold none as a rule")):
        listed = sorted(((number, extension) for extension, number in kinds.items() if (extension in _NO_SETTINGS) == are_known),
                        key=lambda one: (-one[0], one[1]))
        if listed:
            total = sum(number for number, _ in listed)
            some = ", ".join(f"{number} {'without an extension' if not extension else 'of others' if extension == 'other' else extension}"
                             for number, extension in listed[:_KINDS_NAMED])
            more = f", and {len(listed) - _KINDS_NAMED} more kinds" if len(listed) > _KINDS_NAMED else ""
            told.append(f"{total} of kinds {meaning} ({some}{more})")
    if others.get("installed"):
        told.append(f"{others['installed']} configuration files of what is installed in the delivery (a system, a Java runtime, "
                    f"packages of npm or Python)")
    return f"files that were not read for it: {'; '.join(told)}" if told else ""


class _Search:
    def __init__(self, store, kind: str, query: str, unit: str | None, level: str, until: float):
        self.store, self.kind, self.query, self.level, self.until = store, kind, query, level, until
        self.public_only = level != "full"
        if kind == "script":
            self.units, self.reader = None, store.reader()
            self._among_scripts((unit or "").strip())
            return
        self.units = resolve_units(store, unit, level) if unit is not None and unit.strip() else None
        self.all_libraries = self.units is not None and unit.strip() == LIBRARIES
        self.library = self.all_libraries or self.units is not None and all(
            store.units[u].get("published") for u in self.units)
        if self.public_only and not self.library:
            if level == "library" and kind != "class":
                raise SearchRefused(f"at 'library' access a search is of libraries: name one as unit, or {LIBRARIES!r} for "
                                    f"all; the application's own code and files need 'masked' or 'full'")
            if level == "masked" and kind not in (*AT_MASKED, "class") or kind == "class" and self.units is not None:
                raise SearchRefused(f"a search of kind {kind!r} in the application needs 'full' access; at 'masked' there "
                                    f"are {', '.join(AT_MASKED)}, and all kinds but config in the libraries: unit takes "
                                    f"the name of one, or {LIBRARIES!r} for all")
        if self.units is None:
            scope = ("the classes of the libraries verified as published" if self.public_only else
                     "all classes of the delivery that the code store holds") if kind == "class" else \
                "the application's own files" if kind in ("config", "file") else "the application's own classes"
        elif self.all_libraries:
            scope = "the libraries verified as published" if self.public_only else \
                "the libraries, also those merged into the application's jars"
        else:
            scope = store.unit_name(self.units[0])
        self.answer = Answer(kind, query, scope, tuple(self.units or ()))
        if kind in ("call", "type", "class") and query.startswith("@") and query.strip("@"):
            self.query = query.lstrip("@")
            self.answer.notes.append("an annotation is looked for by its name, without the @")
        self.reader = store.reader()

    def run(self) -> Answer:
        with self.reader:
            getattr(self, f"_{self.kind}")()
        if not (self.answer.hits or self.answer.classes or self.answer.files or self.answer.gaps):
            self._gap("", NOTHING_READ)
        if not self.answer.hits and not self.answer.late:
            self._found_nothing()
        self.answer.hits.sort(key=lambda hit: (hit.get("rank", 0), not hit.get("application", True), *(
            str(hit.get(k) or "") for k in ("class", "resource", "file", "script", "unit", "method", "descriptor")),
            hit.get("at") or 0, hit.get("line") or 0, hit.get("character") or 0))
        return self.answer

    def _found_nothing(self):
        """A query in a form that this kind does not take must not get the answer that there is none."""
        if self.kind in ("call", "type"):
            return      # read as they are, or refused before
        if len(self.query) > 2 and self.query[0] == self.query[-1] and self.query[0] in "\"'`":
            raise SearchRefused("the query is looked for as it is written: give it without the quotes")
        if self.kind == "class" and re.search(r"[\s;\[\]()<>*?,#:]", self.query.strip("*")):
            raise SearchRefused("a query of kind class is a part of a class's name and nothing else")
        if self.kind == "file" and re.search(r"[*?]", self.query.strip("*")):
            raise SearchRefused("a query of kind file is a part of a file's name, written without * and ?")
        if self.kind in ("string", "config", "script") and re.search(r"[*|\\]", self.query):
            self.answer.notes.append("the query was looked for as it is written, not as a pattern")

    # ---- what is read

    def _gap(self, unit: str, why: str, number: int = 1, name: str = ""):
        self.answer.gaps[unit, why] += number
        if name:
            self.answer.names.setdefault((unit, why), set()).add(name)

    def _recorded_gaps(self, *kinds: str):
        """What the store was written without, of the units searched."""
        if not self.store.accounts_for_gaps:
            self._gap("", "an older version of binwitness wrote this code store, without a record of what it lacks; a new "
                          "scan with --keep-code has one")
        if self.store.may_lack_archives and (self.units is None or self.all_libraries):
            self._gap("", _ARCHIVES_UNTOLD)
        if "class" in kinds and not self.store.names_all_files:
            for unit in self.units or ():
                jar, _, inside = unit.partition("!/")
                if inside.startswith("META-INF/versions/") and jar not in self.units and unit not in self.store.whole_jars:
                    self._gap(unit, _VERSIONS_FEWER)
        for left in self.store.left_out:
            unit = left["unit"]
            if left["kind"] not in kinds:
                continue
            # What is in an archive that was not opened may be the application's or a library's.
            if left["kind"] in _UNOPENED and (self.units is None or self.all_libraries):
                self._gap(unit, left["why"], name=left["name"])
                continue
            if self.units is not None and unit not in self.units:
                continue
            # A search of kind class without a unit is of the libraries too.
            if self.units is None and self.kind != "class" and unit in self.store.units and (
                    left["kind"] == "jar" or not self.store.units[unit].get("application")):
                continue
            if self.kind == "class" and self.public_only and not self.store.units.get(unit, {}).get("published"):
                continue
            self._gap(unit, left["why"], name=_dotted(left["name"]) if left["kind"] == "class" else left["name"])

    def _searched(self, meta: dict) -> bool:
        """Whether a class kept is one of the units searched. What a jar has for a later Java is a unit of its own, and a class that
        the jar has for that Java only, or the same as for others, is kept once."""
        jar = meta["unit"].partition("!")[0]
        return meta["unit"] in self.units or any(
            unit in self.units and unit not in self.store.whole_jars
            for unit in (f"{jar}!/META-INF/versions/{number}" for number in meta.get("for_java", ())))

    def _class_files(self) -> Iterator[_ClassFile]:
        """The classes searched, those included that another one of their name hides."""
        store = self.store
        wanted = sorted((meta["unit"], meta["class"], key) for key, meta in store.classes.items()
                        if (meta.get("application") if self.units is None else self._searched(meta)))
        whole = [unit for unit in self.units or () if unit in store.whole_jars]
        for unit, name, key in wanted:
            application = bool(store.classes[key].get("application"))
            if unit in whole and not application or application and self.all_libraries:
                continue
            if self._late(unit):
                return
            try:
                data = self.reader.entry_bytes(store.code_dir / "classes.zip", key)
            except codestore.StoreError:
                self._gap(unit, "class files that cannot be read", name=_dotted(name))
                continue
            self.answer.classes += 1
            yield _ClassFile(unit, store.classes[key].get("entry", ""), application, data, bool(store.units[unit].get("shadowed")))
        for unit in self.units or ():
            self._note_not_whole(unit)
            jar = unit.partition("!")[0]
            if unit not in store.whole_jars or jar != unit and jar in self.units:
                continue
            if self.public_only and not store.units[unit].get("published"):
                self.answer.notes.append("the application's jar also holds classes that are taken for libraries'; searching "
                                         "them needs 'full'")
                continue
            # Several in one jar where it has classes for later Javas.
            entries = store.entries_in_jars()
            held = {entry: (one, name) for one in (jar, *store.for_java.get(jar, ())) for name, entry in entries[one].items()}
            path = store.jar_path(unit)
            archive = self.reader.archive(path)
            for info in archive.infolist():
                entry = info.filename
                if not entry.endswith(".class") or entry.endswith("module-info.class"):
                    continue
                if self._late(unit):
                    return
                holder, name = held.get(entry, (jar, entry.removesuffix(".class")))
                if holder not in self.units:
                    continue
                application = store.is_application_class(holder, name)
                if application and (self.all_libraries or f"{holder}/{name}.class" in store.classes):
                    continue
                last = archive.getinfo(entry)       # which of two is the one that Java reads
                try:
                    data = self.reader.entry_bytes(path, info)
                    if last is not info and data == self.reader.entry_bytes(path, last):
                        continue
                except codestore.StoreError:
                    self._gap(holder, "class files that cannot be read", name=entry)
                    continue
                self.answer.classes += 1
                yield _ClassFile(holder, entry, application, data, last is not info)

    def _note_not_whole(self, unit: str):
        if not_whole(self.store, unit):
            self._gap(unit, "of its libraries' classes only those that findings are about are in the code store")
        elif lacks_launcher(self.store, unit) and _NO_LAUNCHER not in self.answer.notes:
            self.answer.notes.append(_NO_LAUNCHER)

    def _late(self, unit: str) -> bool:
        if time.monotonic() < self.until:
            return False
        self._gap(unit, "the search was stopped at its time limit; one unit at a time takes less")
        self.answer.late = True
        return True

    def _texts(self, unit: str, data: bytes) -> dict[int, str]:
        try:
            return classfile.texts(data)
        except classfile.Malformed:
            self._gap(unit, "class files that cannot be read")
            return {}

    def _taken_apart(self, unit: str, data: bytes, texts: Container[int]) -> disassembly.DisassembledClass | None:
        try:
            parsed = disassembly.read(data, texts=texts, unshown=self.kind != "call")
        except classfile.Malformed:
            self._gap(unit, "class files that cannot be read")
            return None
        if parsed.unread_annotations:
            self._gap(unit, "annotations that cannot be read", parsed.unread_annotations)
        return parsed

    def _named(self, written: str, ask: str) -> str:
        """The class that a query names, in a class file's words. What is told of it here depends on the text and on what is
        published only: at a level that may not know the application's classes, a right guess is answered as a wrong one is."""
        name = written.removesuffix(".class")
        if name.startswith("L") and name.endswith(";"):
            name = name[1:-1]
        if not re.fullmatch(r"[^\s;\[\]()<>*?,\"'#:/.]+(?:[/.][^\s;\[\]()<>*?,\"'#:/.]+)*", name):
            raise SearchRefused(ask)
        as_given = "/" in name
        found, taken = self._there(name), name
        if not found and name.endswith(".java") and not self._is_package(name):
            taken = name.removesuffix(".java")
            found = self._there(taken)
        if not found and as_given:
            inside = [taken[place.end():] for place in _PLACE_OF_CLASSES.finditer(taken)]
            java = masking.java_names()[0]
            found = next(filter(None, (self._there(rest) or rest in java and rest for rest in inside)), None)
            taken = _NO_PACKAGE.sub("", taken)
        if (read_as := found or _slashed(taken)) != _slashed(name):
            self.answer.notes.append(f"{_dotted(name)} was taken as {_dotted(read_as)}" if found or not self.public_only else
                                     "the query was taken without what is written around the name of the class")
        if found:
            return found
        name = read_as
        parts = name.split("/")
        if len(parts) == 1:
            there = some(similar(self.store, name, self.level))
            raise SearchRefused(f"{ask}; the query has no package, and with one there are: {there}", there)
        self._refuse_what_is_no_class(taken, ask)
        if as_given:
            return name
        nested = _nested(name)
        first = next((at for at, part in enumerate(parts, 1) if part[0].isupper()), None)
        if first is None:
            if _platform(name):
                raise SearchRefused(f"{ask}; {_dotted(name)} is a package")
            return name
        if first == len(parts):
            return name
        if parts[first - 1].isupper():      # sun.awt.X11 is a package
            raise SearchRefused(f"{ask}; the query can be read as more than one class: write the package with /, and with $ a class "
                                f"that is inside another, as in org/example/Foo$Bar")
        if _platform(name) and any(part[0].islower() for part in parts[first:]):
            raise SearchRefused(f"{ask}; {_dotted(name)} is not one: a method is what kind call takes")
        found = nested[-first]
        self.answer.notes.append(f"{_dotted(name)} was taken as {_dotted(found)}")
        return found

    def _shown(self, name: str) -> str:
        """A class that is not held. The name read out of a query is masked where it is right, which would tell a guess."""
        return _dotted(name) if not self.public_only or _dotted(name) == self.query else "the class"

    def _there(self, name: str) -> str | None:
        """The class there is that a name means: Java writes a nested one with a dot, a class file with a dollar sign."""
        slashed = _slashed(name)
        return next(filter(self._held, (slashed, *_nested(slashed))), None)

    def _is_package(self, name: str) -> bool:
        slashed = name.replace(".", "/")
        return slashed in masking.java_names()[1] or any(
            other.startswith(f"{slashed}/") for other in held_names(self.store, self.level))

    def _refuse_what_is_no_class(self, name: str, ask: str):
        """There is no such class, and of some names what there is shows that they are written wrong."""
        folded, java, slashed = _folded(name), masking.java_names()[0], _slashed(name)
        if slashed in java or "/" not in name and any(nested in java for nested in _nested(slashed)):
            return
        self._refuse_other_capitals(ask, {other for other in held_names(self.store, self.level) | java if _folded(other) == folded})
        if self._is_package(name):
            raise SearchRefused(f"{ask}; {_dotted(name)} is a package", _dotted(name))
        parts = re.split("[/.]", name)
        for at in range(len(parts) - 1, 1, -1):
            if parts[at][0].islower() and (outer := self._there(".".join(parts[:at]))):
                raise SearchRefused(f"{ask}; {_dotted(outer)} is a class, and has no class of that name inside it: a method is "
                                    f"what kind call takes", _dotted(outer))

    @staticmethod
    def _refuse_other_capitals(ask: str, there: set[str]):
        """``there``: names that differ from the query in capital letters only."""
        if there:
            shown = some(sorted(map(_dotted, there)))
            raise SearchRefused(f"{ask}; there is none of this name; what has the same letters is written {shown}", shown)

    def _method_named(self, owner: str, name: str, has_parameters: bool) -> tuple[str, str]:
        """The class and the method that a query of kind call names; a constructor may be written as Java has it."""
        package, as_written = owner.replace(".", "/"), name
        if name[0].isupper() and self._held(package) and self._held(f"{package}${name}") and not self._declares(package, name):
            if not has_parameters:
                raise SearchRefused(f"{_CALL_WRITTEN}; {_dotted(owner)}.{name} is a class, which kind type takes")
            owner, name = f"{package}${name}", "<init>"
        elif name[0].isupper() and not self._held(package):
            capitals = any(part[0].isupper() for part in package.split("/") if part)
            if self._held(f"{package}/{name}") or not capitals and _platform(f"{package}/") or \
                    capitals and package.startswith(("java/", "javax/")) and name != re.split(r"[/$]", package)[-1]:
                if not has_parameters:
                    raise SearchRefused(f"{_CALL_WRITTEN}; {_dotted(owner)}.{name} is a class, which kind type takes")
                owner, name = f"{owner}.{name}", "<init>"
        found = self._named(owner, _CALL_WRITTEN)
        if name in ("new", re.split(r"[/$]", found)[-1]) and not self._declares(found, name):
            name = "<init>"
        if name != as_written:
            self.answer.notes.append(f"the constructor of {_dotted(found)} was searched for")
        return found, name

    def _declares(self, owner: str, name: str) -> bool:
        return any(method[0] == name for outline in self._family_of(owner).outlines(owner) for method in outline.methods)

    def _family_of(self, owner: str) -> _Family:
        return _Family(self.store, self.reader, owner, self.public_only)

    def _held(self, name: str) -> bool:
        return any(not self.public_only or self.store.units[unit].get("published") for unit in self.store.units_holding(name))

    def _note_other_classes(self):
        if self.units is None and (self.store.whole_jars or +self.store.beside_the_application):
            self.answer.notes.append(f"the code of the libraries was not searched, which can do the same: unit {LIBRARIES!r} "
                                     f"searches all of it, and a jar's name one")

    # ---- call

    def _call(self):
        matched = _METHOD.fullmatch(self.query)
        if not matched:
            raise SearchRefused(_CALL_WRITTEN)
        written = matched["name"].strip('"')      # javap has quotes around <init>
        if written == "<clinit>":
            raise SearchRefused("no code calls <clinit>; a search of kind type finds what initializes the class")
        given = _Parameters(matched["parameters"], matched["returned"]) if matched["parameters"] is not None else None
        owner, name = self._method_named(matched["owner"], written, given is not None)
        self._only_public(owner)
        family = self._family_of(owner)
        declared = family.methods(owner, name)
        asked = [method for method in declared if given is None or given.fit(method[1])]
        if family.held(owner):
            if not declared:
                there = some(sorted({m[0] for m in family.outlines(owner)[0].methods if not m[2] & 0x1000} - {"<clinit>"},
                                    key=lambda other: (other.lower() != name.lower(), other)))
                whole = not family.missing(owner) - {_OBJECT} and not (self.public_only and any(
                    not is_public(self.store, above) for above in family.above(owner)[0]))
                # A hit through a class of the application that extends it would tell that a name of a method there is right.
                if whole or self.public_only and not self.library:
                    raise SearchRefused(f"{_dotted(owner)} has no method {name}"
                                        f"{'' if whole else ' of its own, and not all that is above it is known: name the class that has it'}"
                                        f"; it declares: {there}", there)
                self.answer.notes.append(f"{_dotted(owner)} does not declare {name}, and what it extends is not all in the "
                                         f"delivery")
            elif not asked:
                there = some(sorted({d for _, d, _ in declared}))
                raise SearchRefused(f"{_dotted(owner)}.{name} has no descriptor {given}; it has: {there}", there)
        elif not _platform(owner):
            self._gap("", f"{_dotted(owner)} {NOT_HELD}")
        elif self.public_only and not self.library:
            self._known_of_platform(name)
        # Neither a constructor, a static method nor a private one is what a call through a supertype runs.
        dispatched = name != "<init>" and not (asked and all(flags & 0x000A for _, _, flags in asked))
        inherited = name != "<init>" and not (asked and all(flags & 0x0002 for _, _, flags in asked))
        # For a method whose parameters are narrower than its supertype's, the compiler adds one that calls it.
        bridges = {d for outline in family.outlines(owner) for n, d, flags in outline.methods if n == name and flags & 0x0040}
        parameters = {_parameters(d) for d in (*(d for _, d, _ in asked), *bridges)}
        if given and not declared and given.descriptor:
            parameters.add(_parameters(given.descriptor))
        # Of a class that is not there it is not known which methods it has: what Java's way of writing means shows in the calls.
        guess = given if given and not declared else None
        needle, itself = classfile.text_constant(name), classfile.text_constant(owner)
        folded, in_other_capitals = b"" if declared or name == "<init>" else needle.lower(), set()
        # A class that names neither the queried one nor these parameters has no call that counts.
        described = [] if name == "<init>" else [classfile.encoded(one) for one in parameters] or [b""]
        others, related, others_unresolved = set(), set(), set()
        self._recorded_gaps("class", "jar", "archive")
        self._note_other_classes()
        for file in self._class_files():
            unit, data = file.unit, file.data
            if folded and folded in data.lower():
                in_other_capitals |= self._called_in_other_capitals(unit, data, name, family)
            if needle not in data or itself not in data and not any(one in data for one in described):
                continue
            try:
                refs, names = classfile.calls_of(data, name)
            except classfile.Malformed:
                self._gap(unit, "class files that cannot be read", name=file.entry)
                continue
            how, unknown = {}, set()
            for ref in refs:
                if guess and self.public_only and not self.library and not self._all_public(_parameters(ref[2])):
                    continue        # a class of the application's that is guessed right must not get another answer
                if ref[0] == owner:
                    if given is None or given.fit(ref[2]) or ref[2] in bridges:
                        how[ref] = "the class itself"
                    elif guess:
                        others.add(ref[2])
                elif name != "<init>" and (_parameters(ref[2]) in parameters or not parameters):
                    relation = family.relation(ref[0])
                    fits = not guess or guess.fit_parameters(ref[2])
                    if relation == "subtype" and inherited or relation == "supertype" and dispatched:
                        if fits:
                            how[ref] = relation
                        else:
                            related.add(ref[2])
                    elif relation is None and dispatched:
                        (self.answer.unresolved if fits else others_unresolved).add(ref[0])
                    elif relation is None and inherited and family.can_extend(ref[0]):
                        unknown.add(ref)
            if (how or unknown) and (parsed := self._taken_apart(unit, data, names)) is not None:
                for method in parsed.methods:
                    for instruction in method.instructions:
                        for member, made, bound in _members(instruction):
                            ref = (member.owner, member.name, member.descriptor)
                            if ref in unknown and bound == "static":
                                self.answer.unresolved.add(ref[0])
                            if ref not in how or bound and (how[ref] == "supertype" or how[ref] == "subtype"
                                                            and family.bound_below(ref)):
                                continue
                            self._add_call(file, parsed.name, method, instruction, ref, how[ref], made, family)
        if not self.answer.hits and not self.answer.late and not others:
            self._refuse_other_capitals(_CALL_WRITTEN, {f"{owner}.{other}" for other in in_other_capitals})
        if guess and not self.answer.late:
            self._told_of_others(f"{_dotted(owner)}.{name}", guess, others, related, others_unresolved)

    def _called_in_other_capitals(self, unit: str, data: bytes, name: str, family: _Family) -> set[str]:
        """Of a class that is not there, what calls it shows how a method's name is written."""
        found = set()
        for other in {text for text in self._texts(unit, data).values() if text != name and text.lower() == name.lower()}:
            try:
                owners = {ref[0] for ref in classfile.calls_of(data, other)[0]}
            except classfile.Malformed:
                continue        # told of by who asks for the calls themselves
            if any(owner == family.name or self._may_be_told(owner) and family.relation(owner) != "none" for owner in owners):
                found.add(other)
        return found

    def _told_of_others(self, method: str, given: _Parameters, others: set[str], related: set[str], unresolved: set[str]):
        """Nothing says which methods a class has that the delivery lacks. When it is called with other parameters only, those
        asked for may be written wrong, as add(java.lang.String) for a list of texts: that there is no such call is said of a
        whole descriptor only."""
        there = some(sorted(d for d in others or related if not self.public_only or self._all_public(d)))
        if not self.answer.hits:
            if (others or related) and not given.descriptor:
                raise SearchRefused(f"no call of {method} here has the descriptor {given}: that there is none is the answer for a "
                                    f"whole descriptor only, as (Ljava/lang/String;I)V is; those there are have: {there}", there)
            if given.descriptor and any(given.fit_parameters(other) or _loosely(other) == _loosely(given.descriptor) for other in others):
                raise SearchRefused(f"no call of {method} here has the descriptor {given}; those there are have: {there}", there)
            if not given.descriptor:
                self.answer.unresolved |= unresolved
        if others:
            self.answer.notes.append(f"{method} is called with other parameters than those asked for: {there}")

    def _add_call(self, file, name, method, instruction, ref, relation, made, family):
        hit = {"class": name, "method": method.name,
               "descriptor": method.descriptor, "flags": method.flags, "at": instruction.offset, "opcode": instruction.opcode, "member": ref,
               "through": relation}
        if made:
            hit["made_into"] = "a function object: the method runs when that is called"
        if relation == "subtype" and (declares := family.overriding(ref)):
            hit["overridden_in"] = declares
        self._add(hit, file)

    def _add(self, hit: dict, file: _ClassFile):
        name = hit["class"]
        hit |= {"unit": file.unit, "application": file.application}
        if file.entry and file.entry != f"{name}.class":
            hit["entry"] = file.entry
        if file.shadowed or file.unit in self.store.whole_jars and file.entry and (
                self.store.entries_in_jars()[file.unit].get(name, file.entry) != file.entry):
            hit["shadowed"] = SHADOWED
        self.answer.hits.append(hit)

    def _only_public(self, name: str):
        if self.public_only and not self.library and not is_public(self.store, name):
            raise NotPublic(_NOT_PUBLIC)

    def _may_be_told(self, name: str) -> bool:
        """Whether a class that was come upon may be named: what a published library refers to is published with it."""
        return not self.public_only or self.library or is_public(self.store, name)

    def _all_public(self, descriptor: str) -> bool:
        return all(is_public(self.store, name) for name in re.findall(r"L([^;]+);", descriptor))

    def _known_of_platform(self, name: str):
        """Refuse a method that nothing published shows to be the platform's: a hit through a class of the application that
        extends the platform's would tell that the application has a method of the name that was guessed."""
        needle = classfile.text_constant(name)

        def shows(data: bytes) -> bool:
            if needle not in data:
                return False
            try:
                return any(_platform(ref[0]) for ref in classfile.calls_of(data, name)[0])
            except classfile.Malformed:
                return False

        jars = sorted({(path.stat().st_size, path) for unit in self.store.whole_jars
                       if self.store.units[unit].get("published") and (path := self.store.jar_path(unit)).is_file()})
        for _, path in jars:
            for info in self.reader.archive(path).infolist():
                if info.filename.endswith(".class"):
                    if time.monotonic() >= self.until:
                        break
                    try:
                        if shows(self.reader.entry_bytes(path, info)):
                            return
                    except codestore.StoreError:
                        continue
        raise NotPublic("this query is not offered at this access level: no library of the delivery calls a method of "
                        "that name of the Java platform, so nothing shows that it is one; it needs 'full'")

    # ---- type, string

    def _type(self):
        name = self._named(self.query, _TYPE_WRITTEN)
        self._only_public(name)
        if not _platform(name) and not (is_public(self.store, name) if self.public_only else self.store.units_holding(name)):
            self.answer.notes.append(f"{self._shown(name)} is not in the code store: check the name")
        dotted = _dotted(name)
        needles = {classfile.encoded(name), classfile.encoded(dotted)}
        named = _whole(name, dotted)
        # A class that the delivery lacks: what refers to it, or to those in a package, shows how it is written.
        folded = set() if self._held(name) else {needle.lower() for needle in needles}
        meant, is_package = set(), False
        self._recorded_gaps("class", "jar", "archive", *(() if self.library else ("resource",)))
        self._note_other_classes()
        for file in self._class_files():
            unit, data = file.unit, file.data
            if not any(needle in data for needle in needles) and not (folded and any(one in data.lower() for one in folded)):
                continue
            held = self._texts(unit, data)
            if folded and not self.answer.hits:
                meant |= {other.replace(".", "/") for text in held.values() for other in _whole(name, dotted, folded=True).findall(text)}
                is_package = is_package or any(_below(name).search(text) for text in held.values())
            texts = {at for at, text in held.items() if named.search(text)}
            if not texts or (parsed := self._taken_apart(unit, data, texts)) is None or parsed.name == name:
                continue
            places = _places(parsed, name, named)
            for (member, descriptor, how), (at, number) in places.items():
                self._add({"class": parsed.name, "method": member, "descriptor": descriptor, "at": at, "as": how,
                           "times": number}, file)
            if not places:
                self._add({"class": parsed.name, "as": "a name in the class file only: a catch clause, a throws clause, "
                           "debugging data or an annotation not kept at run time"}, file)
        if not self.library:
            self._lines(named.search, name_is_public=True)
        if not self.answer.hits and not self.answer.late:
            if is_package:
                raise SearchRefused(f"{_TYPE_WRITTEN}; {dotted} is a package", dotted)
            self._refuse_other_capitals(_TYPE_WRITTEN, {
                other for other in meant - {name} if self._may_be_told(other)})
        if not self.answer.hits and _platform(name):
            self.answer.notes.append(f"nothing that was read names {self._shown(name)}: check the name")

    def _string(self):
        wanted = self.query.lower()
        needle = classfile.encoded(self.query).lower()
        # Of a letter outside ASCII the two cases have different bytes.
        folds = self.query.isascii() or self.query.lower() == self.query.upper()
        # What looks like the name of a class or a package is in the code that refers to it, and no string constant there.
        name, below = re.sub(r"[/$]", ".", wanted).strip(".*"), 0
        package = name.replace(".", "/") if _A_NAME.fullmatch(name) else ""
        self._recorded_gaps("class", "jar", "archive")
        self._note_other_classes()
        for file in self._class_files():
            unit, data = file.unit, file.data
            if package and not self.answer.hits and package.encode() in data.lower():
                below += _refers_below(self._texts(unit, data), _name_of(data), package)
            if folds and needle not in data.lower():
                continue
            texts = {at for at, text in self._texts(unit, data).items() if wanted in text.lower()}
            if not texts or (parsed := self._taken_apart(unit, data, texts)) is None:
                continue
            for member, descriptor, at, how, text in _strings(parsed):
                if wanted in text.lower():
                    self._add({"class": parsed.name, "method": member, "descriptor": descriptor, "at": at, "as": how,
                               "text": _around(text, wanted),
                               **({"whole": digest(text)} if len(text) > TEXT_SHOWN else {})}, file)
        if below and not self.answer.hits:
            self.answer.notes.append(f"no string constant has it, but {below} of the classes searched refer to a type of this name or "
                                     f"below it: kind type finds what refers to a class")

    # ---- class, file, config

    def _class(self):
        written = self.query.strip("*")
        if written[:1] in ("L", "l") and written.endswith(";"):
            written = written[1:-1]
        written = written.removesuffix(".class") or written
        self._recorded_gaps("jar", "class", "archive")
        units = self.store.units if self.units is None else self.units
        held = {(meta["unit"], meta["class"]): meta.get("entry", "") for meta in self.store.classes.values()
                if self.units is None or self._searched(meta)}
        for unit, entries in self.store.entries_in_jars().items():
            if unit in units:
                held.update({(unit, name): entry for name, entry in entries.items()})
        for unit, meta in self.store.units.items():
            if unit in units and (meta.get("published") or not self.public_only):
                self._note_not_whole(unit)
        among, is_all = [], True
        for (unit, name), entry in held.items():
            if self.public_only and not self.store.units[unit].get("published"):
                is_all = False
                continue
            application = self.store.is_application_class(unit, name)
            if application and self.all_libraries:
                continue
            self.answer.classes += 1
            among.append((unit, name, entry, application))
        # As it is written, else without what is around the class's name, as in the path of a file: /org/example/Foo.java.
        path = written.replace("\\", "/")
        bare = path.strip("/.").removesuffix(".java") or path
        readings = [path, path.strip("/."), bare, *(bare[place.end():] for place in _PLACE_OF_CLASSES.finditer(bare))]
        classes = {f".{_folded(name)}" for _, name, *_ in among}
        if path != bare and any(name.endswith(f".{_folded(bare)}") for name in classes) and not any(
                name.endswith(f".{_folded(path)}") for name in classes):
            readings = [bare]       # "org.example.Foo.java" is in the name of org.example.Foo$JavaHelper as well
        for reading in dict.fromkeys(filter(None, readings)):
            self._classes_with(_dotted(reading).lower(), among)
            if self.answer.hits:
                if reading != path:
                    self.answer.notes.append(f"{written} was taken as {_dotted(reading)}")
                return
        asked = f"{re.sub(r'[/$]', '.', bare)}."
        for name in sorted({name for _, name, *_ in among if "/" in name}):
            outer = _folded(name) + "."
            if asked.lower().startswith(outer) and asked[len(outer):len(outer) + 1].islower():
                raise SearchRefused(f"a query of kind class is a part of a class's name and nothing else; {_dotted(name)} is one: a "
                                    f"method is what kind call takes", _dotted(name))
        if not is_all:
            self._gap("", _OWN_CLASSES)

    def _classes_with(self, wanted: str, among: list[tuple[str, str, str, bool]]):
        nested = []
        for unit, name, entry, application in among:
            if wanted in _dotted(name).lower():
                simple = name.rpartition("/")[2].lower()
                self._add({"class": name, "rank": 0 if wanted in (_dotted(name).lower(), simple) else 1 if wanted in simple else 2}, self._listed(unit, entry, application))
            elif not wanted.endswith(".") and wanted in _dotted(name).lower().replace("$", "."):
                nested.append(({"class": name}, self._listed(unit, entry, application)))
        if not self.answer.hits:        # Java writes a nested class with a dot
            for hit, file in nested:
                self._add(hit, file)

    def _listed(self, unit: str, entry: str, application: bool) -> _ClassFile:
        return _ClassFile(unit, entry, application, b"", bool(self.store.units[unit].get("shadowed")))

    def _file(self):
        wanted = self.query.lower().replace("\\", "/").strip("*").removeprefix("./").lstrip("/")
        if self.public_only and not self.library and wanted not in masking.PUBLIC_FILES:
            raise SearchRefused("at 'masked' access a search of kind file takes the exact name of a file that frameworks "
                                f"define, one of: {', '.join(sorted(masking.PUBLIC_FILES))}")
        self._recorded_gaps("file", "jar", *_UNOPENED)
        listed = {unit: names for unit, names in self.store.file_names().items()
                  if self.units is not None or self.store.units[unit].get("application")}
        for unit in self.units or ():
            jar, _, version = unit.partition("!/")
            if unit in self.store.whole_jars and unit not in listed and (not version or jar not in self.units):
                listed[unit] = [n for n in names_read(self.reader.archive(self.store.jar_path(unit)))[0]
                                if n.startswith(version) and not n.endswith("/")]
        if self.units is None:
            if any(not meta.get("application") for meta in self.store.units.values()):
                self.answer.notes.append(f"the files in the libraries were not searched: unit {LIBRARIES!r} searches the names of "
                                         f"all, and a jar's name one")
            if not self.store.names_all_files:
                self._gap("", _NAMES_FEWER)
        elif not self.store.names_all_files:
            for unit in self.units:
                if unit not in self.store.whole_jars and self.store.units[unit].get("kind") != "config":
                    self._gap(unit, _NAMES_FEWER)
        readable = _readable(self.store)
        for (unit, path) in readable:
            if self.store.units[unit].get("kind") == "config":
                listed.setdefault(unit, []).append(path)
        for left in self.store.left_out:
            if left["kind"] == "resource" and self.store.units.get(left["unit"], {}).get("kind") == "config":
                listed.setdefault(left["unit"], []).append(left["name"])
        with_its_folder, of_code = [], []
        code = re.search(r"\.(?:class|jar)\b", wanted)
        for unit, names in listed.items():
            if self.units is not None and unit not in self.units:
                continue
            folders = [] if self.public_only else _folders(self.store.units[unit])
            for name in names:
                self.answer.files += 1
                fits = wanted in name.lower() if self.library or not self.public_only else wanted == name.lower().rsplit("/", 1)[-1]
                if fits or any(wanted.replace("!/", "/") in f"{folder}{name}".lower() for folder in folders):
                    key = _kept_as(readable, unit, name)
                    hit = {"file": name, "unit": unit, **({"resource": key} if key else {})}
                    if fits and not code and name.lower().endswith((".class", ".jar")):
                        of_code.append(hit)
                    else:
                        (self.answer.hits if fits else with_its_folder).append(hit)
        if not self.answer.hits:
            # A file's path in the delivery has more in front than its path in the jar or below the application's folder.
            self.answer.hits.extend(of_code or (with_its_folder if "/" in wanted else ()))
        elif of_code:
            self.answer.notes.append(f"{len(of_code)} classes and jars have it in their names too: with .class or .jar behind it "
                                     f"the search is of these")

    def _config(self):
        if self.library:
            raise SearchRefused("a search of kind config is of the application's files; kind file lists those of a library")
        wanted, loose = self.query.lower(), _loose(self.query)
        self._recorded_gaps("resource", *_UNOPENED)
        if not self.store.names_all_files:
            self._gap("", _SETTINGS_FEWER)
        if self.public_only and _STAND_IN_AT_THE_END.search(self.query):
            whole = re.compile(re.escape(wanted) + r"(?!\d)")       # K1 is another setting than K10
            self._lines(lambda text: bool(whole.search(text.lower())))
        else:
            # A YAML file has "port: 8080" where a properties file has "port=8080".
            alike = loose.replace(":", "=")
            self._lines(lambda text: wanted in text.lower() or bool(loose) and loose in _loose(text),
                        lambda text: "=" in alike and not self.public_only and alike in _loose(text).replace(":", "="))
        if self.public_only:
            # Of the view that is searched, the names and values that are left out are not known.
            self._gap("", MASKED_VIEW)
        if not self.answer.hits:
            kinds: Counter[str] = Counter()
            installed = 0
            for unit, meta in self.store.units.items():
                if meta.get("application") if self.units is None else unit in self.units:
                    kinds.update(meta.get("not_read") or {})
                    installed += meta.get("installed") or 0
            self.answer.other_files = {**({"kinds": dict(sorted(kinds.items()))} if kinds else {}),
                                       **({"installed": installed} if installed else {})}
            if told := other_files_told(other_files_shown(self.answer.other_files, self.public_only)):
                self.answer.notes.append(told)

    def _lines(self, matches, or_else=None, name_is_public: bool = False):
        """``or_else``: what counts where nothing matches."""
        otherwise = []
        for key, meta in self.store.resources.items():
            if self.units is not None and meta["unit"] not in self.units:
                continue
            try:
                text = self.store.read_resource_text(key)
            except codestore.StoreError:
                self._gap(meta["unit"], "configuration files that cannot be read", name=meta["path"])
                continue
            self.answer.files += 1
            doubt = self.store.undecoded.get(key)
            if doubt == "all" or doubt and not self.query.isascii():
                self._gap(meta["unit"], NOT_DECODED, name=meta["path"])
            lines = self.store.masker.mask_resource_lines(meta["path"], text) if self.public_only else \
                list(enumerate(masking.lines_of(text), 1))
            keys = _yaml_keys(lines) if as_written(meta["path"].lower()).endswith((".yml", ".yaml")) else {}
            before = len(self.answer.hits)
            for number, line in lines:
                for way, hits in ((matches, self.answer.hits), (or_else, otherwise)):
                    if way and (way(line) or number in keys and way(keys[number])):
                        hits.append({"resource": key, "unit": meta["unit"], "line": number,
                                     "text": _around(line.strip(), self.query.lower()),
                                     **({"key": keys[number].split(": ", 1)[0]} if number in keys else {})})
                        break
            if self.public_only and name_is_public and before == len(self.answer.hits) and matches(text):
                # As of a class that this level may not read: that the jar names it, and not where.
                self.answer.hits.append({"unit": meta["unit"], "hidden": True})
        if not self.answer.hits:
            self.answer.hits.extend(otherwise)

    # ---- script

    def _among_scripts(self, unit: str):
        """The scripts and pages that are searched, and what there are of them that the store does not have."""
        if self.level != "full":
            raise SearchRefused("a search of this kind needs 'full' access")
        store = self.store
        if store.scripts is None:
            raise RefusedAtFull(NO_SCRIPTS)
        if re.search(r"[\r\n]", self.query):
            raise RefusedAtFull("a query of kind script is a text within one line")
        place = place_of_scripts(store, unit) if unit and unit != LIBRARIES else ""
        if place:
            self.scripts = [at for at in store.scripts if pages.within(at, place)]
            left_out = [left for left in store.scripts_left_out
                        if not left["name"] or pages.within(left["name"], place) or pages.within(place, left["name"])]
            scope = f"the scripts and pages in {place}"
        else:
            of_libraries = unit == LIBRARIES
            self.scripts = [at for at, entry in store.scripts.items() if ("of" in entry) == of_libraries]
            left_out = [left for left in store.scripts_left_out if ("of" in left) == of_libraries or left["why"] == pages.NOT_OPENED]
            scope = "the scripts and pages of public libraries" if of_libraries else "the application's own scripts and pages"
        self.answer = Answer(self.kind, self.query, scope, (), place=place)
        if store.may_lack_archives and place not in store.scripts:
            self._gap("", _ARCHIVES_UNTOLD)
        for left in left_out:
            self._gap(left["name"], left["why"], left.get("number", 1))
        if not unit and any("of" in entry for entry in (*store.scripts.values(), *store.scripts_left_out)):
            self.answer.notes.append(f"scripts of public libraries were not searched, which can do the same: unit {LIBRARIES!r} "
                                     f"searches them, and the place of a file, a folder or an archive only what is there")

    def _script(self):
        """The texts as they are. Where none has the query so, what differs from it in capital letters, spaces and quotes only."""
        places: dict[str, list[str]] = {}
        for at in self.scripts:
            places.setdefault(self.store.scripts[at]["content"], []).append(at)
        read = self._in_scripts(places, lambda text: _occurrences(text, self.query))
        if self.answer.hits or self.answer.late:
            return
        longest, alike = _written_otherwise(self.query)
        self._in_scripts(read, lambda text: (found.start() for found in alike.finditer(text)) if longest in text.lower() else (),
                         again=True)
        if self.answer.hits:
            self.answer.notes.append("nothing has the query exactly as it is written: the hits differ from it in capital letters, "
                                     "spaces or quotes")

    def _in_scripts(self, places: dict[str, list[str]], occurrences: Callable[[str], Iterable[int]],
                    again: bool = False) -> dict[str, list[str]]:
        """Those that could be read. ``again``: they were read before, and what is doubtful of them is told."""
        read = {}
        for content, alike in places.items():
            if self._late(""):
                break
            try:
                text, doubt = self.store.page_text(alike[0], self.reader)
            except codestore.StoreError:
                for at in alike:
                    self._gap(at, "scripts and pages that cannot be read")
                continue
            read[content] = alike
            if not again:
                self.answer.files += len(alike)
                if doubt == "all" or doubt and not self.query.isascii():
                    for at in alike:
                        self._gap(at, "scripts and pages in an encoding that is not known")
            lines = None
            for start in occurrences(text):
                lines = lines or pages.LineStarts(text)
                room = HITS_LISTED - len(self.answer.hits)
                self.answer.hits.extend({"script": at, **lines.place(start), "application": "of" not in self.store.scripts[at]}
                                        for at in alike[:room])
                if len(alike) > room:
                    self._gap("", f"the search was stopped after {HITS_LISTED} hits: a longer query has fewer, and so has a place as unit")
                    return read
        return read


def _written_otherwise(query: str) -> tuple[str, re.Pattern]:
    """The longest part of a query in small letters, and what else in a line of a script says the same."""
    parts = _WORD_OR_MARK.findall(query)
    pattern, before = "", ""
    for part in parts:
        if before:
            pattern += r"[^\S\r\n]" + ("+" if re.match(r"\w", part) and re.match(r"\w", before) else "*")
        pattern += "[\"'`]" if part in "\"'`" else re.escape(part)
        before = part
    return max((part for part in parts if part not in "\"'`"), key=len, default="").lower(), re.compile(pattern, re.IGNORECASE)


def _occurrences(text: str, query: str) -> Iterator[int]:
    at = text.find(query)
    while at >= 0:
        yield at
        at = text.find(query, at + len(query))


def places_of_scripts(names: Iterable[str]) -> set[str]:
    """The files, folders and archives that these places name."""
    return {at[:end.start()] for at in names for end in re.finditer(r"(?<!!)/|!/|$", at) if end.start()}


def place_of_scripts(store: codestore.CodeStore, text: str) -> str:
    """The file, folder or archive that a client names: by its whole place, or by the end of it that no other has."""
    clean = re.sub(r"!?/$", "", text.replace("\\", "/"))
    there = places_of_scripts([*store.scripts, *(left["name"] for left in store.scripts_left_out if left["name"])])
    if clean in there:
        return clean
    found = sorted(at for at in there if at.endswith(f"/{clean.lstrip('/')}"))
    if not found:
        raise RefusedAtFull("unit is not a place that has scripts or pages: give a file, a folder or an archive as the hits of a "
                            f"search without unit name them, or {LIBRARIES!r}")
    if len(found) > 1:
        raise RefusedAtFull(f"unit is the name of {len(found)}; give one of: {some(found)}")
    return found[0]


class _Parameters:
    """What a query says in parentheses: a descriptor, or types as Java writes them, where a package may be missing. How Java's
    names are to be written as a descriptor is not guessed: the methods that there are are compared with them."""

    def __init__(self, parameters: str, returned: str):
        self.descriptor = None      # with the type returned: this method and no other
        self._written = f"({parameters}){returned}"
        self._start, self._types = f"({''.join(parameters.split())}".replace(".", "/"), None
        as_descriptor = bool(re.fullmatch(rf"\((?:{_FIELD_TYPE})*", self._start))
        if returned:
            returned = returned.replace(".", "/")
            if not as_descriptor or not re.fullmatch(rf"V|{_FIELD_TYPE}", returned):
                raise SearchRefused(_CALL_WRITTEN)
            self.descriptor = f"{self._start}){returned}"
            return
        while (plain := re.sub(r"<[^<>]*>", "", parameters)) != parameters:
            parameters = plain
        types = [_JAVA_TYPE.fullmatch(one.strip()) for one in parameters.split(",")] if parameters.strip() else []
        if all(types):
            self._types = [(one["name"].replace("$", "."),
                            (one["arrays"] + (one["behind"] or "")).count("[") + bool(one["more"])) for one in types]
        elif not as_descriptor:
            raise SearchRefused(_CALL_WRITTEN)

    def __str__(self):
        return self._written

    def fit(self, descriptor: str) -> bool:
        return descriptor == self.descriptor if self.descriptor else self.fit_parameters(descriptor)

    def fit_parameters(self, descriptor: str) -> bool:
        if _parameters(descriptor) == self._start:
            return True
        there = re.findall(_FIELD_TYPE, _parameters(descriptor))
        return self._types is not None and len(there) == len(self._types) and all(map(self._is, there, self._types))

    @staticmethod
    def _is(there: str, written: tuple[str, int]) -> bool:
        name, arrays = written
        one = there.lstrip("[")
        if len(there) - len(one) != arrays:
            return False
        if not one.startswith("L"):
            return _PRIMITIVES.get(name) == one
        full = one[1:-1].replace("/", ".").replace("$", ".")
        return full == name or full.endswith(f".{name}")


class _Family:
    """How the classes that calls name are related to the one asked about, read as far as the delivery holds them."""

    def __init__(self, store: codestore.CodeStore, reader: codestore.ClassReader, name: str, public_only: bool):
        self.store, self.reader, self.name, self.public_only = store, reader, name, public_only
        self._outlines: dict[tuple[str, bool], list[classfile.Outline]] = {}
        self._above: dict[str, tuple[set[str], set[str]]] = {}
        self._relations: dict[str, str | None] = {}

    def outlines(self, name: str, to_be_told: bool = False) -> list[classfile.Outline]:
        """``to_be_told``: a copy that the application changed, and a class of its own, have methods which a refusal must not name."""
        published = self.public_only and (to_be_told or name == self.name)
        if (name, published) not in self._outlines:
            found = []
            for unit in self.store.units_holding(name):
                if published and not self.store.units[unit].get("published"):
                    continue
                try:
                    found.append(self.reader.outline(unit, name))
                except codestore.StoreError:
                    continue
            self._outlines[name, published] = found
        return self._outlines[name, published]

    def held(self, name: str) -> bool:
        return bool(self.outlines(name))

    def above(self, name: str) -> tuple[set[str], set[str]]:
        """What a class extends and implements, through all its copies; and which of that the delivery does not hold."""
        if name not in self._above:
            seen, missing, left = set(), set(), [name]
            while left:
                current = left.pop()
                copies = self.outlines(current)
                if not copies and current != _OBJECT:
                    missing.add(current)
                for copy in copies:
                    for parent in copy.supertypes:
                        if parent not in seen:
                            seen.add(parent)
                            left.append(parent)
            self._above[name] = seen, missing
        return self._above[name]

    def missing(self, name: str) -> set[str]:
        return self.above(name)[1]

    def methods(self, owner: str, name: str) -> list[tuple[str, str, int]]:
        """The methods of the name that the class declares or inherits."""
        return [method for of in (owner, *(sorted(self.above(owner)[0]) if name != "<init>" else ()))
                for outline in self.outlines(of, to_be_told=True) for method in outline.methods if method[0] == name]

    def relation(self, other: str) -> str | None:
        """Whether ``other`` is a "subtype" or a "supertype" of the class asked about, "none", or None: not known."""
        if other not in self._relations:
            self._relations[other] = self._relate(other)
        return self._relations[other]

    def _relate(self, other: str) -> str | None:
        if other.startswith("["):
            return "none"
        above, missing = self.above(self.name)
        others, others_missing = self.above(other)
        if self.name in others:
            return "subtype"
        if other in above or other == _OBJECT:
            return "supertype"
        # What the platform's classes extend is the platform's: it has none of the delivery's above it.
        if any(_platform(self.name) or not _platform(gone) for gone in others_missing):
            return None
        if any(_platform(other) or not _platform(gone) for gone in missing):
            return None
        return "none"

    def can_extend(self, other: str) -> bool:
        """Whether a class of which not all is known may be a subtype of the one asked about."""
        return any(_platform(self.name) or not _platform(gone) for gone in self.above(other)[1])

    def bound_below(self, ref: tuple[str, str, str]) -> bool:
        """Whether a call that the compiler binds surely runs the method of a class between the one it names and the one
        asked about: Java takes the first upwards that declares it."""
        seen, current = set(), ref[0]
        while current != self.name and current not in seen:
            seen.add(current)
            held = self.outlines(current)
            if held and all(any(method[:2] == ref[1:] for method in outline.methods) for outline in held):
                return True
            above = {outline.super_name for outline in held}
            if len(above) != 1 or not (current := above.pop()):
                return False
        return False

    def overriding(self, ref: tuple[str, str, str]) -> str | None:
        """The class between the one a call names and the one asked about that has a method of its own for the call."""
        for of in (ref[0], *sorted(self.above(ref[0])[0] - self.above(self.name)[0] - {self.name})):
            for outline in self.outlines(of):
                if any(name == ref[1] and _parameters(descriptor) == _parameters(ref[2]) for name, descriptor, _ in outline.methods):
                    return of
        return None


def not_whole(store: codestore.CodeStore, unit: str) -> bool:
    """Whether a unit has classes of libraries that the store does not hold, though nothing was left out of it."""
    meta, beside = store.units[unit], store.beside_the_application[unit]
    if unit in store.whole_jars or meta.get("beside") or meta.get("kind") == "config" or meta.get("application") is True:
        return False
    if meta.get("class_files") == (len(meta["application"]) if meta["application"] else 0) + beside:
        return False
    # A jar packed by Spring Boot that was not kept whole has the launcher beside the application, and no other class.
    if meta.get("packed") and meta.get("kind") == "jar" and beside or lacks_launcher(store, unit):
        return False
    return not any(left["unit"] == unit and left["kind"] == "jar" for left in store.left_out)


def lacks_launcher(store: codestore.CodeStore, unit: str) -> bool:
    """Whether all that the store lacks of a jar packed by Spring Boot are the classes that start it, which versions before
    1.15.0 did not keep. With any other class that is not the application's the jar was kept whole, or is told as left out."""
    meta = store.units[unit]
    return bool(store.accounts_for_gaps and meta.get("packed") and meta.get("kind") == "jar" and unit not in store.whole_jars
                and isinstance(meta.get("application"), list) and meta["application"] and not store.beside_the_application[unit]
                and (meta.get("class_files") or 0) > len(meta["application"])
                and not any(left["unit"] == unit and left["kind"] == "jar" for left in store.left_out))


def resolve_units(store: codestore.CodeStore, text: str, level: str) -> list[str]:
    """The jar, or the application's folder, that a client names. Below ``full`` a name of the application's own that is
    guessed gets the answer of one that does not exist: only its token counts."""
    clean = text.strip()
    if clean == LIBRARIES:
        # Of the classes in the application's own jars that are taken for a library's, only names say so.
        return [unit for unit, meta in store.units.items() if meta.get("published")
                or level == "full" and meta.get("kind") != "config" and meta.get("application") is not True]
    found = []
    beside = {unit for of_one in store.beside.values() for unit in of_one}
    for unit, meta in store.units.items():
        if unit in beside and (level == "full" or meta.get("published")):
            names = {unit, store.unit_name(unit)}    # its jar's other names mean the whole jar
        elif level == "full" or meta.get("published"):
            names = {unit, store.unit_name(unit), meta.get("label"), *(meta.get("filenames") or ()),
                     *_coordinates(meta.get("component"))}
        elif level == "masked":
            names = {store.masker.scrub_text(store.unit_name(unit))}
        else:
            continue
        if clean in names:
            found.append(unit)
    exact = [unit for unit in found if clean in (unit, store.unit_name(unit))]
    found = exact if len(exact) == 1 else found
    if not found:
        raise SearchRefused("unit is not one of this scan's code store" + (" that this access level names" if level != "full" else "")
                            + ": give a jar's file name, its purl or group:artifact")
    if len(found) > 1:
        shown = [store.unit_name(u) if level == "full" or store.units[u].get("published") else
                 store.masker.scrub_text(store.unit_name(u)) for u in sorted(found)]
        raise SearchRefused(f"unit is the name of {len(found)}; give one of: {some(shown)}")
    return [*found, *store.beside.get(found[0], ())]


def _coordinates(purl: str | None) -> set[str]:
    matched = re.fullmatch(r"pkg:maven/([^/@]+)/([^@?]+)@([^?]+).*", purl or "")
    if not matched:
        return {purl} if purl else set()
    group, artifact, version = matched.groups()
    return {purl, purl.partition("@")[0], artifact, f"{group}:{artifact}", f"{group}:{artifact}:{version}"}


def _folders(unit: dict) -> list[str]:
    """What is in front of the names of a unit's files where the delivery has it."""
    places = [place.replace("!/", "/") for place in unit.get("locations") or ()]
    if unit.get("kind") == "config" and unit.get("label") != codestore.BESIDE_THE_PROGRAM:       # its files' names begin with its own
        return [place[:len(place) - len(place.rpartition("/")[2])] for place in places]
    return [f"{place}/" for place in places]


def as_a_path(name: str) -> str:
    """A name that somebody typed, or a place, to be compared by its end: a jar is one of the folders."""
    return "/" + name.strip().replace("\\", "/").removeprefix("./").lstrip("/").replace("!/", "/")


def _readable(store: codestore.CodeStore) -> dict[tuple[str, str], str]:
    return {(meta["unit"], meta["path"]): key for key, meta in store.resources.items()}


def _kept_as(readable: dict[tuple[str, str], str], unit: str, name: str) -> str | None:
    """The resource that has what is in a file, by the file's name in its jar or folder."""
    return next(filter(None, (readable.get((unit, path)) for path in (f"./{name}", name, codestore.logical_resource_path(name)))), None)


def files_meant(store: codestore.CodeStore, name: str) -> tuple[list[str], list[tuple[str, str]]]:
    """The files that ``name`` can mean, by where they are in the delivery and not by the name that the store reads them under: the resources
    that have what is in them, and the places of those of which only the names were kept, each with why. ``name``: a path, or the end of one,
    with its jar before it or not."""
    wanted = as_a_path(name)

    def is_meant(path: str) -> bool:
        return f"/{path.replace('!/', '/')}".endswith(wanted)

    listed = {unit: set(names) for unit, names in store.file_names().items()}
    by_its_end = {unit: {} for unit in {left["unit"] for left in store.left_out if left["kind"] == "resource"}}
    for unit, ends in by_its_end.items():
        for path in listed.setdefault(unit, set()):
            ends.setdefault(codestore.logical_resource_path(path), []).append(path)
    # The names of what is in no archive begin at the folder of the delivery.
    before = {unit: "" if (meta := store.units.get(unit, {})).get("kind") == "config" or meta.get("label") == codestore.OUTSIDE else f"{store.unit_name(unit)}!/"
              for unit in listed}
    readable, why, elsewhere = _readable(store), {}, {}
    for left in store.left_out:
        if left["kind"] == "resource":
            # On record by its place in the delivery, in its jar, or from the root of the classes: the names have it once, by the second.
            unit, parts = left["unit"], left["name"].split("!/")
            path = next((end for start in range(len(parts)) if (end := "!/".join(parts[start:])) in listed[unit]), None)
            if path is None:
                # Each of several that Java finds by one name is on record, unless one of them was kept: which one is not told.
                same = [end for end in by_its_end[unit].get(codestore.logical_resource_path(left["name"]), ()) if (unit, end) not in why]
                if len(same) == 1 or same and not _kept_as(readable, unit, left["name"]):
                    path = same[0]
            if path is not None:
                why[unit, path] = left.get("why") or ""
            else:
                elsewhere[unit, left["name"].removeprefix(before[unit])] = left.get("why") or ""
    fronts = {unit: [f"{store.unit_name(unit)}/", *_folders(store.units.get(unit, {}))] for unit in {*listed, *(unit for unit, _ in readable)}}

    def is_meant_in(unit: str, path: str) -> bool:
        return any(is_meant(front + path) for front in fronts[unit])

    found = {left["name"]: left["why"] for left in store.scripts_left_out if left["name"] and is_meant(left["name"])}
    found.update((before[unit] + path, reason) for (unit, path), reason in elsewhere.items() if is_meant_in(unit, path))
    kept = set()
    for unit, path in readable:
        if store.units[unit].get("kind") == "config":
            listed.setdefault(unit, set()).add(path)
            before[unit] = ""
    for unit, names in listed.items():
        for path in names:
            if is_meant_in(unit, path):
                if (unit, path) not in why and (key := _kept_as(readable, unit, path)):
                    kept.add(key)
                else:
                    # Of a script, why is on record beside its place.
                    place = before[unit] + path
                    found[place] = why.get((unit, path)) or found.get(place, "")
    unit_name, separator, path = name.strip().rpartition("!/")
    for unit in store.units_named(unit_name) if separator else ():
        if unit in store.whole_jars:
            with store.reader() as reader:
                if path in names_read(reader.archive(store.jar_path(unit)))[0]:
                    found[f"{store.unit_name(unit)}!/{path}"] = "of a library, only the classes can be read here"
    return sorted(kept), sorted(found.items())


def is_public(store: codestore.CodeStore, name: str) -> bool:
    """Whether a class's name is one that anybody may know: of a jar verified as published, or of the Java platform."""
    if not store.masker.is_kept_class(name):
        return False
    return _platform(name) or any(store.units[unit].get("published") for unit in store.units_holding(name))


def located(store: codestore.CodeStore, hit: dict, level: str) -> bool:
    """Whether the level may read what the hit is in, so that where in it can be told."""
    return not hit.get("hidden") and ("class" not in hit or _allowed(store, hit["unit"], hit["class"], level))


def _allowed(store: codestore.CodeStore, unit: str, name: str, level: str) -> bool:
    return LEVELS.index(store.required_access(unit, name)) <= LEVELS.index(level)


def copies(store: codestore.CodeStore, name: str, level: str, unit: str | None = None) -> list[str]:
    """The units with a copy of a class that the level may read, that of a finding's chain first, and last those that another
    copy hides from Java."""
    among = resolve_units(store, unit, level) if unit is not None and unit.strip() else None
    found = [u for u in store.units_holding(name) if (among is None or u in among) and _allowed(store, u, name, level)]
    return sorted(found, key=lambda u: (among is not None and u != among[0], bool(store.units[u].get("shadowed")),
                                        (u, name) not in store.chain_steps))


def held_names(store: codestore.CodeStore, level: str) -> set[str]:
    """The classes there are; below ``full`` those of published libraries only."""
    held = {(meta["unit"], meta["class"]) for meta in store.classes.values()}
    held |= {(unit, other) for unit, entries in store.entries_in_jars().items() for other in entries}
    return {other for unit, other in held if level == "full" or store.units[unit].get("published")}


def similar(store: codestore.CodeStore, name: str, level: str) -> list[str]:
    """Classes there are with the simple name of one there is not."""
    simple = name.rpartition("/")[2].lower()
    return sorted(_dotted(other) for other in held_names(store, level) if other.rpartition("/")[2].lower() == simple
                  or simple in other.rpartition("/")[2].lower().split("$"))


# ---- names and texts ------------------------------------------------------------------------------------------

def _platform(name: str) -> bool:
    return name.startswith(_PLATFORM_ONLY)


def _dotted(name: str) -> str:
    return name.replace("/", ".")


def _slashed(name: str) -> str:
    """As a class file has it; what has a dot behind a package written with / is a nested class."""
    package, slash, simple = name.rpartition("/")
    return f"{package}/{simple.replace('.', '$')}" if slash else name.replace(".", "/")


def _nested(name: str) -> list[str]:
    """The nested classes that a name written with nothing but dots can mean, the innermost first."""
    parts = name.split("/")
    return ["/".join(parts[:at]) + "$" + "$".join(parts[at:]) for at in range(len(parts) - 1, 0, -1)]


def _folded(name: str) -> str:
    """A name without what may be written in more than one way or is easily written wrong."""
    return re.sub(r"[/$]", ".", name).lower()


def _parameters(descriptor: str) -> str:
    """Without the type returned: an override may return a subtype of it."""
    return descriptor.partition(")")[0]


def _loosely(descriptor: str) -> str:
    """However a nested class is written, as Map.Entry or as Map$Entry."""
    return re.sub(r"[/$]", ".", descriptor)


def some(names: list[str]) -> str:
    more = len(names) - NAMES_SHOWN
    return ", ".join(names[:NAMES_SHOWN]) + (f" and {more} more" if more > 0 else "") if names else "none"


# "Lorg/example/Foo;" is the name in a descriptor.
_BEFORE_A_NAME = r"(?:(?<![\w$./])|(?<=[\[()<;:*+\-BCDFIJSZV]L)|(?<=^L))"


def _whole(*names: str, folded: bool = False) -> re.Pattern:
    either = "|".join(map(re.escape, names))
    return re.compile(rf"{_BEFORE_A_NAME}(?:{either})(?![\w$/]|\.\w)", re.IGNORECASE if folded else 0)


def _below(package: str) -> re.Pattern:
    """A class in the package, as a class file refers to it."""
    return re.compile(rf"{_BEFORE_A_NAME}{re.escape(package)}/[\w$]")


def _refers_below(texts: dict[int, str], itself: str, name: str) -> bool:
    """Whether a class file that is not of this name or below it refers to a type that is."""
    named = re.compile(rf"{_BEFORE_A_NAME}{re.escape(name)}(?![\w.])", re.IGNORECASE)
    return not named.match(itself) and any(map(named.search, texts.values()))


def _name_of(data: bytes) -> str:
    try:
        return classfile.outline(data).name
    except classfile.Malformed:
        return ""           # told of by who takes it apart


def _loose(text: str) -> str:
    """Spring reads maxHttpSize, max-http-size and MAX_HTTP_SIZE as one name."""
    return re.sub(r"[-_\s]", "", text).lower()


def _around(text: str, wanted: str) -> str:
    if len(text) <= TEXT_SHOWN:
        return text
    at = max(0, text.lower().find(wanted) - TEXT_SHOWN // 3)
    return ("…" if at else "") + text[at:at + TEXT_SHOWN] + ("…" if at + TEXT_SHOWN < len(text) else "")


_YAML_KEY = re.compile(r"""^(\s*)((?:-\s+)*)("[^"]*"|'[^']*'|[^\s#:'"\[\]{},][^#:]*?)\s*:(?:\s+(.*))?$""")


def _yaml_keys(lines: list[tuple[int, str]]) -> dict[int, str]:
    """line -> "a.b.c: value" of the lines of a YAML file that have a key, as a properties file would have it."""
    found, above = {}, []
    for number, line in lines:
        if not (matched := _YAML_KEY.match(line)):
            continue
        spaces, dashes, key, value = matched.groups()
        indent = len(spaces) + len(dashes)
        while above and above[-1][0] >= indent:
            above.pop()
        above.append((indent, key.strip("'\"")))
        found[number] = f"{'.'.join(name for _, name in above)}: {value or ''}".rstrip()
    return found


# ---- inside a class file --------------------------------------------------------------------------------------

_BOUND = {"invokestatic": "static", "invokespecial": "special", 6: "static", 7: "special", 8: "special"}


def _members(instruction: disassembly.Instruction) -> Iterator[tuple[disassembly.MemberRef, bool, str]]:
    """The methods an instruction calls, and those (True) that it makes a function object or a handle of; with it "static"
    or "special" for one that the class of the object has no say in."""
    operand = instruction.operand
    if isinstance(operand, disassembly.MemberRef):
        if not operand.is_field:
            yield operand, False, _BOUND.get(instruction.opcode, "")
        return
    for constant in _constants(operand):
        if constant.kind == "method_handle":
            yield constant.value.member, True, _BOUND.get(constant.value.kind, "")


def _constants(operand) -> Iterator[disassembly.ConstValue]:
    """An instruction's constants, with those that a bootstrap method is given."""
    if isinstance(operand, disassembly.ConstValue):
        yield operand
        if operand.kind == "dynamic":
            yield from _constants(operand.value)
    elif isinstance(operand, (disassembly.InvokeDynamic, disassembly.DynamicConst)):
        for argument in operand.static_args:
            yield from _constants(argument)


def _places(parsed: disassembly.DisassembledClass, name: str, named: re.Pattern) -> dict:
    """(member, its descriptor, how) -> (first offset, how often) of what refers to a class in another."""
    found: dict[tuple, tuple[int | None, int]] = {}

    def add(member, descriptor, how: str, at: int | None = None):
        first, number = found.get((member, descriptor, how), (at, 0))
        found[member, descriptor, how] = first, number + 1

    def annotated(annotations, member=None, descriptor=None):
        for annotation in annotations:
            if annotation.type_descriptor == f"L{name};":
                add(member, descriptor, "an annotation")
            for value in _annotation_texts(annotation):
                if named.search(value):
                    add(member, descriptor, "a value of an annotation")

    if parsed.super_name == name:
        add(None, None, "extended")
    if name in parsed.interfaces:
        add(None, None, "implemented")
    if parsed.signature and named.search(parsed.signature) and name not in parsed.supertypes:
        add(None, None, "a type argument")
    annotated(parsed.annotations)
    for member, descriptor, annotation, _ in parsed.unshown:
        annotated((annotation,), member, descriptor)
    for one in parsed.fields:
        if named.search(one.descriptor) or one.signature and named.search(one.signature):
            add(one.name, one.descriptor, "a field's type")
        if one.constant_value is not None and one.constant_value.kind == "string" and named.search(one.constant_value.value):
            add(one.name, one.descriptor, "a string")
        annotated(one.annotations, one.name, one.descriptor)
    for method in parsed.methods:
        where = method.name, method.descriptor
        if named.search(method.descriptor) or method.signature and named.search(method.signature):
            add(*where, "a parameter's or the result's type")
        annotated(method.annotations, *where)
        for group in method.parameter_annotations:
            annotated(group, *where)
        for instruction in method.instructions:
            for how in _uses(instruction, name, named):
                add(*where, how, instruction.offset)
    return found


def _uses(instruction: disassembly.Instruction, name: str, named: re.Pattern) -> Iterator[str]:
    operand = instruction.operand
    members = [operand] if isinstance(operand, disassembly.MemberRef) else [m for m, *_ in _members(instruction)]
    for member in members:
        if _element(member.owner) == name:
            yield "a field used" if member.is_field else "a method called" if operand is member else "a method made into a function object"
        elif named.search(member.descriptor):
            yield "a type in a call or a field used"
    if instruction.opcode in ("new", "anewarray", "checkcast", "instanceof") and _element(str(operand)) == name:
        yield {"new": "created", "anewarray": "an array created", "checkcast": "a cast", "instanceof": "instanceof"}[instruction.opcode]
    elif instruction.opcode == "multianewarray" and _element(operand[0]) == name:
        yield "an array created"
    if isinstance(operand, disassembly.InvokeDynamic) and named.search(operand.descriptor):
        yield "a type in a call or a field used"
    for constant in _constants(operand):
        if constant.kind == "class" and _element(constant.value) == name:
            yield "a class literal"
        elif constant.kind == "string" and named.search(constant.value):
            yield "a string"
        elif constant.kind == "method_type" and named.search(str(constant.value)):
            yield "a type in a call or a field used"


def _element(name: str) -> str:
    bare = name.lstrip("[")
    return bare[1:-1] if bare != name and bare.startswith("L") else bare


def _annotation_texts(annotation: disassembly.Annotation) -> Iterator[str]:
    def values(value: disassembly.AnnotationValue):
        if value.kind in ("string", "class"):
            yield value.value
        elif value.kind == "enum":
            yield value.value[0]
        elif value.kind == "annotation":
            yield value.value.type_descriptor
            yield from _annotation_texts(value.value)
        elif value.kind == "array":
            for one in value.value:
                yield from values(one)
    for _, element in annotation.elements:
        yield from values(element)


def _strings(parsed: disassembly.DisassembledClass) -> Iterator[tuple[str | None, str | None, int | None, str, str]]:
    def annotated(annotations, member=None, descriptor=None):
        for annotation in annotations:
            for text in _annotation_texts(annotation):
                yield member, descriptor, None, "a value of an annotation", text

    yield from annotated(parsed.annotations)
    for member, descriptor, annotation, _ in parsed.unshown:
        yield from annotated((annotation,), member, descriptor)
    for one in parsed.fields:
        if one.constant_value is not None and one.constant_value.kind == "string":
            yield one.name, one.descriptor, None, "a field's constant", one.constant_value.value
        yield from annotated(one.annotations, one.name, one.descriptor)
    for method in parsed.methods:
        yield from annotated(method.annotations, method.name, method.descriptor)
        for group in method.parameter_annotations:
            yield from annotated(group, method.name, method.descriptor)
        for instruction in method.instructions:
            for constant in _constants(instruction.operand):
                if constant.kind == "string":
                    yield method.name, method.descriptor, instruction.offset, "a string", constant.value
