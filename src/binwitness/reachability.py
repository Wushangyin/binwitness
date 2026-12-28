"""Whether the delivery's own code can call the code a finding is about: a search of the classes the delivery holds,
from its application code to the classes the fix of the vulnerability changed.

Of the four things that make a vulnerable component exploitable (the component is there; its flawed code is
called; an attacker's input reaches that code; privileges, configuration and environment allow the flaw), this
answers the second only, and at the granularity of classes. A finding is annotated, never removed or downgraded:
"no path found" holds only for what was analysed, and the analysis does not follow reflection by names obtained wholly at
run time, dynamic proxies, dependency injection, deserialization or the JDK's callbacks. Each application (a war,
a Spring Boot jar, what is in neither) is searched on its own: one cannot call another's classes.
"""
from __future__ import annotations

import functools
import hashlib
import heapq
import itertools
import json
import re
import threading
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace

from binwitness import classfile, fixes, nvd, progress
from binwitness.net import Net, NetError, OfflineMiss, map_parallel
from binwitness.outgoing import about
from binwitness.wording import Said, Several, beside, coded, said, stored, stored_list

# The grades of an edge, strongest first; a path is as strong as its weakest edge. A potential path is made of the
# first two only.
EVIDENCE = ("bytecode", "name_rule", "type_hierarchy")
EVIDENCE_TEXT = {
    "bytecode": "confirmed by bytecode: the class calls a method of the next one, uses a field of it, creates it, "
                "or extends or implements it; or makes a lambda or a method reference of a method of it, which runs "
                "when the function object made is called",
    "name_rule": "inferred from a name or a framework's rule: a string constant or a class literal of the class, a "
                 "META-INF/services file or a resource the class reads by name gives the next class's name; "
                 "a class loading by name has a matching constant prefix and optional suffix; the "
                 "class loads a method handle of the next one but no call of it is seen; or the step is made by only "
                 "some of the copies of the class the delivery holds, and which is loaded is not known. Or the path "
                 "starts at a class only a file or a rule makes an entry point (declared in web.xml or a library's "
                 "web-fragment.xml, named in an application file, a library's servlet annotation or "
                 "ServletContainerInitializer in a war). Reflection or the framework can create and call a class so "
                 "named, which is not checked",
    "type_hierarchy": "inferred from the type hierarchy (CHA): the class calls a method through dispatch "
                      "(invokevirtual, invokeinterface) on a type, and the next class is a subtype of that type that "
                      "declares a non-abstract instance method of the same name and descriptor, but that no code "
                      "the search reached creates; the call runs that method only if something outside the analysis creates "
                      "the subtype, or a subclass of it that inherits the method (a framework configured to, a "
                      "deserializer). Such a step never makes a potential path: it shows "
                      "on what condition a finding with no path found would have one",
}
# Edges not drawn for want of evidence are counted instead (see Program.reflective).
INSUFFICIENT = "classes using reflection may reach more classes than the name rules can infer"
FINDINGS = {
    "potential_path": "a chain of classes leads from application code to a class the fix changed (or the "
                      "advisory names), each step confirmed by bytecode or inferred from a name",
    "no_path_found": "no chain was found within the analysis; this does not mean the flaw cannot be exploited. "
                     "``if_created`` gives the chain there would be if something outside the analysis created a "
                     "class no analysed code creates (type hierarchy), when there is one",
    "not_analysed": "no search was made; the reason says why",
}
STATEMENT = (
    "Reachability answers the second of four questions: whether the delivery's own code can call the code a finding "
    "is about (the classes its fix changed, or that its advisory names). That the component is there is the "
    "finding's own evidence and is not judged again; whether an attacker's input reaches that code, and whether "
    "privileges, configuration and the environment allow the flaw, are not judged. It is a search of classes, not of "
    "methods: a chain means each class on it refers to the next, not that the methods connect. Each war or Spring "
    "Boot jar is searched on its own. \"No path found\" holds only within the analysis and does not mean the flaw "
    "cannot be exploited. No finding is removed, downgraded or left out of a count for it.")
NOT_COVERED = (
    "reflection with a name obtained wholly at run time or outside the supported constant prefix and suffix rules",
    "dynamic proxies and bytecode generated at run time",
    "dependency injection by type, and annotations other than the entry points listed (an application's own "
    "classes are all entry points)",
    "classes loaded from outside the delivery (an application server's, plugins, the JDK's)",
    "callbacks from the JDK, unless the class called back is reached otherwise",
    "deserialization: a Serializable class can be instantiated from an attacker's stream without any call path",
    "configuration files that name classes other than by their full name (XML, YAML, properties)",
    "scripts, templates and expression languages that call Java code",
    "native code",
)
# A package alone can plausibly select a small family of plugins. Beyond 32 choices it points too widely.
PACKAGE_MATCH_MAX = 32
STEPS_TOLD_MAX = 16     # classes whose steps are kept in words: those of a large one are megabytes
_SIMPLE_NAME = re.compile(r"[^\W\d]\w*")
_RUNTIME_PART = re.compile(r"[\w$]+")
_PLATFORM_PACKAGES = ("java.", "javax.", "jdk.", "sun.", "com.sun.")
RESOURCE_MAX = 1 << 20
# A class file is read whatever its size up to this: the largest a compiler makes are a few megabytes.
CLASS_MAX = 16 << 20
_TEXT_EXTENSIONS = (".xml", ".properties", ".factories", ".imports", ".yml", ".yaml", ".json", ".conf", ".cfg",
                    ".dat", ".handlers", ".schemas", ".list", ".txt", ".mf", ".tld", ".ini")
# A run of the characters a dotted class name is made of; split and checked after (see _dotted_names). A pattern
# that matched the names themselves would backtrack over every long run of letters (a base64 blob) at each of its
# characters.
_RUN = re.compile(r"[\w$.]+")
_NAME_MAX = 512
# A nested class's name as text gives it: FlawedParser$Inner, org.lib.FlawedParser$Inner.
_NESTED = re.compile(r"(?<![\w$.])(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*(?:\$\w+)+")
_CLASSES_DIR = re.compile(r"(?:^|/)(?:WEB-INF|BOOT-INF)/classes/")
# Delimiters between resource names in a single string constant (Struts's default list, Spring's
# ConfigurableApplicationContext.CONFIG_LOCATION_DELIMITERS).
_RESOURCE_DELIMITERS = re.compile(r"[,;\s]+")
# Where an application packed as one archive keeps its classes and libraries; what is before it is that archive.
_PACKED = re.compile(r"(?:^|/)(WEB-INF|BOOT-INF)/")
# A war is one application, whatever folder of it a class is in: its servlet container gives no other war its classes.
_WAR = re.compile(r"\.war!/", re.IGNORECASE)
# What a deployment descriptor has the servlet container create.
_DECLARED = re.compile(r"<(servlet|filter|listener)-class>\s*([\w.$]+)\s*</\1-class>")
_DESCRIPTORS = ("web.xml", "web-fragment.xml")
SERIALIZABLE = {"java/io/Serializable", "java/io/Externalizable"}
# The servlet API's types: a class of the delivery that is one is called by the container.
SERVLET_TYPES = {f"{api}/servlet/{name}" for api in ("javax", "jakarta")
                 for name in ("Servlet", "Filter", "ServletContextListener", "ServletContainerInitializer",
                              "http/HttpServlet", "GenericServlet", "http/HttpSessionListener",
                              "ServletRequestListener")}
INITIALIZERS = tuple(f"META-INF/services/{api}.servlet.ServletContainerInitializer" for api in ("javax", "jakarta"))
# "checked": only a body that is a diff is digested (see _diff_classes); a digest kept before that is not used.
DIFF_DIGEST = f"fix classes, reader {fixes.READER}, checked"
FIX_WORKERS = 4
FIX_FAILURES_TO_STOP = 5
CHAIN_SHOWN = 6
LISTED = 20


class Unit:
    """The classes, and the resources that may name classes, of one jar or of the files of one application found
    outside any jar."""

    def __init__(self, label: str, known: dict | None = None):
        self.label = label
        self._known = known                           # what its classes share with those of other units: classfile.read
        self.classes: dict[str, classfile.ClassInfo] = {}
        self.paths: dict[str, str] = {}               # class -> the entry or location it was read from
        self.by_path: dict[str, str] = {}             # entry -> the class it holds
        # class -> each of its versions with the entry it was read from, when the unit holds more than one (a
        # multi-release jar's): ``classes`` has them merged
        self.versions: dict[str, list[tuple[str, classfile.ClassInfo]]] = {}
        self.resources: dict[str, tuple[str, ...]] = {}  # resource, as a class loader names it -> dotted names
        self.declared: dict[str, tuple[str, str]] = {}  # dotted name -> what a descriptor declares it as, and which
        self.unreadable: dict[str, str] = {}          # entry or location -> why its class was not read
        # entry or location -> why a file that may name classes (web.xml, a service file) was not read
        self.unreadable_resources: dict[str, str] = {}
        # "WEB-INF" or "BOOT-INF" when the jar is an application packed as one archive (a Spring Boot jar)
        self.packed: str | None = None

    def _notice_layout(self, name: str):
        if not self.packed and (packed := _PACKED.match(name)):
            self.packed = packed.group(1)

    def wants(self, name: str, size: int | None) -> bool:
        self._notice_layout(name)
        lower = name.lower()
        if lower.endswith(".class"):
            if lower.endswith("module-info.class"):
                return False
            if size is not None and size > CLASS_MAX:
                self.unreadable[name] = f"larger than {CLASS_MAX} bytes, not read"
                return False
            return True
        if not (lower.endswith(_TEXT_EXTENSIONS) or "meta-inf/services/" in lower):
            return False
        if size is not None and size > RESOURCE_MAX:
            self.unreadable_resources[name] = f"larger than {RESOURCE_MAX} bytes, not read"
            return False
        return True

    def not_read(self, name: str | None, why: str):
        # An unopened jar leaves one gap of unknown size in the classes searched.
        if name is None:
            self.unreadable[""] = why
        elif name.lower().endswith(".class"):
            self.unreadable[name] = why
        else:
            self.unreadable_resources[name] = why

    def take(self, name: str, data: bytes):
        self._notice_layout(name)
        if name.lower().endswith(".class"):
            if len(data) > CLASS_MAX:
                self.unreadable[name] = f"larger than {CLASS_MAX} bytes, not read"
                return
            try:
                info = classfile.read(data, self._known)
            # The analysis only annotates: whatever a class file does to the reader, the scan goes on without it.
            except Exception as error:   # noqa: BLE001
                self.unreadable[name] = str(error) if isinstance(error, classfile.Malformed) else \
                    f"unreadable class file: {error.__class__.__name__}: {error}"
                return
            known = self.classes.get(info.name)
            # A multi-release jar holds a class once per Java version: what any of them refers to counts, and each is
            # kept, so that a step only some of them make is not put as confirmed.
            if known is not None:
                self.versions.setdefault(info.name, [(self.paths[info.name], known)]).append((name, info))
            self.classes[info.name] = info if known is None else _merged(known, info)
            if known is None or _CLASSES_DIR.search(name):
                self.paths[info.name] = name
            self.by_path[name] = info.name
            return
        service = "meta-inf/services/" in name.lower()
        # ServiceLoader reads a services file as UTF-8, a byte that is not replaced (so a name holding one is no name);
        # the other files are searched for names in ASCII, whatever their encoding.
        text = _uncommented(name.lower(), data.decode("utf-8", "replace") if service else data.decode("latin-1"))
        if service:
            found = set(_service_names(text))
        else:
            found = {t for t in _dotted_names(text) if _class_like(t)}
        if found:
            resource = classpath_name(name)
            found.update(self.resources.get(resource, ()))
            self.resources[resource] = tuple(sorted(found))
        if name.rsplit("/", 1)[-1].lower() in _DESCRIPTORS:
            for kind, declared in _DECLARED.findall(text):
                self.declared.setdefault(declared, (kind, classpath_name(name)))


def scope_of(location: str) -> tuple[str | None, str | None]:
    """The application a location is part of: the war, Spring Boot jar or folder of one it is in (its location,
    "" for the folder walked), None when it is in none; and "WEB-INF" or "BOOT-INF", by which that is told."""
    found = war = None
    for found in _PACKED.finditer(location):
        pass
    for war in _WAR.finditer(location):
        pass
    if war is not None and (found is None or war.end() > found.start()):
        return location[:war.start() + len(".war")], "WEB-INF"
    return (None, None) if found is None else (location[:found.start()].removesuffix("!"), found.group(1))


def classpath_name(location: str) -> str:
    """A resource as a class loader names it: the part of its location within the jar or the classes folder."""
    inner = location.rsplit("!/", 1)[-1]
    found = None
    for found in _CLASSES_DIR.finditer(inner):
        pass
    resource = inner[found.end():] if found else inner
    return re.sub(r"^META-INF/versions/[0-9]+/(?=META-INF/services/)", "", resource)


def in_classes_dir(path: str) -> bool:
    """Whether a jar entry lies in a packed application's classes directory (WEB-INF/classes or BOOT-INF/classes)."""
    return bool(_CLASSES_DIR.match(path))


def _uncommented(lower: str, text: str) -> str:
    """A resource's text without its comments: a class named only in a comment is not configured."""
    if lower.endswith((".xml", ".tld")):
        kept, at = [], 0
        while (start := text.find("<!--", at)) >= 0:
            kept.append(text[at:start])
            end = text.find("-->", start + 4)
            at = len(text) if end < 0 else end + 3
        kept.append(text[at:])
        return "".join(kept)
    service = "meta-inf/services/" in lower
    if service or lower.endswith((".properties", ".factories", ".imports", ".yml", ".yaml", ".conf", ".cfg",
                                  ".ini", ".list", ".handlers", ".schemas")):
        marks = ("#", "!") if lower.endswith(".properties") else ("#",)
        kept = []
        for line in _LINE_END.split(text):
            if line.lstrip().startswith(marks):
                continue
            # A service file's comment may follow a name; YAML's, a value after a space.
            if service:
                line = line.split("#", 1)[0]
            elif lower.endswith((".yml", ".yaml")):
                line = line.split(" #", 1)[0]
            kept.append(line)
        return "\n".join(kept)
    return text


def _dotted_names(text: str) -> Iterator[str]:
    for match in _RUN.finditer(text):
        token = match.group().strip(".")
        if "." in token and len(token) <= _NAME_MAX and all(
                part and not part[0].isdigit() for part in token.split(".")):
            yield token


# Java ends a line of a services or properties file at CR, LF or CR LF only; str.splitlines also at U+2028, NEL
# and others, which would split a comment and make its rest a line.
_LINE_END = re.compile(r"\r\n|\r|\n")

# A binary class name as a service file gives one, a line to itself (java.util.ServiceLoader).
_PROVIDER = re.compile(r"(?:(?:[^\W\d]|\$)[\w$]*\.)*(?:[^\W\d]|\$)[\w$]*")


def _service_names(text: str) -> Iterator[str]:
    """The providers a service file (comments taken out) lists: each line, trimmed, that is a class name. They need
    not look like one (org.lib.boot); a line that is anything else names none, as ServiceLoader fails on it."""
    for line in _LINE_END.split(text):
        line = line.strip()
        if line and len(line) <= _NAME_MAX and _PROVIDER.fullmatch(line):
            yield line


def _class_like(token: str) -> bool:
    last = token.rsplit(".", 1)[-1]
    return bool(last) and (last[0].isupper() or "$" in last) and token[0].islower()


def _merged(a: classfile.ClassInfo, b: classfile.ClassInfo) -> classfile.ClassInfo:
    refs = _merged_members(a.refs, b.refs)
    kind = classfile.ACC_INTERFACE | classfile.ACC_ABSTRACT
    return replace(a, interfaces=tuple(dict.fromkeys(a.interfaces + b.interfaces)), refs=refs,
                   other_supers=tuple(dict.fromkeys(s for s in (*a.other_supers, b.super_name, *b.other_supers)
                                                    if s and s != a.super_name)),
                   # A class one version of which can be created can be created.
                   flags=(a.flags | b.flags) & ~kind | a.flags & b.flags & kind,
                   names=tuple(dict.fromkeys(a.names + b.names)), marks=tuple(sorted(set(a.marks) | set(b.marks))),
                   dynamic=a.dynamic or b.dynamic, made=tuple(sorted(set(a.made) | set(b.made))),
                   literals=tuple(sorted(set(a.literals) | set(b.literals))),
                   virtual=tuple(sorted(set(a.virtual) | set(b.virtual))),
                   declared=tuple(sorted(set(a.declared) | set(b.declared))),
                   functions=_merged_members(a.functions, b.functions), handles=_merged_members(a.handles, b.handles),
                   prefixes=tuple(sorted(set(a.prefixes) | set(b.prefixes))),
                   suffixes=tuple(sorted(set(a.suffixes) | set(b.suffixes))),
                   constants_only=a.constants_only and b.constants_only)


def _merged_members(a: dict[str, tuple[str, ...]], b: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, ...]]:
    out = dict(a)
    for owner, members in b.items():
        out[owner] = tuple(sorted(set(out.get(owner, ())) | set(members)))
    return out


def dotted(name: str) -> str:
    return name.replace("/", ".")


class _Part:
    """What a unit gives the graph of every application that can load it, made once for all of them: a delivery's
    applications have most of their jars in common."""

    def __init__(self, key: str, unit: Unit):
        self.copies = {name: ((key, info),) for name, info in unit.classes.items()}
        subtypes: dict[str, list[str]] = {}
        for name, info in unit.classes.items():
            for supertype in dict.fromkeys(info.supertypes):
                subtypes.setdefault(supertype, []).append(name)
        # a type -> the unit's classes that extend or implement it
        self.subtypes = {supertype: tuple(names) for supertype, names in subtypes.items()}
        self.in_classes_dir = [name for name, path in unit.paths.items() if _CLASSES_DIR.search(path)]
        self.servlet_annotated = sorted(name for name, info in unit.classes.items() if "servlet annotation" in info.marks)


@dataclass
class Entry:
    kind: str
    inferred: bool = False   # named in a file, or picked by a framework's rule, rather than the application's code
    source: str | None = None   # the file that names it, or the jar a framework's rule picks it from


@dataclass
class Program:
    """The classes one application can load, as a graph searched from its entry points. ``scope``: the war or
    Spring Boot jar it is (its location), or None for what is in neither; its units are its own and those in no
    application (see Delivery)."""
    units: dict[str, Unit]
    # unit -> the classes of it that are the application's own (None: all of them), for the application's units
    applications: dict[str, set[str] | None]
    scope: str | None = None
    web: bool = False   # a servlet container runs it: its libraries' servlet annotations and initializers count
    copies: dict[str, tuple[tuple[str, classfile.ClassInfo], ...]] = field(default_factory=dict)
    subtypes: dict[str, Sequence[str]] = field(default_factory=dict)
    services: dict[str, list[tuple[str, str, str]]] = field(default_factory=dict)
    resources: dict[str, list[tuple[str, tuple[str, ...]]]] = field(default_factory=dict)
    entries: dict[str, Entry] = field(default_factory=dict)
    # class -> (cost, previous class, grade, the call that dispatch may take to it, unit of the previous class's copy
    # that the step is read from) of the best way to it: by bytecode and names only. What the step is in words is
    # made only for a chain that is shown (see _how).
    best: dict[str, tuple] = field(default_factory=dict)
    # the same with steps down the type hierarchy as well, made only to tell when a missing path would exist
    assumed: dict[str, tuple] = field(default_factory=dict)
    searched: bool = False
    # class -> the units whose copy of it is never loaded: the application's classes folder holds it too
    shadowed: dict[str, list[str]] = field(default_factory=dict)
    # (class, subtype) -> the classes one of which something outside the analysis would have to create for a call
    # of the class through dispatch to run the subtype's method (see _dispatched)
    created_for: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    # the units visible to the application but not in it (an EAR's lib/): a parent class loader's, which may load
    # its classes before the application's own
    shared: set[str] = field(default_factory=set)
    parts: dict[str, _Part] = field(default_factory=dict)   # unit -> its part, of all the delivery's applications
    # how many classes the search reached, and those of them that use reflection: kept when what it found is let go of
    reached: int = 0
    reflective: list[str] = field(default_factory=list)
    _sorted_names: list[str] | None = None
    _told: dict[str, dict[tuple[str, int], str]] = field(default_factory=dict)      # the last used last
    _below: dict[str, list[str]] = field(default_factory=dict)

    def __post_init__(self):
        for key, unit in self.units.items():
            if key not in self.parts:
                self.parts[key] = _Part(key, unit)
            copies = self.parts[key].copies
            again = {name: self.copies[name] + copies[name] for name in self.copies.keys() & copies.keys()}
            self.copies.update(copies)
            self.copies.update(again)
            for resource, names in unit.resources.items():
                self.resources.setdefault(resource, []).append((key, names))
        # A war's class loader, and a Spring Boot jar's, load the classes folder (WEB-INF/classes, BOOT-INF/classes)
        # before any jar: a jar's copy of a class it holds is never loaded.
        if self.scope is not None:
            for name in dict.fromkeys(name for key in self.units for name in self.parts[key].in_classes_dir):
                held = self.copies[name]
                first = [k for k, _ in held if _CLASSES_DIR.search(self.units[k].paths.get(name, ""))]
                kept = first + [k for k, _ in held if k in self.shared and k not in first]
                if len(kept) < len(held):
                    self.shadowed[name] = [k for k, _ in held if k not in kept]
                    by_unit = dict(held)
                    self.copies[name] = tuple((k, by_unit[k]) for k in kept)
        self._find_subtypes()
        for resource, held in self.resources.items():
            if resource.startswith("META-INF/services/"):
                service = resource[len("META-INF/services/"):].replace(".", "/")
                for key, names in held:
                    for name in names:
                        target = self.class_named(name)
                        if target:
                            self.services.setdefault(service, []).append(
                                (target, f"{self.units[key].label}!/{resource}", key))
        self._find_entries()

    def _find_subtypes(self):
        for key in self.units:
            for supertype, names in self.parts[key].subtypes.items():
                if supertype not in self.copies:
                    continue
                if self.shadowed:
                    names = tuple(name for name in names if name not in self.shadowed)
                known = self.subtypes.get(supertype)
                if known is None:
                    self.subtypes[supertype] = names
                elif isinstance(known, list):
                    known.extend(names)
                else:
                    self.subtypes[supertype] = [*known, *names]
        # What a copy that is never loaded extends does not count.
        for name in self.shadowed:
            for supertype in {s for _, info in self.copies[name] for s in info.supertypes}:
                if supertype in self.copies:
                    self.subtypes[supertype] = [*self.subtypes.get(supertype, ()), name]

    @property
    def label(self) -> str:
        return self.scope or "classes in no war or Spring Boot jar"

    # ---- the graph ------------------------------------------------------------------------------------------

    def class_named(self, text: str) -> str | None:
        """The delivery's class a string names (org.example.Foo, org/example/Foo, org.example.Foo$Inner)."""
        name = text.replace(".", "/")
        if name in self.copies:
            return name
        # A name read from a binary file may have the byte of its length before it.
        return name[1:] if name[1:] in self.copies and not text[0].islower() else None

    def resource_named(self, text: str) -> str | None:
        for prefix in ("classpath*:", "classpath:", "/"):
            text = text.removeprefix(prefix)
        # Reading a manifest does not run the classes the JVM or OSGi starts from its headers.
        if text.upper() == "META-INF/MANIFEST.MF":
            return None
        return text if text in self.resources and not text.endswith(".class") else None

    def resources_named(self, text: str) -> list[str]:
        """The resources the delivery holds that a string constant names: one, or several separated by commas,
        semicolons or whitespace."""
        if not self.resources:
            return []
        found = self.resource_named(text)
        if found:
            return [found]
        if not any(delimiter in text for delimiter in ",; \t\n\r"):
            return []
        seen: list[str] = []
        for part in _RESOURCE_DELIMITERS.split(text):
            if not part:
                continue
            found = self.resource_named(part)
            if found and found not in seen:
                seen.append(found)
        return seen

    def edges(self, name: str, told: bool = True) -> Iterator[tuple[str, int, str, str]]:
        """(next class, grade of the evidence as an index of EVIDENCE, how, the unit whose copy of ``name`` the
        step is read from), without the steps to subtypes (see _dispatched): no other step depends on them, since
        code that creates a subtype refers to it. ``told``: whether to say how, which a search has no use for."""
        held = self.copies.get(name, ())
        # Two jars may hold a class, and which of them is loaded is not known; a multi-release jar holds one per
        # Java version, and which of them runs depends on the Java the application runs on. A step only some copies
        # make is inferred, not confirmed; so is one some make only by a name (a string), the others in their code.
        found = [(key, entry, list(self._steps(name, info, told))) for key, merged in held
                 for entry, info in self.units[key].versions.get(name, [(None, merged)])]
        everywhere = confirmed = None
        if len(found) > 1:
            everywhere = set.intersection(*({target for target, _, _ in steps} for _, _, steps in found))
            confirmed = set.intersection(*({target for target, grade, _ in steps if grade == 0}
                                           for _, _, steps in found))
        seen = set()
        for key, entry, steps in found:
            for target, grade, how in steps:
                if everywhere is not None and (target not in everywhere or (grade == 0 and target not in confirmed)):
                    copy = f"its copy at {classpath_name(entry)}" if entry else "its copy"
                    grade, how = max(grade, 1), (f"{how}, in {copy} in {self.units[key].label}; not every copy of "
                                                 f"it the delivery holds does, and which is loaded is not known")
                if (target, grade, how, key) not in seen:
                    seen.add((target, grade, how, key))
                    yield target, grade, how, key
        for target, where, key in self.services.get(name, ()):
            yield target, 1, f"is registered as its implementation in {where}", held[0][0]

    def _steps(self, name: str, info: classfile.ClassInfo, told: bool) -> Iterator[tuple[str, int, str]]:
        """The steps one copy of a class makes: (next class, grade, how)."""
        for owner, members in info.refs.items():
            if owner in self.copies:
                yield owner, 0, _uses(members, owner in info.made) if told else ""
        # "new" is always followed by a call of the constructor; a class file made otherwise still creates one.
        for made in info.made:
            if made in self.copies and made not in info.refs:
                yield made, 0, "creates it"
        for supertype in info.supertypes:
            if supertype in self.copies:
                yield supertype, 0, "implements it" if supertype in info.interfaces else "extends it"
        for owner, members in info.functions.items():
            if owner in self.copies:
                yield owner, 0, (f"makes a lambda or method reference of its {_listed_members(members)}, which "
                                 f"runs when the function object made is called") if told else ""
        for owner, members in info.handles.items():
            if owner in self.copies:
                yield owner, 1, (f"loads a method handle of its {_listed_members(members)}; no call of it is seen"
                                 if told else "")
        for literal in info.literals:
            if literal in self.copies:
                yield literal, 1, (f"its class literal ({dotted(literal).rsplit('.', 1)[-1]}.class) is taken"
                                   if told else "")
        for text in info.names:
            target = self.class_named(text)
            if target and target != name:
                yield target, 1, f'is named by its string constant "{text}"'
            for resource in self.resources_named(text):
                for holder, names in self.resources[resource]:
                    for token in names:
                        target = self.class_named(token)
                        if target and target != name:
                            yield target, 1, (f"is named in {self.units[holder].label}!/{resource}, which it "
                                              f'reads by the name "{text}"')

        if info.prefixes:
            yield from self._assembled_names(name, info)

    def _assembled_names(self, name: str, info: classfile.ClassInfo) -> Iterator[tuple[str, int, str]]:
        for prefix in info.prefixes:
            if self.class_named(prefix):
                continue
            if not info.suffixes and (not prefix.endswith(".") or prefix.startswith(_PLATFORM_PACKAGES)):
                continue
            if self._sorted_names is None:
                self._sorted_names = sorted(self.copies)
            start = prefix.replace(".", "/")
            matches = []
            for index in range(bisect_left(self._sorted_names, start), len(self._sorted_names)):
                target = self._sorted_names[index]
                if not target.startswith(start):
                    break
                if target == name:
                    continue
                rest = dotted(target[len(start):])
                if info.suffixes:
                    for suffix in info.suffixes:
                        if rest.endswith(suffix) and _RUNTIME_PART.fullmatch(rest[:-len(suffix)]):
                            yield target, 1, (f'its name is inferred from its string constants "{prefix}" and '
                                              f'"{suffix}" with a part made at run time between them, and it '
                                              'loads classes by name')
                            break
                elif _SIMPLE_NAME.fullmatch(rest):
                    matches.append(target)
                    if len(matches) > PACKAGE_MATCH_MAX:
                        break
            if len(matches) <= PACKAGE_MATCH_MAX:
                for target in matches:
                    yield target, 1, (f'its name is inferred from its string constant "{prefix}" and a simple '
                                      'class name made at run time, and it loads classes by name')

    def _dispatched(self, held, asked: set[tuple[str, str]], wanted: Callable[[str], bool]
                    ) -> Iterator[tuple[str, list[str], tuple[str, str], str]]:
        """(subtype, the classes one of which would have to be created, the call, unit) of the classes whose method a call through
        dispatch may run, though no code searched creates them: the subtypes of the type called that declare an instance
        method of the name and descriptor called, and of which, or of a subclass that inherits the method, an instance can be
        made. ``asked``: the methods called by a class that was looked at before, which are left out, and to which those of
        this one are added. ``wanted``: whether a step to a class is of use."""
        for key, info in held:
            for call in info.virtual:
                if call in asked:
                    continue
                asked.add(call)
                owner, method = call
                for subtype in self.below(owner):
                    if subtype in self.best or not wanted(subtype) or not self.declares(subtype, method):
                        continue
                    if makers := self.makers(subtype, method):
                        yield subtype, makers, call, key

    def _steps_told(self, name: str) -> dict[tuple[str, int], str]:
        """How a class makes its steps, by (next class, grade). The ways to many targets begin with the same few classes."""
        if (steps := self._told.pop(name, None)) is None:
            steps = {}
            for target, grade, how, _ in self.edges(name):
                steps.setdefault((target, grade), how)
            if len(self._told) >= STEPS_TOLD_MAX:
                del self._told[next(iter(self._told))]
        self._told[name] = steps
        return steps

    def _how(self, previous: str, name: str, grade: int, call: tuple[str, str] | None) -> str:
        """The step of a way found from ``previous`` to ``name``, in words."""
        if call is None:
            return self._steps_told(previous)[name, grade]
        owner, method = call
        makers = self.created_for[previous, name]
        called = f"{dotted(owner).rsplit('.', 1)[-1]}.{method.split('(', 1)[0]}"
        what = "no code searched creates one" if makers == [name] else (
            f"it runs on an instance of {dotted(makers[0]).rsplit('.', 1)[-1]}"
            + (f" or of {len(makers) - 1} more of its subclasses" if len(makers) > 1 else "")
            + ", which no code searched creates")
        return (f"calls {called} through dispatch, which this subtype overrides; {what}, so something outside the "
                f"analysis would have to")

    def declares(self, name: str, method: str) -> bool:
        return any(method in info.declared for _, info in self.copies.get(name, ()))

    def makers(self, name: str, method: str) -> list[str]:
        """The classes an instance of which runs ``name``'s ``method`` when it is called through dispatch: the
        class itself when it is concrete, else its concrete subtypes that inherit the method from it: to which a way
        down meets no class declaring it again, as dispatch runs the nearest declaration. Every copy's supertypes
        count, as any copy may be the one loaded."""
        if any(info.concrete for _, info in self.copies[name]):
            return [name]
        seen, stack = {name}, [name]
        while stack:
            for subtype in self.subtypes.get(stack.pop(), ()):
                if subtype not in seen and not self.declares(subtype, method):
                    seen.add(subtype)
                    stack.append(subtype)
        return sorted(s for s in seen if any(info.concrete for _, info in self.copies[s]))

    def assumptions(self, target: str) -> list[list[str]]:
        """For each step down the type hierarchy on the assumed way to ``target``, in order, the classes one of
        which something outside the analysis would have to create: one of each list, all the lists."""
        out = []
        while self.assumed[target][1] is not None:
            _, previous, grade, _, _ = self.assumed[target]
            if grade == 2:
                out.insert(0, self.created_for.get((previous, target), [target]))
            target = previous
        return out

    def below(self, name: str) -> list[str]:
        """Every subtype of a class the delivery holds."""
        found = self._below.get(name)
        if found is None:
            seen, stack = set(), [name]
            while stack:
                for subtype in self.subtypes.get(stack.pop(), ()):
                    if subtype not in seen:
                        seen.add(subtype)
                        stack.append(subtype)
            found = self._below[name] = sorted(seen)
        return found

    # ---- entry points ---------------------------------------------------------------------------------------

    def _find_entries(self):
        own: set[str] = set()
        for key, chosen in self.applications.items():
            unit = self.units.get(key)
            if unit is not None:
                own |= set(unit.classes) if chosen is None else chosen & set(unit.classes)
        for name in sorted(own):
            self.entries[name] = Entry(self._kind(name))
        # The rest are named in a file, or picked by a framework's rule, rather than in code: each an inference.
        # The servlet container creates and calls what a web.xml declares, a library's class as well; in a war, what
        # a library's web-fragment.xml declares, what its classes' servlet annotations mark (unless a descriptor
        # says it is complete, which is not read) and its ServletContainerInitializers.
        for key, unit in self.units.items():
            library = key not in self.applications
            if library and not self.web:
                continue
            for text, (kind, descriptor) in sorted(unit.declared.items()):
                if not library or descriptor == "META-INF/web-fragment.xml":
                    self._infer(self.class_named(text), f"{kind} declared in {descriptor.rsplit('/', 1)[-1]}",
                                f"{unit.label}!/{descriptor}")
            if library:
                for name in self.parts[key].servlet_annotated:
                    self._infer(name, "servlet annotation in a library", unit.label)
                for resource in INITIALIZERS:
                    for token in unit.resources.get(resource, ()):
                        self._infer(self.class_named(token), "ServletContainerInitializer", f"{unit.label}!/{resource}")
        # A class another application file names (a Spring XML's beans, a context class in web.xml) is likely made
        # by the framework that reads the file; the file's format is not read.
        for key in self.applications:
            unit = self.units.get(key)
            for resource, names in sorted((unit.resources if unit else {}).items()):
                for token in names:
                    name = self.class_named(token)
                    # A packed jar's launcher starts the application but is part of Spring Boot itself.
                    if (unit.packed and name and name.startswith("org/springframework/boot/loader/")
                            and name in unit.paths and not in_classes_dir(unit.paths[name])):
                        continue
                    self._infer(name, "named in an application file", f"{unit.label}!/{resource}")

    def _infer(self, name: str | None, kind: str, source: str):
        if name and name not in self.entries:
            self.entries[name] = Entry(kind, inferred=True, source=source)

    def _kind(self, name: str) -> str:
        marks = {m for _, info in self.copies[name] for m in info.marks}
        for kind in ("Spring request mapping", "JAX-RS resource", "servlet annotation", "web service",
                     "RPC service", "main"):
            if kind in marks:
                return "main method" if kind == "main" else kind
        if self.ancestors(name) & SERVLET_TYPES:
            return "servlet API type"
        if marks:
            return sorted(marks)[0]
        return "application class"

    def ancestors(self, name: str) -> set[str]:
        """Every supertype of a class, the JDK's among them by name only (theirs are not read)."""
        seen, stack = set(), [name]
        while stack:
            for _, info in self.copies.get(stack.pop(), ()):
                for supertype in info.supertypes:
                    if supertype not in seen:
                        seen.add(supertype)
                        stack.append(supertype)
        return seen

    # ---- the search -----------------------------------------------------------------------------------------

    def search(self):
        """The best way to every class from the entry points, by bytecode and names: fewest steps inferred from
        names (an inferred entry point counts as one), then fewest steps (Dijkstra's)."""
        if not self.best:
            self.searched = True
            heap = []
            for name, entry in self.entries.items():
                cost = (0, 1 if entry.inferred else 0, 0)
                self.best[name] = (cost, None, None, None, None)
                heap.append((cost, name))
            heapq.heapify(heap)
            settled: set[str] = set()
            while heap:
                self._settle(heap, self.best, settled)
            self.reached = len(self.best)
            # They may load more classes than the name rules can infer.
            self.reflective = sorted(name for name in self.best if any(info.dynamic for _, info in self.copies[name]))

    def forget_ways(self):
        """Lets go of what the searches found, which for many applications is most of the memory a scan takes."""
        self.best, self.assumed, self.created_for, self._told, self._below = {}, {}, {}, {}, {}

    def forget_classes(self):
        """Lets go of the graph as well, once nothing more is asked of it."""
        self.forget_ways()
        self.copies, self.subtypes, self.services, self.resources, self.parts = {}, {}, {}, {}, {}
        self._sorted_names = None

    def search_assuming(self):
        """The best way to every class with steps down the type hierarchy as well: fewest of those, then of names,
        then of steps."""
        self.search()
        if self.assumed:
            return
        # A way without such a step is better than any with one, so what the other search found stands: this one goes
        # on from the calls of the classes it settled, in the order in which it settled them.
        self.assumed = dict(self.best)
        settled = set(self.best)
        asked: set[tuple[str, str]] = set()
        heap: list[tuple[tuple[int, int, int], str]] = []
        for cost, name in sorted((way[0], name) for name, way in self.best.items()):
            self._assume(name, cost, heap, settled, asked)
        while heap:
            if at := self._settle(heap, self.assumed, settled):
                self._assume(*at, heap, settled, asked)

    def _settle(self, heap: list, best: dict[str, tuple], settled: set[str]) -> tuple[str, tuple[int, int, int]] | None:
        """Takes the nearest class of ``heap`` and the steps from it (Dijkstra's); None when it was taken before."""
        cost, name = heapq.heappop(heap)
        if name in settled:
            return None
        settled.add(name)
        for target, grade, _, key in self.edges(name, told=False):
            if target in settled:
                continue
            step = (cost[0], cost[1] + (grade == 1), cost[2] + 1)
            known = best.get(target)
            if known is None or step < known[0]:
                best[target] = (step, name, grade, None, key)
                heapq.heappush(heap, (step, target))
        return name, cost

    def _assume(self, name: str, cost: tuple[int, int, int], heap: list, settled: set[str], asked: set[tuple[str, str]]):
        # The classes come in the order of their costs: none that calls a method after another did gives a better way
        # to what the call may run.
        best = self.assumed
        step = (cost[0] + 1, cost[1], cost[2] + 1)
        for target, makers, call, key in self._dispatched(self.copies.get(name, ()), asked, lambda target: (
                target not in settled and (target not in best or step < best[target][0]))):
            best[target] = (step, name, 2, call, key)
            self.created_for[name, target] = makers
            heapq.heappush(heap, (step, target))

    def chain(self, target: str, own: Iterable[str] = (), assumed: bool = False) -> list[dict]:
        """The classes from an entry point to ``target``, each with the unit it is read from: the unit whose copy
        of it makes the next step, and for the target, one of ``own`` (the component's units) that holds it."""
        found = self.assumed if assumed else self.best
        steps = []
        own = set(own)
        name, key = target, next((k for k, _ in self.copies[target] if k in own), None)
        while name is not None:
            _, previous, grade, call, from_key = found[name]
            held = [k for k, _ in self.copies[name]]
            key = key if key in held else held[0]
            step = {"class": dotted(name), "in": self.where(name, key)}
            others = [self.units[k].label for k in held if k != key]
            if others:
                step["also_in"] = others[:3] + ([f"{len(others) - 3} more"] if len(others) > 3 else [])
            if previous is not None:
                step["evidence"] = EVIDENCE[grade]
                step["how"] = self._how(previous, name, grade, call)
            steps.append(step)
            name, key = previous, from_key
        return steps[::-1]

    def origin(self, target: str, assumed: bool = False) -> str:
        """The entry point the best way to ``target`` starts from."""
        found = self.assumed if assumed else self.best
        while found[target][1] is not None:
            target = found[target][1]
        return target

    def where(self, name: str, key: str) -> str:
        """Where a class was read from in the unit ``key``."""
        unit = self.units[key]
        return unit.paths[name] if key.startswith(LOOSE) else unit.label

    def serializable(self, name: str) -> bool:
        """Whether a deserializer could make the class run: it is Serializable, and it or a subtype concrete."""
        return bool(self.ancestors(name) & SERIALIZABLE) and any(
            info.concrete for each in (name, *self.below(name)) for _, info in self.copies.get(each, ()))

    def classes_count(self) -> int:
        return len(self.copies)


LOOSE = "loose"


def _listed_members(members: tuple[str, ...]) -> str:
    shown = ["constructor" if m == "<init>()" else m for m in members]
    return ", ".join(shown[:3]) + (f" and {len(shown) - 3} more" if len(shown) > 3 else "")


def _uses(members: tuple[str, ...], creates: bool) -> str:
    called = [m[:-2] for m in members if m.endswith("()")]
    fields = [m for m in members if not m.endswith("()")]
    parts = []
    if "<init>" in called:
        # A constructor is called without "new" by a subclass's constructor (super(...)).
        parts.append("creates it" if creates else "calls its constructor")
        called.remove("<init>")
    if called:
        parts.append("calls " + ", ".join(called[:3]) + (f" and {len(called) - 3} more" if len(called) > 3 else ""))
    if fields:
        parts.append("uses its field" + ("s " if len(fields) > 1 else " ") + ", ".join(fields[:3])
                     + (f" and {len(fields) - 3} more" if len(fields) > 3 else ""))
    return "; ".join(parts) or "refers to it"


@dataclass
class Delivery:
    """The applications of a delivery, each searched on its own: a war, a Spring Boot jar, and what is in
    neither (a folder of jars, an EAR's own). An application sees its own units and those in no application
    (an EAR's lib/ is visible to its wars); one application's classes cannot call another's."""
    programs: list[Program]
    # unit -> the applications (scopes) it is part of
    scopes: dict[str, set[str | None]] = field(default_factory=dict)

    def unreadable(self, resources: bool = False) -> list[tuple[str, str]]:
        """(where, why) of each class file that could not be read, or with ``resources`` of each file that may name
        classes; two jars may have one name."""
        found: list[tuple[str, str]] = []
        seen = set()
        for program in self.programs:
            for key, unit in program.units.items():
                if key not in seen:
                    seen.add(key)
                    held = unit.unreadable_resources if resources else unit.unreadable
                    found += [(e if key.startswith(LOOSE) else f"{unit.label}!/{e}" if e else unit.label, why)
                              for e, why in sorted(held.items())]
        return found

    def has_entries(self) -> bool:
        return any(program.entries for program in self.programs)

# ---- what a finding is about ------------------------------------------------------------------------------

def match_classes(wanted: Iterable[str], held: Iterable[str]) -> list[str]:
    """The classes (internal names) of a component that a fix or an advisory names: by full name, with the classes
    nested in them, also relocated (shaded under a prefix); a simple name (JndiLookup, Outer$Inner) matches a class
    of that name. Case is not trusted: advisories misspell it now and then."""
    return sorted(set().union(*_matches(wanted, held).values()))


def _matches(wanted: Iterable[str], held: Iterable[str]) -> dict[str, set[str]]:
    """Each name wanted -> the classes held it matches (see match_classes). Outer$Inner$Child is found by Outer,
    Outer$Inner and by each of its parts. The work grows with the length of the names, not its square: the nested
    names a class's could be shortened to are not each made (a name of thousands of $ made megabytes of them)."""
    wanted = list(dict.fromkeys(wanted))
    out: dict[str, set[str]] = {text: set() for text in wanted}
    if not wanted:
        return out
    # By the first part of the simple name, the only part every name a class is found by starts with.
    words: dict[str, list[str]] = {}
    prefixes: dict[str, list[tuple[str, str]]] = {}
    for text in wanted:
        lower = text.replace(".", "/").lower() if "." in text else text.lower()
        simple = lower.rsplit("/", 1)[-1]
        if "." in text or "$" in simple:
            prefixes.setdefault(simple.split("$", 1)[0], []).append((text, lower))
        else:
            words.setdefault(simple, []).append(text)
    for name in held:
        lower = name.lower()
        simple = lower.rsplit("/", 1)[-1]
        parts = simple.split("$")
        for part in set(parts) & words.keys():
            for text in words[part]:
                out[text].add(name)
        for text, form in prefixes.get(parts[0], ()):
            if "." in text:
                if lower == form or lower.startswith(form + "$") or lower.endswith("/" + form) \
                        or ("/" + form + "$") in lower:
                    out[text].add(name)
            elif simple == form or simple.startswith(form + "$"):
                out[text].add(name)
    return out


@dataclass
class Fix:
    """What a finding's fix changed, as far as it could be read."""
    classes: list[str] = field(default_factory=list)
    source: str | None = None       # where the classes came from
    read: list[str] = field(default_factory=list)       # URLs of the commits or pull requests read
    not_read: list[dict] = field(default_factory=list)  # {"url", "reason"}
    note: str = ""


class FixReader:
    """The classes the fix of a finding changed, from the diffs of the commits its advisories cite, read once:
    from the local fixes dataset when it has read them, else from GitHub (and its cache)."""

    def __init__(self, net: Net, db=None, log=None):
        self.net, self.db, self.log = net, db, log or (lambda message: None)
        self.diffs: dict[str, dict | Exception] = {}
        self.failures = 0
        # Once set, GitHub is asked no more: an answer from the cache does not show it answers again.
        self.stopped = False
        # The commits not read that the fixes dataset holds, but as an older reader read them.
        self.outdated: set[str] = set()
        self._lock = threading.Lock()

    def prepare(self, wanted: Iterable[dict]):
        """Fetches, a few at a time, the diffs each finding's advisories cite: {"cves", "references",
        "fix_references"} of each."""
        cited_for: dict[str, list[str]] = {}
        for advisory in wanted:
            for key in self._chosen(advisory)[0]:
                cited_for.setdefault(key, []).extend(_said_of(advisory))
        keys = [k for k in cited_for if k not in self.diffs and self._stored(k) is None]
        if keys:
            self.log(f"reachability: reading {len(keys)} fix commit or pull request diff(s) "
                     f"{'from the cache' if self.net.offline else 'from GitHub'}")

        def read(key):
            with about(*dict.fromkeys(cited_for[key])):
                return self._read(key)
        reading = progress.Step(self.log, lambda done: f"reachability: {done} of {len(keys)} diffs read")
        for key, answer in zip(keys, map_parallel(reading.counting(read), keys, FIX_WORKERS)):
            self.diffs[key] = answer

    def fix(self, advisory: dict, searched: bool = True) -> Fix:
        """``searched``: whether an application is searched for the classes it changes. When none is, a commit not
        read is not missed."""
        chosen, tier = self._chosen(advisory)
        if not chosen:
            return Fix(note=tier)
        out, changed, stored, fetched = Fix(), set(), 0, 0
        for key in chosen:
            url = fixes.commit_url(key)
            answer = self._stored(key)
            in_dataset = answer is not None
            if answer is None:
                answer = self.diffs.get(key)
                if answer is None:
                    with about(*_said_of(advisory)):
                        answer = self.diffs[key] = self._read(key)
            if isinstance(answer, Exception) or answer.get("unread"):
                reason = str(answer) if isinstance(answer, Exception) else answer["unread"]
                if isinstance(answer, Exception) and self._held(key) is not None:
                    if searched:
                        self.outdated.add(key)
                    reason += f"; the local fixes dataset holds it {OUTDATED_FIXES}"
                out.not_read.append({"url": url, "reason": reason})
                continue
            stored += in_dataset
            fetched += not in_dataset
            out.read.append(url)
            changed |= {name for change, _, name in answer["main"] if change != "added"}
        if changed:
            has_pulls = any("#" in k for k in chosen)
            has_commits = any("#" not in k for k in chosen)
            out.source = _source("commits-and-pull-requests" if has_commits and has_pulls else "pull-request" if has_pulls else "commits",
                                 tier, "dataset" if stored and not fetched else "dataset-and-github" if stored else None)
            out.classes = sorted(changed)
        return out

    def _chosen(self, advisory: dict) -> tuple[list[str], Several]:
        """The commits and pull requests whose diffs give the fix, and which of the advisories' citations they are.
        In two tiers: everything marked as the patch (in the local fixes dataset or by NVD) or typed as the fix by
        an OSV record, else everything the advisories cite. In whichever tier is taken, both commits and pull
        requests are read. Never an advisory database's own commits. Where they cite none at all, the commits that the
        vendor's own security page gives."""
        def code(urls):
            return [u for u in urls if isinstance(u, str) and not fixes.ADVISORY_REPOSITORIES.match(u)]
        marked: dict[str, list[str]] = {DATASET_MARKED: [], NVD_TAGGED: []}
        cited = code(advisory.get("references") or [])
        own, apart, unconfirmed = set(), set(), set()
        for cve in advisory.get("cves") or []:
            # The fixes dataset holds the commits of the component's project a record cites, each marked or not as
            # the patch (by NVD's tag, or a vendor's security page), and sets apart the others (fixes.OTHER_REPOSITORY).
            # NVD's own record is read beside it: the dataset may be older than it, or mark the vendor's commit where
            # NVD tags another, or a pull request.
            dataset = (self.db.fix_of(cve) if self.db is not None and self.db.has("fixes") else None) or {}
            commits = [c for c in dataset.get("commits") or [] if isinstance(c, dict)]
            marked[DATASET_MARKED] += code(c.get("url") for c in commits if c.get("patch_tag"))
            cited += code(c.get("url") for c in commits)
            own.update(fixes.commits_cited(code(c.get("url") for c in commits)))
            # A commit the dataset takes to be another project's is not taken on NVD's tag or a citation; the
            # advisory, of the component's own package, typing it as the fix outweighs that guess. One nothing
            # corroborated when the dataset was built (or of a dataset that does not say why) is not taken on a
            # citation alone; once NVD tags it as the patch, or the advisory types it as the fix, it is: the dataset
            # would take it now.
            (apart if dataset.get("elsewhere_reason") == fixes.OTHER_REPOSITORY else unconfirmed).update(
                fixes.commits_cited(code(dataset.get("elsewhere") or [])))
            if self.db is not None and self.db.has("nvd"):
                refs = (self.db.nvd_record(cve) or {}).get("fix_refs") or []
                refs = [r for r in refs if isinstance(r, (list, tuple)) and len(r) == 2]
                marked[NVD_TAGGED] += code(url for url, patch in refs if patch is True)
                cited += code(url for url, _ in refs)

        def kept(urls, left_out):
            return [u for u in urls if not set(fixes.commits_cited([u])) & (left_out - own)]
        tagged = {key for urls in marked.values() for key in fixes.commits_cited(urls)}
        marked = {by: kept(urls, apart) for by, urls in marked.items()}
        left_aside = tagged - {key for urls in marked.values() for key in fixes.commits_cited(urls)}

        def omitted(commits):
            unused = [f"{repo}@{sha}" for repo, sha in sorted(left_aside - set(commits))]
            return [coded("fix/left-out", "left out as another repository's though marked as the patch: {commits}", commits=unused)] if unused else []

        explicit = {**marked, ADVISORY_TYPED: code(advisory.get("fix_references") or [])}
        cited = kept(cited, apart | unconfirmed)
        # Every explicit fix source (dataset mark, NVD tag, advisory FIX typing) is read together, commits and pull
        # requests alike; what is merely cited is read only when none gives anything, and is named so that a
        # reviewer sees targets resting on commits no one marked.
        for by_kind in (explicit, {MERELY_CITED: cited}):
            urls = [url for source_urls in by_kind.values() for url in source_urls]
            commits, pulls = fixes.commits_cited(urls), fixes.pulls_cited(urls)
            if commits or pulls:
                named = [_cited_as(by) for by, source_urls in by_kind.items() if fixes.commits_cited(source_urls) or fixes.pulls_cited(source_urls)]
                # A patch left out on the guess that it is another project's is named, for a reviewer to weigh.
                return [f"{repo}@{sha}" for repo, sha in commits] + [f"{repo}#{num}" for repo, num in pulls], beside([*named, *omitted(commits)])
        if self.db is not None and self.db.has("fixes"):
            listed = dict.fromkeys(key for cve in advisory.get("cves") or [] for key in self.db.vendor_fix(cve))
            if listed:
                return list(listed), beside([_cited_as(VENDOR_LISTED), *omitted(())])
        return [], beside(omitted(()))

    def _held(self, key: str) -> dict | None:
        """What the fixes dataset holds of a commit, usable or not."""
        if self.db is None or "#" in key or not self.db.has("fixes"):
            return None
        return self.db.fix_commit(key)

    def _stored(self, key: str) -> dict | None:
        """The fixes dataset's read of a commit, when it has read it."""
        found = self._held(key)
        # One an older reader read (db sync fixes reads it again) is fetched, or, offline, not read.
        return fixes.corrected(found) if fixes.readable_digest(found) and not fixes.stale(found) else None

    def _read(self, key: str) -> dict | Exception:
        with self._lock:
            stopped = self.stopped
        try:
            # Once GitHub has stopped answering, what an earlier scan read is still used.
            found = self.net.get_digest(fixes.commit_url(key) + ".diff", _diff_classes, DIFF_DIGEST,
                                        cached_only=stopped)
        except OfflineMiss:
            return NetError("not fetched: GitHub stopped answering" if stopped else "not in the offline cache")
        except NetError as error:
            with self._lock:
                self.failures += 1
                self.stopped = self.stopped or self.failures >= FIX_FAILURES_TO_STOP
            return error
        if found is None:
            return {"unread": "not found"}
        if not fixes.readable_digest(found):
            return NetError("the cached digest of the diff is not of its form")
        return fixes.corrected(found)


def _said_of(advisory: dict) -> list[str]:
    return [advisory["id"]] if advisory.get("id") else advisory.get("cves") or []


OUTDATED_FIXES = "in a form this version no longer uses: run `binwitness db sync fixes`"


def outdated_warning(count: int) -> str:
    return coded("fixes-in-an-old-form", (
        "{n} fix commit was not read though the local fixes dataset holds it, in a form this version no longer uses, so reachability has fewer "
        "classes to look for; run `binwitness db sync fixes`",
        "{n} fix commits were not read though the local fixes dataset holds them, in a form this version no longer uses, so reachability has fewer "
        "classes to look for; run `binwitness db sync fixes`"), n=count)


DATASET_MARKED = "marked as the patch in the local fixes dataset"
NVD_TAGGED = "tagged as the patch by NVD"
ADVISORY_TYPED = "typed as the fix by the advisory"
VENDOR_LISTED = "listed as the fix on the vendor's security page"
MERELY_CITED = "cited, none marked as the fix"
# What the classes searched for were taken from, by the code of it.
SOURCES = {"commits": "fix commits", "pull-request": "pull request", "commits-and-pull-requests": "fix commits and pull requests"}
CITED_AS = {"dataset-marked": DATASET_MARKED, "nvd-tagged": NVD_TAGGED, "advisory-typed": ADVISORY_TYPED, "cited": MERELY_CITED,
            "vendor-listed": VENDOR_LISTED}
READ_FROM = {"dataset": "read from the local fixes dataset", "dataset-and-github": "read from the local fixes dataset and GitHub"}
_CITED_AS = {text: code for code, text in CITED_AS.items()}


def _cited_as(told: str) -> str:
    return coded(f"fix/{_CITED_AS[told]}", told)


def _source(kind: str, cited_as: Several, read: str | None = None) -> str:
    notes = [*cited_as.parts, *([coded(f"fix/{read}", READ_FROM[read])] if read else [])]
    source = coded(f"fix/{kind}", SOURCES[kind])
    return coded("in-brackets", "{names} ({what})", names=source, what=beside(notes)) if notes else source


def _the_advisorys_text() -> str:
    return coded("fix/advisory", "the advisory's text")


@functools.cache
def _sources_of_results() -> dict[str, str]:
    """By the English of it, for the results of versions that wrote no code."""
    marked = [DATASET_MARKED, NVD_TAGGED, ADVISORY_TYPED]
    ways = [[], *(way for n in range(1, len(marked) + 1) for way in itertools.combinations(marked, n)), [MERELY_CITED], [VENDOR_LISTED]]
    return {str(one): one for one in (_the_advisorys_text(), *(
        _source(kind, beside(map(_cited_as, way)), read) for kind in SOURCES for way in ways for read in (None, *READ_FROM)))}


# Git quotes a path with characters it escapes: diff --git "a/caf\303\251.txt" "b/caf\303\251.txt".
_DIFF_START = re.compile(rb'diff --git "?a/.+ "?b/.+')


def _diff_classes(body: bytes) -> dict:
    """The classes a commit's or pull request's diff changes; ValueError when the body is not a diff (empty, or a
    page a proxy or a rate limit answers with): GitHub's diffs start with a "diff --git a/... b/..." line, at their
    first byte, as the reader reads them."""
    if not _DIFF_START.match(body[:4096].split(b"\n", 1)[0]):
        raise ValueError("the answer is not a diff")
    return fixes.read_diff(body.splitlines(keepends=True))


# ---- annotation -------------------------------------------------------------------------------------------

JUDGED = ("only whether the application's classes can call the classes the finding is about (the second of four "
          "questions); whether an attacker's input reaches them, and whether privileges, configuration and the "
          "environment allow the flaw, are not judged")
JUDGED_NOTHING = ("nothing: no search was made, so neither whether the application's classes can call the classes "
                  "the finding is about, nor whether an attacker's input reaches them, nor privileges, "
                  "configuration and the environment")


def named_in_text(text: str, held: set[str]) -> list[str]:
    """The class names an advisory's text gives (JndiLookup, org.example.Foo); a two-word one (DataSource) counts
    only when the component holds a class of that name, as does a nested class's (FlawedParser$Inner)."""
    simple = {part.lower() for name in held for part in name.rsplit("/", 1)[-1].split("$")}
    found = list(nvd.Naming.of({"description": text}, lambda word: word.lower() in simple).classes)
    # A nested name counts when it is one of the component's, or the outer one of a class nested deeper.
    matched = _matches(_NESTED.findall(text), held)
    found += [token for token, names in matched.items() if names]
    return list(dict.fromkeys(found))


def annotate(delivery: Delivery | None, table: dict, items: list[dict],
             classes_of: Callable[[dict], dict[str, set[str]] | None], advisories: dict[str, dict],
             reader: FixReader | None, log=None) -> dict:
    """Adds ``reachability`` to each (finding, component) of the table; returns the scan's account of it.
    ``classes_of``: a component's classes by the unit they are in. ``advisories``: finding -> {"cves",
    "references", "fix_references", "text"}."""
    log = log or (lambda message: None)
    named = {item["purl"]: item for item in items}
    pairs = [(key, ref) for key, entry in sorted(table.items()) for ref in entry["affects"]]
    java = [(key, ref) for key, ref in pairs if (named.get(ref) or {}).get("ecosystem") == "maven"]
    if reader is not None and delivery is not None and delivery.has_entries():
        reader.prepare({**advisories.get(key, {}), "id": key} for key in sorted({k for k, _ in java}))
    counts = {grade: 0 for grade in FINDINGS}
    reasons: dict[str, int] = {}
    without_target = dict.fromkeys(NO_TARGET, 0)
    evidence: dict[str, int] = {}
    conditional = incomplete = unread = partly = apart = without_all = 0

    @functools.cache
    def classes(ref: str) -> tuple[dict[str, set[str]], set[str]]:
        held = classes_of(named[ref]) or {}
        return held, set().union(*held.values())

    judged = [_question(delivery, named.get(ref) or {}, advisories.get(key, {}), functools.partial(classes, ref), reader)
              for key, ref in pairs]
    classes.cache_clear()
    _search_for([question for question in judged if isinstance(question, _Question)], delivery, log)
    for (key, ref), question in zip(pairs, judged):
        found = question.answer() if isinstance(question, _Question) else question
        table[key]["affects"][ref]["reachability"] = found
        counts[found["finding"]] += 1
        unread += bool((found.get("fix") or {}).get("not_read"))
        partly += found.get("targets_searched", 0) < found.get("targets_total", 0)
        apart += found["finding"] != "not_analysed" and bool(unsearched(found))
        if found["finding"] == "not_analysed":
            reasons[found["reason_code"]] = reasons.get(found["reason_code"], 0) + 1
            if why := found.get("no_target_because"):
                without_target[why] += 1
        elif found["finding"] == "potential_path":
            evidence[found["evidence"]] = evidence.get(found["evidence"], 0) + 1
        else:
            conditional += "if_created" in found
            without_all += partly_searched(found)
            incomplete += "fix_incomplete" in found
    total = len(pairs)
    summary = {"pairs": total, **counts,
               "not_analysed_share": round(counts["not_analysed"] / total, 3) if total else 0.0,
               "not_analysed_by_reason": dict(sorted(reasons.items())),
               "no_target_because": {why: n for why, n in without_target.items() if n},
               "paths_by_evidence": {grade: evidence[grade] for grade in EVIDENCE if grade in evidence},
               "no_path_found_if_created": conditional, "no_path_found_fix_incomplete": incomplete,
               "fix_partly_unread": unread, "targets_partly_searched": partly, "applications_partly_searched": apart}
    if total:
        log(f"reachability: {counts['potential_path']} potential path(s), {counts['no_path_found']} with no path "
            f"found{f' ({without_all} of them only partly searched)' if without_all else ''}, {counts['not_analysed']} not analysed, "
            f"of {total} finding-component pairs")
    return summary


NOT_ANALYSED = {
    "not_java": "only Java components are analysed",
    "no_application_code": "the application this component is part of holds no application code to search from: "
                           "every class in it belongs to an identified library",
    "application_unreadable": "the application this component is part of holds application code, but none of its "
                              "class files could be read",
    "classes_unknown": "the classes of this component are not known: none were read from its jar, or it was "
                       "found by a declaration alone",
    "no_target": "neither a fix commit that could be read nor the advisory's text names a class this component "
                 "holds",
    "constants_only": "the classes the fix or advisory names hold only compile-time constants, which the compiler "
                      "copies into their callers, so class-level reachability cannot tell whether they are used",
    "turned_off": "reachability analysis was turned off for this scan",
    "target_shadowed": "the application's classes folder holds a class of the name of each target this component "
                       "holds, which the application's class loader loads instead of the component's copy",
}
# Why there was no target, the field no_target_because: the first that holds.
NO_TARGET = {
    "nothing_cited": "no fix commit or pull request of its project is cited",
    "not_read": "a fix commit or pull request that is cited could not be read",
    "not_in_component": "the classes that the fix changed are not in this component",
    # A digest holds how many other Java files the diff changed, not which: tests, or main code in a layout of its own.
    "no_main_class": "in the folders known to hold main code (src/main/java, java), the fix changed no class that was there before",
}
NO_TARGET_SHORT = {"nothing_cited": "no fix cited", "not_read": "fix not read", "not_in_component": "fix changed other classes",
                   "no_main_class": "fix changed no main class"}
NOT_ANALYSED_SHORT = {"not_java": "not Java", "no_application_code": "no application code",
                      "application_unreadable": "application code unreadable",
                      "classes_unknown": "classes not read", "no_target": "no fix or named class",
                      "constants_only": "constants-only class",
                      "turned_off": "turned off", "target_shadowed": "shadowed by the application's class"}


def why_not(code: str, no_target_because: str | None = None) -> str:
    """Why a pair was not analysed, in words."""
    if code not in NOT_ANALYSED:
        return code
    text = said(NOT_ANALYSED[code])
    return said("{what}: {outcome}", what=text, outcome=said(NO_TARGET[no_target_because])) if code == "no_target" and no_target_because in NO_TARGET else text


@dataclass
class _Question:
    """A component's finding whose targets are to be searched for, and what each application gave as an answer."""
    targets: list[str]
    from_text: set[str]                                  # those of them the advisory names
    searched: list[tuple[Program, list[str], list[str]]]     # an application, the component's units there, their targets
    skipped: list[tuple[Program, str]]                       # one that is not searched, and why
    base: dict                                           # what the answer says besides
    fix: Fix
    ways: list[tuple] = field(default_factory=list)      # every target reached, in every application, as ranked
    # the best of them, and the best that would take an object created outside the analysis: as ranked, with what the
    # answer tells of it
    best: tuple[tuple, dict] | None = None
    assumed: tuple[tuple, dict] | None = None
    same_name: bool = False                              # of the best one's target (see _is_same_name)

    def _ranked(self, program: Program, own: list[str], target: str, found) -> tuple:
        # The strongest evidence first; at that, a class the advisory names before one the fix merely touched;
        # then the fewest steps inferred from names (or assumed), then the fewest steps.
        cost, grade = found[target][0], _grade(found[target][0])
        if self._is_same_name(program, own, target, found):
            grade = max(grade, 1)
        return grade, target not in self.from_text, cost, program.label, target

    @staticmethod
    def _is_same_name(program: Program, own: list[str], target: str, found) -> bool:
        """Whether a target is an entry point only as the application's class of the same name: whether that copy or
        the component's is loaded is not known."""
        return found[target][1] is None and any(k not in own for k, _ in program.copies[target])

    def look(self, program: Program, own: list[str], targets: list[str]):
        ways = [self._ranked(program, own, target, program.best) for target in targets if target in program.best]
        self.ways += ways
        if ways and (self.best is None or min(ways) < self.best[0]):
            way = min(ways)
            target = way[-1]
            chain = program.chain(target, own)
            self.best = way, {"entry": _entry(program, target, chain), "application": program.label, "chain": chain}
            self.same_name = self._is_same_name(program, own, target, program.best)

    def assume(self, program: Program, own: list[str], targets: list[str]):
        ways = [self._ranked(program, own, target, program.assumed) for target in targets if target in program.assumed]
        if ways and (self.assumed is None or min(ways) < self.assumed[0]):
            way = min(ways)
            target = way[-1]
            chain = program.chain(target, own, assumed=True)
            self.assumed = way, {"target": dotted(target),
                                 "assumes": [[dotted(c) for c in each] for each in program.assumptions(target)],
                                 "entry": _entry(program, target, chain, assumed=True),
                                 "application": program.label, "chain": chain}

    def answer(self) -> dict:
        base = dict(self.base)
        if len(self.searched) + len(self.skipped) > 1:
            reached_in = {label for *_, label, _ in self.ways}
            base["applications"] = {"with_path": sorted(reached_in),
                                    "without_path": sorted({p.label for p, _, _ in self.searched} - reached_in)}
            if self.skipped:
                base["applications"]["not_searched"] = [{"application": p.label, "reason_code": why}
                                                        for p, why in self.skipped]
        if self.best is None:
            out = {"finding": "no_path_found", **base,
                   "targets": _listed(self.targets, self.assumed and self.assumed[0][-1]),
                   "serializable_targets": sorted({dotted(t) for p, _, mine in self.searched for t in mine
                                                   if p.serializable(t)})[:LISTED],
                   "searched": {"applications": len(self.searched),
                                "entry_classes": sum(len(p.entries) for p, _, _ in self.searched),
                                "classes_reached": sum(p.reached for p, _, _ in self.searched),
                                "classes": sum(p.classes_count() for p, _, _ in self.searched)}}
            if self.fix.not_read:
                out["fix_incomplete"] = (f"{len(self.fix.not_read)} of the {len(self.fix.read) + len(self.fix.not_read)} "
                                         f"fix commits or pull requests cited could not be read: classes only they "
                                         f"changed are not among the targets")
            if self.assumed:
                out["if_created"] = self.assumed[1]
            return {**out, "judged": JUDGED}
        (grade, *_, target), told = self.best
        if self.same_name:
            base["same_name"] = ("the application holds a class of the target's name, and is searched from it; which "
                                 "copy is loaded is not known")
        # Ranked as the path is chosen, the evidence before the steps: the chosen target's is the path's.
        strongest: dict[str, tuple] = {}
        for each_grade, _, each_cost, _, each in self.ways:
            strongest[each] = min(strongest.get(each, (each_grade, each_cost)), (each_grade, each_cost))
        reached = sorted(strongest.items(), key=lambda found: (found[1], found[0]))
        return {"finding": "potential_path", "evidence": EVIDENCE[grade], **base,
                "targets": _listed(self.targets, target), "target": dotted(target),
                "reached": [{"class": dotted(name), "evidence": EVIDENCE[each_grade]}
                            for name, (each_grade, _) in reached[:LISTED]],
                "reached_total": len(reached),
                "reached_digest": hashlib.sha256(json.dumps([[name, each_grade] for name, (each_grade, _) in sorted(reached)])
                                                 .encode()).hexdigest(),
                **told, "judged": JUDGED}


def _search_for(questions: list[_Question], delivery: Delivery | None, log: Callable[[str], None]):
    """Asks each application everything there is to ask of it before the next one, whose ways then take the memory of
    its own."""
    programs = delivery.programs if delivery else []
    searching = progress.Step(log, lambda done: f"reachability: {done} of {len(programs)} applications searched")
    for program in programs:
        asked = [(question, own, targets) for question in questions
                 for searched, own, targets in question.searched if searched is program]
        if not asked:
            continue
        program.search()
        for question, own, targets in asked:
            question.look(program, own, targets)
        # Of use only where no application has a path; one that is still to be searched may.
        if left := [each for each in asked if each[0].best is None]:
            program.search_assuming()
            for question, own, targets in left:
                question.assume(program, own, targets)
        program.forget_ways()
        searching.one_more()


def _question(delivery: Delivery | None, item: dict, advisory: dict, classes, reader) -> _Question | dict:
    """What to search the applications for, or the answer when there is nothing to search them for. ``classes``: tells
    the component's classes, by the unit they are in and all of them."""
    def not_analysed(code, **extra):
        return {"finding": "not_analysed", "reason_code": code, "reason": why_not(code, extra.get("no_target_because")), **extra,
                "judged": JUDGED_NOTHING}
    if item.get("ecosystem") != "maven":
        return not_analysed("not_java")
    if delivery is None:
        return not_analysed("turned_off")
    held, every = classes()
    holding = [p for p in delivery.programs if any(k in p.units for k in held)]
    if not delivery.has_entries():
        # Then the fix's commits are not fetched either: they could change nothing.
        return not_analysed(idle_reason(holding or delivery.programs))
    if not held:
        return not_analysed("classes_unknown")
    fix = reader.fix(advisory, searched=any(p.entries for p in holding)) if reader else Fix()
    from_fix = match_classes(fix.classes, every)
    # The classes the advisory names are targets beside the fix's: a fix often changes a class other than the
    # flawed one (Log4Shell's restricts JndiManager; its advisory names JndiLookup).
    from_text = set(match_classes(named_in_text(advisory.get("text", ""), every), every))
    targets = sorted(set(from_fix) | from_text)
    sources = ([fix.source] if from_fix else []) + ([_the_advisorys_text()] if from_text else [])
    fix_note = {k: v for k, v in (("read", fix.read), ("not_read", fix.not_read)) if v}
    if fix.note:
        fix_note["note"] = fix.note
    if fix.classes and not from_fix:
        fix_note["classes_not_in_jar"] = [dotted(c) for c in fix.classes[:LISTED]]
    if not targets:
        why = ("not_read" if fix.not_read else "not_in_component" if fix.classes else "no_main_class" if fix.read
               else "nothing_cited")
        return not_analysed("no_target", no_target_because=why, **({"fix": fix_note} if fix_note else {}))
    # A class holding only compile-time constants has its values copied into callers by javac, so no class refers
    # to it at runtime; searching for it would always report no_path_found regardless of whether it is used.
    constants_only: list[str] = []
    remaining_targets: list[str] = []
    for target in targets:
        infos = [program.units[k].classes[target] for program in holding for k in held
                 if k in program.units and target in program.units[k].classes]
        if infos and all(info.constants_only for info in infos):
            constants_only.append(target)
        else:
            remaining_targets.append(target)
    targets = remaining_targets
    if not targets:
        extra: dict = {"constants_only_targets": [dotted(t) for t in constants_only[:LISTED]]}
        if fix_note:
            extra["fix"] = fix_note
        return not_analysed("constants_only", **extra)
    if constants_only:
        remaining_set = set(targets)
        sources = ([fix.source] if set(from_fix) & remaining_set else []) + (
            [_the_advisorys_text()] if from_text & remaining_set else [])
    # Each application the component is part of is searched for the targets its copy there holds, unless the
    # application's classes folder holds a class of the same name, which is loaded instead.
    searched, idle, hidden, shadowed = [], [], [], set()
    for program in holding:
        own = [k for k in held if k in program.units]
        mine = [t for t in targets if any(k in own for k, _ in program.copies.get(t, ()))]
        lost = {t for t in targets if t not in mine and any(t in held[k] for k in own)}
        shadowed |= lost
        if mine:
            (searched if program.entries else idle).append((program, own, mine))
        elif lost:
            hidden.append(program)
    # The applications not searched, and why: no entry point, or every target's copy there shadowed.
    skipped = sorted([(p, idle_reason([p])) for p, _, _ in idle] + [(p, "target_shadowed") for p in hidden],
                     key=lambda found: found[0].label)
    elsewhere = {"applications": {"not_searched": [{"application": p.label, "reason_code": why}
                                                   for p, why in skipped]}} if len(skipped) > 1 else {}
    notes: dict = {"shadowed_targets": sorted(dotted(t) for t in shadowed)[:LISTED]} if shadowed else {}
    if constants_only:
        notes["constants_only_targets"] = [dotted(t) for t in constants_only[:LISTED]]
    if fix_note:
        notes["fix"] = fix_note
    if not searched:
        reason = "target_shadowed" if not idle else idle_reason([p for p, _, _ in idle])
        return not_analysed(reason, **notes, **elsewhere)
    # Fewer than all when a target's copy is shadowed, or held only where there is no entry point.
    base = {"targets_total": len(targets), "targets_searched": len({t for _, _, mine in searched for t in mine}),
            "targets_from": sources, **notes}
    return _Question(targets, from_text, searched, skipped, base, fix)


def _entry(program: Program, target: str, chain: list[dict], assumed: bool = False) -> dict:
    """The entry point a chain starts at: its kind, and the file or rule that makes it one when it is inferred."""
    entry = program.entries[program.origin(target, assumed)]
    return {"class": chain[0]["class"], "kind": entry.kind, "in": chain[0]["in"],
            **({"inferred_from": entry.source} if entry.inferred else {})}


def unsearched(found: dict) -> list[dict]:
    """The applications holding the component a finding did not search though they have code of their own: its
    classes unreadable, or the targets' copies there shadowed. A scope with no application code (an EAR's lib/)
    runs nothing of its own, and is no gap."""
    return [a for a in (found.get("applications") or {}).get("not_searched", [])
            if a["reason_code"] != "no_application_code"]


def partly_searched(found: dict) -> bool:
    """Whether a finding without a path rests on less than all there was to search: of the fix, of its classes, or of the applications."""
    return bool(found.get("fix_incomplete") or found.get("targets_searched", found.get("targets_total")) != found.get("targets_total")
                or unsearched(found))


def idle_reason(programs: list[Program]) -> str:
    """Why the applications a component is part of were not searched: no application code, or none readable."""
    for program in programs:
        if any(program.units[k].unreadable for k in program.applications if k in program.units):
            return "application_unreadable"
    return "no_application_code"


def _listed(targets: list[str], chosen: str | None = None) -> list[str]:
    """The targets as a finding lists them, at most LISTED, the one its chain leads to among them."""
    shown = targets[:LISTED]
    if chosen and chosen not in shown:
        shown = shown[:LISTED - 1] + [chosen]
    return [dotted(t) for t in shown]


def _grade(cost: tuple[int, int, int]) -> int:
    """The weakest evidence on a path, as an index of EVIDENCE."""
    return 2 if cost[0] else 1 if cost[1] else 0


NOT_JUDGED_BRIEF = "not judged: whether input reaches it, privileges, configuration, environment"


def _assumed(groups: list[list[str]]) -> str:
    """``if_created``'s ``assumes`` in words: "A", "one of A, B", "A and one of B, C"."""
    def each(group):
        names = [c.rsplit(".", 1)[-1] for c in group]
        if len(names) == 1:
            return names[0]
        few = beside(names[:3], ", ")
        return said("one of {names} or {n} more", names=few, n=len(names) - 3) if len(names) > 3 else said("one of {names}", names=few)
    return beside([each(g) for g in groups], " and ")


def outcome(found: dict) -> str:
    """What was found where no path was, without what that does not say."""
    if found["finding"] == "not_analysed":
        why = why_not(found.get("reason_code", ""), found.get("no_target_because"))
        return said("not analysed: {reason}", reason=stored(found, "reason", [why] if isinstance(why, Said) else ()))
    if found["finding"] == "no_path_found":
        created = found.get("if_created")
        total, searched = found["targets_total"], found.get("targets_searched", found["targets_total"])
        aimed = said("{n} target class(es)", n=searched) if searched == total else said(
            "{n} of {total} target classes (the others not searched: shadowed by the application's classes of the same name)" if found.get("shadowed_targets")
            else "{n} of {total} target classes (the others not searched)", n=searched, total=total)
        told = [said("no path found from {entries} entry classes to {aimed} ({sources})", entries=found["searched"]["entry_classes"], aimed=aimed,
                     sources=beside(stored_list(found, "targets_from", _sources_of_results()), " and "))]
        told += [said("a path if {classes} were created outside the analysis", classes=_assumed(created["assumes"]))] if created else []
        told += [said("some fix commits could not be read")] if found.get("fix_incomplete") else []
        others = len(unsearched(found))
        return beside(told + ([said("{n} other application(s) holding it not searched", n=others)] if others else []))
    raise ValueError(found["finding"])


def brief(found: dict | None) -> str:
    """One line for a table cell."""
    if not found:
        return ""
    if found["finding"] == "not_analysed":
        return (f"{outcome(found)}; so nothing is judged: whether the component's classes are called, "
                f"whether input reaches them, privileges, configuration, environment")
    if found["finding"] == "no_path_found":
        return (f"{outcome(found)}; not proof it cannot be exploited: "
                f"unresolved reflection, proxies, injection by type and configuration that names a class other than "
                f"by its full name are not followed; {NOT_JUDGED_BRIEF}")
    names = [step["class"].rsplit(".", 1)[-1] for step in found["chain"]]
    shown = names if len(names) <= CHAIN_SHOWN else names[:2] + ["…"] + names[-(CHAIN_SHOWN - 3):]
    return (f"potential path ({found['evidence'].replace('_', ' ')}): {' → '.join(shown)}"
            f" [{len(names) - 1} step{'' if len(names) == 2 else 's'}]; the component is as identified; "
            f"{NOT_JUDGED_BRIEF}")
