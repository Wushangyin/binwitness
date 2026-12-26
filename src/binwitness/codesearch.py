"""Searches of a scan's code store: what calls a method, refers to a type or holds a string, and which classes, files
and lines of configuration there are.

An answer says what was read and what was not. ``complete`` means that all of the scope was read, and no more: CANNOT_SEE
names what no reading of it shows. Below ``full`` access an answer is of what that level may see: it holds nothing that
get_class, get_method and read_resource would refuse, except that a jar holds a hit.
"""
from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Container, Iterator
from dataclasses import dataclass, field

from binwitness import classfile, codestore, disassembly, masking
from binwitness.context import digest

# Raised when the same query can give another answer: a stored review says by which it was made.
VERSION = 2
LEVELS = ("library", "masked", "full")
KINDS = ("call", "type", "string", "class", "config", "file")
SECONDS = 60
SEARCHES_KEPT = 64      # a review can cite 50
QUERY_MAX = 300
TEXT_SHOWN = 300
NAMES_SHOWN = 20
LIBRARIES = "libraries"         # as a unit: all of them
MASKED_VIEW = "the masked view was searched, which leaves out names and values"
NOT_DECODED = "configuration files in an encoding that is not known"
NOT_HELD = "is not in the code store, so what it extends is not known"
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
              "what a placeholder (${...}) stands for",
    "file": "files outside the delivery",
}
_PLATFORM_ONLY = ("java/", "jdk/", "sun/", "com/sun/", "javax/crypto/", "javax/management/", "javax/naming/", "javax/net/",
                  "javax/script/", "javax/security/auth/", "javax/sql/", "javax/xml/parsers/", "javax/xml/transform/",
                  "javax/xml/stream/", "javax/xml/xpath/", "javax/xml/validation/", "org/w3c/dom/", "org/xml/sax/")
_OBJECT = "java/lang/Object"
_STAND_IN_AT_THE_END = re.compile(r"(?:\b[CJKPR]|\.[mf])[1-9]\d*$", re.IGNORECASE)
_METHOD = re.compile(r"(?P<owner>[^\s()#]+)(?:#|\.)(?P<name>[^\s().#/;\[]+)(?P<descriptor>\(\S*\)\S*)?")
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


@dataclass
class Answer:
    kind: str
    query: str
    scope: str
    units: tuple[str, ...]
    hits: list[dict] = field(default_factory=list)      # with the real names, whatever the level
    classes: int = 0
    files: int = 0
    gaps: Counter = field(default_factory=Counter)      # (unit, why) -> how many
    unresolved: set[str] = field(default_factory=set)   # the classes that may, or may not, be related to the queried one
    notes: list[str] = field(default_factory=list)
    late: bool = False                                  # stopped at its time limit

    @property
    def found(self) -> bool:
        return bool(self.hits)

    @property
    def complete(self) -> bool:
        return not self.gaps and not self.unresolved


def search(store: codestore.CodeStore, kind: str, query: str, unit: str | None = None, level: str = "full",
           seconds: float = SECONDS) -> Answer:
    if kind not in KINDS:
        raise SearchRefused(f"kind is one of {', '.join(KINDS)}")
    query = query.strip()
    if not query or len(query) > QUERY_MAX:
        raise SearchRefused(f"query is a text of 1 to {QUERY_MAX} characters")
    key = (kind, query, unit, level)
    if key not in store.searches:
        answer = _Search(store, kind, query, unit, level, time.monotonic() + seconds).run()
        if answer.late:
            return answer       # with more time it finds more
        if len(store.searches) >= SEARCHES_KEPT:
            store.searches.clear()
        store.searches[key] = answer
    return store.searches[key]


class _Search:
    def __init__(self, store, kind: str, query: str, unit: str | None, level: str, until: float):
        self.store, self.kind, self.query, self.level, self.until = store, kind, query, level, until
        self.public_only = level != "full"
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
        self.reader = store.reader()

    def run(self) -> Answer:
        with self.reader:
            getattr(self, f"_{self.kind}")()
        self.answer.hits.sort(key=lambda hit: (hit.get("rank", 0), not hit.get("application", True), *(
            str(hit.get(k) or "") for k in ("class", "resource", "file", "unit", "method", "descriptor")),
            hit.get("at") or 0, hit.get("line") or 0))
        return self.answer

    # ---- what is read

    def _gap(self, unit: str, why: str, number: int = 1):
        self.answer.gaps[unit, why] += number

    def _recorded_gaps(self, *kinds: str):
        """What the store was written without, of the units searched."""
        if not self.store.accounts_for_gaps:
            self._gap("", "an older version of binwitness wrote this code store, without a record of what it lacks; a new "
                          "scan with --keep-code has one")
        for left in self.store.left_out:
            unit = left["unit"]
            if left["kind"] not in kinds:
                continue
            if self.units is not None and unit not in self.units:
                continue
            # A search of kind class without a unit is of the libraries too.
            if self.units is None and self.kind != "class" and unit in self.store.units and (
                    left["kind"] == "jar" or not self.store.units[unit].get("application")):
                continue
            if self.kind == "class" and self.public_only and not self.store.units.get(unit, {}).get("published"):
                continue
            self._gap(unit, left["why"])

    def _class_files(self) -> Iterator[tuple[str, str, bool, bytes]]:
        """(unit, entry in its jar or "", whether the application's, class file) of the classes searched."""
        store = self.store
        wanted = sorted((meta["unit"], meta["class"], key) for key, meta in store.classes.items()
                        if (meta.get("application") if self.units is None else meta["unit"] in self.units))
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
                self._gap(unit, "class files that cannot be read")
                continue
            self.answer.classes += 1
            yield unit, "", application, data
        for unit in self.units or ():
            if not_whole(self.store, unit):
                self._gap(unit, "of its libraries' classes only those that findings are about are in the code store")
            jar = unit.partition("!")[0]
            if unit not in store.whole_jars or jar != unit and jar in self.units:
                continue
            if self.public_only and not store.units[unit].get("published"):
                self.answer.notes.append("the application's jar also holds classes that are taken for libraries'; searching "
                                         "them needs 'full'")
                continue
            # Several in one jar where it has classes for later Javas.
            held = {entry: (one, name) for one in (jar, *store.for_java.get(jar, ()))
                    for name, entry in store.entries_in_jars()[one].items()}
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
                if (last := archive.getinfo(entry)) is not info:
                    if last.CRC != info.CRC:
                        self._gap(holder, "class files that the jar has twice, of which Java reads the last")
                    continue
                application = store.is_application_class(holder, name)
                if application and (self.all_libraries or f"{holder}/{name}.class" in store.classes):
                    continue
                try:
                    data = self.reader.entry_bytes(path, info)
                except codestore.StoreError:
                    self._gap(holder, "class files that cannot be read")
                    continue
                self.answer.classes += 1
                yield holder, entry, application, data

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

    def _note_other_classes(self):
        if self.units is None and self.store.whole_jars:
            self.answer.notes.append(f"the code of the libraries was not searched, which can do the same: unit {LIBRARIES!r} "
                                     f"searches all of it, and a jar's name one")

    # ---- call

    def _call(self):
        matched = _METHOD.fullmatch(self.query)
        if not matched:
            raise SearchRefused("a query of kind call is class.method, with the descriptor or without: "
                                "org.example.Foo.bar or org.example.Foo.bar(Ljava/lang/String;)V")
        owner, name, descriptor = matched["owner"].replace(".", "/"), matched["name"], matched["descriptor"]
        if name == "<clinit>":
            raise SearchRefused("no code calls <clinit>; a search of kind type finds what initializes the class")
        self._only_public(owner)
        family = _Family(self.store, self.reader, owner, self.public_only)
        declared = family.methods(owner, name)
        if family.held(owner):
            if not declared:
                there = sorted({m[0] for m in family.outlines(owner)[0].methods if not m[2] & 0x1000} - {"<clinit>"})
                if not family.missing(owner) - {_OBJECT}:
                    raise SearchRefused(f"{_dotted(owner)} has no method {name}; it declares: {some(there)}", some(there))
                self.answer.notes.append(f"{_dotted(owner)} does not declare {name}, and what it extends is not all in the "
                                         f"delivery")
            elif descriptor and descriptor not in {d for _, d, _ in declared}:
                there = some(sorted({d for _, d, _ in declared}))
                raise SearchRefused(f"{_dotted(owner)}.{name} has no descriptor {descriptor}; it has: {there}", there)
        elif not _platform(owner):
            self._gap("", f"{_dotted(owner)} {NOT_HELD}")
        elif self.public_only and not self.library:
            self._known_of_platform(name)
        asked = [method for method in declared if not descriptor or method[1] == descriptor]
        # Neither a constructor, a static method nor a private one is what a call through a supertype runs.
        dispatched = name != "<init>" and not (asked and all(flags & 0x000A for _, _, flags in asked))
        inherited = name != "<init>" and not (asked and all(flags & 0x0002 for _, _, flags in asked))
        # For a method whose parameters are narrower than its supertype's, the compiler adds one that calls it.
        bridges = {d for outline in family.outlines(owner) for n, d, flags in outline.methods if n == name and flags & 0x0040}
        parameters = {_parameters(d) for d in (descriptor, *bridges)} if descriptor else {_parameters(d) for _, d, _ in declared}
        needle, itself = classfile.text_constant(name), classfile.text_constant(owner)
        # A class that names neither the queried one nor these parameters has no call that counts.
        described = [] if name == "<init>" else [classfile.encoded(one) for one in parameters] or [b""]
        self._recorded_gaps("class", "jar")
        self._note_other_classes()
        for unit, entry, application, data in self._class_files():
            if needle not in data or itself not in data and not any(one in data for one in described):
                continue
            try:
                refs, names = classfile.calls_of(data, name)
            except classfile.Malformed:
                self._gap(unit, "class files that cannot be read")
                continue
            how, unknown = {}, set()
            for ref in refs:
                if ref[0] == owner:
                    if not descriptor or ref[2] == descriptor or ref[2] in bridges:
                        how[ref] = "the class itself"
                elif name != "<init>" and (not parameters or _parameters(ref[2]) in parameters):
                    relation = family.relation(ref[0])
                    if relation == "subtype" and inherited or relation == "supertype" and dispatched:
                        how[ref] = relation
                    elif relation is None and dispatched:
                        self.answer.unresolved.add(ref[0])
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
                            self._add_call(unit, entry, application, parsed.name, method, instruction, ref, how[ref],
                                           made, family)

    def _add_call(self, unit, entry, application, name, method, instruction, ref, relation, made, family):
        hit = {"class": name, "unit": unit, "application": application, "method": method.name,
               "descriptor": method.descriptor, "flags": method.flags, "at": instruction.offset, "opcode": instruction.opcode, "member": ref,
               "through": relation}
        if made:
            hit["made_into"] = "a function object: the method runs when that is called"
        if relation == "subtype" and (declares := family.overriding(ref)):
            hit["overridden_in"] = declares
        self._add(hit, entry)

    def _add(self, hit: dict, entry: str):
        if entry and entry != f"{hit['class']}.class":
            hit["entry"] = entry
        self.answer.hits.append(hit)

    def _only_public(self, name: str):
        if self.public_only and not self.library and not is_public(self.store, name):
            raise NotPublic(_NOT_PUBLIC)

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
        name = _class_name(self.query)
        self._only_public(name)
        if not _platform(name) and not (is_public(self.store, name) if self.public_only else self.store.units_holding(name)):
            self.answer.notes.append(f"{_dotted(name)} is not in the code store: check the name")
        dotted = _dotted(name)
        needles = {classfile.encoded(name), classfile.encoded(dotted)}
        named = _whole(name, dotted)
        self._recorded_gaps("class", "jar", *(() if self.library else ("resource",)))
        self._note_other_classes()
        for unit, entry, application, data in self._class_files():
            if not any(needle in data for needle in needles):
                continue
            texts = {at for at, text in self._texts(unit, data).items() if named.search(text)}
            if not texts or (parsed := self._taken_apart(unit, data, texts)) is None or parsed.name == name:
                continue
            places = _places(parsed, name, named)
            for (member, descriptor, how), (at, number) in places.items():
                self._add({"class": parsed.name, "unit": unit, "application": application, "method": member,
                           "descriptor": descriptor, "at": at, "as": how, "times": number}, entry)
            if not places:
                self._add({"class": parsed.name, "unit": unit, "application": application, "as": "a name in the class file "
                           "only: a catch clause, a throws clause, debugging data or an annotation not kept at run time"}, entry)
        if not self.library:
            self._lines(named.search, name_is_public=True)

    def _string(self):
        wanted = self.query.lower()
        needle = classfile.encoded(self.query).lower()
        # Of a letter outside ASCII the two cases have different bytes.
        folds = self.query.isascii() or self.query.lower() == self.query.upper()
        self._recorded_gaps("class", "jar")
        self._note_other_classes()
        for unit, entry, application, data in self._class_files():
            if folds and needle not in data.lower():
                continue
            texts = {at for at, text in self._texts(unit, data).items() if wanted in text.lower()}
            if not texts or (parsed := self._taken_apart(unit, data, texts)) is None:
                continue
            for member, descriptor, at, how, text in _strings(parsed):
                if wanted in text.lower():
                    self._add({"class": parsed.name, "unit": unit, "application": application, "method": member,
                               "descriptor": descriptor, "at": at, "as": how, "text": _around(text, wanted),
                               **({"whole": digest(text)} if len(text) > TEXT_SHOWN else {})}, entry)

    # ---- class, file, config

    def _class(self):
        wanted = self.query.strip("*").replace("/", ".").lower()
        self._recorded_gaps("jar", "class")
        units = self.store.units if self.units is None else self.units
        held = {(meta["unit"], meta["class"]): "" for meta in self.store.classes.values()}
        for unit, entries in self.store.entries_in_jars().items():
            held.update({(unit, name): entry for name, entry in entries.items()})
        for unit, meta in self.store.units.items():
            if unit in units and (meta.get("published") or not self.public_only) and not_whole(self.store, unit):
                self._gap(unit, "of its libraries' classes only those that findings are about are in the code store")
        for (unit, name), entry in held.items():
            if unit not in units or self.public_only and not self.store.units[unit].get("published"):
                continue
            application = self.store.is_application_class(unit, name)
            if application and self.all_libraries:
                continue
            self.answer.classes += 1
            if wanted in _dotted(name).lower():
                simple = name.rpartition("/")[2].lower()
                self._add({"class": name, "unit": unit, "application": application,
                           "rank": 0 if wanted in (_dotted(name).lower(), simple) else 1 if wanted in simple else 2}, entry)

    def _file(self):
        wanted = self.query.lower().lstrip("/")
        if self.public_only and not self.library and wanted not in masking.PUBLIC_FILES:
            raise SearchRefused("at 'masked' access a search of kind file takes the exact name of a file that frameworks "
                                f"define, one of: {', '.join(sorted(masking.PUBLIC_FILES))}")
        self._recorded_gaps("file", "jar")
        listed = dict(self.store.file_names())
        for unit in self.units or ():
            jar, _, version = unit.partition("!/")
            if unit in self.store.whole_jars and unit not in listed and (not version or jar not in self.units):
                listed[unit] = [n for n in self.reader.archive(self.store.jar_path(unit)).namelist()
                                if n.startswith(version) and not n.endswith(("/", ".class"))]
        readable = {(meta["unit"], meta["path"]): key for key, meta in self.store.resources.items()}
        for (unit, path) in readable:
            if self.store.units[unit].get("kind") == "config":
                listed.setdefault(unit, []).append(path)
        for left in self.store.left_out:
            if left["kind"] == "resource" and self.store.units.get(left["unit"], {}).get("kind") == "config":
                listed.setdefault(left["unit"], []).append(left["name"])
        for unit, names in listed.items():
            if self.units is not None and unit not in self.units:
                continue
            for name in names:
                self.answer.files += 1
                if wanted == name.lower().rsplit("/", 1)[-1] if self.public_only and not self.library else wanted in name.lower():
                    key = readable.get((unit, name)) or readable.get((unit, codestore.logical_resource_path(name)))
                    self.answer.hits.append({"file": name, "unit": unit, **({"resource": key} if key else {})})

    def _config(self):
        if self.library:
            raise SearchRefused("a search of kind config is of the application's files; kind file lists those of a library")
        wanted, loose = self.query.lower(), _loose(self.query)
        self._recorded_gaps("resource")
        if self.public_only and _STAND_IN_AT_THE_END.search(self.query):
            whole = re.compile(re.escape(wanted) + r"(?!\d)")       # K1 is another setting than K10
            self._lines(lambda text: bool(whole.search(text.lower())))
        else:
            self._lines(lambda text: wanted in text.lower() or bool(loose) and loose in _loose(text))
        if self.public_only:
            # Of the view that is searched, the names and values that are left out are not known.
            self._gap("", MASKED_VIEW)

    def _lines(self, matches, name_is_public: bool = False):
        for key, meta in self.store.resources.items():
            if self.units is not None and meta["unit"] not in self.units:
                continue
            try:
                text = self.store.read_resource_text(key)
            except codestore.StoreError:
                self._gap(meta["unit"], "configuration files that cannot be read")
                continue
            self.answer.files += 1
            doubt = self.store.undecoded.get(key)
            if doubt == "all" or doubt and not self.query.isascii():
                self._gap(meta["unit"], NOT_DECODED)
            lines = self.store.masker.mask_resource_lines(meta["path"], text) if self.public_only else \
                list(enumerate(masking.lines_of(text), 1))
            keys = _yaml_keys(lines) if meta["path"].lower().endswith((".yml", ".yaml")) else {}
            before = len(self.answer.hits)
            for number, line in lines:
                if matches(line) or number in keys and matches(keys[number]):
                    self.answer.hits.append({"resource": key, "unit": meta["unit"], "line": number,
                                             "text": _around(line.strip(), self.query.lower()),
                                             **({"key": keys[number].split(": ", 1)[0]} if number in keys else {})})
            if self.public_only and name_is_public and before == len(self.answer.hits) and matches(text):
                # As of a class that this level may not read: that the jar names it, and not where.
                self.answer.hits.append({"unit": meta["unit"], "hidden": True})


class _Family:
    """How the classes that calls name are related to the one asked about, read as far as the delivery holds them."""

    def __init__(self, store: codestore.CodeStore, reader: codestore.ClassReader, name: str, public_only: bool):
        self.store, self.reader, self.name, self.public_only = store, reader, name, public_only
        self._outlines: dict[str, list[classfile.Outline]] = {}
        self._above: dict[str, tuple[set[str], set[str]]] = {}
        self._relations: dict[str, str | None] = {}

    def outlines(self, name: str) -> list[classfile.Outline]:
        if name not in self._outlines:
            found = []
            for unit in self.store.units_holding(name):
                # A copy that the application changed has methods which a refusal must not name.
                if self.public_only and name == self.name and not self.store.units[unit].get("published"):
                    continue
                try:
                    found.append(self.reader.outline(unit, name))
                except codestore.StoreError:
                    continue
            self._outlines[name] = found
        return self._outlines[name]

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
                for outline in self.outlines(of) for method in outline.methods if method[0] == name]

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
    meta = store.units[unit]
    return (unit not in store.whole_jars and meta.get("kind") != "config" and meta.get("application") is not True
            and meta.get("class_files") != (len(meta["application"]) if meta["application"] else 0)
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
    versions = {version for of_jar in store.for_java.values() for version in of_jar}
    for unit, meta in store.units.items():
        if unit in versions and (level == "full" or meta.get("published")):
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
    return [*found, *store.for_java.get(found[0], ())]


def _coordinates(purl: str | None) -> set[str]:
    matched = re.fullmatch(r"pkg:maven/([^/@]+)/([^@?]+)@([^?]+).*", purl or "")
    if not matched:
        return {purl} if purl else set()
    group, artifact, version = matched.groups()
    return {purl, purl.partition("@")[0], artifact, f"{group}:{artifact}", f"{group}:{artifact}:{version}"}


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
    """The units with a copy of a class that the level may read, that of a finding's chain first."""
    among = resolve_units(store, unit, level) if unit is not None and unit.strip() else None
    found = [u for u in store.units_holding(name) if (among is None or u in among) and _allowed(store, u, name, level)]
    return sorted(found, key=lambda u: (u, name) not in store.chain_steps)


def similar(store: codestore.CodeStore, name: str, level: str) -> list[str]:
    """Classes there are with the simple name of one there is not; below ``full`` those of published libraries only."""
    simple = name.rpartition("/")[2].lower()
    held = {(meta["unit"], meta["class"]) for meta in store.classes.values()}
    held |= {(unit, other) for unit, entries in store.entries_in_jars().items() for other in entries}
    names = {other for unit, other in held if level == "full" or store.units[unit].get("published")}
    return sorted(_dotted(other) for other in names if other.rpartition("/")[2].lower() == simple
                  or simple in other.rpartition("/")[2].lower().split("$"))


# ---- names and texts ------------------------------------------------------------------------------------------

def _platform(name: str) -> bool:
    return name.startswith(_PLATFORM_ONLY)


def _dotted(name: str) -> str:
    return name.replace("/", ".")


def _parameters(descriptor: str) -> str:
    """Without the type returned: an override may return a subtype of it."""
    return descriptor.partition(")")[0]


def some(names: list[str]) -> str:
    more = len(names) - NAMES_SHOWN
    return ", ".join(names[:NAMES_SHOWN]) + (f" and {more} more" if more > 0 else "") if names else "none"


def _class_name(query: str) -> str:
    name = query.removesuffix(".class").replace(".", "/")
    if name.startswith("L") and name.endswith(";"):
        name = name[1:-1]
    if not re.fullmatch(r"[^\s;\[()#/]+(?:/[^\s;\[()#/]+)*", name):
        raise SearchRefused("a query of kind type is the full name of a class: org.example.Foo, or org.example.Foo$Bar")
    return name


def _whole(*names: str) -> re.Pattern:
    either = "|".join(map(re.escape, names))
    # "Lorg/example/Foo;" is the name in a descriptor.
    return re.compile(rf"(?:(?<![\w$./])|(?<=[\[()<;:*+\-BCDFIJSZV]L)|(?<=^L))(?:{either})(?![\w$/]|\.\w)")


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
