"""The scripts and pages of a delivery in its code store: which of them are kept, whose they are, and what refers to a script.

Each is known by its place in the delivery, as the locations of a result name it, so that ``js/a.js`` and
``WEB-INF/classes/js/a.js`` are two, and so are files of one name in two archives. They are a table of their own beside the
store's configuration files: nothing that is told of those, and no name that is masked, depends on them.
"""
from __future__ import annotations

import bisect
import hashlib
import itertools
import posixpath
import re
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING

from binwitness import masking
from binwitness.archive import NOT_ARCHIVES, PAGE_MAX_SIZE, Walker, printable

if TYPE_CHECKING:
    from binwitness.codestore import CodeStore

SCRIPTS = (".js", ".mjs", ".cjs")
# Bytes of all of them as they are kept. Beside Java code they may add a twentieth to the store, or this much where that is
# less, and never more than the delivery itself has.
BESIDE_CODE_MAX = 8 << 20
OF_THE_STORE = 20
ALL_MAX = 64 << 20
NAMES_LEFT_OUT = 5000
AROUND_A_HIT = 200              # characters of its line before and after a hit of a search
# At 6 a tenth less is written, and keeping them takes nearly twice the time.
_LEVEL = 3
# What an entry takes beside its content: twice its name in the archive, and what index.json says of it.
_ENTRY_COST = 300
# In this order when not all can be kept.
VULNERABLE, OWN, BESIDE_VULNERABLE, PUBLIC = range(1, 5)

NO_ROOM = "the scripts and pages kept reached their limit"
INSTALLED = "of installed npm packages that have no known vulnerability and require none that has"
OF_JAVA = "of a Java runtime in the delivery"
NOT_OPENED = "not opened or not read whole, so that scripts and pages in it are not known"

_STORED = r"(?:^|/)\.store/[^/]+-[0-9a-f]{10}/package(?=/)"       # as in archive.py
_PACKAGE_FOLDER = re.compile(rf"(?:^|/)node_modules/(?!node_modules/)(?:@[^/]+/)?[^/.@][^/]*(?=/)|{_STORED}")
_PYTHON_FOLDER = re.compile(r"(?:^|/)(?:site|dist)-packages/([^/]+)(?=/)")
_SELDOM_ASKED_FOR = re.compile(r"(?:^|/)(?:apidocs?|javadocs?|docs?|tests?|examples?|samples?|demos?)/|-(?:javadoc|sources)\.jar!/", re.I)
# Of a tag or of a script: which attribute it is, what stands before it says.
_SOURCE = re.compile(r"src\s*=(?!=)\s*(?P<quote>\\?[\"'])?", re.I)
_BEFORE_IT = re.compile(r"(?:^|[^\w\-:@$])(?:(?:data-)?(?:th|ng)[-:]|v-bind:|:)?$", re.I)
# What a value has in it that may have its quotes, spaces and > as well: tags, and what the languages of templates put in.
_PUT_IN = re.compile(r"<%.{0,300}?%>|<[/@#\w][^<>]{0,300}>|\$\{[^}]{0,300}\}|\{\{.{0,300}?\}\}|[#$@]!?\{?[\w.]+\}?\([^()]{0,300}\)|"
                     r"\[[@#][^\]]{0,300}\]", re.S)
_VALUE_MAX = 500
_SCRIPT_IN_IT = re.compile(r"[\w.@+\-/]*[\w@+\-]\.[mc]?js\b", re.I)


def containers(location: str) -> Iterator[str]:
    """The archives that a location lies in, the innermost first."""
    while (at := location.rfind("!/")) >= 0:
        location = location[:at]
        yield location


class Places:
    """Whose a script or a page is, by its place, as the result of the scan tells."""

    def __init__(self, result: dict, published: dict[str, str], requires: dict[str, list[str]], stored: dict[str, str]):
        """``published``: the places of the jars that are verified as published, with the purl of each. ``requires``: the
        folder of an installed npm package -> the names of the packages that it says it needs. ``stored``: see archive.Walker."""
        self.published, self.stored = published, stored
        self.affected = {purl for table in ("vulnerabilities", "candidates") for entry in (result.get(table) or {}).values()
                         for purl in entry.get("affects") or ()}
        self.packages: dict[str, str] = {}          # the folder of an installed npm package -> its purl
        self.of_python: dict[str, str] = {}         # the name of an installed Python package, in one spelling -> its purl
        self.copies: dict[str, str] = {}            # a script that is a copy of a published one as a whole -> the purl
        self.vulnerable: set[str] = set()           # the scripts, and the jars, that a vulnerable component is or is in
        # A script with a library's banner that holds more than that library, or that somebody changed.
        of_several = {*(result.get("packed_scripts") or ()), *(result.get("bundled_scripts") or ()), *(result.get("unmatched_scripts") or ())}
        found: dict[str, set[str]] = {}
        for component in result.get("components") or ():
            purl, places = component["purl"], component.get("locations") or ()
            if component["ecosystem"] == "npm":
                for at in places:
                    if at.endswith("/package.json"):
                        self.packages[posixpath.dirname(at)] = purl
                    elif at.lower().endswith(SCRIPTS):
                        if component.get("confidence") == "trace" or component.get("confidence") == "declared" and at in of_several:
                            found.setdefault(at, set()).add("")
                        else:
                            found.setdefault(at, set()).add(purl)
                        if purl in self.affected:
                            self.vulnerable.add(at)
            elif component["ecosystem"] == "maven" and purl in self.affected and component.get("files"):
                self.vulnerable.update(places)
            elif component["ecosystem"] == "pypi":
                self.of_python[_in_one_spelling(component["name"])] = purl
        for unpinned in result.get("scripts_without_version") or ():
            for at in unpinned["locations"]:
                found.setdefault(at, set()).add(f"pkg:npm/{unpinned['package'].replace('@', '%40')}")
        for at, purls in found.items():
            if "" not in purls and len({purl.partition("?")[0].rpartition("@")[0] or purl for purl in purls}) == 1:
                self.copies[at] = min(purls)
        self.jars_with_vulnerable = {jar for at in self.vulnerable for jar in containers(at)}
        of_name: dict[str, set[str]] = {}
        for folder, purl in self.packages.items():
            of_name.setdefault(folder.rpartition("node_modules/")[2], set()).add(purl)
        self.requiring = {folder for folder, names in requires.items()
                          if any(self.affected & self._installed_for(folder, name, of_name) for name in names)}

    def _installed_for(self, folder: str, name: str, of_name: dict[str, set[str]]) -> set[str]:
        """What a package gets that asks for ``name``: the copy nearest above it. Where none is, as pnpm links them, all copies."""
        while True:
            if found := self.packages.get(f"{folder}/node_modules/{name}" if folder else f"node_modules/{name}"):
                return {found}
            if not folder:
                return of_name.get(name, set())
            folder = folder.rpartition("/")[0]

    def package_around(self, location: str) -> str | None:
        """The folder of the installed npm package that a file is in. A folder of node_modules that is none is a link to the project's own."""
        folders = (self.stored.get(folder, folder) for folder in reversed(package_folders(location)))
        return next((folder for folder in folders if folder in self.packages), None)

    def of(self, location: str) -> tuple[int | None, str | None]:
        """The rank by which a file is kept, None for one that is not, and the purl of the public package that it is of."""
        if folder := self.package_around(location):
            package = self.packages[folder]
            return VULNERABLE if package in self.affected else BESIDE_VULNERABLE if folder in self.requiring else None, package
        if (installed := _PYTHON_FOLDER.search(location)) and (package := self.of_python.get(_in_one_spelling(installed[1]))):
            return VULNERABLE if package in self.affected else PUBLIC, package
        jar = next((at for at in containers(location) if at in self.published), None)
        public = self.copies.get(location) or (self.published[jar] if jar else None)
        if location in self.vulnerable or not self.vulnerable.isdisjoint(containers(location)):
            return VULNERABLE, public
        if public is None:
            return OWN, None
        return BESIDE_VULNERABLE if jar in self.jars_with_vulnerable else PUBLIC, public


def package_folders(location: str) -> list[str]:
    return [location[:folder.end()] for folder in _PACKAGE_FOLDER.finditer(location)]


def _in_one_spelling(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def of_component(component: dict, store: CodeStore) -> list[str]:
    """Where the scripts of a component are that the store has: files, or the folder or the archive that is the component."""
    found = []
    for at in component.get("locations") or ():
        if component["ecosystem"] == "npm":
            place = posixpath.dirname(at) if at.endswith("/package.json") else at
        elif component["ecosystem"] == "maven" and at not in store.jars_with_classes():
            place = at          # one of resources only, as a webjar is
        else:
            continue
        if place and store.scripts_in(place):
            found.append(place)
        elif place != at:
            found.extend(folder for folder in store.stored_packages().get(component["purl"], ()) if folder not in found)
    return found


def stored_folder(location: str) -> str | None:
    """Where Yarn keeps the package that a file is of, if it is in such a place."""
    found = re.search(_STORED, location)
    return location[:found.end()] if found else None


class Keeper:
    """Writes the scripts and pages of a walk into an archive, each content once, and accounts for those that it does not."""

    def __init__(self, places: Places, path: Path):
        self.places, self.path = places, path
        self.archive = zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=_LEVEL)
        self.kept: dict[str, dict] = {}
        self.left_out: list[dict] = []
        self._costs: dict[str, int] = {}
        self._spent: Counter[int] = Counter()       # rank -> bytes
        self._installed = 0
        self._left: set[str] = set()

    def leave_out(self, location: str, why: str, public: str | None = None):
        if location not in self._left:
            self._left.add(location)
            self.left_out.append({"name": location, "why": why, **({"of": public} if public else {})})

    def wants(self, location: str) -> bool:
        """Asked before a file is read: not one that would not be kept whatever is in it."""
        location = printable(location)
        rank, public = self.places.of(location)
        if rank is None:
            self._installed += 1
            return False
        if sum(spent for of, spent in self._spent.items() if of <= rank) >= ALL_MAX:
            self.leave_out(location, NO_ROOM, public)
            return False
        return True

    def add(self, location: str, data: bytes):
        location = printable(location)
        rank, public = self.places.of(location)
        if len(data) > PAGE_MAX_SIZE:
            return self.leave_out(location, f"larger than {PAGE_MAX_SIZE >> 20} MiB", public)
        name = hashlib.sha256(data).hexdigest()[:32]
        if location in self.kept:
            if self.kept[location]["content"] != name:
                self.leave_out(location, "a second file of the same path, which says something else", public)
            return None
        cost = _ENTRY_COST + 2 * len(location)
        if name not in self._costs:
            self.archive.writestr(name, data)
            self._costs[name] = self.archive.getinfo(name).compress_size
            cost += self._costs[name]
        self._spent[rank] += cost
        self.kept[location] = {"content": name, "size": len(data), **({"of": public} if public else {})}
        return None

    def close(self, room: int, walker: Walker):
        """Leave out what there is no room for, those that matter least first. ``walker``: what it did not read is accounted for."""
        self.archive.close()
        for location, why in walker.skipped_pages:
            location = printable(location)
            self.leave_out(location, why, self.places.of(location)[1])
        for location in map(printable, walker.not_read):
            # Not a list of packages, or a text, that was too large.
            if posixpath.splitext(location)[1][1:].lower() not in NOT_ARCHIVES:
                self.leave_out(location, NOT_OPENED)
        if sum(self._spent.values()) > room:
            self._make_room(room)
        if self._installed:
            self.left_out.append({"name": "", "why": INSTALLED, "number": self._installed, "of": "npm"})
        if walker.skipped_runtime_pages:
            self.left_out.append({"name": "", "why": OF_JAVA, "number": walker.skipped_runtime_pages, "of": "java"})
        if len(self.left_out) > NAMES_LEFT_OUT:
            more: Counter[tuple[str, bool]] = Counter()
            for left in self.left_out[NAMES_LEFT_OUT:]:
                more[left["why"], "of" in left] += left.get("number", 1)
            self.left_out[NAMES_LEFT_OUT:] = [{"name": "", "why": why, "number": number, **({"of": "several"} if public else {})}
                                              for (why, public), number in sorted(more.items())]

    def _make_room(self, room: int):
        def order(location: str):
            return self.places.of(location)[0], bool(_SELDOM_ASKED_FOR.search(location)), location
        held: set[str] = set()
        for location in sorted(self.kept, key=order):
            entry = self.kept[location]
            cost = _ENTRY_COST + 2 * len(location) + (0 if entry["content"] in held else self._costs[entry["content"]])
            if cost <= room:
                room -= cost
                held.add(entry["content"])
            else:
                del self.kept[location]
                self.leave_out(location, NO_ROOM, entry.get("of"))
        all_of_them = self.path.with_suffix(".all")
        self.path.replace(all_of_them)
        with (zipfile.ZipFile(all_of_them) as old,
              zipfile.ZipFile(self.path, "w", zipfile.ZIP_DEFLATED, compresslevel=_LEVEL) as new):
            for name in sorted(held):
                new.writestr(name, old.read(name))
        all_of_them.unlink()


def within(location: str, place: str) -> bool:
    """Whether a file is one, or lies in a folder or an archive."""
    return location == place or location.startswith((f"{place}/", f"{place}!/"))


class LineStarts:
    """Where a character stands in a text: its line from 1, and in that from 0."""

    def __init__(self, text: str):
        self.text = text
        self.starts = list(itertools.accumulate(map(len, masking.lines_of(text, keepends=True)), initial=0))

    def place(self, at: int) -> dict[str, int]:
        line = bisect.bisect_right(self.starts, at)
        return {"line": line, "character": at - self.starts[line - 1]}

    def line(self, number: int) -> str:
        return self.text[self.starts[number - 1]:self.starts[number]].rstrip("\r\n")

    def around(self, line: int, character: int, length: int) -> str:
        """What the line has before and after a hit."""
        return self.line(line)[max(0, character - AROUND_A_HIT):character + length + AROUND_A_HIT]


def _value(text: str, at: int, end: str) -> str:
    """What stands from there up to its closing quote, or without one up to a space or the end of the tag."""
    start = at
    while at < len(text) and at - start < _VALUE_MAX:
        if text.startswith(end, at) if end else text[at].isspace() or text[at] == ">":
            return text[start:at]
        at = put_in.end() if text[at] in "<$#@{[" and (put_in := _PUT_IN.match(text, at)) else at + 1
    return "" if end else text[start:at]


def sources(text: str) -> Iterator[tuple[int, str]]:
    """(where, the path) of each script that a text names with src=."""
    for found in _SOURCE.finditer(text):
        at, before = found.end(), text[max(0, found.start() - 10):found.start()]
        if not _BEFORE_IT.search(before):
            continue
        if before.endswith("."):        # set by a script, from what may be put together
            value = re.split(r"[;\r\n]", text[at:at + _VALUE_MAX], maxsplit=1)[0]
        else:
            value = _value(text, at, found["quote"] or "")
        for path in _SCRIPT_IN_IT.finditer(value):
            if not path.group().startswith("//") or path.start() and value[path.start() - 1] != ":":    # those are of another host
                yield found.start(), path.group()


def _of_one_application(one: str, other: str) -> bool:
    """Whether a page there and a script here are served together: in one archive, or in jars that one has."""
    ours, theirs = [set(containers(at)) for at in (one, other)]
    return all(at.lower().endswith(".jar") for at in ours ^ theirs) and bool(ours & theirs or ours <= theirs or theirs <= ours)


class References:
    """What the scripts and pages name with src=, and which script each of these can only mean."""

    def __init__(self, scripts: Iterable[str], text_of: Callable[[str], str], left_out: Iterable[str] = ()):
        # A script's name in small letters -> (page, line, the path written, the script that lies there as seen from the page)
        self.of_name: dict[str, list[tuple[str, int, str, str | None]]] = {}
        scripts = list(scripts)
        there = {*scripts, *left_out}
        self.names = Counter(posixpath.basename(location).lower() for location in there)
        for location in scripts:
            text, lines = text_of(location), None
            for start, path in sources(text):
                lines = lines or LineStarts(text)
                inside = location.rpartition("!/")[2]
                seen = location.removesuffix(inside) + posixpath.normpath(posixpath.join(posixpath.dirname(inside), path))
                self.of_name.setdefault(posixpath.basename(path).lower(), []).append(
                    (location, lines.place(start)["line"], path, seen if seen in there else None))

    def to(self, location: str) -> list[tuple[str, int]]:
        """(page, line) of those to the script at this place: by where it lies as seen from the page, by the whole path that is
        written there, or by the name alone where no other script has it. Those of examples and documentation come last."""
        inside = location.replace("!/", "/").lower()
        name = posixpath.basename(inside)
        found = set()
        for page, line, path, meant in self.of_name.get(name, ()):
            written = "/".join(part for part in path.lower().split("/") if part not in ("", ".", ".."))
            if meant == location or meant is None and _of_one_application(page, location) and (
                    self.names[name] == 1 or "/" in written and f"/{inside}".endswith(f"/{written}")):
                found.add((page, line))
        return sorted(found, key=lambda where: (bool(_SELDOM_ASKED_FOR.search(where[0])), where))
