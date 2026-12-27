"""Evidence of a review that binwitness checks itself, beyond a scan's code store: a line of the project's own files,
a name none of them holds, a sentence of the advisory or CVE record, a flag of the scan's own.

The files are the client's to read, not ours to show. Only whole lines and whole names are compared, and an answer
says no more than whether they are there: a part of either would let a client spell out a file it was not given."""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import stat
from collections import Counter
from collections.abc import Callable, Collection, Iterable
from functools import cached_property
from pathlib import Path
from typing import NamedTuple

from binwitness import pypi, scanned_files
from binwitness.nvd import flags_of
from binwitness.scanned_files import BINARY, CHANGED, FILE_MAX_BYTES, NEW, SAME, SOURCES, UNREAD, UTF16, exists, of_a_dependency

LINE_MAX_CHARS = 1000
PART_MIN_CHARS = 16             # of a part of a line, without the spaces around it
QUOTE_MIN_CHARS = 4
SHOWN = 5
_BETWEEN_WORDS = bytes(byte if re.match(rb"\w", bytes([byte])) else 32 for byte in range(256))
_NUMBERED = re.compile(r"input-\d+-*/([^/]+)")
# With an item of evidence that a directory was read for which may not be the one that was scanned.
UNCONFIRMED = {"unconfirmed": True}

# The tables of package.json that only name packages; the rest of it (scripts, a tool's settings) uses them.
DEPENDENCY_TABLES = {"dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
                     "peerDependenciesMeta", "dependenciesMeta", "bundleDependencies", "bundledDependencies",
                     "overrides", "resolutions", "pnpm"}
# Python packages whose module has another name than the package, as "-" for "_" aside.
IMPORTED_AS = {
    "beautifulsoup4": "bs4", "django-allauth": "allauth", "django-cors-headers": "corsheaders",
    "djangorestframework": "rest_framework", "dnspython": "dns", "gitpython": "git", "mysqlclient": "MySQLdb",
    "opencv-contrib-python": "cv2", "opencv-python": "cv2", "opencv-python-headless": "cv2", "pillow": "PIL",
    "psycopg2-binary": "psycopg2", "pycrypto": "Crypto", "pycryptodome": "Crypto", "pycryptodomex": "Cryptodome",
    "pyjwt": "jwt", "pymdown-extensions": "pymdownx", "pynacl": "nacl", "pyopenssl": "OpenSSL",
    "python-dateutil": "dateutil", "python-dotenv": "dotenv", "python-engineio": "engineio", "python-jose": "jose",
    "python-ldap": "ldap", "python-multipart": "multipart", "python-socketio": "socketio", "pyyaml": "yaml",
    "pyzmq": "zmq", "scikit-image": "skimage", "scikit-learn": "sklearn",
}
# It ends in a letter or digit: "yaml." is nowhere in "import yaml".
_NAME = re.compile(r"[@$]?\w(?:[\w@./$-]{0,198}\w)?", re.ASCII)


class EvidenceError(ValueError):
    """The evidence does not show what it is cited for; the message says why."""


class NotThere(EvidenceError):
    """The project is there, and does not have the file."""


class NotOfTheScan(NotThere):
    """It is there, and the scan did not have it."""


class NotAsScanned(EvidenceError):
    """What is there is not what the scan read: another directory of the same name, or changed since."""


class NotKept(EvidenceError):
    """The scan kept nothing to tell whether it is what was scanned."""


class NotRead(EvidenceError):
    """It is there, and this process may not read it."""


class Place(NamedTuple):
    shown: str      # as the scan names it
    path: Path
    name: str       # of the directory that was scanned, and where that is
    base: Path
    parts: tuple[str, ...]      # the path within it by which the scan knows the file or folder

    @property
    def real(self) -> tuple[str, Path]:
        return self.name, _resolved(self.path)


class Word(NamedTuple):
    name: str
    pattern: re.Pattern
    part: bytes | None      # a whole word itself wherever the name is one; None where the name has several spellings


class Look(NamedTuple):
    """What reading a file once told of it."""
    stamp: tuple[int, ...]
    is_read: bool
    is_binary: bool
    digest: str | None
    asked: frozenset[Word]
    held: frozenset[Word]


NOT_READ = Look((), False, False, None, frozenset(), frozenset())


class Found(NamedTuple):
    """What a search of one directory found."""
    place: Place
    held: dict[Word, dict[str, bool]]       # the files that have a name, and whether the scan had read them
    counts: Counter
    left_out: Counter
    same: int                               # files that the scan had read, and that are still so
    others: list[str]                       # those that are not
    closed: list[str]                       # and those that may not be read


class Answer(NamedTuple):
    shown: str
    place: Place                            # the first of those searched
    held: dict[Word, dict[str, bool]]
    counts: Counter
    left_out: Counter


def _lines(content: str) -> list[str]:
    lines = re.split(r"\r\n|\r|\n", content)  # as an editor numbers them, not at a form feed or U+2028
    if lines[-1] == "":
        lines.pop()
    return lines


def quoted(text) -> str:
    """A quote on one line, however its source breaks and indents it."""
    return " ".join(text.split()) if isinstance(text, str) else ""


class Project:
    """The directories a scan read, found again on this machine: a result names its files from the input's own name
    down, and does not say where the input was. ``directory``: where the result lies, with what the scan kept of the files
    beside it."""

    def __init__(self, result: dict, roots: Iterable[Path] = (), started_with: Iterable[str] = (), directory: Path | None = None):
        self.roots = tuple(roots)
        self.started_with = tuple(Path(p) for p in started_with)
        self.names = [i["name"] for i in result["inputs"] if i.get("type") == "directory"]
        self._found = {name: [] for name in self.names}
        for item in result["components"]:
            for location in item.get("locations") or ():
                for name in self.names:
                    if location.startswith(name + "/"):
                        self._found[name].append(location[len(name) + 1:].split("!/")[0])
        self._result, self._directory = result, directory
        self._words: set[Word] = set()              # all that is asked for, to read each file once for them
        self._looks: dict[Path, Look] = {}
        self._differing: dict[tuple[str, Path], tuple[int, list[str]]] = {}
        # What was asked for, as it was given: of two copies, the name in the scan does not tell which.
        self._cited: dict[tuple, list[str]] = {}
        self._searched: list[tuple[str | None, set[Word], set[str]]] = []

    @cached_property
    def _kept(self) -> dict[str, scanned_files.Files] | None:
        return scanned_files.load(self._directory, self._result) if self._directory else None

    @cached_property
    def _starts(self) -> list[Path]:
        """Where the scanned directories were. Where the digests decide, that is only a place more to look at, and the same one
        whether the scan was started from here or its result opened."""
        if self._kept is None:
            return [*self.started_with]
        try:
            inputs = json.loads((self._directory / "job.json").read_text("utf-8"))["inputs"]
            return [Path(given) for given in inputs if isinstance(given, str) and os.path.isabs(given)]
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return []

    # ---- a line ---------------------------------------------------------------------------------------------

    def line(self, item: dict, show_files: bool = False) -> dict:
        _only(item, "file", "line", "text")
        text, number = item.get("text"), item.get("line")
        if not isinstance(item.get("file"), str) or not item["file"].strip():
            raise EvidenceError("file must be the path of a file of the project")
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise EvidenceError("line must be a positive integer")
        if not re.search(r"\w", quoted(text)) or len(quoted(text)) > LINE_MAX_CHARS:
            raise EvidenceError(f"text must be the whole of that line, with a letter or digit in it and at most "
                                f"{LINE_MAX_CHARS} characters; of a line that has more, a part of it")
        place, data, is_confirmed = self._find(item["file"], number, text, show_files)
        if not is_part(_lines(_decoded(data))[number - 1]):
            text = quoted(text)
        self._cited.setdefault((place.shown, number, text), []).append(item["file"])
        return {"file": place.shown, "line": number, "text": text, **({} if is_confirmed else UNCONFIRMED)}

    def _find(self, given: str, number: int, text: str, show_files: bool) -> tuple[Place, bytes, bool]:
        refused = []
        for place in self._places(given):
            try:
                data, is_confirmed = self._read(place, show_files)
                _check_quote(place.shown, _lines(_decoded(data)), number, text)
            except EvidenceError as error:
                refused.append(error)
                continue
            return place, data, is_confirmed
        raise min(refused, key=lambda error: isinstance(error, (NotThere, NotAsScanned)))

    def line_again(self, item: dict) -> tuple[list[str], bool, list[dict | None], bool]:
        """All that ``line`` did, once more: the lines of the file, which must still have what it found, whether they are what
        the scan read, which directories were meant, and whether the quote is a part of its line."""
        self._differing.clear()
        found = []
        for given in self._cited[item["file"], item["line"], item["text"]]:
            place, data, is_confirmed = self._find(given, item["line"], item["text"], False)
            if place.shown != item["file"]:
                raise EvidenceError("a link leads to another file now")
            found.append((data, is_confirmed, self._at(place, given)))
        return (_exact_lines(found[0][0]), all(is_confirmed for _, is_confirmed, _ in found), [at for _, _, at in found],
                is_part(_lines(_decoded(found[0][0]))[item["line"] - 1]))

    def copies(self, given: str, at: tuple[str, str] | None = None) -> tuple[list[list[str]], bool]:
        """The lines of a file, and whether they are what the scan read. Where that is not known, those of each file that may
        be meant."""
        copies, refused = [], []
        for place in self._places(given, at):
            try:
                data, is_confirmed = self._read(place, False)
            except EvidenceError as error:
                refused.append(error)
                continue
            if is_confirmed:
                return [_exact_lines(data)], True
            copies.append(_exact_lines(data))
        if copies:
            return copies, False
        raise min(refused, key=lambda error: not isinstance(error, NotThere))

    def _read(self, place: Place, show_files: bool) -> tuple[bytes, bool]:
        """A file, and whether it is known to be as the scan read it. Raises where it is known not to be."""
        files, parts = self._kept and self._kept[place.name], place.parts
        try:
            try:
                status = place.path.stat()
            except (FileNotFoundError, NotADirectoryError):
                status = None
            if status is None or not stat.S_ISREG(status.st_mode):
                if files and files.compare(parts, None) != NEW:
                    raise NotAsScanned(f"{place.shown} is gone: {self._not_as_scanned(place, show_files)}")
                raise NotThere(f"no such file: {place.shown}")
            if status.st_size > FILE_MAX_BYTES:
                raise EvidenceError(f"{place.shown} is too large to check a line of")
            path = _resolved(place.path)
            data = path.read_bytes()
        except OSError as error:
            raise NotRead(f"{place.shown} cannot be read ({error.strerror})") from None
        look = self._learn(path, scanned_files.stamp(status), data, scanned_files.is_binary(data))
        if not files:
            return data, False
        state = files.compare(parts, look.digest)
        if state == CHANGED:
            raise NotAsScanned(f"{place.shown} is another file: {self._not_as_scanned(place, show_files)}")
        if state != SAME and of_a_dependency("/".join(parts)):
            self._confirm_own_files(place, show_files)
        elif state == UNREAD:
            raise NotAsScanned(f"the scan could not read {place.shown}, or it was written to meanwhile: scan again to cite it")
        elif state == BINARY:
            raise NotKept(f"{place.shown} was a binary file when it was scanned, of which the scan keeps nothing: no line of it can be cited")
        elif state == NEW:
            raise NotOfTheScan(f"{place.shown} is not in what the scan read: scan again to cite it")
        return data, state == SAME

    def _confirm_own_files(self, place: Place, show_files: bool):
        """Raises when the project's own files are not those that were scanned: then its dependencies are not either."""
        if not self._may_read(place.base):
            raise NotKept(f"whether {place.shown} is as it was scanned is not known, and the project's own files, which would tell, "
                          f"do not lie under a --root: start the server with one that holds the whole project")
        self._refuse_at_once(place, show_files)
        number, others = self._other_files(place.name, place.base)
        if number:
            raise NotAsScanned(_how_many(number, place.name, others, show_files) + self._not_as_scanned(place, show_files))

    def _refuse_at_once(self, place: Place, show_files: bool):
        """Raises when a directory does not even have the names of what was scanned: a --root may hold much else, and to go through
        all of it would take minutes."""
        if self._missing(place.name, place.base):
            raise NotAsScanned(f"files of {place.name} that the scan read are gone: {self._not_as_scanned(place, show_files)}")

    def _missing(self, name: str, base: Path) -> int:
        """How many of the files that were scanned cannot be there, by the names of what lies directly in the directory."""
        files, there = self._kept[name], 0
        for entry in _listed(base):
            inside = files.searched((entry,))
            there += inside if inside is not None else (
                files.compare((entry,), None) in (CHANGED, UNREAD) and not scanned_files.is_manifest((entry,)))
        return files.searched(()) - there

    def _may_read(self, base: Path) -> bool:
        return any(_resolved(base).is_relative_to(root) for root in self.roots)

    def _other_files(self, name: str, base: Path) -> tuple[int, list[str]]:
        """How many of the project's own files are not as they were scanned, and those of them that are there."""
        key = name, _resolved(base)
        if key not in self._differing:
            files, same, others = self._kept[name], 0, []
            for below, path, status in scanned_files.read_ahead(scanned_files.walk(key[1], Counter()), self._looks):
                if files.compare(below, None) == CHANGED:   # it has a digest
                    if files.compare(below, self._look(path, status).digest) == SAME:
                        same += 1
                    else:
                        others.append("/".join([name, *below]))
            self._differing[key] = files.own - same, others
        return self._differing[key]

    def why_unconfirmed(self) -> str:
        return ("the scan kept digests of the project's own files and of the packages it has findings or candidates of, not of what is "
                "cited in another package: whether that is as it was scanned is not known" if self._kept else
                f"the scan kept no digests of the project's files, or {scanned_files.FILE_NAME} is not beside the result any more: "
                "whether these are the files that were scanned, and not those of another directory of the same name, is not known")

    def _not_as_scanned(self, place: Place, show_files: bool) -> str:
        return (f"the directory {self._where(place.base, show_files)} is not as it was scanned. It is another one, or was "
                f"changed since: give the one that was scanned, by its full path if it has another name now, or scan this one anew")

    def _where(self, base: Path, show_files: bool) -> str:
        """A directory by its place under a --root, whose full path a client is not told."""
        for number, root in enumerate(self.roots, 1):
            for one, other in ((base, root), (_resolved(base), _resolved(root))):
                if one == other:
                    return f"that is --root number {number}"
                if other.is_relative_to(one):
                    return f"that holds --root number {number}"
                if one.is_relative_to(other):
                    return f"{one.relative_to(other).as_posix()} under --root number {number}" if show_files \
                        else f"under --root number {number}"
        return "at hand"

    # ---- a name that is absent ------------------------------------------------------------------------------

    def expect(self, names: Iterable[str], packages: Iterable[str]):
        """Names that will be looked for: every file is then read once for all of them."""
        self._words |= _words(names, packages)

    def occurring(self, names: Iterable[str], packages: Iterable[str], given: str | None, ecosystem: str,
                  at: tuple[str, str] | None = None) -> tuple[set[str], Counter, bool]:
        """Which of the names, absent once, now occur in a directory; how many files could not be read (``unread``), how many
        links were not followed (``links``), and how many source files there are (``sources``); and whether that is known to be
        what the scan read."""
        answer = self._answer(self._directories(given, at), _words(names, packages), SOURCES.get(ecosystem, set()), False)
        return {word.name for word, files in answer.held.items() if files}, answer.counts, self._kept is not None

    def absent(self, items: list[dict], component: dict, show_files: bool, owners: Iterable[str] = ()) -> list[dict]:
        """Names that no file of the project holds as whole words. Each directory is read once for all of them.
        ``owners``: the packages that bring the component in, which may be looked for too."""
        names = []
        for item in items:
            _only(item, "absent", "in")
            match = _NAME.fullmatch(item["absent"].strip()) if isinstance(item["absent"], str) else None
            if not match:
                raise EvidenceError("absent must be one whole name as code writes it, without quotes (letters, digits and "
                                    ". _ - / @ $ within), at most 200 characters")
            if "in" in item and (not isinstance(item["in"], str) or not item["in"].strip()):
                raise EvidenceError("in must be a directory of the project")
            names.append(match[0])
        python = component["ecosystem"] == "pypi"
        packages = {pypi.normalized(name) for name in (component["name"], *owners)} if python else set()
        sources = SOURCES.get(component["ecosystem"], set())
        words = [_word(name, packages) for name in names]
        self._words.update(words)
        # By where they are, and not by their names in the scan: two copies of a directory have the same.
        groups: dict[tuple, tuple[list[list[Place]], list[int]]] = {}
        asked: dict[str | None, set[Word]] = {}
        for n, item in enumerate(items):
            asked.setdefault(item.get("in"), set()).add(words[n])
            directories = self._directories(item.get("in"))
            groups.setdefault(tuple(tuple(place.real for place in places) for places in directories), (directories, []))[1].append(n)
        answers = [(self._answer(directories, {words[n] for n in chosen}, sources, show_files), chosen)
                   for directories, chosen in groups.values()]
        where = {n: answer for answer, chosen in answers for n in chosen}
        whole = ", ".join(self.names)
        for n, name in enumerate(names):
            # A search for "PyYAML" finds nothing in code that says ``import yaml``.
            module = IMPORTED_AS.get(pypi.normalized(name)) if pypi.normalized(name) in packages else None
            shown = where[n].shown
            if module and not any(other == module and where[at].shown in (shown, whole) for at, other in enumerate(names)):
                raise EvidenceError(f"{name} is imported as {module}: look for that name in {shown} too")
        for n, word in enumerate(words):
            shown, held = where[n].shown, where[n].held
            if held[word]:
                raise EvidenceError(f"{word.name} occurs in {len(held[word])} file{'' if len(held[word]) == 1 else 's'} of {shown}"
                                    + (": " + _first([*held[word]]) if show_files else "; search for it with your own tools")
                                    + _none_of_the_scan(held[word]))
        for answer in where.values():
            if not answer.counts["sources"]:
                raise EvidenceError(f"there is no source file ({', '.join(sorted(sources))}) in {answer.shown}"
                                    f"{' that the scan read' if self._kept else ''}, so a search of it shows nothing")
        self._searched += [(given, asked_there, sources) for given, asked_there in asked.items()]
        return [{"absent": names[n], "in": where[n].shown, "files_searched": where[n].counts["files"],
                 **({"files_not_read": where[n].counts["unread"]} if where[n].counts["unread"] else {}),
                 **({"links_not_followed": where[n].counts["links"]} if where[n].counts["links"] else {}),
                 **({"left_out": dict(sorted(where[n].left_out.items()))} if where[n].left_out else {}),
                 **({} if self._kept else UNCONFIRMED)} for n in range(len(items))]

    def search_again(self) -> dict[tuple[str, str], list[dict | None]]:
        """All that ``absent`` did, once more, reading only what was written to since. Raises when a name occurs now; otherwise
        gives, by the name and where it is absent, which directories were meant."""
        meant: dict[tuple[str, str], list[dict | None]] = {}
        for given, words, sources in self._searched:
            answer = self._answer(self._directories(given), words, sources, False)
            if any(answer.held.values()) or not answer.counts["sources"]:
                raise EvidenceError("the name occurs now, or no source is left")
            for word in words:
                meant.setdefault((word.name, answer.shown), []).append(self._at(answer.place, given))
        return meant

    def _directories(self, given: str | None, at: tuple[str, str] | None = None) -> list[list[Place]]:
        """For each directory of the scan that is meant, where it may be."""
        found = []
        for name in [given] if given else self.names or [""]:
            places = self._places(name, at)
            there = {place.real: place for place in places if os.path.isdir(place.path)}
            if not there:
                place = places[0]
                if self._kept and self._kept[place.name].searched(place.parts) is not None:
                    raise NotAsScanned(f"{place.shown} is gone: {self._not_as_scanned(place, False)}")
                raise NotThere(f"no such directory: {place.shown}")
            found.append([*there.values()])
        return found

    def _answer(self, directories: list[list[Place]], words: Iterable[Word], sources: set[str], show_files: bool) -> Answer:
        """What a search of the directories finds. Of several that one may be, it goes through all that are as they were
        scanned: which of them comes first is a matter of how the server was started."""
        words = frozenset(words)
        searched, held, counts, left_out = [], {word: {} for word in words}, Counter(), Counter()
        for places in directories:
            found, refused = [], []
            for place in places:
                try:
                    found.append(self._search_one(place, words, sources, show_files))
                except EvidenceError as error:
                    refused.append(error)
            if not found:
                raise min(refused, key=lambda error: not isinstance(error, NotThere))
            searched.append(found[0].place)
            for one in found:
                for word in words:
                    held[word] |= one.held[word]
            for total, of_each in ((counts, [one.counts for one in found]), (left_out, [one.left_out for one in found])):
                total.update({what: max(one[what] for one in of_each) for what in set().union(*of_each)})
        return Answer(", ".join(place.shown for place in searched), searched[0], held, counts, +left_out)

    def _search_one(self, place: Place, words: Iterable[Word], sources: Collection[str], show_files: bool) -> Found:
        """Raises when it is not a search of what the scan read: every file that it had to go through then has to be there, and
        a new one does not stand in for another."""
        if self._kept is None:
            return self._search(place, words, sources)
        expected = self._kept[place.name].searched(place.parts)
        if expected is None:
            if of_a_dependency("/".join(place.parts)):
                raise NotKept(f"the scan kept no digests of what is in {place.shown}, so that a name is absent from it cannot be "
                              f"shown: cite a line there instead")
            raise NotOfTheScan(f"{place.shown} is not in what the scan read: scan again to cite it")
        if not place.parts:
            self._refuse_at_once(place, show_files)
        found = self._search(place, words, sources)
        if found.closed:
            raise NotRead(f"{_so_many(len(found.closed))} of {place.shown} cannot be read{_named(found.closed, show_files)}, and the name "
                          f"may be in there: narrow the search with in, or have the server run as a user that may read them")
        if number := expected - found.same:
            raise NotAsScanned(_how_many(number, place.shown, found.others, show_files)
                               + self._not_as_scanned(place, show_files))
        return found

    def _search(self, place: Place, words: Iterable[Word], sources: Collection[str]) -> Found:
        held: dict[Word, dict[str, bool]] = {word: {} for word in words}
        self._words |= held.keys()
        files, inner = self._kept and self._kept[place.name], place.parts
        counts, left_out, same, others, closed = Counter(), Counter(), 0, [], []
        top = _resolved(place.path)
        for below, path, status in scanned_files.read_ahead(scanned_files.walk(top, left_out), self._looks):
            parts, shown = inner + below, "/".join([place.shown, *below])
            is_link = status is not None and scanned_files.is_link(status)
            if not is_link and parts and scanned_files.is_manifest(parts):
                left_out["lock files and manifests"] += 1
                continue
            look = NOT_READ if is_link else self._look(path, status)
            state = files.compare(parts, look.digest) if files else None
            if is_link:
                # One that led elsewhere at the scan is still not followed where that is gone, as in a copy.
                counts["links"] += state == UNREAD or scanned_files.leads_out(path, top)
            elif not look.is_read and not look.is_binary:
                counts["unread"] += 1
                if status is None or status.st_size <= FILE_MAX_BYTES:
                    closed.append(shown)
            if state == SAME or state == UNREAD and not look.is_read and not look.is_binary:
                same += not (is_link and scanned_files.is_manifest(parts))
            elif state in (CHANGED, UNREAD):
                others.append(shown)
            suffix = path.suffix.lower()
            if look.is_binary and suffix not in sources:
                left_out["binary files"] += 1
            elif look.is_read:
                counts["files"] += 1
                counts["sources"] += suffix in sources and state in (None, SAME)
                for word in look.held & held.keys():
                    held[word][shown] = state in (None, SAME, CHANGED)
        return Found(place, held, counts, left_out, same, others, closed)

    def _look(self, path: Path, status: os.stat_result | None) -> Look:
        stamp = scanned_files.stamp(status) if status else ()
        look = self._looks.get(path)
        if look and look.stamp == stamp and (self._words <= look.asked or not look.is_read):
            return look
        return self._learn(path, stamp, *scanned_files.content(path, status))

    def _learn(self, path: Path, stamp: tuple[int, ...], data: bytes | None, is_binary: bool) -> Look:
        """All that will be asked of a file, so that it is read once."""
        if data is None:
            look = Look(stamp, False, is_binary, None, frozenset(), frozenset())
        else:
            kept = next(iter(self._kept.values())) if self._kept else None      # all have one salt
            text = _decoded(data).encode("utf-8", "replace") if data.startswith(UTF16) else data
            if path.name == "package.json":
                text = _without_dependencies(text)
            folded = text.lower() if any(word.pattern.flags & re.IGNORECASE for word in self._words) else b""
            # To split a file into its words takes as long as to look for 25 names in it.
            parts = set(text.translate(_BETWEEN_WORDS).split()) if len(self._words) > 25 else None
            held = set()
            for word in self._words:
                if parts is not None and word.part and word.part not in parts:
                    continue
                # The plain search first: with its word boundaries the pattern takes 30 times as long.
                plain, within = ((max(pypi.normalized(word.name).split("-"), key=len), folded)
                                 if word.pattern.flags & re.IGNORECASE else (word.name, text))
                if plain.encode() in within and word.pattern.search(text):
                    held.add(word)
            look = Look(stamp, True, is_binary, kept and kept.digest(data), frozenset(self._words), frozenset(held))
        self._looks[path] = look
        return look

    # ---- where the project is -------------------------------------------------------------------------------

    def _places(self, given: str, at: tuple[str, str] | None = None) -> list[Place]:
        """What a path may mean. Raises when it is in no directory the scan read. ``at``: which directory it
        is of, if that is still there, and where it lay below a --root."""
        if not self.names:
            raise EvidenceError("this scan read no directory, and the files inside an archive cannot be checked")
        if not self.roots:
            raise EvidenceError("the server was started without --root, so it does not check files; start it with "
                                "--root DIR, a directory that holds the project")
        if "\0" in given:       # what a system does with one differs between versions of Python
            raise EvidenceError("no such file: the path is not valid")
        given = _written(given)
        meant = self._meant(given)
        if at:
            meant = self._pinned(given, *at) or meant
        places, refused = [], None
        for name, base, path in meant:
            shown = "/".join([name, *path.relative_to(base).parts])
            try:
                real = path.resolve()
                if not any(real.is_relative_to(root) for root in self.roots) or not real.is_relative_to(base.resolve()):
                    raise EvidenceError(f"{shown} leads outside the project")
                parts = self._position(name, base, path)
                places.append(Place("/".join([name, *parts]) if self._kept else shown, path, name, base, parts))
            except EvidenceError as error:
                refused = refused or error
            except (OSError, ValueError, RuntimeError):  # a loop of links
                refused = refused or EvidenceError(f"no such file: {shown}")
        if refused and not any(exists(place.path) for place in places):
            raise refused
        if places:
            return places
        start = " or ".join(name + "/" for name in self.names[:SHOWN])
        raise EvidenceError(f"{given or 'the project'} is not among the files of this scan; give it as the scan does, from "
                            f"{start}, or by its full path when that directory does not lie directly in a --root or has another name now")

    def _meant(self, given: str) -> list[tuple[str, Path, Path]]:
        """What a path may mean: the name of the scanned directory, where that may be, and the path."""
        if os.path.isabs(given):
            path = _plain(Path(given))
            return [(name, base, path) for name, base in self._bases(path)]
        if within := self._within(given):
            meant = [(name, base, base / inner) for above in self._above() for name, inner in within for tail in _tails(name)
                     if self._may_be(name, base := above / tail)]
        else:
            meant = [(name, base, path) for above in self._above() for path in [_plain(above / given)] for name, base in self._bases(path)]
        meant = [found for found in meant if self._is_near(found[1])]
        # Who gives the directory itself as --root says which it is, whatever it is called now and a folder in it is.
        return meant + [(name, root, root / inner) for root in self.roots for name, inner in within if self._is_like(name, root)]

    def _within(self, given: str) -> list[tuple[str, str]]:
        """The scanned directory and the path in it, where a path is as the scan has it: not of a directory in it that has the
        same name."""
        if ".." in given.split("/"):
            return []
        clean = posixpath.normpath(given)
        return [(name, clean[len(name) + 1:]) for name in self.names if f"{clean}/".startswith(name + "/")]

    def _pinned(self, given: str, digest: str, lies: str) -> list[tuple[str, Path, Path]]:
        """A path in the directory that a review was recorded for, by whatever name and wherever below a --root: it is looked for
        where it lay, and known by the digest of that place."""
        above = dict.fromkeys(place for root in self.roots for place in (root, *root.parents))
        bases = dict.fromkeys([*(base for _, base, _ in self._meant(given)), *(place / lies for place in above)])
        there = [base for base in bases if self._digest(base) == digest and os.path.isdir(base)]
        return [(name, base, base / inner) for base in there for name, inner in self._within(given)]

    def _above(self) -> list[Path]:
        """The directories a path of the result may start from. What is read there has to lie in a --root all the same."""
        depths = {len(tail.parts) for name in self.names for tail in _tails(name)}
        places = [start.parents[depth - 1] for start in self._starts for depth in depths if len(start.parents) >= depth]
        for root in self.roots:
            places += [root, *root.parents]
        return list(dict.fromkeys(places))

    def _is_near(self, base: Path) -> bool:
        real = _resolved(base)
        return any(one.is_relative_to(root) or root.is_relative_to(one) for one in (base, real) for root in self.roots)

    def _bases(self, path: Path) -> list[tuple[str, Path]]:
        """The directories on a path that may be one that was scanned, by the names in the scan. It may have another name now, and
        hold a folder of the one it had: what lies in them tells them apart, where the scan kept that."""
        above = [path, *path.parents]
        called = [(name, base) for name in self.names for base in above if _is_called(name, base) and self._may_be(name, base)]
        return self._most_alike(above, path) or called

    def _is_like(self, name: str, base: Path) -> bool:
        """Whether a directory has at least half of what was scanned: a folder above it may have a package.json as well. False
        where nothing is kept to tell by."""
        return bool(self._kept and self._alike(name, base) and 2 * self._missing(name, base) <= self._kept[name].searched(()))

    def _most_alike(self, bases: Iterable[Path], path: Path) -> list[tuple[str, Path]]:
        """Of the directories on a path the one that is most like one that was scanned, by the name of that."""
        def missing(one):
            return self._missing(*one)

        def unlike(one):
            return -self._alike(*one)

        def unknown(one):
            return not self._kept[one[0]].knows(self._position(*one, path))

        def differing(one):     # another version that it was put into may be the same at its top
            return self._other_files(*one)[0] if self._may_read(one[1]) else 0

        def renamed(one):
            return not _is_called(*one)

        found = []
        for base in bases:      # of two that were scanned, one may have all that the other had at its top, and more
            found += _least([(name, base) for name in self.names if self._is_like(name, base)], unlike)
        # A folder in it lacks some of it, though that may have more that is the same.
        return _least(found, missing, unknown, differing, renamed)

    def _alike(self, name: str, base: Path) -> int:
        """How much of what lies directly in a directory lay so in the one that was scanned: the files that are the same, and the
        folders by their names. Above the --root, where no file is to be read, those go by their names too."""
        files, real, may_read = self._kept[name], _resolved(base), self._may_read(base)
        if not may_read and not any(root.is_relative_to(real) for root in self.roots):
            return 0
        known = [entry for entry in _listed(real) if files.knows((entry,))]
        if not may_read:
            return len(known)
        # Without a digest it is a folder, or a file that the scan did not read.
        return sum(files.compare((entry,), None) != CHANGED or self._is_same(files, (entry,), real / entry) for entry in known)

    def _is_same(self, files: scanned_files.Files, parts: tuple[str, ...], path: Path) -> bool:
        try:
            status = path.lstat()
        except OSError:
            return False
        return not scanned_files.is_link(status) and files.compare(parts, self._look(path, status).digest) == SAME

    def _may_be(self, name: str, base: Path) -> bool:
        if self._kept:      # tells it file by file
            return os.path.isdir(base)
        # Its name alone could be another directory's: it must hold a file the scan found there, and be what the scan was given.
        return any(exists(base / at) for at in self._found[name][:200]) and (
            not self.started_with or any(_same(base, given) for given in self.started_with))

    def _position(self, name: str, base: Path, path: Path) -> tuple[str, ...]:
        """Where a path leads within the scanned directory: as it is written if the scan had that, whatever has been put there
        since, or else to where the links on it lead."""
        given = path.relative_to(base).parts
        if self._kept and self._kept[name].knows(given):
            return given
        try:
            return _resolved(path).relative_to(_resolved(base)).parts
        except ValueError:
            return given

    def _digest(self, base: Path) -> str:
        """Of where a directory lies, which is not to be read in the review: of each scan another."""
        return hashlib.blake2b(os.fsencode(_resolved(base)), digest_size=16, key=str(self._result.get("identity")).encode()[:64]).hexdigest()

    def _at(self, place: Place, given: str | None) -> dict | None:
        """Which directory a path meant, to look there again and not at another of its name; None for a path as the scan has it,
        which any of them may have."""
        if given is None or self._within(_written(given)):
            return None
        real = _resolved(place.base)
        lies = [real.relative_to(root).as_posix() for root in self.roots
                if real.is_relative_to(root) and root != root.parent]       # below the root of a disk it is the full path
        return {"is": self._digest(place.base), **({"lies": lies[0]} if lies else {})}


def _written(given: str) -> str:
    given = os.path.expanduser(given.strip())
    return given.replace("\\", "/") if os.sep == "\\" else given


def _plain(path: Path) -> Path:
    """Without "..", which behind a link does not lead back to where the link lies."""
    plain = Path(os.path.normpath(path))
    return plain if _same(plain, path) else _resolved(path)


def _tails(name: str) -> list[Path]:
    """What the path of a scanned directory ends with. A scan of two whose paths differ in the drive alone puts a number before the
    name."""
    return [Path(name), *([Path(numbered[1])] if (numbered := _NUMBERED.fullmatch(name)) else [])]


def _is_called(name: str, base: Path) -> bool:
    """Whether a directory still has the name it had when it was scanned."""
    return any(Path(*base.parts[-len(tail.parts):]) == tail for tail in _tails(name))


def _least(ones: list, *marks: Callable) -> list:
    """Those with the least of the first mark; where several have that, of the next."""
    for mark in marks:
        if len(ones) > 1:
            marked = [(mark(one), one) for one in ones]
            least = min(much for much, _ in marked)
            ones = [one for much, one in marked if much == least]
    return ones


def _listed(folder: Path) -> list[str]:
    try:
        return os.listdir(folder)
    except OSError:
        return []


def _words(names: Iterable[str], packages: Iterable[str]) -> set[Word]:
    normalized = {pypi.normalized(name) for name in packages}
    return {_word(name, normalized) for name in names}


def _word(name: str, packages: Collection[str]) -> Word:
    pattern = _pattern(name, packages)
    parts = [] if pattern.flags & re.IGNORECASE else re.findall(rb"\w+", name.encode())
    return Word(name, pattern, max(parts, key=len, default=None))


def _check_quote(shown: str, lines: list[str], number: int, text: str):
    if number > len(lines):
        raise EvidenceError(f"{shown} has {len(lines)} lines")
    if is_part(lines[number - 1]):
        return check_part(shown, lines, number, text)
    text = quoted(text)
    if quoted(lines[number - 1]) != text:
        at = next((i for i, line in enumerate(lines, 1) if quoted(line) == text), None)
        raise EvidenceError(f"the text is not the whole of line {number} of {shown}; "
                            + (f"it is line {at}" if at else "quote the line in full, as the file has it"))


def is_part(line: str) -> bool:
    """Whether a line of a project's file is too long to be quoted as a whole, as those of a minified script are."""
    return len(quoted(line)) > LINE_MAX_CHARS


def check_part(shown: str, lines: list[str], number: int, text):
    """A part of a line, as it is written there: which has to be the only one in the file, unless it is all of its line."""
    if not isinstance(text, str) or not re.search(r"\w", text) or re.search(r"[\r\n]", text) \
            or not PART_MIN_CHARS <= len(text.strip()) <= len(text) <= LINE_MAX_CHARS:
        raise EvidenceError(f"text must be a part of that one line as the file has it, with a letter or digit in it and "
                            f"{PART_MIN_CHARS} to {LINE_MAX_CHARS} characters")
    if "\ufffd" in text:
        raise EvidenceError("text has characters that cannot be read: quote a part of the line without them")
    if number > len(lines):
        raise EvidenceError(f"{shown} has {len(lines)} lines")
    if text not in lines[number - 1]:
        at = next((i for i, line in enumerate(lines, 1) if text in line), None)
        raise EvidenceError(f"the text is not in line {number} of {shown}; "
                            + (f"it is in line {at}" if at else "quote it exactly as the file has it"))
    if text.strip() != lines[number - 1].strip() and (times := sum(line.count(text) for line in lines)) > 1:
        raise EvidenceError(f"{shown} has the text in {times} places: quote more of the line, so that only one has it")


def _exact_lines(data: bytes) -> list[str]:
    """So read that two that differ never read the same."""
    if data.startswith(UTF16):
        try:
            return _lines(data.decode("utf-16", "surrogatepass"))
        except UnicodeDecodeError:
            pass
    return _lines(data.decode("utf-8", "surrogateescape"))


def _none_of_the_scan(held: dict[str, bool]) -> str:
    """A build that ran since may have left them, or the scan could not read them then."""
    if any(held.values()):
        return ""
    return (". The scan did not read " + ("that file" if len(held) == 1 else "those files")
            + ": scan again, or narrow the search with in")


def _resolved(path: Path) -> Path:
    try:
        return path.resolve()
    except (OSError, ValueError, RuntimeError):
        return path


def _first(files: list[str]) -> str:
    return ", ".join(files[:SHOWN]) + (", ..." if len(files) > SHOWN else "")


def _how_many(number: int, shown: str, names: list[str], show_files: bool) -> str:
    return (f"{number} of the files of {shown} {'is' if number == 1 else 'are'} not what the scan read, or gone"
            f"{_named(names, show_files)}: ")


def _so_many(number: int) -> str:
    return "1 file" if number == 1 else f"{number} files"


def _named(files: list[str], show_files: bool) -> str:
    return f" ({_first(files)})" if files and show_files else ""


def record(item: dict, texts: Callable[[str], list[str]], ids: dict[str, str]) -> dict:
    """A sentence of a record: ``texts`` gives those of a finding, ``ids`` leads from every id it goes by to its own."""
    _only(item, "record", "text")
    key = ids.get(item["record"].strip().upper()) if isinstance(item["record"], str) else None
    if key is None:
        raise EvidenceError(f"record {item['record']} is not one this review judges")
    text = quoted(item.get("text"))
    if len(text) < QUOTE_MIN_CHARS:
        raise EvidenceError(f"text must quote the record, in at least {QUOTE_MIN_CHARS} characters")
    if not any(text in quoted(said) for said in texts(key)):
        raise EvidenceError(f"the record of {key} does not say that; quote it word for word, as this server shows it")
    return {"record": key, "text": text}


def said_by_nvd(entry: dict, pair: dict) -> list[str]:
    """The texts of a candidate's record, to check a quote against."""
    return [entry["description"], pair.get("versions") or "", pair.get("cna_product") or "", pair.get("cpe") or "",
            *entry["references"], *entry["cwe"]]


def flags_of_pair(kind: str, pair: dict, component: dict) -> list[str]:
    """What the scan flags a finding or a candidate with, for this component."""
    flags = [*flags_of(pair), *(["corroborated"] if pair.get("corroborated") else [])] if kind == "candidate" else []
    return flags + (["dev_only"] if component.get("scope") == "dev" else [])


def flag(item: dict, flags: list[str]) -> dict:
    _only(item, "flag")
    if item["flag"] not in flags:
        raise EvidenceError(f"binwitness did not flag this so; its flags here: {', '.join(flags) or 'none'}")
    return {"flag": item["flag"]}


def owners_of(ways: dict) -> list[str]:
    """The project's own dependencies that bring a package in, as output.brought_in has it."""
    return sorted({path[0].rsplit("@", 1)[0] for path in ways["paths"] if len(path) > 1})


def left_open(resolved: list[dict], component: dict, ways: dict, directories: list[str]) -> str | None:
    """What the evidence for a package not being called leaves open: a search of a part of the project, and what other
    packages do with it, which the project's own files do not show. Raises when nothing but names missing from those
    files is cited, and they would not name it anyway."""
    python = component["ecosystem"] == "pypi"
    owners = owners_of(ways)
    packages = {pypi.normalized(name) for name in (component["name"], *owners)} if python else set()
    searched: dict[str, set[str]] = {}
    for item in resolved:
        if "absent" in item:
            whole = item["in"] == ", ".join(directories)
            # Any spelling of a Python package's name finds all the others.
            name = spelled if (spelled := pypi.normalized(item["absent"])) in packages else item["absent"]
            searched.setdefault(name, set()).update(directories if whole else [item["in"]])
    everywhere = {name for name, places in searched.items() if places >= set(directories)}
    parts = sorted({place for name in searched.keys() - everywhere for place in searched[name]})
    notes = [f"only {', '.join(parts)} was searched, not the whole project"] if parts else []
    own = any("file" in item and not of_a_dependency(item["file"]) for item in resolved)
    elsewhere = any(item.keys() & {"class", "fact", "resource"} or of_a_dependency(item.get("file", "")) for item in resolved)
    if (searched or own) and not elsewhere:
        left = [name for name in owners if name not in everywhere and not (python and IMPORTED_AS.get(name) in everywhere)]
        named = ", ".join(left[:SHOWN]) + (", ..." if len(left) > SHOWN else "") if left else "more packages than the scan lists"
        if not ways["direct"] and not ways["paths"]:
            notes.append("the scan does not know what brings this package in: another package may call it, and no code "
                         "of one is cited")
        elif left or ways["total"] > len(ways["paths"]):
            if not ways["direct"] and not own:
                raise EvidenceError(
                    f"{component['name']} is brought in by {named}, so the project's own files need not name it for it to "
                    f"be called. Cite how it is used there (a line under {'site-packages' if python else 'node_modules'}), "
                    f"show that what brings it in is not used either, or record unsure")
            notes.append(f"it is {'also ' if ways['direct'] else ''}brought in by {named}, which may call it: no code of "
                         f"theirs is cited")
        elif ways["silent"]:
            notes.append(f"what {ways['silent']} of the other packages require is not known: one of them may call it")
        relied_on = {*(set(owners) - set(left)), *(() if own else (pypi.normalized(component["name"]),))} & everywhere
        if python and (unsure := sorted(relied_on - IMPORTED_AS.keys())):
            notes.append(f"the code may name a module that is not called as its package is: {', '.join(unsure[:SHOWN])}"
                         + (", ..." if len(unsure) > SHOWN else ""))
    return "; ".join(notes) or None


def _only(item: dict, *keys: str):
    if extra := sorted(set(item) - set(keys)):
        raise EvidenceError(f"unexpected keys: {', '.join(map(str, extra))}; this kind has {', '.join(keys)}")


def _same(one: Path, other: Path) -> bool:
    try:
        return one == other or one.resolve() == other.resolve()
    except (OSError, ValueError, RuntimeError):
        return False


def _pattern(name: str, packages: Collection[str] = ()) -> re.Pattern:
    """The name as a whole word: "glob" is in "glob(p)" and in "'glob/lib'", not in "globber". The name of one of the
    Python ``packages`` in any of its spellings: "zope-interface" is in "import zope.interface", "pyqt5" in "import PyQt5"."""
    if (package := pypi.normalized(name)) in packages:
        return re.compile((r"(?<!\w)" + r"[-_.]+".join(map(re.escape, package.split("-"))) + r"(?!\w)").encode(), re.IGNORECASE)
    return re.compile(((r"(?<!\w)" if name[0] not in "@$" else "") + re.escape(name) + r"(?!\w)").encode())


def _decoded(data: bytes) -> str:
    """The text of a file; what a Windows editor saved as UTF-16 included."""
    return data.decode("utf-16" if data.startswith(UTF16) else "utf-8-sig", "replace")


def _without_dependencies(data: bytes) -> bytes:
    try:
        manifest = json.loads(data)
    except (ValueError, RecursionError):
        return data
    if not isinstance(manifest, dict):
        return data
    kept = {}
    for key, value in manifest.items():
        if key not in DEPENDENCY_TABLES:
            kept[key] = value
        elif isinstance(value, dict):  # "old-glob": "npm:glob@7" lets the code name glob otherwise: that stays
            kept[key] = {k: v for k, v in value.items() if isinstance(v, str) and v.startswith("npm:")}
    return json.dumps(kept, ensure_ascii=False).encode("utf-8", "surrogatepass")
