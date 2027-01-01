"""Where one scan has what another one has as well: folder by folder, whatever versions their names have, and also where only one
of the two could read the names. A zip seldom says in which encoding they are. What tells it may be in one delivery and not in
the next, and versions before 1.23.0 did not look for it."""
from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from functools import lru_cache

from binwitness import source_only, zip_names
from binwitness.uncovered import folder_in

# The lists of a result that have the scripts of which no release was found.
UNNAMED_SCRIPTS = ("unmatched_scripts", "bundled_scripts", "project_scripts", "unmatched_library_scripts")
# What changes in the name of a folder or an archive from one delivery to the next: a version ("shop-1.0.zip!",
# "1.0-rc1", "<me/shop:1.0>"), a date and a commit ("me-shop-1a2b3c4"). What follows is kept: "shop-1.0-api" is not
# "shop-1.0-web".
VERSION_IN_NAME = re.compile(r"""
    (?:^|[-_.:]) v?\d+ (?:[-_.]? (?:alpha|beta|cr|dev|final|ga|m|post|pre|rc|release|snapshot|sp) \d*)* (?![0-9a-z])
    | (?:^|[-_:]) g? (?=[a-f]*\d) [0-9a-f]{7,40} (?![0-9a-z])
    | \d{4}-\d\d-\d\d | \d{6,}
    | (?:\.(?:7z|bz2|ear|gz|jar|rar|tar|tgz|war|xz|zip|zst)){0,2} !$""", re.VERBOSE)
IMAGE = re.compile(r"(?:(?<=/)|^)<[^<>]*>$")
# With more of them in a name, only the first and the last are taken for a letter.
_MOST_MARKS = 16
# A letter has up to three bytes where another scan has one mark for it.
_LETTERS = 3


def same_folders_of(one: dict, other: dict, with_source: bool = False) -> dict[str, str]:
    """The folders of ``one`` that ``other`` has as well, each with its path there. ``with_source``: those that have nothing but source
    code as well, which no verdict goes by."""
    here, there = _tree(one, with_source), _tree(other, with_source)
    return max((_matched(here, there, *top) for top in _tops(here, there)), key=len)


def _tops(here: dict[str, set[str]], there: dict[str, set[str]]) -> list[tuple[str, str]]:
    # An archive often has everything in one folder, which is no level of its own beside the same files unpacked.
    return [("", ""), *((name, "") for name in here[""] if len(here[""]) == 1),
            *(("", name) for name in there[""] if len(there[""]) == 1)]


def _tree(result: dict, with_source: bool = False, more: Iterable[str] = ()) -> dict[str, set[str]]:
    """The names in every folder that leads to something the scan found, and those of ``more`` places themselves."""
    tree: dict[str, set[str]] = defaultdict(set)
    listed = [item["locations"] for item in (*result["components"], *(result.get("applications") or ()))]
    listed += [found_at for kind in ("not_covered", "covered_from_elsewhere", "missing_dependencies", "not_covered_asks") for found_at in (result.get(kind) or {}).values()]
    listed += [entry.get("locations") or () for kind in ("unidentified", "outside_registry", "version_from_elsewhere", "from_a_folder", "kept_back",
                                                             "scripts_without_version")
               for entry in result.get(kind) or []]
    listed += [result.get(kind) or () for kind in (*UNNAMED_SCRIPTS, "not_read", "lockfiles_without_packages")]
    listed.append([entry["file"] for entry in result.get("unpinned_requirements") or []])
    if with_source:
        listed += [[f"{folder}/" for folder in told["folders"]] for told in source_only.of(result).values()]
    listed.append([f"{location}/" for location in more])
    for folder in {folder_in(result, location) for locations in listed for location in locations}:
        while folder:
            folder, name = _split(folder)
            if name in tree[folder]:
                break
            tree[folder].add(name)
    return tree


def _split(folder: str) -> tuple[str, str]:
    """An image's name is one level, whatever is in it: "app.tar!/<registry.example/me/shop:1.0>"."""
    at = IMAGE.search(folder)
    return (folder[:at.start()].rstrip("/"), folder[at.start():]) if at else posixpath.split(folder)


def _repository(name: str) -> str | None:
    """What an image is of, wherever it comes from and however it is tagged; None for a folder."""
    return re.sub(r"[:@][^/]*$", "", name[1:-1]).rpartition("/")[2].lower() if IMAGE.match(name) else None


def _matched(here: dict[str, set[str]], there: dict[str, set[str]], top: str, their_top: str) -> dict[str, str]:
    matched, left = {}, [(top, their_top)]
    while left:
        mine, theirs = left.pop()
        matched[mine] = theirs
        left += [(posixpath.join(mine, a), posixpath.join(theirs, b)) for a, b in _pairs(here[mine], there[theirs])]
    return matched


def _pairs(mine: set[str], theirs: set[str]) -> list[tuple[str, str]]:
    """In one that is the same, a folder is the one of the same name. Of those left, it is the one whose name differs in a
    version, when there is one such on either side: which of two became which is not known. An image is the one of the same
    repository, and the only one is the only one that there is now."""
    pairs = [(name, name) for name in mine & theirs]
    for known_by in (_whatever_version, _repository):
        renamed: dict[str | None, tuple[list[str], list[str]]] = defaultdict(lambda: ([], []))
        for side, names in enumerate((mine, theirs)):
            for name in names - {pair[side] for pair in pairs}:
                renamed[known_by(name)][side].append(name)
        pairs += [(a[0], b[0]) for key, (a, b) in renamed.items() if key is not None and len(a) == len(b) == 1]
    images = [[name for name in names if IMAGE.match(name)] for names in (mine, theirs)]
    if len(images[0]) == len(images[1]) == 1:
        pairs = [pair for pair in pairs if not IMAGE.match(pair[0])] + [(images[0][0], images[1][0])]
    return pairs


def _whatever_version(name: str) -> str:
    return VERSION_IN_NAME.sub("", name.lower())


# ---- names that one of the two could not read --------------------------------------------------------------

def with_names_as_in(new: dict, old: dict) -> tuple[dict, dict, set[str]]:
    """Both results, the old one with the names in archives as the new one has them where they are the same read otherwise, so that
    what is still there is found again; and the places in the old one that may be in the new one by another name, which cannot be
    told. A name is changed only if it can be but that one, and is none of a file or folder that was there beside it."""
    here, there = _locations(new), _locations(old)
    if all(_is_as_written(at) or "!/" not in at for at in here | there):
        return new, old, set()
    # A name that ended with a backslash was taken for a folder that has one without a name in it.
    new, old = (_with_places(result, {at: re.sub("//+", "/", at) for at in places if "//" in at}) for result, places in ((new, here), (old, there)))
    here, there = _locations(new), _locations(old)
    ours, theirs, folders = _tree(old, more=there), _tree(new, more=here), _tree(old)
    is_archive = any(len(result["inputs"]) == 1 and at.startswith(f"{result['inputs'][0]['name']}!/")
                     for result, places in ((old, there), (new, here)) for at in places)
    found = [_read_as_there(ours, theirs, top, their_top, is_archive) for their_top, top in _tops(_tree(new), folders)]
    names, open_ones, _ = max(found, key=lambda one: len(folders.keys() & one[2]))
    # Which folder of the one is the top of the other is a guess as well.
    open_ones = open_ones.union(*(others | {at for at, name in named.items() if names.get(at) != name} for named, others, _ in found))
    # What is in another folder now is known by its name alone.
    parts = {part for at in there if "!/" in at for part in at.split("/")}
    moved, may_be_moved = read_otherwise(parts, {part for at in here for part in at.split("/")})
    changed, unsure = {}, set()
    for location in there:
        place = folder_in(old, f"{location}/")
        above = list(_and_above(place))
        at = next((at for at in above if at in names), "")
        now = location[:len(location) - len(place)] + names.get(at, at)
        for part in re.split("(/)", place[len(at):]):
            now += moved.get(part, part) if "!/" in now else part
        if now != location:
            changed[location] = now
        if not open_ones.isdisjoint(above) or "!/" in location and posixpath.basename(location) in may_be_moved:
            unsure.add(folder_in(old, f"{now}/"))
    return new, _with_places(old, changed), unsure


def _with_places(result: dict, changed: dict[str, str]) -> dict:
    def copied(value):
        if isinstance(value, dict):
            out = {changed.get(key, key): copied(held) for key, held in value.items()}
            # Two in one place are kept apart.
            return out if len(out) == len(value) else {key: copied(held) for key, held in value.items()}
        if isinstance(value, list):
            return [copied(held) for held in value]
        return changed.get(value, value) if isinstance(value, str) else value
    # What was to be left out is not what is there.
    return copied(result) | {"options": result["options"]} if changed else result


def _locations(result: dict) -> set[str]:
    """All that a result has of places in its inputs."""
    begin = tuple(f"{one['name']}{then}" for one in result["inputs"] for then in ("/", "!/"))
    found, left = set(), [held for name, held in result.items() if name != "options"]
    while left:
        value = left.pop()
        if isinstance(value, str):
            if value.startswith(begin):
                found.add(value)
        elif isinstance(value, dict):
            left += value.keys()
            left += value.values()
        elif isinstance(value, list):
            left += value
    return found


def _and_above(place: str) -> Iterator[str]:
    while place:
        yield place
        place = _split(place)[0]


def _read_as_there(ours: dict[str, set[str]], theirs: dict[str, set[str]], top: str, their_top: str,
                   is_archive: bool) -> tuple[dict[str, str], set[str], set[str]]:
    """From the top down: the places with another name there, each as it is with that; those of which it cannot be told whether
    they are there by another name; and all folders that are there."""
    names, unsure, seen = {}, set(), set()
    left = [(top, their_top, top)]
    while left:
        mine, other, written = left.pop()
        seen.add(mine)
        called = {name: name for name in ours.get(mine, ())}        # as it is called now -> as it was
        if is_archive or "!/" in f"{mine}/" or "!/" in f"{other}/":
            renamed, open_ones = read_otherwise(ours.get(mine, set()), theirs.get(other, set()))
            unsure |= {posixpath.join(mine, name) for name in open_ones}
            for name, now in renamed.items():
                names[posixpath.join(mine, name)] = posixpath.join(written, now)
                called[now] = called.pop(name)
        left += [(posixpath.join(mine, called[a]), posixpath.join(other, b), posixpath.join(written, a))
                 for a, b in _pairs(called.keys(), theirs.get(other, set()))]
    return names, unsure, seen


def read_otherwise(before: set[str], now: set[str]) -> tuple[dict[str, str], set[str]]:
    """Of names of two scans: those that are another one in the later scan, or in another version would be, each with what it is
    there; and those that may be and of which it cannot be told."""
    if all(map(_is_as_written, before)) and all(map(_is_as_written, now)):
        return {}, set()
    names = Names(now)
    only_now, renamed, unsure = now - before, {}, set()
    unread = _Unread(only_now)
    taken: dict[str, set[str]] = defaultdict(set)
    for name in before:
        same, versions, marked, begun = names.same(name), names.in_another_version(name), names.marked(name), names.begun(name)
        if name in now and not zip_names.looks_misread(name):
            # Two that are names as they are, and are in both: neither is the other.
            same, versions, begun = ({one for one in found if one in only_now or zip_names.looks_misread(one)} for found in (same, versions, begun))
        if marked or begun or unread.may_have(name):
            unsure.add(name)
        if not (same or versions):
            continue
        # With the version that it has itself.
        forms = same or {one for one in zip_names.forms(name) if _whatever_version(one) in names.whatever_version}
        for one in forms:
            taken[one].add(name)
        (one,) = forms if len(forms) == 1 else (name,)
        if name not in now and not marked and one != name and one not in before and (zip_names.looks_misread(name) or zip_names.looks_misread(one)):
            renamed[name] = one
        else:
            unsure.add(name)
    unsure |= {name for name, one in renamed.items() if len(taken[one]) > 1}
    return {name: one for name, one in renamed.items() if len(taken[one]) == 1}, unsure


class Names:
    """Names that a scan has, to tell which of them may be one that the other scan read otherwise. What differs in nothing but a
    version is no matter of how it was read."""

    def __init__(self, names: Iterable[str]):
        self._read, self._read_in_any_version, self._with_marks, self._begun = (defaultdict(set) for _ in range(4))
        self.whatever_version: dict[str, set[str]] = defaultdict(set)
        for name in names:
            self.whatever_version[_whatever_version(name)].add(name)
            if name.isascii():
                continue
            for one in zip_names.readings(name):
                self._read[one].add(name)
                self._read_in_any_version[_whatever_version(one)].add(name)
            for one in zip_names.with_marks(name):
                self._with_marks[_whatever_version(one)].add(name)
            for one in zip_names.beginnings(name):
                self._begun[_whatever_version(one)].add(name)

    def same(self, name: str) -> set[str]:
        """Those that the name is in another encoding."""
        return self._those(name, self._read, zip_names.readings(name))

    def in_another_version(self, name: str) -> set[str]:
        """Those that it would be if their version were the same."""
        return self._those(name, self._read_in_any_version, map(_whatever_version, zip_names.readings(name)))

    def marked(self, name: str) -> set[str]:
        """Those that it may be, for which nothing speaks but how many letters it has: one of the two has only a mark for each."""
        return self._those(name, self.whatever_version, map(_whatever_version, zip_names.with_marks(name))) | (
            self._those(name, self._with_marks, map(_whatever_version, zip_names.readings(name))) if _has_marks(name) else set())

    def begun(self, name: str) -> set[str]:
        """Those of which it is the beginning, or that are the beginning of it: a backslash is a byte of many a letter, and was taken
        for the end of a folder's name."""
        return self._those(name, self._begun, [_whatever_version(name)]) | self._those(
            name, self.whatever_version, map(_whatever_version, zip_names.beginnings(name)))

    def _those(self, name: str, held: dict[str, set[str]], forms: Iterable[str]) -> set[str]:
        return set().union(*(held.get(one, ()) for one in forms)) - self.whatever_version.get(_whatever_version(name), set())


class _Unread:
    """Names of which no encoding tells what they are, for they are not whole: letters are missing, or what is behind a backslash.
    What is before the first letter that is not of ASCII, and what is behind the last, is the same however a name is read."""

    def __init__(self, names: Iterable[str]):
        self._by_start, self._by_frame = defaultdict(list), defaultdict(list)
        for name in names:
            if zip_names.is_known(name):
                continue
            about = _is_as_written(name), zip_names.may_be_cut(name), _has_marks(name), _whatever_version(name)
            frames = _frames(name)
            for start in {start for start, *_ in frames}:
                self._by_start[start].append(about)
            for start, end, length in frames:
                self._by_frame[start, end].append((length, *about))

    def may_have(self, name: str) -> bool:
        """Whether one of them may be the name in another encoding, or in another version, where one of the two is not whole."""
        if zip_names.is_known(name):
            return False
        as_written, is_cut, has_marks, known_by = _is_as_written(name), zip_names.may_be_cut(name), _has_marks(name), _whatever_version(name)
        return any((is_cut or cut) and not (as_written and written_too) and known_by != other
                   for start in {start for start, *_ in _frames(name)} for written_too, cut, _, other in self._by_start.get(start, ())) or any(
            (has_marks or marks_too) and not (as_written and written_too) and known_by != other and max(length, its) <= _LETTERS * min(length, its)
            for start, end, length in _frames(name) for its, written_too, _, marks_too, other in self._by_frame.get((start, end), ()))


def _is_as_written(name: str) -> bool:
    """Whether nothing of the name can have been lost. An underscore is one in most names, and a question mark in none."""
    return name.isascii() and "?" not in name


def _has_marks(name: str) -> bool:
    return "_" in name or "?" in name


@lru_cache(maxsize=1 << 16)
def _frames(name: str) -> frozenset[tuple[str, str, int]]:
    """What is before the letters of a name that are not of ASCII, and behind them, whatever its version, and how much is between. A
    mark may be one of them or not, and a character of ASCII behind the last may be a byte of that."""
    name = _whatever_version(name)
    letters = [at for at, character in enumerate(name) if not character.isascii()]
    marks = [at for at, character in enumerate(name) if character in "_?"]
    first = [at for at in marks if not letters or at < letters[0]] + letters[:1]
    last = letters[-1:] + [at for at in marks if not letters or at > letters[-1]]
    if len(first) > _MOST_MARKS or len(last) > _MOST_MARKS:
        first, last = ({*some[:1], *some[-1:]} for some in (first, last))
    ends = {(at, at + 1) for at in last} | {(at, at + 2) for at in letters[-1:] if name[at + 1:at + 2] > "/"}
    return frozenset((name[:start], name[end:], end - start) for start in first for at, end in ends if start <= at)
