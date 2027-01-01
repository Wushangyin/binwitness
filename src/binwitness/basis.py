"""What the evidence of a review was when it was recorded, to tell after a later scan whether it is still the same.

Beside each item of evidence a review keeps digests of what the item cites: of a method's instructions, of a line of a
configuration with what gives it its meaning, of what a search found. The same is made of the scan that is there now, and
compared. Nothing here goes over the network, and a reason never gives a name: whoever reads it may not be allowed to.
"""
from __future__ import annotations

import dataclasses
import json
import re
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator
from typing import Any

from . import codesearch, codestore, disassembly, evidence as checks, facts, masking, pages, same_places, upgrades, vulns, zip_names
from .context import Layout, digest
from .localdb import LocalDb
from .net import Net, NetError
from .tree import brought_in

VERSION = 1
STATES = UNCHANGED, CHANGED, NOT_CHECKABLE, NOT_COMPARED = "unchanged", "changed", "not_checkable", "not_compared_yet"
ONLY_CITED = ("evidence_now compares only what a review cites, and what the scan itself says of the finding, with the scan "
              "that is there now: unchanged does not say that the conclusion still holds. A new caller of a cited method, "
              "for one, is not noticed; a cited search that found nothing is made again and would be.")
NO_STORE = "this scan has no code store"
NO_PROJECT = "the project's files are not at hand (--root names the directory that holds the project)"
NOT_AS_SCANNED = ("the project's files at hand are not those that were scanned: it is another directory, or was changed since "
                  "the scan")
NOT_CONFIRMED = "it is not known whether the project's files at hand are those that were scanned, or were when the review was recorded"
NOT_READABLE = "some of the project's files at hand cannot be read"
NO_RECORD = "the advisory's text is not on this machine"
WHICH_ONE = "which of several jars or folders is the one of the review is not certain any more"
FILE_GONE, FILE_UNREAD = "the file is no longer there", "the file cannot be read"
QUOTE_GONE = "the file no longer has the text"
NOT_KEPT = "it is not in the code store, which lacks some of what was scanned"
NO_SCRIPTS = "the code store does not have the scripts and pages of what was scanned"
NOT_ALL_READ = "the search could not read everything it is of"
SECONDS = 8
HITS_KEPT = 200

SYNTHETIC = 0x1000
_BRANCHES = frozenset({
    "ifeq", "ifne", "iflt", "ifge", "ifgt", "ifle", "if_icmpeq", "if_icmpne", "if_icmplt", "if_icmpge", "if_icmpgt",
    "if_icmple", "if_acmpeq", "if_acmpne", "goto", "jsr", "ifnull", "ifnonnull", "goto_w", "jsr_w"})
_SHORT_FOR = {"ldc_w": "ldc", "goto_w": "goto", "jsr_w": "jsr"}      # which one, the size of the class decides
# What a compiler tells of the whole source in them, line numbers included.
_OF_THE_COMPILER = frozenset({
    "Lkotlin/Metadata;", "Lkotlin/jvm/internal/SourceDebugExtension;", "Lkotlin/coroutines/jvm/internal/DebugMetadata;",
    "Lscala/reflect/ScalaSignature;", "Lscala/reflect/ScalaLongSignature;"})
_VERSION_IN_NAME = re.compile(
    r"(?:^(?=v?\d+\.\d)|[-_](?!(?:32|64)(?:$|[-_])))v?\d[A-Za-z0-9.+]*"
    r"(?:[-_](?:v?\d[A-Za-z0-9.+]*|(?:rc|cr|m|sp|alpha|beta|b|snapshot|release|final|ga|incubating|build|pre|post|dev|patch|p)"
    r"[\d.]*(?=$|[-_])|(?=[a-f]*\d)[0-9a-f]{7,40}(?=$|[-_])))*", re.IGNORECASE)
_SUFFIX = re.compile(r"(?:(?:\.tar)?\.(?:[jwesar]ar|jmod|zip|t?gz|t?bz2|tbz|t?xz|zst|tar|7z|whl|egg|nupkg|apk|[hj]pi|kar|nar|swc))?!?$",
                     re.IGNORECASE)
_NUMBERED = re.compile(r"\$\d+$")
_SETTING = re.compile(r"\b(K[1-9]\d*)\b", re.IGNORECASE)        # in the masked view the name of one


class Differs(Exception):
    """What was cited is not there any more, or is another; says which, without a name."""


class CannotTell(Exception):
    """It is not known whether what was cited is the same; says why, without a name."""


class NoTime(Exception):
    """The time for this call is over."""


class Meanwhile(Exception):
    """What a review cites is not what it was a moment ago, when it was checked."""


def identity_of(result: dict) -> str:
    """By which one scan is told from the next into the same directory. An older version wrote none, and the second at
    which it began can be that of another."""
    return result.get("identity") or digest("without identity", json.dumps(result, sort_keys=True))


@dataclasses.dataclass
class Seen:
    """A scan as it is now, and what lies beside it on this machine."""
    result: dict
    store: codestore.CodeStore | None
    project: checks.Project
    advisories: Callable[[str, str, str], dict | None]  # (OSV id, ecosystem, name) -> the record, None if it is not here
    until: float = float("inf")                         # of time.monotonic(), for what is read from the code store
    slowest: float = 0.0                                # of the searches made so far, in seconds
    absences: list = dataclasses.field(default_factory=list)    # (item, purl, at) of all that is compared, to read the project once
    known: dict = dataclasses.field(default_factory=dict)       # what was compared before, by what it depends on
    _once: dict = dataclasses.field(default_factory=dict)

    def __post_init__(self):
        self.scan = identity_of(self.result)
        self.components = {c["purl"]: c for c in self.result["components"]}

    def once(self, key, make):
        if key not in self._once:
            self._once[key] = make()
        return self._once[key]

    def in_time(self):
        if time.monotonic() >= self.until:
            raise NoTime

    def code(self) -> codestore.CodeStore:
        self.in_time()
        if self.store is None:
            raise CannotTell(NO_STORE)
        return self.store

    def pair(self, record: dict) -> tuple[dict, dict | None]:
        table = "vulnerabilities" if record.get("kind", "finding") == "finding" else "candidates"
        entry = (self.result.get(table) or {}).get(record["vuln_id"]) or {}
        return entry, (entry.get("affects") or {}).get(record["component"])


def at_hand(net: Net | None, db: LocalDb | None) -> Callable[[str, str, str], dict | None]:
    """The advisories that are on this machine: in the local datasets, or kept from an answer of api.osv.dev."""
    def look_up(osv_id: str, ecosystem: str, name: str) -> dict | None:
        if db is not None and db.has(upgrades.OSV_DATASET[ecosystem]):
            for record in db.osv_records(ecosystem, name):
                if record.get("id") == osv_id:
                    return record
        if net is None:
            return None
        try:
            return net.get_json(f"{vulns.OSV}/vulns/{osv_id}", kind=vulns.record_of(osv_id), cached_only=True)
        except NetError:
            return None
    return look_up


# ---- recorded with a review, and compared with it ---------------------------------------------------------

def take(seen: Seen, record: dict) -> dict:
    """What to keep of a review's evidence, item by item in its order."""
    items = []
    for item in record["evidence"]:
        kind = _kind(item)
        try:
            items.append(seen.once(("taken", _key(item), record["vuln_id"], record["component"]),
                                   lambda: _TAKE[kind](seen, item, record)))
        except (CannotTell, Differs) as reason:
            items.append({"not_taken": str(reason)})
        except NoTime:
            items.append({"not_taken": "it could not be read in time when the review was recorded"})
    kept = {"version": VERSION, "scan": seen.scan, "project": seen.project.names, "component": _content(seen, record["component"]),
            "says": _says(seen, record), "evidence": items}
    return {**kept, "sum": _sum(record, kept)}


def _sum(record: dict, kept: dict) -> str:
    """Shows that a review and what was kept with it are as they were written."""
    return digest(record["vuln_id"], record.get("kind", "finding"), record["component"],
                  json.dumps([record["evidence"], kept], sort_keys=True))


def recorded_in(record: dict) -> str | None:
    """The scan that a review was recorded in, None where it does not say."""
    kept, _ = _kept_with(record)
    return kept["scan"] if kept else None


def unconfirmed(record: dict) -> list[bool]:
    """Of each item of a review's evidence, whether it cites the project's files without it being known that they were those
    that had been scanned: no version before 1.14.0 looked."""
    kept, _ = _kept_with(record)
    return [_kind(item) in ("file", "absent") and not (kept and kept["evidence"][number].get("as_scanned"))
            for number, item in enumerate(record["evidence"])]


def _kept_with(record: dict) -> tuple[dict | None, str | None]:
    kept = record.get("basis")
    if kept is None:
        return None, "an older version of binwitness recorded the review, without what to compare with"
    if not isinstance(kept, dict):
        return None, "what was kept with the review cannot be read"
    if kept.get("version") != VERSION:
        return None, "another version of binwitness recorded the review, which compares in another way"
    if kept.get("sum") != _sum(record, {key: value for key, value in kept.items() if key != "sum"}):
        return None, "the review, or what was kept with it, is not as binwitness wrote it"
    return kept, None


def compare_all(seen: Seen, records: list[dict]) -> list[tuple[str, str | None]]:
    """What compare says of each review, in their order."""
    cited = [(record, kept, _as_now(seen, record, kept)) for record in records if (kept := _kept_with(record)[0])]
    seen.absences = [(item, record["component"], at) for record, kept, items in cited
                     for item, was in zip(items, kept["evidence"]) if _kind(item) == "absent" for at in _meant(seen, kept, was)]
    files = {(item["file"], at) for _, kept, items in cited
             for item, was in zip(items, kept["evidence"]) if _kind(item) == "file" for at in _meant(seen, kept, was)}
    began = time.monotonic()
    _read_project(seen, files)
    seen.until += time.monotonic() - began      # the next call would read it anew, and get no further
    return [compare(seen, record) for record in records]


def compare(seen: Seen, record: dict) -> tuple[str, str | None]:
    """Whether what a review cites is the same in the scan that is there now, and what is not."""
    changed, untold, late = [], [], False
    _, pair = seen.pair(record)
    if pair is None or record["component"] not in seen.components:
        return CHANGED, "this scan does not find the vulnerability for the component"
    kept, why_not = _kept_with(record)
    if kept is None:
        return NOT_CHECKABLE, why_not
    same_scan = kept["scan"] == seen.scan
    if not same_scan:
        if _says_otherwise(_says(seen, record), kept["says"]):
            changed.append("what the scan says of the finding is not the same")
        (files, within), (files_then, within_then) = _content(seen, record["component"]), kept["component"]
        if None not in (files, files_then) and files != files_then:
            changed.append("the files of the component are not the same")
        elif None in (files, files_then, within, within_then):
            untold.append("the scan does not say what the component's files are")
        elif within != within_then:
            changed.append("the file that the component is merged into is not the same")
    if not record["evidence"]:
        untold.append("the review cites no evidence")
    for number, (item, was) in enumerate(zip(_as_now(seen, record, kept), kept["evidence"])):
        kind = _kind(item)
        if same_scan and kind not in _LIVE and (kind not in _OF_THE_STORE or seen.store is not None):
            continue
        try:
            if kind in _OF_THE_FILES:
                was = {**was, "at": _meant(seen, kept, was)}
            was = was.get("script", was)
            if "not_taken" in was:
                raise CannotTell("it could not be kept when the review was recorded")
            if kind in _OF_THE_STORE and seen.store is not None and not seen.result.get("identity"):
                raise CannotTell("an older version of binwitness wrote this scan, which does not say whether the code store "
                                 "is its own")
            _known(seen, kind, item, was, record)
        except Differs as reason:
            changed.append(f"evidence[{number}]: {reason}")
        except CannotTell as reason:
            untold.append(f"evidence[{number}]: {reason}")
        except NoTime:
            late = True
    if changed:
        return CHANGED, "; ".join(changed)
    if late:
        return NOT_COMPARED, "the time for one call was over; ask again and it goes on from here"
    return (NOT_CHECKABLE, "; ".join(untold)) if untold else (UNCHANGED, None)


def _meant(seen: Seen, kept: dict, was: dict) -> list[tuple[str, str] | None]:
    """The directories that an item was said of, and where they lay, None for any of its name. The next scan may be of another."""
    return [at and (at["is"], at.get("lies", "")) for at in was.get("at") or [None]] if kept["scan"] == seen.scan else [None]


def _as_now(seen: Seen, record: dict, kept: dict) -> list[dict]:
    """The evidence with the project's directory as this scan names it: the next delivery may be in one of another name."""
    then, now = kept["project"], seen.project.names
    items = [{**item, "in": ", ".join(now)} if _kind(item) == "absent" and was.get("everywhere") else item
             for item, was in zip(record["evidence"], kept["evidence"])]
    if then == now or len(then) != 1 or len(now) != 1:
        return items
    return [{**item, **{key: now[0] + item[key][len(then[0]):] for key in ("file", "in") if key in item
                        and f"{item[key]}/".startswith(f"{then[0]}/")}} for item in items]


def _known(seen: Seen, kind: str, item: dict, was: dict, record: dict):
    """Compare what the code store has once per scan; the project's files and the advisories are looked at each time."""
    if kind in _LIVE:
        began = time.monotonic()
        try:
            return _COMPARE[kind](seen, item, was, record)
        finally:
            seen.until += time.monotonic() - began
    key = (seen.scan, seen.store is None, _key(item), _key(was),
           *((record["vuln_id"], record["component"]) if kind == "flag" else ()))
    if key not in seen.known:
        try:
            _COMPARE[kind](seen, item, was, record)
            seen.known[key] = None
        except (Differs, CannotTell) as reason:
            seen.known[key] = type(reason), str(reason)     # not itself, which would keep hold of the whole store
    if found := seen.known[key]:
        raise found[0](found[1])


def _kind(item: dict) -> str:
    return next((kind for kind in _TAKE if kind in item), "unknown")


def _key(item: dict) -> str:
    return json.dumps(item, sort_keys=True)


# ---- the component, and what the scan says ----------------------------------------------------------------

def _says(seen: Seen, record: dict) -> dict[str, Any]:
    kind = record.get("kind", "finding")
    _, pair = seen.pair(record)
    said = {"flags": checks.flags_of_pair(kind, pair, seen.components[record["component"]])}
    if kind == "candidate":
        return {**said, **{key: pair.get(key) for key in ("cpe", "versions", "basis", "conditional", "cna_product")}}
    reach = pair.get("reachability") or {}
    reached = reach.get("reached") or []
    return {**said, "finding": reach.get("finding"), "reason_code": reach.get("reason_code"), "fixed": sorted(pair.get("fixed") or []),
            "malicious": bool(pair.get("malicious")), "if_created": digest((reach.get("if_created") or {}).get("target")),
            "reached": digest(sorted(one["class"] for one in reached)),
            "evidence": digest(sorted([one["class"], one["evidence"]] for one in reached))
            if all("evidence" in one for one in reached) else None,
            "reached_total": reach.get("reached_total"), "reached_digest": reach.get("reached_digest")}


def _says_otherwise(now: dict, then: dict) -> bool:
    """An older version told less: what one of the two does not tell is no difference."""
    return any(now.get(key) != then.get(key) for key in now.keys() | then.keys()
               if key not in _NOT_ALWAYS_TOLD or now.get(key) is not None and then.get(key) is not None)


def _content(seen: Seen, purl: str) -> list[str | None]:
    """Digests of the component's own files, and of the jars it is merged into, None where the scan does not say them."""
    own, within = seen.once(("content", purl), lambda: _files_of(seen, purl))
    return [digest(sorted(own)) if own or within else None, None if within is None else digest(sorted(within))]


def _files_of(seen: Seen, purl: str, depth: int = 0) -> tuple[set[str], set[str] | None]:
    component = seen.components[purl]
    scripts = seen.result.get("script_files") or {}
    locations = component.get("locations") or []
    own = {file["sha256"] for file in component.get("files") or () if file.get("sha256")}
    own |= {scripts[at] for at in locations if at in scripts}
    jars = seen.once("jars", lambda: _jars(seen.result))
    within: set[str] = set()
    for host in component.get("contained_in") or ():
        if host in seen.components and depth < 5:
            files, around = _files_of(seen, host, depth + 1)
            found = files | (around or set()) if files or around else None
        else:
            found = jars.get(("named", host))
        if not found:
            return own, None
        within |= found
    if own or within:
        return own, within
    if component.get("confidence") == "declared" and not any(at.lower().endswith(codestore.ARCHIVE_SUFFIXES) for at in locations):
        # A lock file or the package's metadata names it with its version, and that is all the scan knows of it.
        return {purl}, within
    for location in locations:
        for at in _above(location):
            within |= jars.get(("at", at), frozenset())
    return own, within or None


def _jars(result: dict) -> dict[tuple[str, str], frozenset[str]]:
    """("named", a jar's file name) and ("at", where it lies) -> the SHA-256 of those files."""
    found: dict[tuple[str, str], set[str]] = {}
    for table in ("first_party", "unidentified"):
        for jar in result.get(table) or ():
            if jar.get("sha256"):
                for key in (("named", jar.get("filename") or ""), *(("at", at) for at in jar.get("locations") or ())):
                    found.setdefault(key, set()).add(jar["sha256"])
    return {key: frozenset(held) for key, held in found.items()}


def _above(location: str) -> Iterator[str]:
    """The nearest archive a location lies in, and no other: what is around that one says nothing of the component."""
    parts = location.split("!/")
    yield location
    if len(parts) > 1:
        yield "!/".join(parts[:-1])


# ---- the jars and folders of the code store ---------------------------------------------------------------

def _plain(name: str) -> str:
    """A jar's name or place without the versions in it, which the next delivery has others of."""
    parts = []
    for part in name.split("/"):
        suffix = _SUFFIX.search(part).group()
        stem = part.removesuffix(suffix)
        if found := list(_VERSION_IN_NAME.finditer(stem)):
            stem = stem[:found[-1].start()] + stem[found[-1].end():]
        parts.append(stem + suffix)
    return "/".join(parts)


def _places(seen: Seen, unit: str) -> list[str]:
    """Where a jar or folder lies, from the scanned directory or archive down where there is but one."""
    return sorted(_inside(seen, at) for at in seen.store.units.get(unit, {}).get("locations") or ())


def _inside(seen: Seen, location: str) -> str:
    if len(inputs := seen.result["inputs"]) != 1:
        return location
    name = inputs[0]["name"]
    return location[len(name):].lstrip("!/") if f"{location}/".startswith((f"{name}/", f"{name}!/")) else location


def _of_plain_name(seen: Seen, label: str) -> list[str]:
    def by_name():
        found: dict[str, list[str]] = {}
        for unit in seen.store.units:
            found.setdefault(_plain(_label(seen.store, unit)), []).append(unit)
        return found
    return seen.once("plain names", by_name).get(_plain(label), [])


def _identity(seen: Seen, unit: str) -> dict:
    """By what a jar or folder is found again: its name, its bytes, its places, and those of the others of its name."""
    label = _label(seen.store, unit)
    return {"label": label, "id": unit if seen.store.units.get(unit, {}).get("sha1") else None, "at": _places(seen, unit),
            "others": sorted([_label(seen.store, other), _places(seen, other)] for other in _of_plain_name(seen, label) if other != unit)}


def _now(seen: Seen, was: dict) -> tuple[list[str], bool]:
    """The jars or folders that are now what one was, and whether that is certain: by the place, then by the name."""
    alike = _of_plain_name(seen, was["label"])
    if not alike:
        return ([was["id"]], True) if was["id"] in seen.store.units else ([], True)
    theirs = {(at, label.partition("!/")[2]) for label, places in was["others"] for at in places}
    places = {unit: _places(seen, unit) for unit in alike}
    version = was["label"].partition("!/")[2]
    left = [unit for unit in alike if not any((at, version) in theirs and at not in was["at"] for at in places[unit])]
    found, certain = set(), True
    for at in was["at"]:
        here = [unit for unit in alike if at in places[unit]] or [unit for unit in left if _plain(at) in map(_plain, places[unit])]
        found.update(here)
        certain = certain and len(here) < 2
    if not found:
        found = {unit for unit in left if _label(seen.store, unit) == was["label"]} or set(left)
        certain = len(found) < 2
    return sorted(found), certain


def _in_each(units: list[str], certain: bool, check: Callable[[str], None]):
    """Check each jar or folder that may be the one of the review: where it is not certain which is, all have to say the same."""
    differing, untold = [], []
    for unit in units:
        try:
            check(unit)
        except Differs as reason:
            differing.append(reason)
        except CannotTell as reason:
            untold.append(reason)
    if differing and (certain or len(differing) == len(units)):
        raise differing[0]
    if untold:
        raise untold[0]
    if differing:
        raise CannotTell(WHICH_ONE)


def _lacks_a_jar(store: codestore.CodeStore) -> bool:
    return any(left["kind"] == "jar" for left in store.left_out)


def _label(store: codestore.CodeStore, unit: str) -> str:
    return store.units.get(unit, {}).get("label", unit)


# ---- a method ---------------------------------------------------------------------------------------------

def _take_method(seen: Seen, item: dict, _record: dict) -> dict:
    store = seen.code()
    copies = _copies(store, item["class"].replace(".", "/"), item)
    cited = [unit for unit in store.units_named(item.get("unit") or "") if unit in copies]
    if len(cited) != 1:
        raise CannotTell(WHICH_ONE)
    return {"copies": _several(copies), "cited": copies[cited[0]], "unit": _identity(seen, cited[0])}


def _compare_method(seen: Seen, item: dict, was: dict, _record: dict):
    store = seen.code()
    internal = item["class"].replace(".", "/")
    copies = _copies(store, internal, item)
    if not copies:
        if _may_be_left_out(store, internal):
            raise CannotTell("the class is not in the code store, which lacks some of what was scanned")
        raise Differs("the class is no longer there")
    if not any(copies.values()):
        raise Differs("the method is no longer there")
    several = _several(copies)
    if several != was["copies"]:
        # A scan by an older version kept, of the copies in one jar or folder, only the one that Java is taken to load.
        several = _several({unit: told for unit, told in copies.items() if "beside" not in store.index["units"].get(unit, ())})
    if several != was["copies"]:
        if set(several) < set(was["copies"]) and _may_be_left_out(store, internal):
            raise CannotTell("a copy of the class is not in the code store, which lacks some of what was scanned")
        raise Differs("the code of the method is not the same")
    if len(several) == 1:
        return          # whichever copy was meant
    units, certain = _now(seen, was["unit"])

    def check(unit):
        if copies.get(unit) != was["cited"]:
            raise Differs("the code of the method is not the same in the jar that was cited")
    if not units:
        raise Differs("the jar that the class was cited from is no longer there")
    _in_each(units, certain, check)


def _several(copies: dict[str, str | None]) -> list[str]:
    """What the copies of a class have for the method, "" for one that has none."""
    return sorted({told or "" for told in copies.values()})


def _may_be_left_out(store: codestore.CodeStore, internal: str) -> bool:
    return (not store.accounts_for_gaps or any(codesearch.not_whole(store, unit) for unit in store.units)
            or any(left["kind"] == "jar" or left["kind"] == "class" and left["name"] in (internal, f"{internal}.class")
                   for left in store.left_out))


def _copies(store: codestore.CodeStore, internal: str, item: dict) -> dict[str, str | None]:
    """unit -> a digest of the method in its copy of the class, None where that has no such method."""
    try:
        return {unit: method_digest(store.disassemble(unit, internal), item["method"], item.get("descriptor"))
                for unit in store.units_holding(internal)}
    except codestore.StoreError:
        raise CannotTell("the class cannot be read") from None


def method_digest(parsed: disassembly.DisassembledClass, name: str, descriptor: str | None = None) -> str | None:
    """Of the methods of a name, or of the one with the descriptor: all that decides what they do and when they are called,
    and nothing that only tells where they stood in the source."""
    methods = [m for m in parsed.methods if m.name == name and descriptor in (None, m.descriptor)]
    if not methods:
        return None
    told = _Told(parsed)
    return digest(parsed.flags, parsed.super_name, list(parsed.interfaces), told.annotations(parsed.annotations, None, None),
                  sorted(json.dumps([m.descriptor, told.method(m)]) for m in methods))


class _Told:
    """The methods of a class in plain lists, the same for the same code whatever the layout of the class file."""

    def __init__(self, parsed: disassembly.DisassembledClass):
        self.parsed = parsed
        self.synthetic = {(m.name, m.descriptor): m for m in parsed.methods if m.flags & SYNTHETIC}
        self.within: list[tuple[str, str]] = []

    def method(self, method: disassembly.MethodInfo) -> list:
        return [method.flags, self.annotations(method.annotations, method.name, method.descriptor, _steps(method)),
                self.plain(method.parameter_annotations), self.body(method)]

    def annotations(self, shown: Iterable[disassembly.Annotation], name: str | None, descriptor: str | None,
                    to: Callable[[int], int] = int) -> list:
        """Those that are shown, and the others each with what it is on, the instructions by their number."""
        unshown = [[self.plain(on._replace(offsets=[to(offset) for offset in on.offsets])), self.plain(one)]
                   for member, of, one, on in self.parsed.unshown
                   if (member, of) == (name, descriptor) and one.type_descriptor not in _OF_THE_COMPILER]
        return [self.plain([one for one in shown if one.type_descriptor not in _OF_THE_COMPILER]), unshown]

    def body(self, method: disassembly.MethodInfo) -> list | None:
        if not method.has_code:
            return None
        to = _steps(method)
        code = []
        for instruction in method.instructions:
            operand = instruction.operand
            if instruction.opcode in _BRANCHES:
                operand = to(operand)
            elif isinstance(operand, disassembly.SwitchTable):
                operand = [to(operand.default), [[match, to(target)] for match, target in operand.cases]]
            code.append([_SHORT_FOR.get(instruction.opcode, instruction.opcode), self.plain(operand)])
        return [code, [[to(first), to(after), to(handler), caught] for first, after, handler, caught in method.handlers]]

    def plain(self, value: Any):
        if isinstance(value, float):
            return ["float", value.hex()]
        if isinstance(value, bytes):
            return ["bytes", value.hex()]
        if isinstance(value, (list, tuple)):
            return [self.plain(one) for one in value]
        if isinstance(value, disassembly.MemberRef) and value.owner == self.parsed.name and not value.is_field \
                and (made := self.synthetic.get((value.name, value.descriptor))):
            # A lambda's body is a method that the compiler numbers: what it does counts, not its number.
            key = made.name, made.descriptor
            if key in self.within:
                return ["again", len(self.within) - self.within.index(key)]
            self.within.append(key)
            try:
                return ["made by the compiler", made.descriptor, digest(self.body(made))]
            finally:
                self.within.pop()
        if dataclasses.is_dataclass(value):
            return [type(value).__name__, *(self.plain(getattr(value, field.name)) for field in dataclasses.fields(value))]
        return value


def _steps(method: disassembly.MethodInfo) -> Callable[[int], int]:
    """The number of the instruction at an offset, that of the end of the code behind the last."""
    order = {instruction.offset: number for number, instruction in enumerate(method.instructions)}
    return lambda offset: order.get(offset, len(order))


# ---- a line of a file ------------------------------------------------------------------------------------

def _take_resource(seen: Seen, item: dict, _record: dict) -> dict:
    store = seen.code()
    if "text" in item:
        if item["resource"] not in (store.scripts or ()):
            raise CannotTell(FILE_UNREAD)
        return _of_a_script(_tree(seen).identity(item["resource"]))
    keys = store.resource_keys(item["resource"])
    if len(keys) != 1:
        raise CannotTell(FILE_UNREAD)
    meta, layout = store.resources[keys[0]], _layout(seen, keys[0])
    return {"path": meta["path"], "files": len(store.resources_by_path[meta["path"]]), "unit": _identity(seen, meta["unit"]),
            **({"bytes": _whole(store, keys[0])} if layout is None else layout.kept(item["line"] - 1))}


def _of_a_script(kept: dict) -> dict:
    """To a version of before 1.16.0, which cannot compare it, nothing that could be."""
    return {"not_taken": "it is of a script or a page", "script": kept}


def _compare_resource(seen: Seen, item: dict, was: dict, _record: dict):
    store = seen.code()
    if "text" in item:
        def has_the_text(location):
            try:
                text, doubt = store.page_text(location)
            except codestore.StoreError:
                raise CannotTell(FILE_UNREAD) from None
            if item["text"] not in text:
                raise CannotTell(FILE_UNREAD) if doubt == "all" or doubt and not item["text"].isascii() else Differs(QUOTE_GONE)
        return _in_each_place(seen, was, FILE_GONE, has_the_text)
    there = {store.resources[key]["unit"]: key for key in store.resources_by_path.get(was["path"]) or ()}
    units, certain = _now(seen, was["unit"])
    if not units and was["files"] == len(there) == 1:
        units = list(there)         # in a jar of another name, and the only file of its path before and after

    def check(unit):
        if unit not in there:
            _file_gone(store, was["path"])
        layout = _layout(seen, there[unit])
        if "bytes" in was:
            if _whole(store, there[unit]) != was["bytes"]:
                raise Differs("the file is not the same")
        else:
            _tell_line("unknown" if layout is None else layout.holds(was))
    if not units:
        _file_gone(store, was["path"])
    _in_each(units, certain, check)


class _Tree:
    """Where the scripts and pages are, and the folders and archives of the scan: from the scanned directory or archive down where
    there is but one."""

    def __init__(self, seen: Seen):
        self.seen, store = seen, seen.store
        self.named = {"": seen.result["inputs"][0]["name"]}     # a place -> how the scan names it
        self.alike: dict[tuple[str, str], list[str]] = {}       # (folder, a name without its versions) -> the names in it that are so
        self.in_folder: dict[str, set[str]] = {}
        self.not_kept = {self._put(left["name"]) for left in store.scripts_left_out if left["name"]}
        self.files = {self._put(at) for at in store.scripts} | self.not_kept
        self.not_opened = {self._put(f"{left['name']}!") for left in store.scripts_left_out if left["why"] == pages.NOT_OPENED and left["name"]}
        for meta in store.units.values():
            for at in meta.get("locations") or ():
                self._put(f"{at}!" if meta["kind"] == "jar" else at)

    def _put(self, location: str) -> str:
        place = _inside(self.seen, location)
        before, end = len(location) - len(place), len(place)
        while (above := place[:end]) not in self.named:
            for one in {above, above.removesuffix("!")} - self.named.keys():
                self.named[one] = location[:before + len(one)]
                folder, _, name = one.rpartition("/")
                self.alike.setdefault((folder, _plain(name)), []).append(name)
            end = max(above.rfind("/"), 0)
        return place

    def identity(self, location: str) -> dict:
        """By what it is found again: where it is, and of each part of that the others that differ from it in versions only."""
        place, store = _inside(self.seen, location), self.seen.store
        entries = [store.scripts[at] for at in store.scripts_in(location)] or [
            left for left in store.scripts_left_out if pages.within(left["name"], location)]
        return {"at": place, "file": place in self.files, "public": all("of" in entry for entry in entries),
                "others": sorted(digest(_in(folder, other))[:16] for folder, name in _parts(place)
                                 for other in self.alike.get((folder, _plain(name)), ()) if other != name)}

    def now(self, was: dict, gone: str) -> list[str | Exception]:
        """Where it may be now, as the scan names that, or what else is to be said of it. A part that is there no more is what has
        its name in another version, unless that was beside it before."""
        parts = list(_parts(was["at"]))
        ahead, told = [""], []
        beside = set(was["others"])
        for number, (folder_then, name) in enumerate(parts, 1):
            there = self.files if was["file"] and number == len(parts) else self.named
            further = []
            for folder in ahead:
                found = [same] if (same := _in(folder, name)) in there else [
                    place for other in self.alike.get((folder, _plain(name)), ()) if (place := _in(folder, other)) in there
                    and digest(_in(folder_then, other))[:16] not in beside]
                if not found:
                    found, may_be_there = self._read_otherwise(folder, name, there, lambda other: digest(_in(folder_then, other))[:16] in beside)
                    if not found:
                        told.append(CannotTell(NOT_KEPT) if folder in self.not_opened else CannotTell(WHICH_ONE) if may_be_there else Differs(gone))
                further += found
            ahead = further
        if ahead != [was["at"]] and any(self._may_be_of(left, was) for left in self.seen.store.scripts_left_out):
            told.append(CannotTell(NOT_KEPT))
        return [*(CannotTell(NOT_KEPT) if place in self.not_kept else self.named[place] for place in ahead), *told]

    def _read_otherwise(self, folder: str, name: str, there: Collection[str], was_beside_it: Callable[[str], bool]) -> tuple[list[str], bool]:
        """Where it may be now, if only one of the two scans could read the names in an archive; and whether it may be there and
        cannot be told."""
        if not self.in_folder:
            for (above, _), names in self.alike.items():
                self.in_folder.setdefault(above, set()).update(names)
        names = same_places.Names(other for other in self.in_folder.get(folder, ()) if (place := _in(folder, other)) in there and "!/" in self.named[place])
        found = names.same(name) or {other for other in names.in_another_version(name) if not any(map(was_beside_it, zip_names.forms(other)))}
        return [_in(folder, other) for other in sorted(found)], bool(names.marked(name))

    def _may_be_of(self, left: dict, was: dict) -> bool:
        """Whether it may be among those of which the store has only the number."""
        if left["name"] or ("of" in left) != was["public"] or left["why"] == pages.OF_JAVA:
            return False
        package = pages.package_folders(was["at"])[-1:]
        return left["why"] != pages.INSTALLED or bool(package) and package[0] not in self.named

    def without_versions(self, place: str, after: str) -> tuple[str, list]:
        """A place beneath another one, with the versions only in those names that others differ from in nothing else; and those."""
        told, others = [], []
        for folder, name in _parts(place):
            if after and not pages.within(f"{folder}/", after):
                continue
            alike = self.alike.get((folder, _plain(name)), ())
            told.append(name if len(alike) > 1 else _plain(name))
            if len(alike) > 1:
                others.append([_plain(folder), sorted(alike)])
        return "/".join(told), others


def _in(folder: str, name: str) -> str:
    return f"{folder}/{name}" if folder else name


def _parts(place: str) -> Iterator[tuple[str, str]]:
    """Each folder or archive on the way to a place, and the name in it, from the top."""
    folder = ""
    for name in place.split("/") if place else ():
        yield folder, name
        folder = _in(folder, name)


def _tree(seen: Seen) -> _Tree:
    return seen.once("tree", lambda: _Tree(seen))


def _in_each_place(seen: Seen, was: dict, gone: str, check: Callable[[str], None]):
    """Check a script, or a folder or an archive that has some, wherever it may be now."""
    if seen.store.scripts is None:
        raise CannotTell(NO_SCRIPTS)

    def check_or_say(place):
        if isinstance(place, Exception):
            raise place
        check(place)
    _in_each(_tree(seen).now(was, gone), False, check_or_say)


def _file_gone(store: codestore.CodeStore, path: str):
    if not store.accounts_for_gaps or _lacks_a_jar(store) or any(left["kind"] == "resource" and left["name"] == path
                                                                 for left in store.left_out):
        raise CannotTell("the file is not in the code store, which lacks some of what was scanned")
    raise Differs(FILE_GONE)


def _tell_line(state: str):
    if state == "unknown":
        raise CannotTell("the file cannot be compared line by line")
    if state != "same":
        raise Differs("what the line belongs to is not the same" if state == "elsewhere" else "the line is no longer in the file")


def _layout(seen: Seen, key: str) -> Layout | None:
    """The lines of a file of the code store, so read that two that differ never read the same; None if that cannot be."""
    def read():
        try:
            text = seen.store.read_resource_text(key)
            doubt = seen.store.undecoded.get(key)
            if doubt == "all":
                return None
            if doubt or not seen.store.accounts_for_gaps:
                text = seen.store.read_resource_bytes(key).decode("utf-8", "surrogateescape")
        except codestore.StoreError:
            raise CannotTell(FILE_UNREAD) from None
        return Layout(seen.store.resources[key]["path"], masking.lines_of(text))
    return seen.once(("layout", key), read)


def _whole(store: codestore.CodeStore, key: str) -> str:
    try:
        return digest(store.read_resource_bytes(key).hex())
    except codestore.StoreError:
        raise CannotTell(FILE_UNREAD) from None


def _take_file(seen: Seen, item: dict, _record: dict) -> dict:
    # The line that was checked and what is kept of its file are of one reading, or of two that agree.
    try:
        lines, is_confirmed, at, is_part = seen.project.line_again(item)
    except checks.EvidenceError:
        raise Meanwhile from None
    return {**Layout(item["file"], lines).kept(item["line"] - 1), **({"part": True} if is_part else {}), "as_scanned": is_confirmed,
            **_kept_at(at)}


def _kept_at(at: list[dict | None]) -> dict:
    return {"at": at} if any(at) else {}


def _in_all(was: dict, check: Callable[[str | None], None]):
    """Check each directory that an item was said of."""
    untold = []
    for at in was["at"]:
        try:
            check(at)
        except CannotTell as reason:
            untold.append(reason)
    if untold:
        raise untold[0]


def _compare_file(seen: Seen, item: dict, was: dict, _record: dict):
    _in_all(was, lambda at: _compare_copy(_cited_file(seen, item["file"], at), was, item["text"]))


def _compare_copy(found: tuple[list[Layout], bool] | Exception, was: dict, text: str):
    if isinstance(found, Exception):
        raise found
    copies, is_confirmed = found
    if was.get("part"):
        # What surrounds it in a line that long is most of a minified script.
        if not any(text in line for layout in copies for line in layout.lines):
            raise Differs(QUOTE_GONE)
        states = {"same"}
    else:
        states = {layout.holds(was) for layout in copies}
    _tell_line(next(state for state in ("same", "unknown", "elsewhere", "gone") if state in states))
    if not is_confirmed or not was.get("as_scanned"):
        raise CannotTell(NOT_CONFIRMED)


def _cited_file(seen: Seen, file: str, at: tuple[str, str] | None) -> tuple[list[Layout], bool] | Exception:
    """The file of the project, or each that may be it."""
    def read():
        try:
            copies, is_confirmed = seen.project.copies(file, at)
            return [Layout(file, lines) for lines in copies], is_confirmed
        except checks.EvidenceError as error:
            return _why_not(error, FILE_GONE)
    return seen.once(("project", file, at), read)


def _why_not(error: checks.EvidenceError, gone: str) -> Differs | CannotTell:
    if isinstance(error, checks.NotThere):      # nor is what came after the scan what it had
        return Differs(gone)
    if isinstance(error, checks.NotAsScanned):
        return CannotTell(NOT_AS_SCANNED)
    if isinstance(error, checks.NotKept):
        return CannotTell(NOT_CONFIRMED)
    return CannotTell(NOT_READABLE if isinstance(error, checks.NotRead) else NO_PROJECT)


# ---- a name that is absent -------------------------------------------------------------------------------

def _take_absent(seen: Seen, item: dict, _record: dict) -> dict:
    try:
        at = seen.once("searched again", seen.project.search_again).get((item["absent"], item["in"]))
    except checks.EvidenceError:
        raise Meanwhile from None
    if at is None:
        raise Meanwhile
    return {"everywhere": item["in"] == ", ".join(seen.project.names),      # also in what the next scan is given beside it
            "as_scanned": "unconfirmed" not in item, **_kept_at(at)}


def _compare_absent(seen: Seen, item: dict, was: dict, record: dict):
    found = seen.once("absent", lambda: _look_for(seen))
    _in_all(was, lambda at: _compare_search_of(found[_place(seen, item, record["component"], at)], item, was))


def _compare_search_of(found: tuple[set[str], Counter, bool] | Exception, item: dict, was: dict):
    if isinstance(found, Exception):
        raise found
    held, counts, is_confirmed = found
    if item["absent"] in held:
        raise Differs("the name now occurs in the project")
    if not counts["sources"]:
        raise CannotTell("the project has no source file any more")
    if counts["unread"] > item.get("files_not_read", 0) or counts["links"] > item.get("links_not_followed", 0):
        raise CannotTell("more of the project's files cannot be read than when the review was recorded")
    if not is_confirmed or not was.get("as_scanned"):
        raise CannotTell(NOT_CONFIRMED)


def _place(seen: Seen, item: dict, purl: str, at: tuple[str, str] | None) -> tuple[str, tuple[str, str] | None, str, tuple[str, ...]]:
    """What one reading of the project's files answers for: a directory, the ecosystem whose sources count, and the
    packages whose names may be spelled in several ways."""
    component = seen.components[purl]
    return item["in"], at, component["ecosystem"], tuple(sorted({component["name"], *checks.owners_of(brought_in(component))})) \
        if component["ecosystem"] == "pypi" else ()


def _read_project(seen: Seen, files: set[tuple[str, str | None]]):
    """The project's files, each once for all that the reviews cite: first those with a cited line, which are then known to the
    searches."""
    for item, purl, at in seen.absences:
        if purl in seen.components:
            seen.project.expect([item["absent"]], _place(seen, item, purl, at)[3])
    for file, at in sorted(files, key=lambda cited: (checks.of_a_dependency(cited[0]), cited[0], cited[1] or ())):
        _cited_file(seen, file, at)


def _look_for(seen: Seen) -> dict[tuple, tuple[set[str], Counter, bool] | Exception]:
    """What becomes of the names that all these reviews say are absent."""
    asked: dict[tuple, set[str]] = {}
    for item, purl, at in seen.absences:
        if purl in seen.components:
            asked.setdefault(_place(seen, item, purl, at), set()).add(item["absent"])
    found: dict = {}
    for key, names in asked.items():
        place, at, ecosystem, packages = key
        try:
            found[key] = seen.project.occurring(names, packages, None if place == ", ".join(seen.project.names) else place, ecosystem, at)
        except checks.EvidenceError as error:
            found[key] = _why_not(error, "the directory is no longer there")
    return found


# ---- a fact -----------------------------------------------------------------------------------------------

def _facts(seen: Seen) -> tuple[list[tuple[str, facts.RawFact]], list[list]]:
    """The facts of the scan, and the classes and files of the application that could not be read for them."""
    store = seen.code()

    key = seen.scan, "facts"
    if key not in seen.known:
        unread: list[tuple[str, str]] = []
        try:
            found = facts.compute_facts(store, seen.result, unread)
        except codestore.StoreError:
            raise CannotTell("a configuration file cannot be read") from None
        unread += [(left["unit"], left["name"]) for left in store.left_out
                   if left["kind"] in ("class", "resource") and store.units.get(left["unit"], {}).get("application") is not False]
        seen.known[key] = found, sorted([_unread_of(store, unit), name] for unit, name in unread)
    return seen.known[key]


def _fact_digest(seen: Seen, fact: facts.RawFact) -> str:
    key = _file_of(seen, fact)
    layout = _layout(seen, key) if key else None
    return digest(fact.kind, fact.location_kind, fact.internal_class, _unnumbered(fact.method), fact.descriptor, fact.field,
                  key and seen.store.resources[key]["path"], [[name, value] for name, value in fact.details if name != "note"],
                  layout.place(fact.line - 1) if layout and fact.line else None)


def _file_of(seen: Seen, fact: facts.RawFact) -> str | None:
    keys = seen.store.resource_keys(fact.resource) if fact.resource else ()
    return keys[0] if len(keys) == 1 else None


def _alike(seen: Seen, found: list, told: str) -> list[str | None]:
    """The jar or folder of each fact that says the same."""
    def digests():
        return [(_fact_digest(seen, fact), fact.unit or (key := _file_of(seen, fact)) and seen.store.resources[key]["unit"])
                for _, fact in found]
    return [unit for said, unit in seen.once("facts", digests) if said == told]


def _take_fact(seen: Seen, item: dict, _record: dict) -> dict:
    found, unread = _facts(seen)
    cited = next((fact for name, fact in found if name == item["fact"]), None)
    if cited is None:
        raise Meanwhile
    told = _fact_digest(seen, cited)
    units = _alike(seen, found, told)
    key = _file_of(seen, cited)
    unit = cited.unit or key and seen.store.resources[key]["unit"]
    return {"fact": told, "times": len(units), **({"in_unit": units.count(unit), "unit": _identity(seen, unit)} if unit else {}),
            **({"unread": unread} if ("found", False) in cited.details else {})}


def _compare_fact(seen: Seen, _item: dict, was: dict, _record: dict):
    found, unread = _facts(seen)
    there = _alike(seen, found, was["fact"])
    if len(there) != was["times"]:
        raise Differs("the fact is not the same any more")
    if "unit" in was:
        units, certain = _now(seen, was["unit"])
        if not units and was["in_unit"] == was["times"] and len(set(there)) == 1:
            units = there[:1]       # in a jar of another name, and in no other before and after

        def check(unit):
            if there.count(unit) != was["in_unit"]:
                raise Differs("the fact is not one of the same jar or folder any more")
        if not units:
            raise Differs("the jar or folder of the fact is no longer there")
        _in_each(units, certain, check)
    if "unread" in was and not _same_unread(unread, was["unread"]):
        raise CannotTell("some of the application's classes or files could not be read, and what is not found may be in them")


# ---- a search --------------------------------------------------------------------------------------------

def _take_search(seen: Seen, item: dict, _record: dict) -> dict:
    store = seen.code()
    asked, level = item["search"], item["access"]
    unit = asked.get("unit")
    answer = _searched(seen, asked["kind"], asked["query"], unit, level)
    of_one = bool(unit) and unit != codesearch.LIBRARIES
    if answer.kind == "script":
        return _of_a_script({**_found_in_scripts(seen, answer), "gaps": _gaps(store, answer),
                             **({"place": _tree(seen).identity(answer.place)} if of_one else {})})
    pieces = _in_pieces(store, asked["query"]) if level == "masked" else None
    found = {key: value for key, value in _found(seen, answer, of_one).items() if key != "of"}
    return {**found, "gaps": _gaps(store, answer), **({"query": pieces} if pieces else {}),
            **({"unit": _identity(seen, answer.units[0])} if of_one else {})}


def _compare_search(seen: Seen, item: dict, was: dict, _record: dict):
    store = seen.code()
    if item.get("version") != codesearch.VERSION:
        raise CannotTell("another version of binwitness made the search, which searches in another way")
    asked, level = item["search"], item["access"]
    if asked["kind"] == "script" and store.scripts is None:
        raise CannotTell(NO_SCRIPTS)
    if "place" in was:
        return _in_each_place(seen, was["place"], "the file or folder that was searched is no longer there",
                              lambda place: _same_answer(seen, item, was, asked["query"], place))
    query = _as_masked(store, was["query"]) if "query" in was else asked["query"]
    if "unit" not in was:
        return _same_answer(seen, item, was, query, asked.get("unit"))
    units, certain = _now(seen, was["unit"])
    if not units:
        if _lacks_a_jar(store):
            raise CannotTell("the jar that was searched is not in the code store, which lacks some of what was scanned")
        raise Differs("the jar or folder that was searched is no longer there")
    _in_each(units, certain, lambda unit: _same_answer(
        seen, item, was, query, unit if level == "full" or store.units[unit].get("published")
        else store.masker.scrub_text(store.unit_name(unit))))


def _same_answer(seen: Seen, item: dict, was: dict, query: str, unit: str | None):
    store = seen.store
    try:
        answer = _searched(seen, item["search"]["kind"], query, unit, item["access"])
    except codesearch.NotPublic:
        raise CannotTell("the search is not offered any more at the access it was made with") from None
    except codesearch.SearchRefused:
        if _lacks_a_jar(store):
            raise CannotTell("the code store lacks a jar, and what was searched for may be in it") from None
        raise Differs("what was searched for is no longer there") from None
    if answer.found and not item["found"]:
        raise Differs("the search now finds something")
    now = _found_in_scripts(seen, answer) if answer.kind == "script" else _found(seen, answer, "unit" in was)
    gaps = _gaps(store, answer)
    more, less = _more_and_less(now, was)
    same_read = gaps == was["gaps"] or not gaps and not was["gaps"]
    try:
        if more or less:
            raise Differs("the search finds something else" if answer.found else "the search no longer finds anything")
        if "where" in was and not set(now["where"]) & set(was["where"]):
            if now["beside"] is None or now["beside"] != was["beside"]:
                raise CannotTell(WHICH_ONE)
            raise Differs("the search finds the same in another file")
        for identity, hits in was["apart"]:
            units, certain = _now(seen, identity)

            def check(one, hits=hits):
                if now["of"].get(one, digest([])) != hits:
                    raise Differs("the search finds something else in one of the jars")
            if not units and hits != digest([]):
                raise Differs("one of the jars that the search found something in is no longer there")
            _in_each(units, certain, check)
    except Differs:
        # What could not be read, now or then, may be the difference.
        if same_read or more and not was["gaps"] or less and not gaps:
            raise
        raise CannotTell(NOT_ALL_READ) from None
    if gaps and not _same_unread(gaps, was["gaps"]):
        raise CannotTell(NOT_ALL_READ)


def _searched(seen: Seen, kind: str, query: str, unit: str | None, level: str) -> codesearch.Answer:
    if seen.until - time.monotonic() < seen.slowest:
        raise NoTime        # one that is stopped half-way would have to begin again; the first of a call is always made
    began = time.monotonic()

    def waited(seconds: float):     # for the searches of other calls, which is not time that this one has had
        nonlocal began
        began += seconds
        seen.until += seconds
    try:
        answer = codesearch.search(seen.store, kind, query, unit, level, waited=waited)
    except codestore.StoreError:
        raise CannotTell("the code store cannot be read") from None
    seen.slowest = max(seen.slowest, time.monotonic() - began)
    if answer.late:
        if (key := ("late", seen.scan, kind, query, unit, level)) not in seen.known:
            seen.known[key] = None      # this once the machine may have been busy
            raise NoTime
        raise CannotTell("the search takes longer than one may")
    return answer


def _in_pieces(store: codestore.CodeStore, query: str) -> list | None:
    """The query with the names that its stand-ins are for, which another scan numbers in another way: a setting's in a list
    of its own; None where it has none."""
    pieces, of_names = [], False
    for number, piece in enumerate(_SETTING.split(query)):
        try:
            if number % 2:
                pieces.append([store.masker.unscrub_text(piece.upper())])
                of_names = True
                continue
            plain = store.masker.unscrub_text(piece)
        except masking.UnknownToken:
            pieces.append(piece)
            continue
        if plain != piece and store.masker.scrub_text(plain) != piece:
            raise CannotTell("the search is of a stand-in for a name, which another scan numbers in another way")
        pieces.append(plain)
        of_names = of_names or plain != piece
    return pieces if of_names else None


def _as_masked(store: codestore.CodeStore, pieces: list) -> str:
    return "".join(store.masker.scrub_text(piece) if isinstance(piece, str)
                   else store.masker.config_keys.get(piece[0]) or store.masker.scrub_text(piece[0]) for piece in pieces)


def _gaps(store: codestore.CodeStore, answer: codesearch.Answer) -> list[list]:
    """What was not read, each after what it is known again by. That the masked view leaves out names is so each time."""
    return sorted([_unread_of(store, unit, why), why, number] for (unit, why), number in answer.gaps.items()
                  if why != codesearch.MASKED_VIEW)


def _unread_of(store: codestore.CodeStore, unit: str, why: str = "") -> str:
    """The jar's SHA-1: the same jar has the same in what could not be read of it. Of a folder nothing says so, unless the
    bytes are there and only their encoding is not known."""
    if why.endswith(codesearch.NOT_HELD):
        return "outside"            # of a class that the delivery does not have, neither then nor now
    if why == codesearch.NOT_DECODED:
        return digest(sorted([store.resources[key]["path"], _whole(store, key)] for key in store.undecoded
                             if store.resources[key]["unit"] == unit))
    return store.units.get(unit, {}).get("sha1") or ""


def _same_unread(now: list[list], then: list[list]) -> bool:
    return now == then and all(known_by for known_by, *_ in now)


def _found(seen: Seen, answer: codesearch.Answer, of_one: bool) -> dict:
    """What a search found, told by what it is and which jar it is in, and not by where in the file it stands."""
    hits: list[tuple[str, str]] = []
    for hit in answer.hits:
        jar = _label(seen.store, hit["unit"])
        jar = jar.partition("!/")[2] if of_one else _plain(jar)
        if "resource" in hit and "line" in hit:
            layout = _layout(seen, hit["resource"])
            path = seen.store.resources[hit["resource"]]["path"]
            told = [path, *(layout.place(hit["line"] - 1) if layout else (_whole(seen.store, hit["resource"]),))]
        else:
            told = {key: _unnumbered(value) if key == "method" else value for key, value in hit.items()
                    if key not in ("unit", "at", "line", "entry", "rank", "flags", "resource")}
        hits.append((hit["unit"], digest(jar, json.dumps(told, sort_keys=True, default=sorted))[:16]))
    of: dict[str, list[str]] = {}
    for unit, told in hits:
        of.setdefault(unit, []).append(told)
    told_of = {unit: digest(sorted(told)) for unit, told in of.items()}
    apart = {}
    if not of_one:
        for unit in of:
            alike = _of_plain_name(seen, _label(seen.store, unit))
            if len({told_of.get(one) for one in alike}) > 1:
                apart |= {one: told_of.get(one, digest([])) for one in alike}
    # A class of which it is not known whether it is related may be what the search is of.
    every = sorted([*(told for _, told in hits), *(digest("may be related", name)[:16] for name in answer.unresolved)])
    return {"count": len(every), "all": digest(every, sorted(told_of.values())), "each": every if len(every) <= HITS_KEPT else None,
            "apart": sorted(([_identity(seen, unit), told] for unit, told in apart.items()), key=json.dumps), "of": told_of}


def _found_in_scripts(seen: Seen, answer: codesearch.Answer) -> dict:
    """What a search of the scripts and pages found: each hit with what its line has around it, and the file that has it."""
    every, starts, tree = [], {}, _tree(seen)
    for hit in answer.hits:
        content = seen.store.scripts[hit["script"]]["content"]
        if content not in starts:
            starts[content] = pages.LineStarts(seen.store.page_text(hit["script"])[0])
        every.append(digest(_plain(_inside(seen, hit["script"])),
                            starts[content].around(hit["line"], hit["character"], len(answer.query)))[:16])
    every.sort()
    after = _inside(seen, answer.place)
    places = sorted({_inside(seen, hit["script"]) for hit in answer.hits})
    told = [tree.without_versions(place, after) for place in places]
    places = [place[len(after):] for place in places]
    beside = sorted(json.dumps(one) for _, others in told for one in others)
    return {"count": len(every), "all": digest(every), "each": every if len(every) <= HITS_KEPT else None, "apart": [], "of": {},
            # The same as they were, or but for versions that make no two of them one: then it is the same files that have the hits.
            "where": [digest(places), digest(sorted(place for place, _ in told))], "beside": digest(beside) if beside else None}


def _more_and_less(now: dict, was: dict) -> tuple[bool, bool]:
    """Whether a search finds what it did not find before, and whether it no longer finds what it did."""
    if now["all"] == was["all"]:
        return False, False
    if now["each"] is None or was["each"] is None or now["each"] == was["each"]:
        # Of so many only the number is kept: as many others are more and less. So are the same that lie elsewhere.
        return now["count"] >= was["count"], now["count"] <= was["count"]
    return bool(Counter(now["each"]) - Counter(was["each"])), bool(Counter(was["each"]) - Counter(now["each"]))


def _unnumbered(method: str | None) -> str | None:
    """The name of a method without the number that a compiler gives the bodies of lambdas."""
    return _NUMBERED.sub("$", method) if method else method


# ---- the advisory, and the scan's flags -------------------------------------------------------------------

def _take_record(seen: Seen, item: dict, record: dict) -> dict:
    said, all_here = _texts(seen, record)
    if not (found := _saying(said, item["text"])):
        raise CannotTell("what the review quotes is not in the advisory's text on this machine" if all_here else NO_RECORD)
    return {"in": found}


def _compare_record(seen: Seen, item: dict, was: dict, record: dict):
    """Each text that said it still has to: one that takes it back counts, whatever the others say."""
    said, all_here = _texts(seen, record)
    found, not_here = _saying(said, item["text"]), False
    for source, told in was["in"].items():
        if source not in said:          # the finding has another advisory now
            gone, untold = told not in found.values(), not all_here
        else:
            gone, untold = source not in found, said[source] is None
            if not gone and found[source] != told:
                raise Differs("the advisory's text around the quote is not the same")
        if gone and not untold:
            raise Differs("the advisory no longer says it")
        not_here = not_here or gone
    if not_here:
        raise CannotTell(NO_RECORD)


def _texts(seen: Seen, record: dict) -> tuple[dict[str, list[str] | None], bool]:
    """What the record says, by the text that says it, None for an advisory that is not on this machine; and whether all are.
    The scan's own copy of an advisory's summary is none of them: it is as old as the scan."""
    entry, pair = seen.pair(record)
    if record.get("kind", "finding") == "candidate":
        return {"the scan": checks.said_by_nvd(entry, pair)}, True
    component = seen.components[record["component"]]
    said: dict[str, list[str] | None] = {"the scan": list(pair.get("fixed") or [])}
    for one in entry.get("osv_ids") or [entry["id"]]:
        advisory = seen.once(("advisory", one, component["ecosystem"], component["name"]),
                             lambda one=one: seen.advisories(one, component["ecosystem"], component["name"]))
        said[one] = None if advisory is None else [
            advisory.get("summary") or "", advisory.get("details") or "",
            *(reference.get("url") or "" for reference in advisory.get("references") or ())]
    return said, None not in said.values()


def _saying(said: dict[str, list[str] | None], quote: str) -> dict[str, str]:
    """The texts that hold a quote, each with a digest of its paragraphs that do."""
    return {source: digest(found) for source, texts in said.items() if texts and (found := _paragraphs(texts, quote))}


def _paragraphs(texts: list[str], quote: str) -> list[str]:
    """Those that hold the quote; where it runs over several, the whole text."""
    found = set()
    for text in texts:
        if quote in (whole := checks.quoted(text)):
            holding = [told for one in re.split(r"\n\s*\n", text) if quote in (told := checks.quoted(one))]
            found.update(holding or [whole])
    return sorted(found)


def _take_flag(_seen: Seen, _item: dict, _record: dict) -> dict:
    return {}


def _compare_flag(seen: Seen, item: dict, _was: dict, record: dict):
    _, pair = seen.pair(record)
    if item["flag"] not in checks.flags_of_pair(record.get("kind", "finding"), pair, seen.components[record["component"]]):
        raise Differs("the scan no longer flags it so")


def _unknown(*_):
    raise CannotTell("this version does not know evidence of this kind")


# What a scan does not decide: it can be another while the scan is the same.
_OF_THE_FILES = frozenset({"file", "absent"})
_LIVE = _OF_THE_FILES | {"record"}
_OF_THE_STORE = frozenset({"class", "resource", "fact", "search"})
_NOT_ALWAYS_TOLD = frozenset({"evidence", "reached_total", "reached_digest"})
_TAKE = {"class": _take_method, "resource": _take_resource, "fact": _take_fact, "search": _take_search, "file": _take_file,
         "absent": _take_absent, "record": _take_record, "flag": _take_flag, "unknown": _unknown}
_COMPARE = {"class": _compare_method, "resource": _compare_resource, "fact": _compare_fact, "search": _compare_search,
            "file": _compare_file, "absent": _compare_absent, "record": _compare_record, "flag": _compare_flag, "unknown": _unknown}
