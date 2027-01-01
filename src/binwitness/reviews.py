"""Stored review records (SPEC section 9), their export, and local disclosure logging (SPEC section 10).

Both files live next to ``binwitness.json`` inside ``<scan dir>``:
- ``reviews.json`` — append-only, atomically written, locked against concurrent calls.
- ``disclosures.jsonl`` — append-only JSON Lines log of every code/resource/facts response.

Neither file is ever sent anywhere.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover (non-POSIX)
    fcntl = None  # type: ignore[assignment]
    import msvcrt

from . import basis, codesearch, codestore, evidence as checks, facts, masking, pages, reachability
from .nvd import flags_of
from .output import _Sheet
from .tree import brought_in
from .wording import lines_shown

REVIEWS_FORMAT = 2                  # 1, of binwitness 1.12.0 and before, has no "basis"
WRITTEN = ("id", "time", "vuln_id", "component", "aspect", "verdict", "reason")  # in every review, as text
# in some, as text, and what else there is: nothing but these is shown of what the file has
ALSO_WRITTEN = ("kind", "recheck_of", "missing", "reason_resolved", "assumes", "assumes_resolved", "access", "server_access", "caution")
SHOWN = (*WRITTEN, *ALSO_WRITTEN, "evidence", "client")
REVIEWS_FILENAME = "reviews.json"
ONLY_QUOTED = ("only advisory quotes or flags were cited: a product or platform name alone does not justify a no, check whether "
               "the evidence rules out the aspect under review")
DISCLOSURES_FILENAME = "disclosures.jsonl"

# "applies" asks whether the record is about this component at this version at all: the question of a candidate, and
# of a finding whose advisory gives no upper bound.
ASPECTS = ("call", "input", "configuration", "applies")
VERDICTS = ("yes", "no", "unsure")
# What an answer of unsure lacks: a person who goes through them can then ask for it.
MISSING = {"deployment": "deployment information", "unreadable": "content that could not be read", "advisory": "clear advisory",
           "other": "something else"}
REASON_MAX_CHARS = 2000
ASSUMES_MAX_CHARS = 500
HINT = ("say with missing what would settle it (deployment, unreadable, advisory or other), and with assumes the condition of the "
        "deployment that it hangs on: answer again with them")
EVIDENCE_MAX_ITEMS = 50
LOCK_SECONDS = 60
EVIDENCE_KINDS = ("{class, method[, descriptor, at, unit]}, {fact}, {resource, line[, text]}, {search, found}, {file, line, text}, "
                  "{absent[, in]}, {record, text}, or {flag}")

_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[Path, threading.Lock] = {}

_TOKEN_CLASS_MEMBER = re.compile(r"\b(C[1-9][0-9]*)\.([mf][1-9][0-9]*)\b")
_TOKEN_JAR = re.compile(r"\bJ[1-9][0-9]*\.[A-Za-z0-9]+\b")
_TOKEN_RES = re.compile(r"\bR[1-9][0-9]*\.[A-Za-z0-9]+\b")
_TOKEN_SIMPLE = re.compile(r"\b[CPK][1-9][0-9]*\b")


class ReviewError(ValueError):
    """Raised when a review fails validation or cannot be persisted."""


class RefusedAtFull(ReviewError):
    """Raised only where nothing is masked: its words need not be among those that a masked answer may have."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _thread_lock_for(path: Path) -> threading.Lock:
    resolved = path.resolve()
    with _LOCKS_GUARD:
        lock = _PATH_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[resolved] = lock
        return lock


@contextmanager
def _locked_file(lock_path: Path):
    tlock = _thread_lock_for(lock_path)
    with tlock:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as handle:
            _lock(handle)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                else:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def _lock(handle):
    """Wait until no other process has the file."""
    if fcntl is not None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        return
    until = time.monotonic() + LOCK_SECONDS
    while True:
        handle.seek(0)
        try:
            return msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            if time.monotonic() > until:
                raise ReviewError("another process keeps the reviews of this scan locked; try again") from None
            time.sleep(0.02)


def resolve_reason_tokens(reason: str, masker: masking.Masker | None) -> str:
    """Best-effort local copy of ``reason`` with known masking tokens replaced by real names.

    Unlike argument unscrubbing, unknown token-looking prose (e.g. ``C4`` or ``P2``) is left intact
    so free-form notes never fail to save.
    """
    if masker is None or not reason:
        return reason

    def _repl_member(match: re.Match) -> str:
        c_tok, mem_tok = match.group(1), match.group(2)
        real_cls = masker._rev_classes.get(c_tok)
        if real_cls is None:
            return match.group(0)
        if mem_tok.startswith("m"):
            real_mem = (masker._rev_methods.get(real_cls) or {}).get(mem_tok)
        else:
            real_mem = (masker._rev_fields.get(real_cls) or {}).get(mem_tok)
        if real_mem is None:
            return f"{real_cls.replace('/', '.')}.{mem_tok}"
        return f"{real_cls.replace('/', '.')}.{real_mem}"

    out = _TOKEN_CLASS_MEMBER.sub(_repl_member, reason)
    out = _TOKEN_JAR.sub(lambda m: masker._rev_jars.get(m.group(0), m.group(0)), out)
    out = _TOKEN_RES.sub(lambda m: masker._rev_resources.get(m.group(0), m.group(0)), out)

    def _repl_simple(match: re.Match) -> str:
        tok = match.group(0)
        ch = tok[0]
        if ch == "C" and tok in masker._rev_classes:
            return masker._rev_classes[tok].replace("/", ".")
        if ch == "P" and tok in masker._rev_packages:
            return masker._rev_packages[tok].replace("/", ".")
        if ch == "K" and tok in masker._rev_config_keys:
            return masker._rev_config_keys[tok]
        return tok

    return _TOKEN_SIMPLE.sub(_repl_simple, out)


# ---- evidence validation --------------------------------------------------------------------------------

@dataclass
class Judged:
    """What a review is about, for the evidence that does not come from the code store."""
    component: dict
    aspect: str
    project: checks.Project
    texts: Callable[[str], list[str]]  # what the record of a finding says; asked for only when it is quoted
    ids: dict[str, str]                # every id a finding goes by, in capitals, to its own
    flags: list[str] = field(default_factory=list)  # those all of the findings have
    caution: str | None = None         # what the evidence leaves open, set by the validation


_ACCESS_ORDER = ("none", "library", "masked", "full")


def _level_rank(level: str) -> int:
    return _ACCESS_ORDER.index(level)


def validate_and_resolve_evidence(
    evidence: list[dict[str, Any]],
    *,
    verdict: str,
    effective_access: str,
    scrub: bool,
    store: codestore.CodeStore | None,
    result: dict[str, Any],
    judged: Judged,
) -> list[dict[str, Any]]:
    """Validate every evidence item against ``store`` and ``effective_access`` and return resolved real-name items.

    Refuses the entire review (raising :class:`ReviewError`) if any item is malformed, does not resolve,
    or cites information that ``effective_access`` could not have shown.
    """
    if not isinstance(evidence, list):
        raise ReviewError("evidence must be a list of evidence objects")
    if verdict in ("yes", "no") and not evidence:
        raise ReviewError(f"verdict {verdict!r} requires at least one evidence item")
    if not evidence:
        return []
    if len(evidence) > EVIDENCE_MAX_ITEMS:
        raise ReviewError(f"evidence has {len(evidence)} items; maximum is {EVIDENCE_MAX_ITEMS}")

    masker = store.masker if (scrub and store is not None) else None
    fact_ids: set[str] | None = None
    resolved: list[dict[str, Any]] = []
    absences: list[int] = []

    for idx, item in enumerate(evidence):
        if not isinstance(item, dict) or not item:
            raise ReviewError(f"evidence[{idx}] must be a non-empty object")
        keys = set(item.keys())

        if keys & {"file", "absent", "record", "flag"}:
            if scrub and keys & {"file", "absent"}:
                raise ReviewError(f"evidence[{idx}] names the project's own files, which masked access keeps from the "
                                  f"client")
            try:
                if "absent" in keys:
                    absences.append(idx)
                    resolved.append(item)
                else:
                    resolved.append(judged.project.line(item, effective_access == "full") if "file" in keys
                                    else checks.record(item, judged.texts, judged.ids) if "record" in keys
                                    else checks.flag(item, judged.flags))
            except checks.EvidenceError as error:
                raise ReviewError(f"evidence[{idx}]: {error}") from None
            continue
        if store is None:
            raise ReviewError("this scan has no code store, so evidence cannot be verified; rescan with --keep-code. "
                              "A line of the project's files, a name absent from them, the record's text and the "
                              "scan's flags can be cited without one")

        # 1. Fact evidence: {"fact": "F3"}
        if "fact" in keys:
            if keys != {"fact"}:
                extra = sorted(keys - {"fact"})
                raise ReviewError(f"evidence[{idx}] fact item has unexpected keys: {', '.join(extra)}")
            if _level_rank(effective_access) < _level_rank("library"):
                raise ReviewError(
                    f"evidence[{idx}] cites a fact, which requires code access 'library' or higher "
                    f"(effective is {effective_access!r}; enable with --code-access)"
                )
            fid = item["fact"]
            if not isinstance(fid, str) or not fid.strip():
                raise ReviewError(f"evidence[{idx}].fact must be a non-empty fact id such as 'F1'")
            fid = fid.strip()
            if fact_ids is None:
                fact_ids = {f_id for f_id, _ in facts.compute_facts(store, result)}
            if fid not in fact_ids:
                raise ReviewError(f"evidence[{idx}] fact {fid!r} does not exist in this scan")
            resolved.append({"fact": fid})
            continue

        # 2. Resource evidence: {"resource": "...", "line": N}, with "text" of a script or a page
        if keys == {"resource", "line", "text"} or keys == {"resource", "line"} and effective_access == "full" \
                and _is_script(store, item["resource"]):
            resolved.append(_quoted_script(store, item, effective_access, idx))
            continue
        if "resource" in keys:
            allowed = {"resource", "line"}
            if not keys.issubset(allowed) or "line" not in keys:
                raise ReviewError(f"evidence[{idx}] resource item requires exactly 'resource' and 'line'")
            if _level_rank(effective_access) < _level_rank("masked"):
                raise ReviewError(
                    f"evidence[{idx}] cites a resource, which requires code access 'masked' or higher "
                    f"(effective is {effective_access!r}; enable with --code-access)"
                )
            res_arg = item["resource"]
            line_arg = item["line"]
            if not isinstance(res_arg, str) or not res_arg.strip():
                raise ReviewError(f"evidence[{idx}].resource must be a non-empty string")
            if isinstance(line_arg, bool) or not isinstance(line_arg, int) or line_arg < 1:
                raise ReviewError(f"evidence[{idx}].line must be a positive integer")
            try:
                real_res = masker.unscrub_resource(res_arg.strip()) if masker else res_arg.strip()
            except masking.UnknownToken as error:
                raise ReviewError(f"evidence[{idx}]: {error}") from None
            res_keys = store.resource_keys(real_res)
            if not res_keys:
                raise ReviewError(f"evidence[{idx}] resource {res_arg!r} is not in this scan's code store")
            if len(res_keys) > 1:
                names = [store.resource_name(key) for key in res_keys]
                shown_names = [masker.mask_resource_name(name) for name in names] if masker else names
                raise ReviewError(f"evidence[{idx}] resource {res_arg!r} is in {len(res_keys)} jars; "
                                  f"cite one of: {', '.join(shown_names)}")
            res_key = res_keys[0]
            logical = store.resource_name(res_key)
            try:
                raw_text = store.read_resource_text(res_key)
            except codestore.StoreError as error:
                raise ReviewError(f"evidence[{idx}]: {error}") from None
            lines = masking.lines_of(raw_text)
            if not lines:
                raise ReviewError(f"evidence[{idx}] resource {res_arg!r} is empty and has no line to cite")
            if line_arg > len(lines):
                raise ReviewError(
                    f"evidence[{idx}] line {line_arg} is out of range for resource {res_arg!r} "
                    f"(1..{len(lines)})"
                )
            if masker and line_arg not in dict(masker.mask_resource_lines(store.resources[res_key]["path"], raw_text)):
                raise ReviewError(f"evidence[{idx}] line {line_arg} of resource {res_arg!r} is not shown at 'masked' access")
            if not lines[line_arg - 1].strip():
                raise ReviewError(f"evidence[{idx}] line {line_arg} of resource {res_arg!r} is empty")
            resolved.append({"resource": logical, "line": line_arg})
            continue

        # 3. Search evidence: {"search": {"kind": "...", "query": "...", "unit"?: "..."}, "found": true|false}
        if "search" in keys:
            resolved.append(_search_again(store, item, effective_access, idx))
            continue

        # 4. Class / method evidence: {"class": "...", "method": "...", "descriptor"?: "...", "at"?: N, "unit"?: "..."}
        if "class" in keys:
            allowed = {"class", "method", "descriptor", "at", "unit"}
            if not keys.issubset(allowed) or "method" not in keys:
                raise ReviewError(
                    f"evidence[{idx}] code item requires 'class' and 'method' (optional: 'descriptor', 'at', 'unit')"
                )
            cls_arg = item["class"]
            method_arg = item["method"]
            desc_arg = item.get("descriptor")
            at_arg = item.get("at")
            unit_arg = item.get("unit")
            if unit_arg is not None and (not isinstance(unit_arg, str) or not unit_arg.strip()):
                raise ReviewError(f"evidence[{idx}].unit must be a non-empty string when given")
            if not isinstance(cls_arg, str) or not cls_arg.strip():
                raise ReviewError(f"evidence[{idx}].class must be a non-empty string")
            if not isinstance(method_arg, str) or not method_arg.strip():
                raise ReviewError(f"evidence[{idx}].method must be a non-empty string")
            if desc_arg is not None and (not isinstance(desc_arg, str) or not desc_arg.strip()):
                raise ReviewError(f"evidence[{idx}].descriptor must be a non-empty string when given")
            if at_arg is not None and (isinstance(at_arg, bool) or not isinstance(at_arg, int) or at_arg < 0):
                raise ReviewError(f"evidence[{idx}].at must be a non-negative integer instruction offset")

            try:
                real_internal = masker.unscrub_class(cls_arg.strip()) if masker else cls_arg.strip().replace(".", "/")
            except masking.UnknownToken as error:
                raise ReviewError(f"evidence[{idx}]: {error}") from None

            uid = _resolve_allowed_unit(store, real_internal, effective_access, idx, unit_arg, masker)
            named = method_arg.strip()
            try:
                if masker:
                    masker.unscrub_method(real_internal, named)     # refuses a token there is not
                real_desc = (
                    masker.unscrub_descriptor(desc_arg.strip()) if (masker and desc_arg is not None)
                    else (desc_arg.strip() if desc_arg is not None else None)
                )
            except masking.UnknownToken as error:
                raise ReviewError(f"evidence[{idx}]: {error}") from None

            try:
                parsed = store.disassemble(uid, real_internal)
            except codestore.StoreError as error:
                raise ReviewError(f"evidence[{idx}]: {error}") from None

            same_name = [m for m in parsed.methods
                         if (masker.mask_method_name(real_internal, m.name, m.flags) if masker else m.name) == named]
            matched = [m for m in same_name if real_desc is None or m.descriptor == real_desc]
            if not matched:
                if same_name:
                    raise ReviewError(
                        f"evidence[{idx}] no overload of {method_arg!r} with descriptor {desc_arg!r} in {cls_arg!r}"
                    )
                raise ReviewError(f"evidence[{idx}] method {method_arg!r} does not exist in {cls_arg!r}")

            if at_arg is not None:
                with_offset = [m for m in matched if any(ins.offset == at_arg for ins in m.instructions)]
                if not with_offset:
                    raise ReviewError(
                        f"evidence[{idx}] offset {at_arg} is not an instruction offset in {cls_arg!r}.{method_arg}"
                    )

            out_item: dict[str, Any] = {
                "class": real_internal.replace("/", "."),
                "method": matched[0].name,
            }
            if real_desc is not None:
                out_item["descriptor"] = real_desc
            if at_arg is not None:
                out_item["at"] = at_arg
            out_item["unit"] = store.unit_name(uid)
            resolved.append(out_item)
            continue

        raise ReviewError(f"evidence[{idx}] must be one of {EVIDENCE_KINDS}")

    # After the rest: a search reads the whole project, for all the names at once.
    ways = brought_in(judged.component)
    try:
        if absences:
            for idx, answer in zip(absences, judged.project.absent([evidence[i] for i in absences], judged.component,
                                                                   effective_access == "full", checks.owners_of(ways))):
                resolved[idx] = answer
        if verdict == "no" and judged.aspect == "call":
            judged.caution = checks.left_open(resolved, judged.component, ways, judged.project.names)
    except checks.EvidenceError as error:
        raise ReviewError(str(error)) from None
    if any("unconfirmed" in item for item in resolved):
        judged.caution = "; ".join(filter(None, (judged.caution, judged.project.why_unconfirmed())))
    nothing = [item for item in resolved if item.get("found") is False]
    if verdict == "no" and nothing:
        blind = "; ".join(dict.fromkeys(f"a search of kind {item['search']['kind']} does not see "
                                        f"{codesearch.CANNOT_SEE[item['search']['kind']]}" for item in nothing))
        for told in dict.fromkeys(codesearch.other_files_told(item.get("other_files") or {}) for item in nothing):
            blind += f"; {told}" if told else ""
        judged.caution = f"{judged.caution}; {blind}" if judged.caution else blind
    return resolved


def _is_script(store: codestore.CodeStore, name: Any) -> bool:
    return isinstance(name, str) and not store.resource_keys(name) and bool(store.pages_named(name))


def _quoted_script(store: codestore.CodeStore, item: dict[str, Any], effective: str, idx: int) -> dict[str, Any]:
    """A part of a line of a script or a page of the code store, by the file's whole place."""
    if effective != "full":
        # Before anything is looked up: whether there is such a file is not told.
        raise ReviewError(f"evidence[{idx}] item with 'resource' and 'text' requires code access 'full' (effective is {effective!r}; "
                          f"enable with --code-access)")
    name, line = item["resource"], item["line"]
    if not isinstance(name, str) or not name.strip():
        raise ReviewError(f"evidence[{idx}].resource must be a non-empty string")
    if isinstance(line, bool) or not isinstance(line, int) or line < 1:
        raise ReviewError(f"evidence[{idx}].line must be a positive integer")
    if store.resource_keys(name):
        raise RefusedAtFull(f"evidence[{idx}] resource {name!r} is a configuration file, whose lines are cited without text")
    if store.scripts is None:
        raise RefusedAtFull(f"evidence[{idx}]: {codesearch.NO_SCRIPTS}")
    places = store.pages_named(name)
    if not places:
        raise ReviewError(f"evidence[{idx}] resource {name!r} is not in this scan's code store")
    if len(places) > 1:
        raise RefusedAtFull(f"evidence[{idx}] resource {name!r} is in {len(places)} places; cite one of: {codesearch.some(places)}")
    if "text" not in item:
        raise RefusedAtFull(f"evidence[{idx}] resource {name!r} is a script or a page: quote with text a part of the line")
    try:
        checks.check_part(places[0], masking.lines_of(store.page_text(places[0])[0]), line, item["text"])
    except (checks.EvidenceError, codestore.StoreError) as error:
        raise ReviewError(f"evidence[{idx}]: {error}") from None
    return {"resource": places[0], "line": line, "text": item["text"]}


# What a file of the project says in words is no more than what an advisory says.
_PROSE = re.compile(r"\.(?:md|markdown|mdx|rst|adoc|asciidoc|txt|text|log)$"
                    r"|(?:^|/)(?:readme|licen[cs]e|copying|notice|changelog|changes|history|authors|contributing)$", re.I)


def is_from_script(component: dict[str, Any]) -> bool:
    """Whether a component was recognised by a script file, and not by a list of packages."""
    return component["ecosystem"] == "npm" and any(at.lower().endswith(pages.SCRIPTS) for at in component.get("locations") or ())


def evidence_for(resolved: list[dict[str, Any]], vuln_id: str, verdict: str, judged: Judged) -> list[dict[str, Any]]:
    """The items that speak of one of the findings judged together: a record is evidence on its own finding only."""
    mine = [item for item in resolved if item.get("record", vuln_id) == vuln_id]
    if verdict in ("yes", "no") and not mine:
        raise ReviewError(f"{vuln_id}: verdict {verdict!r} requires at least one evidence item about it")
    if verdict == "no" and all(item.get("found") is False for item in mine):
        raise ReviewError(f"{vuln_id}: a search that found nothing shows that a thing is not there, not that it is what the flaw "
                          "needs: cite that as well, such as the advisory's sentence ({record, text}) or the library's code")
    if verdict == "no" and judged.aspect != "applies" and is_from_script(judged.component) \
            and not any(item.keys() & {"class", "fact", "resource"} or "file" in item and not _PROSE.search(item["file"]) for item in mine):
        raise ReviewError(f"{vuln_id}: a no about a component that is a file of its own needs at least one line of what is there: "
                          "{resource, line, text}, {resource, line} or {file, line, text}, such as what a search found. The advisory, "
                          "another text about it, a flag, a name that is absent and a search do not show it: answer unsure when none can be cited")
    return mine


def _search_again(store: codestore.CodeStore, item: dict[str, Any], effective: str, idx: int) -> dict[str, Any]:
    """The search a client cites, made here: with what it found, or that it found nothing in all of its scope."""
    asked = item["search"]
    if set(item) != {"search", "found"} or not isinstance(item["found"], bool):
        raise ReviewError(f"evidence[{idx}] search item requires 'search' and 'found', which is true or false")
    if not isinstance(asked, dict) or not {"kind", "query"} <= asked.keys() <= {"kind", "query", "unit"} \
            or not all(isinstance(value, str) for value in asked.values()):
        raise ReviewError(f"evidence[{idx}].search is {{kind, query[, unit]}}, as search_code takes them")
    unit = asked.get("unit", "").strip()
    if _level_rank(effective) < _level_rank("library"):
        raise ReviewError(f"evidence[{idx}] cites a search, which requires code access 'library' or higher "
                          f"(effective is {effective!r}; enable with --code-access)")
    try:
        answer = codesearch.search(store, asked["kind"], asked["query"], unit or None, effective)
    except (codesearch.SearchRefused, codestore.StoreError) as error:
        raise ReviewError(f"evidence[{idx}]: {error}") from None
    if answer.found != item["found"]:
        raise ReviewError(f"evidence[{idx}] says found: {str(item['found']).lower()}, and the search finds "
                          f"{'something' if answer.found else 'nothing'}")
    if not answer.found and not (answer.complete and (answer.classes or answer.files)):
        raise ReviewError(f"evidence[{idx}] says that nothing is found, but the search is not complete: search_code says "
                          f"what it did not read")
    return {"search": {"kind": answer.kind, "query": answer.query, **({"unit": unit} if unit else {})},
            "found": answer.found, "scope": answer.scope, "classes": answer.classes, "files": answer.files,
            **({"other_files": answer.other_files} if answer.other_files else {}), "complete": answer.complete, "access": effective, "version": codesearch.VERSION}


def _resolve_allowed_unit(store: codestore.CodeStore, real_internal: str, effective: str, idx: int,
                          unit: str | None, masker: masking.Masker | None) -> str:
    """Resolve ``real_internal`` in ``store`` if allowed at ``effective``; refuse without acting as an oracle."""
    if _level_rank(effective) < _level_rank("library"):
        raise ReviewError(
            f"evidence[{idx}] cites code, which requires code access 'library' or higher "
            f"(effective is {effective!r}; enable with --code-access)"
        )
    try:
        allowed = codesearch.copies(store, real_internal, effective, unit)
        if unit and unit.strip() and allowed and allowed[0] == codesearch.resolve_units(store, unit, effective)[0]:
            return allowed[0]       # the jar's own copy, and not one beside it for a later Java
        allowed = [one for one in allowed if not store.units[one].get("shadowed")] or allowed
        if len(allowed) > 1 and len({store.read_class_bytes(u, real_internal) for u in allowed}) > 1:
            names = [masker.scrub_text(store.unit_name(u)) if masker else store.unit_name(u) for u in allowed]
            raise ReviewError(f"evidence[{idx}] class is in {len(allowed)} units and not the same in all; cite one of them "
                              f"as unit: {', '.join(names)}")
    except (codesearch.SearchRefused, codestore.StoreError) as error:
        raise ReviewError(f"evidence[{idx}]: {error}") from None
    if allowed:
        return allowed[0]
    if effective == "library":
        raise ReviewError(
            f"evidence[{idx}] class is not available at 'library' access (application classes need 'masked' or 'full')"
        )
    if effective == "masked":
        raise ReviewError(
            f"evidence[{idx}] class is not available at 'masked' access (non-chain application classes need 'full')"
        )
    raise ReviewError(f"evidence[{idx}] class is not in this scan's code store")


# ---- persistence (atomic, append-only, concurrent-safe) -------------------------------------------------

def load_reviews(scan_dir: Path) -> list[dict[str, Any]]:
    path = scan_dir / REVIEWS_FILENAME
    if not path.is_file():
        return []
    lock_path = scan_dir / ".reviews.lock"
    try:
        with _locked_file(lock_path):
            return _read_reviews_unlocked(path)
    except OSError:     # a result that may only be read; the file is replaced as a whole, so that no half of it is ever there
        return _read_reviews_unlocked(path)


def _read_reviews_unlocked(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as error:
        raise ReviewError(f"cannot read {path.name}: {error}") from error
    if isinstance(data, dict) and data.get("format") in (1, REVIEWS_FORMAT) and isinstance(data.get("reviews"), list):
        for number, stored in enumerate(data["reviews"], 1):
            if not _is_review(stored):
                raise ReviewError(f"entry {number} of {path.name} is not a review as binwitness writes them")
        return list(data["reviews"])
    raise ReviewError(f"unsupported {path.name} format")


def _is_review(stored: Any) -> bool:
    return (isinstance(stored, dict) and all(isinstance(stored.get(k), str) for k in WRITTEN)
            and all(isinstance(stored.get(k) or "", str) for k in ALSO_WRITTEN) and isinstance(stored.get("client") or {}, dict)
            and isinstance(stored.get("evidence"), list) and all(isinstance(item, dict) for item in stored["evidence"]))


def append_reviews(scan_dir: Path, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Atomically append review records to ``<scan_dir>/reviews.json``, all or none, and return them as stored."""
    path = scan_dir / REVIEWS_FILENAME
    lock_path = scan_dir / ".reviews.lock"
    with _locked_file(lock_path):
        existing = _read_reviews_unlocked(path)
        latest = latest_answers(existing)
        if any("recheck_of" in fields and latest.get(question(fields)) != fields["recheck_of"] for fields in records):
            raise ReviewError("another answer was written meanwhile: read it, and look again if it is still unsure")
        stored = [{"id": f"R{number}", "time": _utc_now(), **fields}
                  for number, fields in enumerate(records, len(existing) + 1)]
        existing += stored
        payload = {"format": REVIEWS_FORMAT, "reviews": existing}
        tmp = path.with_suffix(f".{secrets.token_hex(8)}.tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n", "utf-8")
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
        return stored


def format_review_for_output(record: dict[str, Any], *, store: codestore.CodeStore | None, level: str, components: Iterable[str],
                             without_store: masking.Masker | None = None, own: bool = False,
                             of_this_scan: bool = False) -> dict[str, Any]:
    """A stored review as a client with ``level`` may see it. One may have been written at another access than its reader has:
    then the names that its reason and its evidence give may not be for the reader. ``without_store`` masks what the result has
    where there is no code store, ``own`` is the writer's answer, ``of_this_scan`` that the store has the names of the scan that was judged, and ``components`` the purls of the present one."""
    out = {key: record[key] for key in SHOWN if key in record}
    marks = [checks.UNCONFIRMED if is_unconfirmed else {} for is_unconfirmed in basis.unconfirmed(record)]
    if level == "full":
        # The text of a line stays in the local file: of a script that the code store has, it is shown.
        return {**out, "evidence": [{**_without_line_text(item), **mark} for item, mark in zip(record["evidence"], marks)]}
    masker = None if level != "masked" else store.masker if store is not None else without_store
    for key in ("reason_resolved", "assumes_resolved"):     # the names behind tokens are what the level keeps from a client
        out.pop(key, None)
    written_at = record.get("server_access")
    # Below "masked" a client knows the names of the project's own files, which "masked" keeps from one.
    other = not own and (written_at != level if level == "masked" else
                         written_at not in _ACCESS_ORDER or _level_rank(written_at) > _level_rank(level))
    if other:
        out |= {key: f"<withheld: not written at {level!r} access>" if level == "masked" else
                f"<withheld: written at a higher access than {level!r}>" for key in ("reason", "assumes") if key in out}
    if level == "masked":
        out["component"] = _component_shown(record["component"], masker, of_this_scan, components) if masker is not None \
            else "<withheld: no code store>"
    if "caution" in out:    # it names packages
        out["caution"] = "<withheld: written at another access>" if other else "<withheld: no code store>" \
            if level == "masked" and store is None else out["caution"] if masker is None else masker.scrub_text(out["caution"]) \
            if of_this_scan else "<withheld: of an earlier scan>"
    out["evidence"] = [{**_evidence_shown(item, store, level), **mark} for item, mark in zip(record["evidence"], marks)]
    return out


def _component_shown(purl: str, masker: masking.Masker, of_this_scan: bool, components: Iterable[str]) -> str:
    """Of a component that this scan does not have, nothing says whether its name is the application's own: unless another
    version of it is here, and is not."""
    def named(one: str) -> str:
        return one.partition("?")[0].rpartition("@")[0]
    if of_this_scan or purl in masker.purls or any(named(one) == named(purl) and one not in masker.purls
                                                   and masker.scrub_text(one) == one for one in components):
        return masker.scrub_text(purl)
    return "<withheld: not in this scan>"


def _without_line_text(item: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in item.items() if key != "text"} if "file" in item else item


def _is_of_script(item: dict[str, Any]) -> bool:
    return "resource" in item and "text" in item


def _evidence_shown(item: dict[str, Any], store: codestore.CodeStore | None, level: str) -> dict[str, Any]:
    """An item of evidence with what ``level`` reads itself of the code, or that it is withheld."""
    if item.keys() & {"fact", "record", "flag"}:
        return item
    if item.keys() & {"file", "absent"}:
        return {"withheld": "names the project's own files"} if level == "masked" else _without_line_text(item)
    if "search" in item:
        asked_at = item.get("access")
        if asked_at not in _ACCESS_ORDER or _level_rank(asked_at) > _level_rank(level):
            return {"search": {"kind": item["search"].get("kind")}, "found": item.get("found"),
                    "withheld": "asked at a higher access"}
        if level == "masked" and store is None:
            return {"withheld": "no code store"}
        # What was asked at this level or below is a public name, a word of the masked view, or a unit's token. The scope of a
        # search in one jar is the jar's name.
        of_one = item["search"].get("unit", codesearch.LIBRARIES) != codesearch.LIBRARIES
        if level != "masked":
            return item
        return {**item, "scope": _unit_shown(item["scope"], store) if of_one else item["scope"]}
    if _is_of_script(item):
        return {"withheld": "needs 'full' access"}
    if store is None:
        return {"withheld": "no code store"}
    if "resource" in item:
        if level != "masked":
            return {"withheld": "needs 'masked' access or higher"}
        unit, separator, path = item["resource"].rpartition("!/")
        if item["resource"] in store.masker.outside:
            return {"resource": store.masker.mask_resource_path(item["resource"]), "line": item["line"]}
        return {"resource": f"{_unit_shown(unit, store)}{separator}{store.masker.mask_resource_path(path)}" if separator
                else store.masker.mask_resource_path(path), "line": item["line"]}
    if "class" in item:
        internal = item["class"].replace(".", "/")
        holding = store.units_holding(internal)
        cited = [unit for unit in holding if "unit" not in item or unit in store.units_named(item["unit"])]
        if not cited or any(_level_rank(store.required_access(unit, internal)) > _level_rank(level) for unit in cited):
            return {"withheld": "code that this access does not read"}
        return _scrub_evidence_class(item, store.masker) if level == "masked" else item
    return {"withheld": "not known to this version"}


def _unit_shown(name: str, store: codestore.CodeStore) -> str:
    """A jar's or folder's name in the masked view. Of one that an earlier scan had, nothing says any more whose it is."""
    return store.masker.scrub_text(name) if store.units_named(name) else "<withheld: not in this scan>"


def _scrub_evidence_class(item: dict[str, Any], masker: masking.Masker) -> dict[str, Any]:
    internal = item["class"].replace(".", "/")
    scrubbed: dict[str, Any] = {
        "class": masker.mask_class(internal, dotted=True),
        "method": masker.mask_method_name(internal, item["method"]),
    }
    if "descriptor" in item:
        scrubbed["descriptor"] = masker.mask_descriptor(item["descriptor"])
    if "at" in item:
        scrubbed["at"] = item["at"]
    if "unit" in item:
        scrubbed["unit"] = masker.scrub_text(item["unit"])
    return scrubbed


# ---- export ---------------------------------------------------------------------------------------------

COLUMNS = ["review", "time", "vulnerability", "kind", "severity", "component", "binwitness says", "question", "verdict",
           "latest", "evidence now", "evidence now because", "cites unconfirmed files", "missing", "assumes", "reason", "evidence", "caution", "recorded by"]


def question(record: dict[str, Any]) -> tuple[str, str, str]:
    return record.get("vuln_id") or "", record.get("component") or "", record.get("aspect") or ""


def latest_answers(stored: list[dict[str, Any]]) -> dict[tuple[str, str, str], str]:
    """The id of the review that answers each question last: it counts, and those before it stay on record."""
    return {question(r): r["id"] for r in stored}


def write_csv(result: dict[str, Any], stored: list[dict[str, Any]], out_dir: Path,
              compared: list[tuple[str, str | None]] | None = None) -> Path:
    """One row per review, beside what the scan itself says of the pair; an earlier answer to a question stays.
    ``compared`` is what basis.compare_all says of them, in their order."""
    last = latest_answers(stored)
    path = out_dir / "reviews.csv"
    out_dir.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = _Sheet(handle)
        writer.writerow(COLUMNS)
        for r, now in zip(stored, compared or [("", None)] * len(stored)):
            kind = r.get("kind", "finding")
            entry, pair = _judged_pair(result, r)
            says = ("not in this result" if pair is None else reachability.brief(pair.get("reachability"))
                    if kind == "finding" else
                    "NVD candidate, a lead for manual review" + "".join(f"; {f}" for f in flags_of(pair)).replace("_", " "))
            client = r.get("client") or {}
            writer.writerow([r["id"], r["time"], r["vuln_id"], kind, entry.get("severity", ""), r["component"], says,
                             r["aspect"], r["verdict"], "yes" if last[question(r)] == r["id"] else "",
                             *(text or "" for text in now), "yes" if any(basis.unconfirmed(r)) else "",
                             _missing_words(r), r.get("assumes_resolved") or r.get("assumes") or "",
                             r.get("reason_resolved") or r["reason"], "; ".join(map(_evidence_text, r["evidence"])),
                             r.get("caution") or "", " ".join(filter(None, (client.get("name"), client.get("version"))))])
    return path


def _missing_words(r: dict[str, Any]) -> str:
    said = r.get("missing")
    return MISSING.get(said, said) if isinstance(said, str) else ""


def _judged_pair(result: dict[str, Any], r: dict[str, Any]) -> tuple[dict, dict | None]:
    """What the result has of the pair a review judges; no pair when a later scan into the directory lost it."""
    entry = (result.get("vulnerabilities" if r.get("kind", "finding") == "finding" else "candidates") or {}).get(r["vuln_id"])
    return entry or {}, ((entry or {}).get("affects") or {}).get(r["component"])


def _evidence_text(item: dict[str, Any]) -> str:
    try:
        return _evidence_words(item)
    except (KeyError, TypeError, AttributeError):  # not as this version writes it
        return json.dumps(item, ensure_ascii=False)


def _evidence_words(item: dict[str, Any]) -> str:
    if "file" in item:
        return f"{item['file']}:{item['line']} {item['text']}"
    if "absent" in item:
        unread = item.get("files_not_read", 0) + item.get("links_not_followed", 0)
        return (f"{item['absent']} is in none of the {item['files_searched']} files searched in {item['in']}"
                + (f" ({unread} not read)" if unread else ""))
    if "record" in item:
        return f"{item['record']} says: {item['text']}"
    if "flag" in item:
        return f"flagged {item['flag'].replace('_', ' ')}"
    if "resource" in item:
        return f"{item['resource']}:{item['line']}" + (f" {item['text']}" if "text" in item else "")
    if "class" in item:
        return (f"{item['class']}.{item['method']}{item.get('descriptor', '')}" + (f" at {item['at']}" if "at" in item else "")
                + (f" in {item['unit']}" if "unit" in item else ""))
    if "search" in item:
        read = " and ".join(f"{item[what]} {what}" for what in ("classes", "files") if item.get(what))
        others = codesearch.other_files_told(item.get("other_files") or {})
        return (f"{'found' if item['found'] else 'not found'}: {item['search']['kind']} {item['search']['query']} "
                f"in {item['scope']} ({read or 'nothing to read'}{f'; {others}' if others else ''})")
    return f"fact {item.get('fact')}"


def render(result: dict[str, Any], stored: list[dict[str, Any]],
           compared: list[tuple[str, str | None]] | None = None) -> str:
    if not stored:
        return "no reviews are recorded for this scan (record_review of the MCP server records them)"
    asked = Counter(question(r) for r in stored)
    last = {question(r): r for r in stored}
    again = sum(1 for n in asked.values() if n > 1)
    lines = [f"{_count(len(stored), 'review')} of {_count(len(asked), 'question')} on "
             f"{_count(len({key[:2] for key in asked}), 'pair')} of a vulnerability and a component"]
    for aspect in ASPECTS:
        found = Counter(r["verdict"] for key, r in last.items() if key[2] == aspect)
        if found:
            lines.append(f"  {aspect:<14}" + ", ".join(f"{v} {found[v]}" for v in VERDICTS if found[v]))
    if lacks := Counter(filter(None, (_missing_words(r) for r in last.values() if r["verdict"] == "unsure"))):
        lines.append("unsure for want of: " + ", ".join(f"{n} {what}" for what, n in lacks.most_common()))
    if again:
        lines.append(f"{_count(again, 'question')} {'was' if again == 1 else 'were'} answered more than once; the latest "
                     f"answer counts here, and the table keeps them all")
    if gone := sum(1 for r in stored if _judged_pair(result, r)[1] is None):
        lines.append(f"{gone} of these reviews {'is' if gone == 1 else 'are'} of pairs that this result does not have (a later "
                     f"scan was written over the one they judged)")
    if compared:
        states = Counter({question(r): state for r, (state, _) in zip(stored, compared)}.values())
        lines.append("what the latest answers cite: " + ", ".join(f"{states[state]} {state.replace('_', ' ')}" for state in (
            basis.CHANGED, basis.NOT_CHECKABLE, basis.UNCHANGED) if states[state]))
        lines.append(basis.ONLY_CITED)
    if number := sum(any(basis.unconfirmed(r)) for r in last.values()):
        lines.append(f"{number} of the latest answers {'cites' if number == 1 else 'cite'} files of the project that are not known to be "
                     f"those that were scanned")
    lines.append("These are the judgements of whoever recorded them, not binwitness's: its findings, counts and "
                 "reachability stay as they are.")
    return lines_shown(lines)


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


# ---- disclosure log (SPEC section 10) -------------------------------------------------------------------

def log_disclosure(
    scan_dir: Path,
    *,
    tool: str,
    access: str,
    server_access: str,
    items: list[dict[str, Any]],
    characters: int,
):
    """Append one local JSONL entry to ``<scan_dir>/disclosures.jsonl``."""
    path = scan_dir / DISCLOSURES_FILENAME
    lock_path = scan_dir / ".disclosures.lock"
    entry = {
        "time": _utc_now(),
        "tool": tool,
        "access": access,
        "server_access": server_access,
        "items": items,
        "characters": characters,
    }
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with _locked_file(lock_path):
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line)
