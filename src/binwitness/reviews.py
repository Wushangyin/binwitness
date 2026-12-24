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
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover (non-POSIX)
    fcntl = None  # type: ignore[assignment]

from . import codestore, evidence as checks, facts, masking, reachability
from .nvd import flags_of
from .output import _Sheet, brought_in

REVIEWS_FORMAT = 1
WRITTEN = ("id", "time", "vuln_id", "component", "aspect", "verdict", "reason")  # in every review, as text
REVIEWS_FILENAME = "reviews.json"
DISCLOSURES_FILENAME = "disclosures.jsonl"

# "applies" asks whether the record is about this component at this version at all: the question of a candidate, and
# of a finding whose advisory gives no upper bound.
ASPECTS = ("call", "input", "configuration", "applies")
VERDICTS = ("yes", "no", "unsure")
REASON_MAX_CHARS = 2000
EVIDENCE_MAX_ITEMS = 50
EVIDENCE_KINDS = ("{class, method[, descriptor, at]}, {fact}, {resource, line}, {file, line, text}, {absent[, in]}, "
                  "{record, text}, or {flag}")

_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[Path, threading.Lock] = {}

_TOKEN_CLASS_MEMBER = re.compile(r"\b(C[1-9][0-9]*)\.([mf][1-9][0-9]*)\b")
_TOKEN_JAR = re.compile(r"\bJ[1-9][0-9]*\.[A-Za-z0-9]+\b")
_TOKEN_RES = re.compile(r"\bR[1-9][0-9]*\.[A-Za-z0-9]+\b")
_TOKEN_SIMPLE = re.compile(r"\b[CPK][1-9][0-9]*\b")


class ReviewError(ValueError):
    """Raised when a review fails validation or cannot be persisted."""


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
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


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
                    resolved.append(judged.project.line(item) if "file" in keys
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

        # 2. Resource evidence: {"resource": "...", "line": N}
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
            res_key = store.resolve_resource_key(real_res)
            if res_key is None:
                raise ReviewError(f"evidence[{idx}] resource {res_arg!r} is not in this scan's code store")
            logical = store.resources[res_key]["path"]
            try:
                raw_text = store.read_resource_text(res_key)
            except codestore.StoreError as error:
                raise ReviewError(f"evidence[{idx}]: {error}") from None
            line_count = max(1, len(raw_text.splitlines()))
            if line_arg > line_count:
                raise ReviewError(
                    f"evidence[{idx}] line {line_arg} is out of range for resource {res_arg!r} "
                    f"(1..{line_count})"
                )
            resolved.append({"resource": logical, "line": line_arg})
            continue

        # 3. Class / method evidence: {"class": "...", "method": "...", "descriptor"?: "...", "at"?: N}
        if "class" in keys:
            allowed = {"class", "method", "descriptor", "at"}
            if not keys.issubset(allowed) or "method" not in keys:
                raise ReviewError(
                    f"evidence[{idx}] code item requires 'class' and 'method' (optional: 'descriptor', 'at')"
                )
            cls_arg = item["class"]
            method_arg = item["method"]
            desc_arg = item.get("descriptor")
            at_arg = item.get("at")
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

            uid = _resolve_allowed_unit(store, real_internal, effective_access, idx)
            try:
                real_method = (
                    masker.unscrub_method(real_internal, method_arg.strip()) if masker else method_arg.strip()
                )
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

            matched = [
                m for m in parsed.methods
                if m.name == real_method and (real_desc is None or m.descriptor == real_desc)
            ]
            if not matched:
                if real_desc is not None and any(m.name == real_method for m in parsed.methods):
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
                "method": real_method,
            }
            if real_desc is not None:
                out_item["descriptor"] = real_desc
            if at_arg is not None:
                out_item["at"] = at_arg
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
    return resolved


def evidence_for(resolved: list[dict[str, Any]], vuln_id: str, verdict: str) -> list[dict[str, Any]]:
    """The items that speak of one of the findings judged together: a record is evidence on its own finding only."""
    mine = [item for item in resolved if item.get("record", vuln_id) == vuln_id]
    if verdict in ("yes", "no") and not mine:
        raise ReviewError(f"{vuln_id}: verdict {verdict!r} requires at least one evidence item about it")
    return mine


def _resolve_allowed_unit(store: codestore.CodeStore, real_internal: str, effective: str, idx: int) -> str:
    """Resolve ``real_internal`` in ``store`` if allowed at ``effective``; refuse without acting as an oracle."""
    if _level_rank(effective) < _level_rank("library"):
        raise ReviewError(
            f"evidence[{idx}] cites code, which requires code access 'library' or higher "
            f"(effective is {effective!r}; enable with --code-access)"
        )
    units = store.classes_by_name.get(real_internal) or []
    eff_rank = _level_rank(effective)
    allowed = [u for u in units if _level_rank(store.required_access(u, real_internal)) <= eff_rank]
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
    with _locked_file(lock_path):
        return _read_reviews_unlocked(path)


def _read_reviews_unlocked(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as error:
        raise ReviewError(f"cannot read {path.name}: {error}") from error
    if isinstance(data, dict) and data.get("format") == REVIEWS_FORMAT and isinstance(data.get("reviews"), list):
        for number, stored in enumerate(data["reviews"], 1):
            if not _is_review(stored):
                raise ReviewError(f"entry {number} of {path.name} is not a review as binwitness writes them")
        return list(data["reviews"])
    raise ReviewError(f"unsupported {path.name} format")


def _is_review(stored: Any) -> bool:
    return (isinstance(stored, dict) and all(isinstance(stored.get(k), str) for k in WRITTEN)
            and isinstance(stored.get("evidence"), list) and all(isinstance(item, dict) for item in stored["evidence"]))


def append_reviews(scan_dir: Path, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Atomically append review records to ``<scan_dir>/reviews.json``, all or none, and return them as stored."""
    path = scan_dir / REVIEWS_FILENAME
    lock_path = scan_dir / ".reviews.lock"
    with _locked_file(lock_path):
        existing = _read_reviews_unlocked(path)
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


def format_review_for_output(
    record: dict[str, Any],
    *,
    masker: masking.Masker | None,
    scrub: bool,
) -> dict[str, Any]:
    """Format a stored review for an MCP response, scrubbing real names when ``scrub`` is True."""
    if not scrub:
        # The text of a line stays in the local file: a server that shows no code does not show it from a review.
        return {**record, "evidence": [{k: v for k, v in item.items() if not ("file" in item and k == "text")}
                                       for item in (record.get("evidence") or ())]}

    # At a masked server, NEVER expose reason_resolved or raw evidence names.
    out = {k: v for k, v in record.items() if k != "reason_resolved"}
    if masker is not None:
        out["component"] = masker.scrub_text(record.get("component", ""))
        out["reason"] = masker.scrub_text(record.get("reason", ""))
        if "caution" in out:
            out["caution"] = masker.scrub_text(out["caution"])
        out["evidence"] = [_scrub_evidence_item(item, masker) for item in (record.get("evidence") or ())]
    else:
        # No code store available on a masked server: withhold potentially identifying fields.
        out["reason"] = "<withheld: no code store>"
        if "caution" in out:  # it names packages
            out["caution"] = "<withheld: no code store>"
        out["evidence"] = [
            item if item.keys() & {"fact", "record", "flag"} else {"withheld": "no code store"}
            for item in (record.get("evidence") or ())
        ]
    return out


def _scrub_evidence_item(item: dict[str, Any], masker: masking.Masker) -> dict[str, Any]:
    if "fact" in item:
        return {"fact": item["fact"]}
    if "file" in item or "absent" in item:
        return {"withheld": "names the project's own files"}
    if "resource" in item:
        return {"resource": masker.mask_resource_path(item["resource"]), "line": item["line"]}
    if "class" in item:
        internal = item["class"].replace(".", "/")
        scrubbed: dict[str, Any] = {
            "class": masker.mask_class(internal, dotted=True),
            "method": masker.mask_method_name(internal, item["method"]),
        }
        if "descriptor" in item:
            scrubbed["descriptor"] = masker.mask_descriptor(item["descriptor"])
        if "at" in item:
            scrubbed["at"] = item["at"]
        return scrubbed
    return masker.scrub_value(item)


# ---- export ---------------------------------------------------------------------------------------------

COLUMNS = ["review", "time", "vulnerability", "kind", "severity", "component", "binwitness says", "question", "verdict",
           "latest", "reason", "evidence", "caution", "recorded by"]


def question(record: dict[str, Any]) -> tuple[str, str, str]:
    return record.get("vuln_id") or "", record.get("component") or "", record.get("aspect") or ""


def write_csv(result: dict[str, Any], stored: list[dict[str, Any]], out_dir: Path) -> Path:
    """One row per review, beside what the scan itself says of the pair; an earlier answer to a question stays."""
    last = {question(r): r["id"] for r in stored}
    path = out_dir / "reviews.csv"
    out_dir.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = _Sheet(handle)
        writer.writerow(COLUMNS)
        for r in stored:
            kind = r.get("kind", "finding")
            entry, pair = _judged_pair(result, r)
            says = ("not in this result" if pair is None else reachability.brief(pair.get("reachability"))
                    if kind == "finding" else
                    "NVD candidate, a lead for manual review" + "".join(f"; {f}" for f in flags_of(pair)).replace("_", " "))
            client = r.get("client") or {}
            writer.writerow([r["id"], r["time"], r["vuln_id"], kind, entry.get("severity", ""), r["component"], says,
                             r["aspect"], r["verdict"], "yes" if last[question(r)] == r["id"] else "",
                             r.get("reason_resolved") or r["reason"], "; ".join(map(_evidence_text, r["evidence"])),
                             r.get("caution") or "", " ".join(filter(None, (client.get("name"), client.get("version"))))])
    return path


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
        return f"{item['resource']}:{item['line']}"
    if "class" in item:
        return f"{item['class']}.{item['method']}{item.get('descriptor', '')}" + (f" at {item['at']}" if "at" in item else "")
    return f"fact {item.get('fact')}"


def render(result: dict[str, Any], stored: list[dict[str, Any]]) -> str:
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
    if again:
        lines.append(f"{_count(again, 'question')} {'was' if again == 1 else 'were'} answered more than once; the latest "
                     f"answer counts here, and the table keeps them all")
    if gone := sum(1 for r in stored if _judged_pair(result, r)[1] is None):
        lines.append(f"{gone} of these reviews {'is' if gone == 1 else 'are'} of pairs that this result does not have (a later "
                     f"scan was written over the one they judged)")
    lines.append("These are the judgements of whoever recorded them, not binwitness's: its findings, counts and "
                 "reachability stay as they are.")
    return "\n".join(lines)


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
