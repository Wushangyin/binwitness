"""What --fail-on decides, for one scan or for a scan compared with an earlier one: whether the command fails (3), cannot
tell (4) or passes (0), and by which findings. Goes by finding and component, as the acceptance of a risk does.

What is not known is never taken for good: where the results do not say whether something would count, it is 4."""
from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from binwitness import __version__, coverage, registries, remedies
from binwitness.acceptances import Acceptance, Component, Invalid, component_of, contradiction, key_of
from binwitness.comparison import LEAVE_OUT, REASONS, _is_among, _Scan, described, ids_of
from binwitness.scan import STATED_OF_ITSELF
from binwitness.uncovered import first_few, missing_dependencies, packed_unknown, projects_and_packages, without_metadata, without_version
from binwitness.vulns import SEVERITIES
from binwitness.wording import beside, said, stored

FILE_NAME = "gate.json"
COUNTS, CANNOT_TELL, PASSES = 3, 4, 0
SHOWN = 20
LONGEST = 300   # of a line about a finding, with the command's name before it
# Of what a scan left open: what keeps the gate from passing is told as that, and what is here holds no component that was not seen.
_NOT_OF_A_GATE = {*coverage.UNCHECKED, "jar_files_not_compared", "licenses_not_looked_up", "kev_catalog_unavailable", "upgrade_versions_not_checked",
                  "upgrade_advisories_not_read", "dependencies_not_read", "dependencies"}
SEVERITY, KEV, IGNORE_DEV = "--fail-on", "--fail-on-kev", "--fail-on-ignore-dev"


@dataclass(frozen=True)
class Switches:
    severity: str | None = None     # "high"
    kev: bool = False
    ignore_dev: bool = False

    @property
    def name(self) -> str:
        return SEVERITY if self.severity else KEV

    @property
    def what(self) -> str:
        return " or ".join((["at that severity"] if self.severity else []) + (["known to be exploited"] if self.kev else []))

    def reached_by(self, severity: str, exploited: bool, malicious: bool = False) -> list[str]:
        """The switches that count such a finding."""
        # One without a severity counts at the lowest that can be given: there is none below it.
        lowest = self.severity and ("UNKNOWN" if self.severity == "low" else self.severity.upper())
        by = [SEVERITY] if lowest and SEVERITIES.index(severity) <= SEVERITIES.index(lowest) else []
        by += [KEV] if self.kev and exploited else []
        return by or ([self.name] if malicious else [])


@dataclass
class _Pair:
    """A finding in one component."""
    finding: dict
    ids: set[str]
    component: dict
    status: str = "found"           # by a scan alone; "new" or "remaining" against an earlier one
    reason: str | None = None       # one of comparison.REASONS
    old_severity: str | None = None
    old_known_exploited_since: str | None = None
    was_for_development: bool = False
    accepted: Acceptance | None = None
    void: list[tuple[Acceptance, str, str]] = field(default_factory=list)       # with a code and why it does not hold

    @property
    def named(self) -> Component:
        return key_of(self.component["ecosystem"], self.component["name"], self.component["version"])

    @property
    def exploited(self) -> str | None:
        return self.finding.get("kev_date_added")

    @property
    def for_development(self) -> bool:
        # A malicious package runs on the machine that builds the product.
        return self.component.get("scope") == "dev" and not self.finding.get("malicious")

    def told(self) -> dict:
        return {"id": self.finding["id"], "aliases": self.finding.get("aliases", []), "severity": self.finding["severity"],
                "known_exploited_since": self.exploited, "malicious": bool(self.finding.get("malicious")),
                "component": self.component["purl"], "scope": self.component.get("scope"), "status": self.status,
                **({"reason": self.reason, "old_severity": self.old_severity,
                    "old_known_exploited_since": self.old_known_exploited_since} if self.reason else {})}


def today() -> date:
    return datetime.now(timezone.utc).date()


def _count(number: int, one: str, more: str | None = None) -> str:
    return f"{number} {one if number == 1 else more or one + 's'}"


def _found(result: dict) -> list[_Pair]:
    components = {item["purl"]: item for item in result["components"]}
    return [_Pair(finding, {name.upper() for name in ids_of(key, finding)}, components[ref])
            for key, finding in result["vulnerabilities"].items() for ref in finding["affects"] if ref in components]


def _against(old: dict, new: dict, compared: dict) -> list[_Pair]:
    """The same with what the comparison says of each."""
    before, after = _Scan(old), _Scan(new)
    pairs = {(pair.finding["id"], pair.component["purl"]): pair for pair in _found(new)}
    for row in compared["findings"]:
        if row["status"] not in ("new", "remaining"):
            continue
        package = row["ecosystem"], row["package"]
        added = _added(row, package, before, after) if row["status"] == "remaining" else {}
        for version in row["new_versions"]:
            pair = pairs[row["id"], after.components[package][version]["purl"]]
            pair.status, pair.reason = ("new", added[version]) if version in added else (row["status"], row["reason"])
            pair.old_severity, pair.old_known_exploited_since = row["old_severity"], row["old_known_exploited_since"]
            pair.was_for_development = row["status"] == "remaining" and _was_for_development(version, row, package, before, after)
    return list(pairs.values())


def _was_for_development(version: str, row: dict, package: tuple[str, str], before: _Scan, after: _Scan) -> bool:
    """Whether what the old delivery had in the place of a version was there for development only."""
    def outside(scan: _Scan, versions: Iterable[str]) -> int:
        return sum(scan.components[package][one].get("scope") != "dev" for one in versions)
    if same := [was for was in row["old_versions"] if _is_among(package, version, {was})]:
        return not outside(before, same)
    came = [one for one in row["new_versions"] if not _is_among(package, one, set(row["old_versions"]))]
    gone = [was for was in row["old_versions"] if not after.delivers(package, {was})]
    # Of several that took the place of several, nothing says which took that of which.
    return outside(before, gone) < min(len(gone), outside(after, came))


def _added(row: dict, package: tuple[str, str], before: _Scan, after: _Scan) -> dict[str, str]:
    """The versions that have a finding which was in the old delivery in another one, and that are there in addition to it:
    each with why it is new."""
    others = [version for version in row["new_versions"] if not _is_among(package, version, set(row["old_versions"]))]
    delivered = [version for version in others if before.delivers(package, {version})]
    # One that takes the place of another is what the old delivery had. Of two that take the place of one, nothing says which did.
    came = [version for version in others if version not in delivered]
    gone = [version for version in row["old_versions"] if not after.delivers(package, {version})]
    return {**dict.fromkeys(delivered, "advisory-data-changed"), **(dict.fromkeys(came, "version-changed") if len(came) > len(gone) else {})}


def of_a_scan(result: dict) -> dict:
    """What gate.json says of the scan that it is about, by which it is told from another."""
    return described(result) | {"identity": result.get("identity")}


def _match(pairs: list[_Pair], accepted: Iterable[Acceptance], on: date, no_exploit_data: bool, delivered: set[Component]) -> list[dict]:
    """Marks the findings that are accepted, and those that an entry was meant for and does not hold for. Raises Invalid when two
    entries turn out to accept one finding in different terms."""
    by_component: dict[Component, list[_Pair]] = defaultdict(list)
    by_package: dict[tuple[str, str], list[_Pair]] = defaultdict(list)
    for pair in pairs:
        by_component[pair.named].append(pair)
        by_package[pair.named[:2]].append(pair)
    told, entries_of, contradictions = [], {}, []
    for entry in accepted:
        name, state, void = entry.vulnerability.upper(), "void", []

        def why(code: str, pairs: Iterable[_Pair] = ()) -> tuple[str, str]:
            return code, _why(code, entry.vulnerability, [pair.finding["id"] for pair in pairs], entry.until, entry.named[2])
        here = [pair for pair in by_component[entry.named] if name in pair.ids]
        if len(here) > 1:
            void = [why("ambiguous", here)]
        elif here:
            pair = here[0]
            first = entries_of.setdefault(id(pair), entry)
            if first.terms != entry.terms:
                contradictions.append(f"line {entry.line}: {contradiction(first, entry)} (both are {pair.finding['id']})")
            if on > entry.until:
                void.append(why("expired"))
            if not entry.known_exploited and pair.exploited is not None:
                void.append(why("known-exploited"))
            elif not entry.known_exploited and no_exploit_data:
                void.append(why("no-exploit-data"))
            if not void:
                pair.accepted, state = entry, "holds"
        elif here := [pair for pair in by_component[entry.named] if name in {alias.upper() for alias in pair.finding.get("aliases", ())}]:
            void = [why("another-id", here)]
        elif here := [pair for pair in by_package[entry.named[:2]] if name in pair.ids]:
            void = [why("other-version")]
        else:
            state = "unused"
            void = [why("finding-not-found" if entry.named in delivered else "component-not-found")]
        if state == "void":
            for pair in here:
                pair.void += [(entry, code, text) for code, text in void]
        told.append({"line": entry.line, "vulnerability": entry.vulnerability, "component": entry.component, **_terms(entry), "state": state,
                     "why": [{"code": code, "text": text} for code, text in void],
                     "findings": [{"id": pair.finding["id"], "ecosystem": pair.component["ecosystem"], "package": pair.component["name"],
                                   "component": pair.component["purl"]} for pair in here]})
    if contradictions:
        raise Invalid(contradictions)
    return told


# Why an acceptance does not hold, or is not used.
WHY_NOT = {
    "ambiguous": "{vulnerability} is {ids} in this component: name the CVE, in an entry for each that is accepted",
    "expired": "it was accepted until {until}",
    "known-exploited": "it is known to be exploited, and the entry does not say `known-exploited: yes`",
    "no-exploit-data": "the entry does not say `known-exploited: yes`, and whether it is known to be exploited could not be looked up",
    "another-id": "{vulnerability} is told as {ids}: name that",
    "other-version": "what was accepted is version {version}",
    "finding-not-found": "this scan has no such finding in that component",
    "component-not-found": "this scan has no such component",
}


def _why(code: str, vulnerability: str, ids: Iterable[str], until, version: str) -> str:
    return said(WHY_NOT[code], vulnerability=vulnerability, ids=beside(sorted(ids), " and "), until=str(until), version=version)


def why_not(entry: dict) -> list[str]:
    """Of an acceptance in gate.json that does not hold, or was not used."""
    ids = [found["id"] for found in entry["findings"]]
    return [stored(why, "text", [_why(why["code"], entry["vulnerability"], ids, entry["until"], component_of(entry["component"])[2])]
                   if why["code"] in WHY_NOT else ()) for why in entry["why"]]


def _terms(entry: Acceptance) -> dict:
    return {"accepted_by": entry.accepted_by, "reason": entry.reason, "until": str(entry.until), "known_exploited": entry.known_exploited}


def _worse(pair: _Pair, by: list[str], switches: Switches) -> list[tuple[str, str]]:
    """What makes a finding count that was in the old scan already."""
    def rank(severity: str) -> int:
        return SEVERITIES.index("LOW" if severity == "UNKNOWN" else severity)
    out = []
    if SEVERITY in by and rank(pair.finding["severity"]) < rank(pair.old_severity):
        out.append(("severity-raised", f"its severity was {pair.old_severity.lower()} in the old scan"))
    if switches.kev and pair.exploited is not None and pair.old_known_exploited_since is None:
        out.append(("newly-known-exploited", "it was not known to be exploited in the old scan"))
    if switches.ignore_dev and pair.was_for_development and pair.component.get("scope") != "dev":
        out.append(("not-for-development-any-more", "only a development dependency had it in the old scan"))
    if pair.finding.get("malicious"):
        out.append(("malicious", "a malicious package, which the old scan had found as well: it counts for as long as it is there"))
    return out


def evaluate(switches: Switches, new: dict, old: dict | None = None, compared: dict | None = None,
             accepted: Sequence[Acceptance] = (), accepted_in: str | None = None) -> dict:
    """What gate.json holds. ``compared``: the two results as comparison.compare_results has them. Raises Invalid."""
    on = today()
    pairs = _found(new) if old is None else _against(old, new, compared)
    no_exploit_data = coverage.without_exploit_data(new)
    entries = _match(pairs, accepted, on, no_exploit_data,
                     {key_of(item["ecosystem"], item["name"], item["version"]) for item in new["components"]})
    counted: list[dict] = []
    left: dict[str, list[dict]] = {name: [] for name in (
        "accepted", "remaining", "for_development", "without_a_severity", "known_exploited_without_the_switch")}
    not_verified, not_known_before = [], []
    for pair in pairs:
        by = switches.reached_by(pair.finding["severity"], pair.exploited is not None, bool(pair.finding.get("malicious")))
        told, came = pair.told(), pair.status != "remaining"
        ignored = switches.ignore_dev and pair.for_development
        if pair.exploited is not None and not switches.kev and not pair.accepted and not ignored and (
                not by if came else pair.old_known_exploited_since is None):
            left["known_exploited_without_the_switch"].append(told)
        if not by:
            if pair.finding["severity"] == "UNKNOWN" and switches.severity and came and not pair.accepted:
                left["without_a_severity"].append(told)
            continue
        if ignored:
            left["for_development"].append(told)
            continue
        if pair.accepted:
            left["accepted"].append({**told, "acceptance": {"line": pair.accepted.line, **_terms(pair.accepted)}})
            continue
        if pair.void and all(code == "no-exploit-data" for _, code, _ in pair.void):
            not_verified.append(told)
            continue
        worse = [] if came else _worse(pair, by, switches)
        # A scan that had no list of what is exploited does not say that this was not on it.
        unsure = [code for code, _ in worse if code == "newly-known-exploited" and coverage.without_exploit_data(old)]
        worse = [(code, text) for code, text in worse if code not in unsure]
        if came or worse or pair.void:
            because = [("new", f"new ({REASONS[pair.reason]})")] if pair.status == "new" else []
            if switches.kev and pair.exploited is not None:
                because.append(("known-exploited", "known to be exploited" + (f" since {pair.exploited}" if pair.exploited else "")))
            because += [*worse, *((code, f"the acceptance in line {entry.line} does not hold: {text}") for entry, code, text in pair.void)]
            counted.append({**told, "switches": by, "because": [{"code": code, "text": text} for code, text in because]})
        elif unsure:
            not_known_before.append(told)
        else:
            left["remaining"].append(told)
    for rows in (counted, not_verified, not_known_before, *left.values()):
        rows.sort(key=lambda row: (SEVERITIES.index(row["severity"]), row["id"], row["component"]))
    if counted:
        to_do = remedies.Remedies(new, "upgrades.csv" if old is None else "upgrades.csv of the new scan")
        for row in counted:
            row["what_to_do"] = to_do.of(row["id"], row["component"])
    unconfirmed, maybe_exploited = [], []
    if old is not None:
        left["no_longer_reported"] = [_of_a_row(row) for row in compared["findings"] if row["status"] == "no-longer-reported"]
        before = _Scan(old)
        not_known = switches.kev and coverage.without_exploit_data(old)
        for row in compared["findings"]:
            by = switches.reached_by(row["severity"], row["known_exploited_since"] is not None, row["malicious"])
            if row["status"] == "unconfirmed" and (by or not_known):
                was = [before.components[row["ecosystem"], row["package"]][version] for version in row["old_versions"]]
                for_development = switches.ignore_dev and not row["malicious"] and all(item.get("scope") == "dev" for item in was)
                (left["for_development"] if for_development else unconfirmed if by else maybe_exploited).append(_of_a_row(row))
    open_questions = _open(switches, new, old, no_exploit_data) + [
        {"code": code, "text": text, "findings": rows} for code, text, rows in (
            ("unconfirmed", "gone, but the new scan does not show that it was fixed", unconfirmed),
            ("unconfirmed-exploitation-not-known", "gone, but the new scan does not show that it was fixed, and the old one could not look up "
                                                   "whether it was known to be exploited", maybe_exploited),
            ("not-known-exploited-before", "known to be exploited, and the old scan could not look up whether it was so then", not_known_before),
            ("acceptance-not-verified", "accepted without `known-exploited: yes`, and whether it is known to be exploited could not be looked up",
             not_verified)) if rows]
    status = COUNTS if counted else CANNOT_TELL if open_questions else PASSES
    return {"tool": {"name": "binwitness", "version": __version__}, "exit_status": status,
            "switches": {"fail_on": switches.severity, "fail_on_kev": switches.kev, "fail_on_ignore_dev": switches.ignore_dev,
                         "accepted": accepted_in},
            "day": str(on), **({"scan": of_a_scan(new)} if old is None else {"old": of_a_scan(old), "new": of_a_scan(new)}),
            "counted": counted, "cannot_tell": open_questions,
            "not_counted": {**left, "product_records": _of_products(new), "candidates": _of_candidates(new)},
            "not_looked_at": _not_looked_at(new), "gaps": [gap.told() for gap in [*coverage.gaps(new), *coverage.others(new)]],
            "old_scan_not_whole": [gap.what for gap in _unchecked(old)] if old is not None else [],
            "acceptances": entries}


def _of_a_row(row: dict) -> dict:
    return {"id": row["id"], "aliases": row["aliases"], "severity": row["severity"], "known_exploited_since": row["known_exploited_since"],
            "malicious": row["malicious"], "ecosystem": row["ecosystem"], "package": row["package"], "old_versions": row["old_versions"],
            "new_versions": row["new_versions"], "status": row["status"], "reason": row["reason"], "why": REASONS[row["reason"]]}


def _unchecked(result: dict) -> list[coverage.Gap]:
    """What a gate cannot vouch for: components that the scan could not name, or could not look up."""
    return sorted((gap for gap in coverage.incomplete(result) if gap.kind == coverage.STOPS_A_GATE), key=lambda gap: coverage.UNCHECKED.index(gap.name))


def _open(switches: Switches, new: dict, old: dict | None, no_exploit_data: bool) -> list[dict]:
    """Why the gate cannot say that nothing else counts, but for single findings."""
    out, scan = [], "the scan" if old is None else "the new scan"
    if unchecked := _unchecked(new):
        out.append(("not-everything-checked", f"{scan} could not check everything: {', '.join(gap.what for gap in unchecked)}"
                    + (f" ({command})" if (command := coverage.to_install(new, [gap.name for gap in unchecked])) else "")))
    # What a war states of itself says nothing of what is to be in it.
    elif not ((new.get("summary") or {}).get("jars") or {}).get("distinct_files") and all(
            item.get("evidence") and all(evidence["method"] == STATED_OF_ITSELF for evidence in item["evidence"]) for item in new["components"]):
        out.append(("nothing-to-check", f"{scan} found nothing to check"))
    if switches.kev and no_exploit_data:
        out.append(("no-exploit-data", f"{scan} could not look up what is known to be exploited (CISA KEV)"
                    + (f" ({command})" if (command := coverage.to_install(new, ["kev_catalog_unavailable"])) else "")))
    if old is not None and (more := _left_out(old["options"], new["options"])):
        out.append(("leaves-out-more", f"the new scan was told to leave out more than the old one ({'; '.join(more)})"))
    return [{"code": code, "text": text, **({"listed_in": sorted({gap.field for gap in unchecked})} if code == "not-everything-checked" else {})}
            for code, text in out]


def _left_out(old: dict, new: dict) -> list[str]:
    """The options by which a scan leaves out what the one before it did not."""
    names = dict.fromkeys(name for of_an_ecosystem in LEAVE_OUT.values() for name in of_an_ecosystem)
    more = {name: sorted(set(new.get(name) or ()) - set(old.get(name) or ())) for name in names}
    off = {"scan_js": True, "class_search": False}      # with what each is when a result does not say
    return [f"{name}: {', '.join(added)}" for name, added in more.items() if added] + [
        f"{name} off" for name, default in off.items() if old.get(name, default) and not new.get(name, default)]


def _not_looked_at(result: dict) -> list[str]:
    """What a gate that passes says nothing about: what was found in the inputs and has no version, or no name, to look
    up. It does not fail the gate, which would then fail on every scan of such a project."""
    jars = len(result.get("unidentified") or [])
    lists = ((result.get("summary") or {}).get("incomplete") or {}).get("requirements_not_looked_up")
    files, folders = projects_and_packages(result.get("not_covered") or {})
    return [f"what the {ecosystem} project files ask for" for ecosystem in files] + (
        [without_metadata(folders)] if folders else []) + missing_dependencies(result) + (
        [f"what {lists} package{' of the requirements files brings' if lists == 1 else 's of the requirements files bring'} in"] if lists else []) + [
        text.partition(", not looked up")[0] for text in without_version(result)] + packed_unknown(result) + registries.told(
        result, registries.OWN) + [gap.what for gap in coverage.not_asked(result)] + (
        [f"{jars} jar{'' if jars == 1 else 's'} that could not be identified"] if jars else [])


def _of_products(result: dict) -> list[dict]:
    return [{"id": entry["id"], "severity": entry["severity"], "known_exploited_since": entry["kev_date_added"],
             "product": one["product"], "version": one["version"]}
            for one in result.get("products") or () for entry in one["vulnerabilities"]]


def _of_candidates(result: dict) -> list[dict]:
    return [{"id": entry["id"], "severity": entry["severity"], "known_exploited_since": entry["kev_date_added"],
             "components": sorted(entry["affects"])} for entry in (result.get("candidates") or {}).values()]


def write(outcome: dict, directory: Path) -> Path:
    path = directory / FILE_NAME
    path.write_text(json.dumps(outcome, ensure_ascii=False, indent=1), "utf-8")
    return path


def remove(directory: Path):
    """Takes away what a gate said of the results that were in the directory before: it would be read as what it says of those
    that are there now. Raises OSError where it cannot."""
    path = directory / FILE_NAME
    try:
        earlier = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return
    if isinstance(earlier, dict) and "exit_status" in earlier and "cannot_tell" in earlier:
        path.unlink(missing_ok=True)


def accepted_findings(outcome: dict) -> dict[tuple[str, str, str], str]:
    """By the finding's id, ecosystem and package: who accepted it in which of its versions, until when and why."""
    out: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for entry in outcome["acceptances"]:
        for found in entry["findings"] if entry["state"] == "holds" else ():
            out[found["id"], found["ecosystem"], found["package"]].append(
                f"{found['component']} by {entry['accepted_by']} until {entry['until']}: {entry['reason']}")
    return {key: "; ".join(texts) for key, texts in out.items()}


def _ids(rows: Iterable[dict]) -> list[str]:
    return list(dict.fromkeys(row["id"] for row in rows))


def _line(row: dict, text: str) -> str:
    where = row.get("component") or f"{row['package']} {', '.join(row['old_versions'])}"
    return f"  {row['severity'].lower():8} {row['id']} {where}" + (f": {text}" if text else "")


def _listed(rows: list[dict], text, written_to: Path | None) -> list[str]:
    rest = f" (all of them are in {written_to / FILE_NAME})" if written_to else ""
    return [_line(row, text(row)) for row in rows[:SHOWN]] + ([f"  ... {len(rows) - SHOWN} more{rest}"] if len(rows) > SHOWN else [])


def _with_what_to_do(row: dict, why: str, is_written: bool) -> str:
    text = f"{why}; what to do: {remedies.in_words(row['what_to_do'])}"
    if not is_written or len(f"binwitness: {_line(row, text)}") <= LONGEST:
        return text
    return min(text, f"{why}; what to do: {remedies.in_short(row['what_to_do'])}; in full in {FILE_NAME}", key=len)


def told(switches: Switches, outcome: dict, written_to: Path | None = None) -> list[str]:
    """What the command says of it, what fails the gate last. Nothing when it passes and there is nothing to add. ``written_to``: the
    directory that the file of :func:`write` is in, which has what there is no room for here."""
    name, what, against = switches.name, switches.what, "new" in outcome
    left, counted, open_questions = outcome["not_counted"], outcome["counted"], outcome["cannot_tell"]
    gives = {SEVERITY: f"{SEVERITY} {switches.severity}", KEV: KEV}
    out = []

    def say(rows, one: str, more: str, prefix: str = name, ids: list[str] | None = None):
        if number := len(_ids(rows) if ids is None else ids):
            out.append(f"{prefix}: {number} {one if number == 1 else more}")

    def say_and_list(rows: list[dict], one: str, more: str, text):
        """A finding has a row for each component: whoever adds up the list has to come to a number that is said."""
        lines = f", listed once for each component that has {'it' if len(_ids(rows)) == 1 else 'them'}, {len(rows)} in all" \
            if len(rows) > len(_ids(rows)) else ""
        say(rows, f"{one}{lines}:", f"{more}{lines}:")
        out.extend(_listed(rows, text, written_to))

    if outcome["old_scan_not_whole"]:
        out.append(f"{name}: the old scan could not check everything ({', '.join(outcome['old_scan_not_whole'])}): what is new to it "
                   "may have been there before")
    say_and_list(left["accepted"], f"finding {what} is accepted", f"findings {what} are accepted",
                 lambda row: "by {accepted_by} until {until} (line {line}): {reason}".format(**row["acceptance"]))
    shown = {row["acceptance"]["line"] for row in left["accepted"]}
    for entry in outcome["acceptances"]:
        if entry["state"] != "holds" and entry["line"] not in shown:
            out.append(f"{name}: the acceptance of {entry['vulnerability']} in {entry['component']} (line {entry['line']}) "
                       + ("is not used: " if entry["state"] == "unused" else "does not hold: ") + "; ".join(why["text"] for why in entry["why"]))
    gone = set(_ids(counted))
    say((), f"finding {what} is only in development dependencies and was not counted",
        f"findings {what} are only in development dependencies and were not counted", IGNORE_DEV,
        [ident for ident in _ids(left["for_development"]) if ident not in gone])
    say(left["remaining"], f"finding {what} was in the old scan already and is not counted",
        f"findings {what} were in the old scan already and are not counted")
    say(left.get("no_longer_reported", ()), "finding is not reported any more, though what had it is still delivered: not counted, and not "
        "fixed by the delivery", "findings are not reported any more, though what had them is still delivered: not counted, and not fixed by "
        "the delivery")
    if exploited := _ids(left["known_exploited_without_the_switch"]):
        out.append(f"{name}: {_count(len(exploited), 'finding')} known to be exploited ({first_few(exploited)}) "
                   f"{'is' if len(exploited) == 1 else 'are'} not counted: {KEV} counts {'it' if len(exploited) == 1 else 'them'}")
    for rows, one, more in ((left["product_records"], "record of a product named with --product", "records of the products named with --product"),
                            (left["candidates"], "NVD candidate", "NVD candidates")):
        if rows:
            reached = sum(bool(switches.reached_by(row["severity"], row["known_exploited_since"] is not None)) for row in rows)
            out.append(f"{name}: {_count(len(rows), one, more)} {'is' if len(rows) == 1 else 'are'} not counted, {reached} of them {what}")
    unrated = _ids(left["without_a_severity"])
    not_looked_at = [f"{_count(len(unrated), 'finding')} whose advisories state no severity ({first_few(unrated)})"] if unrated else []
    for kind, title in coverage.TITLES.items():
        if these := [gap["text"] for gap in outcome["gaps"] if gap["kind"] == kind and gap["name"] not in _NOT_OF_A_GATE]:
            not_looked_at.append(f"{title}: {', '.join(these)}")
    nothing = ("nothing else " if left["accepted"] or left["for_development"] else "nothing ") + ("new " if against else "") + what
    if not_looked_at:
        out.append(f"{name}: {'not looked at:' if counted or open_questions else f'{nothing} was found in what was identified; that leaves out'} "
                   + "; ".join(not_looked_at))
    if open_questions:
        out.append(f"{name}: " + ("what could not be told:" if counted else f"{nothing} was found, but that does not say that there is none:"))
        for question in open_questions:
            rows = question.get("findings", ())
            at = f" (INCOMPLETE; listed in binwitness.json under {', '.join(question['listed_in'])})" if question.get("listed_in") else ""
            out.append(f"  {question['text']}{at}" + (":" if rows else ""))
            out += ["  " + line for line in _listed(rows, lambda row: row.get("why", ""), written_to)]
    say_and_list(counted, "finding fails the gate", "findings fail the gate", lambda row: _with_what_to_do(
        row, "; ".join(why["text"] for why in row["because"]) + (" " if row["because"] else "")
        + f"[{', '.join(gives[switch] for switch in row['switches'])}]", written_to is not None))
    return out
