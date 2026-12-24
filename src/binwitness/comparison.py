"""Two scans of a delivery compared, for a retest: which findings the new one fixed, left and brought.

A finding that is gone is called fixed only when the new scan shows why: the component is at another version, or
is not there, and no project that may have it came without what states its versions. One whose version is still
delivered was dropped by the advisories, not by the supplier, and one the new scan could not check is not confirmed
either way."""
from __future__ import annotations

import json
import posixpath
import re
from collections import Counter, defaultdict
from pathlib import Path

from binwitness import __version__
from binwitness.output import _listing, _Sheet
from binwitness.pypi import requirement_name
from binwitness.scan import dev_only, scopes_of
from binwitness.uncovered import first_few
from binwitness.versions import compare, identity
from binwitness.vulns import SEVERITIES

STATUSES = {
    "remaining": "still found",
    "new": "not in the old scan",
    "unconfirmed": "not found, but the new scan could not check it",
    "no-longer-reported": "the affected version is still delivered; the advisories or the data changed, not the "
                          "delivery",
    "fixed": "the component is at another version, or no longer delivered",
}
REASONS = {
    "same-version": "same version", "still-affected-at-new-version": "still affected at its new version",
    "version-changed": "version changed", "component-removed": "component removed",
    "not-checked": "not checked in the new scan",
    "file-unidentified": "component gone, but its file, or the one that held it, is there unidentified",
    "version-not-stated": "component gone, but the new delivery names it without a version",
    "scanned-differently": "component gone, but the new scan was told to leave out more",
    "files-not-looked-up": "not found, but some files were not read or not looked up",
    "new-component": "new component", "published-since": "advisory published since",
    "not-checked-before": "not checked in the old scan", "advisory-data-changed": "advisory data changed since",
}
# Options that decide what a scan finds: compared, so that a difference they make is not taken for the delivery's.
OPTIONS = ("first_party_groups", "first_party_jars", "first_party_npm", "exclude", "scan_js", "class_search",
           "maven_repos", "lookup", "offline")
# Those of them that leave components out, by ecosystem.
LEAVE_OUT = {"maven": ("exclude", "first_party_groups", "first_party_jars"), "npm": ("exclude", "first_party_npm"),
             "pypi": ("exclude",)}
NOT_COVERED = {"pypi": "Python", "maven": "Java", "npm": "npm"}      # an ecosystem's name in a result's not_covered
# What changes in the name of a folder or an archive from one delivery to the next: a version ("shop-1.0.zip!",
# "1.0-rc1", "<me/shop:1.0>"), a date and a commit ("me-shop-1a2b3c4"). What follows is kept: "shop-1.0-api" is not
# "shop-1.0-web".
VERSION_IN_NAME = re.compile(r"""
    (?:^|[-_.:]) v?\d+ (?:[-_.]? (?:alpha|beta|cr|dev|final|ga|m|post|pre|rc|release|snapshot|sp) \d*)* (?![0-9a-z])
    | (?:^|[-_:]) g? (?=[a-f]*\d) [0-9a-f]{7,40} (?![0-9a-z])
    | \d{4}-\d\d-\d\d | \d{6,}
    | (?:\.(?:7z|bz2|ear|gz|jar|rar|tar|tgz|war|xz|zip|zst)){0,2} !$""", re.VERBOSE)
# What a package manager installs into: what is in there is the project's above it.
INSTALLED_INTO = re.compile(r"(?:^|/)(?:node_modules|site-packages|dist-packages)(?:/.*)?$")
COLUMNS = ["status", "reason", "id", "aliases", "severity", "package", "ecosystem", "old versions", "new versions",
           "known exploited (CISA KEV)", "malicious package", "only in development dependencies",
           "same vulnerability also in", "summary"]


def load(path: Path) -> dict:
    """A scan's result, from binwitness.json or the directory that holds it. Raises ValueError with what is wrong."""
    file = path / "binwitness.json" if path.is_dir() else path
    if not file.exists():
        raise ValueError(f"not found: {file}")
    try:
        result = json.loads(file.read_text("utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot read {file}: {error}") from None
    shape = {"tool": dict, "options": dict, "inputs": list, "components": list, "vulnerabilities": dict}
    if not (isinstance(result, dict) and all(isinstance(result.get(k), kind) for k, kind in shape.items())
            and result["tool"].get("name") == "binwitness"):
        raise ValueError(f"{file} is not a binwitness result")
    return result


class _Scan:
    """One result, indexed by package: (ecosystem, name)."""

    def __init__(self, result: dict):
        self.result = result
        self.scopes = scopes_of(result)
        self.components: dict[tuple[str, str], dict[str, dict]] = {}
        named = {}
        for item in result["components"]:
            package = named[item["purl"]] = (item["ecosystem"], item["name"])
            self.components.setdefault(package, {})[item["version"]] = item
        # (finding, package) -> the versions that have it.
        self.affected: dict[tuple[str, tuple[str, str]], set[str]] = {}
        versions = {item["purl"]: item["version"] for item in result["components"]}
        for key, finding in result["vulnerabilities"].items():
            for ref in finding["affects"]:
                if ref in named:
                    self.affected.setdefault((key, named[ref]), set()).add(versions[ref])

    def delivers(self, package: tuple[str, str], versions: set[str]) -> list[dict]:
        """The components of the package at one of the versions, however it is written ("3.2" and "3.2.0")."""
        return [item for version, item in self.components.get(package, {}).items() if _is_among(package, version, versions)]


def _is_among(package: tuple[str, str], version: str, versions: set[str]) -> bool:
    return version in versions or any(compare(package[0], version, other) == 0 for other in versions)


def compare_results(old: dict, new: dict) -> dict:
    for name, result in (("old", old), ("new", new)):
        if not result["options"].get("vulnerabilities", True):
            raise ValueError(f"the {name} scan did not look up vulnerabilities (--no-vulns)")
    before, after = _Scan(old), _Scan(new)
    same = _same_findings(old["vulnerabilities"], new["vulnerabilities"])
    same_folders = _same_folders(new, old)
    lost = _not_covered_only_in(new, old, same_folders)
    gained = _not_covered_only_in(old, new, {there: here for here, there in same_folders.items()})
    hidden = _Hidden(before, after, lost, same_folders)
    findings, matched = [], set()
    for (key, package), versions in before.affected.items():
        now = {(k, package) for k in same.get(key, ())} & after.affected.keys()
        matched |= now
        left = set().union(*(after.affected[pair] for pair in now))
        if left:
            status = "remaining"
            reason = ("same-version" if any(_is_among(package, version, versions) for version in left)
                      else "still-affected-at-new-version")
            scan, finding = after, new["vulnerabilities"][min(now)[0]]
        else:
            status, reason = _gone(package, versions, before, after, hidden)
            scan, finding = before, old["vulnerabilities"][key]
            left = set(after.components.get(package, ()))
        elsewhere = {ref for k in same.get(key, ()) for ref in new["vulnerabilities"][k]["affects"]} - {
            item["purl"] for item in after.components.get(package, {}).values()}
        findings.append(_row(status, reason, finding, scan, package, versions, left,
                             elsewhere if status != "remaining" else ()))
    for (key, package), versions in after.affected.items():
        if (key, package) not in matched:
            finding = new["vulnerabilities"][key]
            findings.append(_row("new", _brought(finding, package, versions, before, old.get("finished") or ""), finding,
                                 after, package, before.components.get(package, ()), versions, ()))
    findings = _one_row_each(findings)
    findings.sort(key=lambda f: (list(STATUSES).index(f["status"]), not f["malicious"], not f["known_exploited_since"],
                                 SEVERITIES.index(f["severity"]), f["package"], f["id"]))
    return {"tool": {"name": "binwitness", "version": __version__}, "old": _described(old), "new": _described(new),
            "summary": _summary(findings), "findings": findings,
            "components": _component_changes(before, after), "notes": _notes(old, new, lost, gained)}


def _one_row_each(findings: list[dict]) -> list[dict]:
    """Two advisories of the old scan that turned out to be one in the new are one finding left, of the versions of
    both."""
    rows: dict[tuple[str, str, str], dict] = {}
    for f in findings:
        row = rows.setdefault((f["id"], f["ecosystem"], f["package"]), f)
        if row is not f:
            row["old_versions"] = sorted({*row["old_versions"], *f["old_versions"]})
            if f["reason"] == "same-version":
                row["reason"] = f["reason"]
    return list(rows.values())


def _same_findings(old: dict, new: dict) -> dict[str, set[str]]:
    """The new scan's keys for each of the old's: a finding keeps its other ids when it is given a CVE."""
    by_id: dict[str, set[str]] = {}
    for key, finding in new.items():
        for name in _ids(key, finding):
            by_id.setdefault(name, set()).add(key)
    return {key: set().union(*(by_id.get(name, ()) for name in _ids(key, finding))) for key, finding in old.items()}


def _ids(key: str, finding: dict) -> set[str]:
    # A record may list several CVEs: the one a finding is keyed by is the only one that tells it from the others.
    return {key, *(i for i in [*finding.get("aliases", []), *finding.get("osv_ids", [])]
                   if not (i.startswith("CVE-") and key.startswith("CVE-")))}


class _Hidden:
    """The projects that only the new scan did not cover, and what may be in them."""

    def __init__(self, before: _Scan, after: _Scan, lost: dict[str, list[str]], same_folders: dict[str, str]):
        self.before, self.lost = before, lost
        self.now_at = {there: here for here, there in same_folders.items()}
        self.shown, self.shown_there = set(), set()
        for package, versions in after.components.items():
            for at in {at for item in versions.values() for at in item["locations"]}:
                self.shown |= {(package[0], *_place(after.result, at, unpacked)) for unpacked in (False, True)}
                self.shown_there.add((package, _place(after.result, at)[0]))
        self.holding = Counter(at for (ecosystem, _), versions in before.components.items() if ecosystem == "maven"
                               for at in {at for item in versions.values() for at in item["locations"]})
        self.folders = {kind: {_folder(after.result, at) for at in found_at} for kind, found_at in lost.items()}
        self.above_now = {("npm", up) for folder in self.folders.get("npm", ()) for up in _and_above(folder)}
        # Where they were in the old scan; None for one that was not there, or not there under that name. What a Java
        # project's build made can be anywhere, so that its build file was there says nothing.
        self.were = {kind: {None if kind == "Java" else same_folders.get(folder) for folder in folders}
                     for kind, folders in self.folders.items()}
        self.above = {kind: {up for folder in were if folder is not None for up in _and_above(folder)}
                      for kind, were in self.were.items()}

    def may_hold(self, package: tuple[str, str], versions: set[str]) -> bool:
        """Whether one of the versions may still be delivered in such a project, though the package is seen elsewhere at
        another: where it was is one, or shows nothing now and one is above it, below it or at a new place."""
        kind = NOT_COVERED.get(package[0])
        if kind not in self.lost:
            return False
        for folder, part in {_place(self.before.result, at, self.holding[at] > 1) for version in versions
                             for at in self.before.components[package][version]["locations"]}:
            here = self.now_at.get(folder)
            if here in self.folders[kind]:
                return True
            if (package[0], here, part) in self.shown:
                # A lock file has the versions of the projects below it too, until they are taken out of it.
                if not part and (package[0], here) in self.above_now and (package, here) not in self.shown_there:
                    return True
            elif None in self.were[kind] or folder in self.above[kind] or not self.were[kind].isdisjoint(_and_above(folder)):
                return True
        return False


def _place(result: dict, location: str, unpacked: bool = False) -> tuple[str, str]:
    """The folder of the project that has a component at the location, and the file in it when that speaks for itself
    alone: a script lying there, or a jar with libraries unpacked into it."""
    part = "a script" if location.lower().endswith(".js") else f"in {_stem(location)}" if unpacked else ""
    return INSTALLED_INTO.sub("", _folder(result, location)), part


def _and_above(folder: str) -> list[str]:
    folders = [folder]
    while (above := posixpath.dirname(folders[-1])) != folders[-1]:
        folders.append(above)
    return folders


def _gone(package: tuple[str, str], versions: set[str], before: _Scan, after: _Scan, hidden: _Hidden) -> tuple[str, str]:
    delivered = after.components.get(package)
    if delivered:
        if any(item.get("vulnerabilities_checked") is False for item in delivered.values()):
            return "unconfirmed", "not-checked"
        if after.delivers(package, versions):
            return "no-longer-reported", "same-version"
        if hidden.may_hold(package, versions):
            return "unconfirmed", "files-not-looked-up"
        return "fixed", "version-changed"
    # The file itself, or for a library inside another's jar the file that holds it.
    names = {_stem(location) for version in versions for item in [before.components[package][version]]
             for location in [*item["locations"], *(at for file in item.get("files") or [] for at in file["locations"])]}
    if names & {_stem(jar["filename"]) for jar in after.result.get("unidentified") or []}:
        return "unconfirmed", "file-unidentified"
    if package[1] in _named_without_version(package[0], after.result):
        return "unconfirmed", "version-not-stated"
    if _leaves_out_more(package[0], before.result["options"], after.result["options"]):
        return "unconfirmed", "scanned-differently"
    if NOT_COVERED.get(package[0]) in hidden.lost or _unread(package[0], after.result):
        return "unconfirmed", "files-not-looked-up"
    return "fixed", "component-removed"


def _named_without_version(ecosystem: str, result: dict) -> set[str]:
    if ecosystem == "pypi":
        return {requirement_name(text) for entry in result.get("unpinned_requirements") or [] for text in entry["requirements"]}
    return {entry["package"] for entry in result.get("scripts_without_version") or []} if ecosystem == "npm" else set()


def _leaves_out_more(ecosystem: str, old: dict, new: dict) -> bool:
    return any(set(new.get(name) or ()) - set(old.get(name) or ()) for name in LEAVE_OUT.get(ecosystem, ())) or (
        ecosystem == "npm" and old.get("scan_js", True) and not new.get("scan_js", True))


def _unread(ecosystem: str, new: dict) -> bool:
    incomplete = (new.get("summary") or {}).get("incomplete") or {}
    kinds = ["jars_not_looked_up", "scripts_not_looked_up"] + ["lockfiles_not_read"] * (ecosystem != "maven")
    return any(incomplete.get(kind) for kind in kinds)


def _not_covered_only_in(one: dict, other: dict, same_folders: dict[str, str]) -> dict[str, list[str]]:
    """The projects that ``one`` names as not covered (they came without what states their versions) and ``other``
    does not, by ecosystem. A project is told by its folder."""
    out: dict[str, list[str]] = {}
    for ecosystem, found_at in (one.get("not_covered") or {}).items():
        told = {_folder(other, at) for at in (other.get("not_covered") or {}).get(ecosystem) or ()}
        only = {}
        for at in found_at:
            if same_folders.get(_folder(one, at)) not in told:
                only.setdefault(_folder(one, at), at)
        if only:
            out[ecosystem] = list(only.values())
    return out


def _folder(result: dict, location: str) -> str:
    """The folder a file is in. A single input's name is left out: the next delivery is seldom in a folder of the same
    name, or comes as an archive."""
    folder = posixpath.dirname(location)
    return folder.removeprefix(result["inputs"][0]["name"]).lstrip("!/") if len(result["inputs"]) == 1 else folder


def _same_folders(one: dict, other: dict) -> dict[str, str]:
    """The folders of ``one`` that ``other`` has as well, each with its path there."""
    here, there = _tree(one), _tree(other)
    # An archive often has everything in one folder, which is no level of its own beside the same files unpacked.
    tops = [("", ""), *((name, "") for name in here[""] if len(here[""]) == 1),
            *(("", name) for name in there[""] if len(there[""]) == 1)]
    return max((_matched(here, there, *top) for top in tops), key=len)


def _tree(result: dict) -> dict[str, set[str]]:
    """The names in every folder that leads to something the scan found."""
    tree: dict[str, set[str]] = defaultdict(set)
    listed = [item["locations"] for item in result["components"]] + list((result.get("not_covered") or {}).values())
    for folder in {_folder(result, location) for locations in listed for location in locations}:
        while folder:
            folder, name = posixpath.split(folder)
            if name in tree[folder]:
                break
            tree[folder].add(name)
    return tree


def _matched(here: dict[str, set[str]], there: dict[str, set[str]], top: str, their_top: str) -> dict[str, str]:
    """From the top down, a folder is the one of the same name. Of those left, it is the one whose name differs in a
    version, when there is one such on either side: which of two became which is not known."""
    matched, left = {}, [(top, their_top)]
    while left:
        mine, theirs = left.pop()
        matched[mine] = theirs
        pairs = [(name, name) for name in here[mine] & there[theirs]]
        renamed: dict[str, tuple[list[str], list[str]]] = defaultdict(lambda: ([], []))
        for side, names in enumerate((here[mine] - there[theirs], there[theirs] - here[mine])):
            for name in names:
                renamed[VERSION_IN_NAME.sub("", name.lower())][side].append(name)
        pairs += [(a[0], b[0]) for a, b in renamed.values() if len(a) == len(b) == 1]
        left += [(posixpath.join(mine, a), posixpath.join(theirs, b)) for a, b in pairs]
    return matched


def _stem(location: str) -> str:
    """A file's name without its version: a library rebuilt at another version is still that library."""
    name = re.sub(r"\.[a-z]+$", "", posixpath.basename(location.lower()))
    return re.sub(r"[-_.]v?\d.*$", "", name) or name


def _brought(finding: dict, package: tuple[str, str], versions: set[str], before: _Scan, scanned: str) -> str:
    delivered = before.components.get(package)
    if not delivered:
        return "new-component"
    held = before.delivers(package, versions)
    if not held:
        return "version-changed"
    if any(item.get("vulnerabilities_checked") is False for item in held):
        return "not-checked-before"
    return "published-since" if (finding.get("published") or "")[:10] > scanned[:10] else "advisory-data-changed"


def _row(status, reason, finding, scan: _Scan, package, old_versions, new_versions, elsewhere) -> dict:
    return {"status": status, "reason": reason, "id": finding["id"], "aliases": finding.get("aliases", []),
            "severity": finding["severity"], "ecosystem": package[0], "package": package[1],
            "old_versions": sorted(old_versions), "new_versions": sorted(new_versions),
            "known_exploited_since": finding.get("kev_date_added"), "malicious": bool(finding.get("malicious")),
            # Not in the results of versions before 1.5.0.
            "dev_only": dev_only(finding, scan.scopes), "same_vulnerability_in": sorted(elsewhere),
            "summary": finding.get("summary", "")}


def _summary(findings: list[dict]) -> dict:
    out = {}
    for status in STATUSES:
        rows = [f for f in findings if f["status"] == status]
        out[status] = {"total": len(rows),
                       "by_severity": {s: n for s in SEVERITIES if (n := sum(f["severity"] == s for f in rows))},
                       "by_reason": dict(Counter(f["reason"] for f in rows))}
    return out


def _component_changes(before: _Scan, after: _Scan) -> dict:
    changed = [{"ecosystem": p[0], "package": p[1], "old_versions": sorted(before.components[p]),
                "new_versions": sorted(after.components[p])}
               for p in sorted(before.components.keys() & after.components.keys())
               if {identity(p[0], v) for v in before.components[p]} != {identity(p[0], v) for v in after.components[p]}]

    def only(one: _Scan, other: _Scan) -> list[str]:
        return sorted(item["purl"] for p in one.components.keys() - other.components.keys()
                      for item in one.components[p].values())
    return {"added": only(after, before), "removed": only(before, after), "changed": changed}


def _described(result: dict) -> dict:
    return {"inputs": [i["name"] for i in result["inputs"]], "finished": result.get("finished"),
            "scanned_by": f"binwitness {result['tool']['version']}", "components": len(result["components"]),
            "vulnerabilities": len(result["vulnerabilities"]), "unidentified_jars": len(result.get("unidentified") or [])}


def _notes(old: dict, new: dict, lost: dict[str, list[str]], gained: dict[str, list[str]]) -> list[str]:
    notes = []
    for name in OPTIONS:
        one, other = (r["options"].get(name) for r in (old, new))
        if (one or None) != (other or None):
            notes.append(f"the scans were run with different {name}: {json.dumps(one)}, then {json.dumps(other)}")
    if old["tool"]["version"] != new["tool"]["version"]:
        notes.append(f"the scans were made by different versions: {old['tool']['version']}, then {new['tool']['version']}")
    more = len(new.get("unidentified") or []) - len(old.get("unidentified") or [])
    if more > 0:
        notes.append(f"the new scan has {more} more unidentified jar{'' if more == 1 else 's'} than the old one: what is "
                     "in them is in neither list")
    for name, result in (("old", old), ("new", new)):
        not_checked = ((result.get("summary") or {}).get("incomplete") or {}).get("vulnerabilities_not_checked")
        if not_checked:
            notes.append(f"the {name} scan did not check the vulnerabilities of {not_checked} "
                         f"component{'' if not_checked == 1 else 's'}")
    for only, this, that, means in (
            (lost, "new", "old", "what they ask for is not in the new result, so a component of theirs that is gone may "
                                 "still be there"),
            (gained, "old", "new", "what the new scan finds there may have been there before")):
        if only:
            listed = "; ".join(f"{ecosystem}: {first_few(found_at)}" for ecosystem, found_at in only.items())
            notes.append(f"not covered by the {this} scan, and not named as such by the {that} one: {listed}; {means}")
    return notes


def write(compared: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    document, table = out_dir / "comparison.json", out_dir / "comparison.csv"
    document.write_text(json.dumps(compared, ensure_ascii=False, indent=1), "utf-8")
    with table.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = _Sheet(handle)
        writer.writerow(COLUMNS)
        writer.writerows([f["status"], REASONS[f["reason"]], f["id"], " ".join(f["aliases"]), f["severity"], f["package"],
                          f["ecosystem"], " ".join(f["old_versions"]), " ".join(f["new_versions"]),
                          f["known_exploited_since"] or "", "yes" if f["malicious"] else "",
                          "yes" if f["dev_only"] else "", " ".join(f["same_vulnerability_in"]), f["summary"]]
                         for f in compared["findings"])
    return [document, table]


# Rows named under each count: what is left to do is named further than what is done.
SHOWN = {"remaining": 20, "new": 20, "unconfirmed": 10, "no-longer-reported": 5, "fixed": 0}


def render(compared: dict) -> str:
    lines = []
    for name in ("old", "new"):
        scan = compared[name]
        lines.append(f"{name + ' scan':12} {', '.join(scan['inputs'])}: {scan['components']} components, "
                     f"{scan['vulnerabilities']} vulnerabilities ({scan['scanned_by']}, {(scan['finished'] or '?')[:10]})")
    changes = compared["components"]
    lines.append(f"components   {len(changes['changed'])} at other versions, {len(changes['removed'])} removed, "
                 f"{len(changes['added'])} added")
    for status in ("fixed", "remaining", "new", "unconfirmed", "no-longer-reported"):
        counts = compared["summary"][status]
        if not counts["total"] and status in ("unconfirmed", "no-longer-reported"):
            continue
        label = "not reported" if status == "no-longer-reported" else status
        lines.append(f"{label:12} {counts['total']}" + (
            ": " + _listing((s.lower(), n) for s, n in counts["by_severity"].items())
            + " (" + _listing((REASONS[r], n) for r, n in counts["by_reason"].items()) + ")" if counts["total"] else ""))
        if counts["total"] and status in ("unconfirmed", "no-longer-reported"):
            lines.append(f"             {STATUSES[status]}")
        rows = [f for f in compared["findings"] if f["status"] == status]
        if status == "fixed" and (elsewhere := sum(bool(f["same_vulnerability_in"]) for f in rows)):
            lines.append(f"             {elsewhere} of them still in the delivery in another package (same_vulnerability_in)")
        for f in rows[:SHOWN[status]]:
            versions = ", ".join(f["new_versions"] or f["old_versions"])
            if f["reason"] == "still-affected-at-new-version":
                versions = f"{', '.join(f['old_versions'])} -> {versions}"
            lines.append(f"  {f['severity'].lower():8} {f['id']:20} {f['package']} {versions}"
                         + (" MALICIOUS" if f["malicious"] else "") + (" KEV" if f["known_exploited_since"] else "")
                         + (" [dev only]" if f["dev_only"] else ""))
        if SHOWN[status] and len(rows) > SHOWN[status]:
            lines.append(f"  ... {len(rows) - SHOWN[status]} more (-o DIR writes all of them)")
    lines += [f"note         {note}" for note in compared["notes"]]
    lines.append("             counted per vulnerability and package; NVD candidates are not compared")
    return "\n".join(lines)
