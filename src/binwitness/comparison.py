"""Two scans of a delivery compared, for a retest: which findings the new one fixed, left and brought.

A finding that is gone is called fixed only when the new scan shows why: the component is at another version where it
was, or nowhere, and nothing that may have it was left unread, unidentified or out of the scan. One whose version, or
whose very file, is still delivered was dropped by the advisories or the scan, not by the supplier, and one the new scan
could not check is not confirmed either way."""
from __future__ import annotations

import json
import posixpath
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from fnmatch import fnmatch
from functools import cached_property
from pathlib import Path
from types import MappingProxyType

from binwitness import __version__, coverage, maven_names, pypi, remedies, source_only, staticjs
from binwitness.archive import LOCKFILES, NOT_ARCHIVES
from binwitness.conditions import requirement
from binwitness.output import _listing, _Sheet
from binwitness.products import NAMED_BY_THE_USER
from binwitness.pypi import requirement_name
from binwitness.registries import OWN
from binwitness.scan import dev_only, known_by_a_trace, lookup_failed, scopes_of, trace_only
from binwitness.uncovered import (INSTALLED_INTO, first_few, folder_in, folders_above, listed_for, lists_what_is_used,
                                  nearest_first, packed_places, project_folder, projects_and_packages, without_metadata)
from binwitness.upgrades import only_in_hosts
from binwitness.versions import compare, identity, npm_accepts, pypi_accepts
from binwitness.wording import lines_shown
from binwitness.vulns import SEVERITIES, is_not_asked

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
    "not-from-the-registry": "component gone, but the new delivery has a package of its name that is not the registry's",
    "only-in-packed-scripts": "component gone with the file that listed it, but the new delivery has packed scripts, and what is "
                              "in them is not known",
    "no-longer-stated": "component gone, but it was known only by a version number left in a file that is still there and does not "
                        "state one any more",
    "scanned-differently": "component gone, but the new scan was told to leave out more",
    "files-not-looked-up": "not found, but some files were not read or not looked up",
    "identified-differently": "the same file is delivered, identified as another component",
    "new-component": "new component", "published-since": "advisory published since",
    "not-looked-for-before": "known by what it was merged or packed into (a version number left there, or a script in a published "
                             "jar), which the version of binwitness that made the old scan did not look at",
    "not-checked-before": "not checked in the old scan", "advisory-data-changed": "advisory data changed since",
}
# Options that decide what a scan finds: compared, so that a difference they make is not taken for the delivery's.
OPTIONS = ("first_party_groups", "first_party_jars", "first_party_npm", "first_party_pypi", "public_mirrors", "public_npm",
           "public_pypi", "exclude", "scan_js", "class_search",
           "maven_repos", "lookup", "offline")
# Those of them that leave components out, by ecosystem: by a list of names, or when they are off.
LEAVE_OUT = {"maven": ("exclude", "first_party_groups", "first_party_jars"), "npm": ("exclude", "first_party_npm"),
             "pypi": ("exclude", "first_party_pypi")}
SEARCHES = {"maven": "class_search", "npm": "scan_js"}
# What a result counts as not looked up that can be a component of the ecosystem.
NOT_LOOKED_UP = {"maven": "jars_not_looked_up", "npm": "scripts_not_looked_up"}
# Of what could not be read, that in which nothing else can be: a file of one package or project, and a link to a package.
# Anything can be in the rest: an archive, whatever its name, an installer, an image, a folder that could not be entered.
SINGLE_FILES = NOT_ARCHIVES - {"sh", "bash", "exe"} | {"js", "in", "egg-info"}
SINGLE_NAMES = {"metadata", "pkg-info", "pipfile", "node_modules", "site-packages", "dist-packages"}
# The lists of a result that have the scripts of which no release was found.
UNNAMED_SCRIPTS = ("unmatched_scripts", "bundled_scripts", "project_scripts", "unmatched_library_scripts")
INSTALLED_PACKAGE = re.compile(r"(?:.*/)?node_modules(?:\.asar!)?/(?:@[^/]+/)?[^/]+")
NOT_COVERED = {"pypi": "Python", "maven": "Java", "npm": "npm"}      # an ecosystem's name in a result's not_covered
ACCEPTS = {"npm": npm_accepts, "Python": pypi_accepts}      # whether a range takes a version
# What changes in the name of a folder or an archive from one delivery to the next: a version ("shop-1.0.zip!",
# "1.0-rc1", "<me/shop:1.0>"), a date and a commit ("me-shop-1a2b3c4"). What follows is kept: "shop-1.0-api" is not
# "shop-1.0-web".
VERSION_IN_NAME = re.compile(r"""
    (?:^|[-_.:]) v?\d+ (?:[-_.]? (?:alpha|beta|cr|dev|final|ga|m|post|pre|rc|release|snapshot|sp) \d*)* (?![0-9a-z])
    | (?:^|[-_:]) g? (?=[a-f]*\d) [0-9a-f]{7,40} (?![0-9a-z])
    | \d{4}-\d\d-\d\d | \d{6,}
    | (?:\.(?:7z|bz2|ear|gz|jar|rar|tar|tgz|war|xz|zip|zst)){0,2} !$""", re.VERBOSE)
SHA1 = re.compile(r"[0-9a-f]{40}")
IMAGE = re.compile(r"(?:(?<=/)|^)<[^<>]*>$")
COLUMNS = ["status", "reason", "id", "aliases", "severity", "package", "ecosystem", "old versions", "new versions",
           "known exploited (CISA KEV)", "malicious package", "only in development dependencies", "only in components known by a trace",
           "same vulnerability also in", "summary", "severity in the old scan", "accepted", "what to do"]
# The status of a row that is no finding.
NEW_CANDIDATE = "new NVD candidate"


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
    # A finding of what is not listed would be taken for one that is gone. No scan writes such a result.
    listed = {item["purl"] for item in result["components"]}
    if missing := sorted({ref for finding in result["vulnerabilities"].values() for ref in finding["affects"]} - listed):
        raise ValueError(f"{file} was changed after the scan: it has findings in {missing[0]}, which is not among its components")
    return result


class _Scan:
    """One result, indexed by package: (ecosystem, name)."""

    def __init__(self, result: dict, delivered: Mapping[str, Collection[str]] = MappingProxyType({})):
        """``delivered``: by name, where what was delivered itself lay in either scan, without the versions in the names of files
        and folders. Versions before 1.19.0 listed it among its own components, and so does a scan that could not look it up, or
        whose lists have its name."""
        self.result = result
        self.scopes, self.by_a_trace = scopes_of(result), known_by_a_trace(result)
        self.components: dict[tuple[str, str], dict[str, dict]] = {}
        named = {}
        told_of = {ref for entry in (*result["vulnerabilities"].values(), *(result.get("candidates") or {}).values()) for ref in entry["affects"]}
        whole_inputs = {one["name"] for one in result["inputs"]}
        for item in result["components"]:
            if (places := delivered.get(item["name"])) and item["purl"] not in told_of and all(
                    at in whole_inputs or _whatever_version(result, at) in places for at in item["locations"]):
                continue
            package = named[item["purl"]] = (item["ecosystem"], item["name"])
            self.components.setdefault(package, {})[item["version"]] = item
        # What a file is identified as, by its digest.
        self.identified: dict[str, set[tuple[str, str]]] = {}
        for package, by_version in self.components.items():
            for item in by_version.values():
                for digest in _digests(item):
                    self.identified.setdefault(digest, set()).add(package)
        # (finding, package) -> the versions that have it.
        self.affected: dict[tuple[str, tuple[str, str]], set[str]] = {}
        versions = {item["purl"]: item["version"] for item in result["components"]}
        for key, finding in result["vulnerabilities"].items():
            for ref in finding["affects"]:
                if ref in named:
                    self.affected.setdefault((key, named[ref]), set()).add(versions[ref])

    @cached_property
    def not_looked_up(self) -> dict[str, int]:
        """How many files could not be, by the ecosystem of what they may be."""
        incomplete = (self.result.get("summary") or {}).get("incomplete") or {}
        return {ecosystem: incomplete.get(field) or 0 for ecosystem, field in NOT_LOOKED_UP.items()}

    @cached_property
    def jars(self) -> list[dict]:
        """The jars that were delivered: those with a name, those without, and one's own."""
        return [file for (ecosystem, _), by_version in self.components.items() if ecosystem == "maven" for item in by_version.values()
                for file in item.get("files") or []] + (self.result.get("unidentified") or []) + (self.result.get("first_party") or [])

    @cached_property
    def jars_at(self) -> dict[str, set[str]]:
        """Place -> digests: an archive can have two files of one name."""
        out = defaultdict(set)
        for jar in self.jars:
            for at in jar.get("locations") or () if jar.get("sha1") else ():
                out[at].add(jar["sha1"])
        return out

    def held(self, item: dict) -> set[str]:
        """The digests of the files that a Maven component is, or was merged into."""
        own = _digests(item)
        if merged := item.get("merged_copies"):
            return own | {copy["jar"] for copy in merged if copy.get("jar")}
        # Results of versions before 1.17.0 do not say which jar it was: any that was there.
        files = {at for file in item.get("files") or [] for at in file.get("locations") or ()}
        return own.union(*(self.jars_at.get(at, ()) for at in item["locations"] if at not in files))

    @cached_property
    def beside(self) -> dict[tuple[str, str], dict[str, set[str]]]:
        """By ecosystem, and by file and by the folder of a project (which ends in "/"), what is listed or installed there:
        name -> versions."""
        out: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for (ecosystem, name), by_version in self.components.items():
            for version, at in ((version, at) for version, item in by_version.items() for at in item["locations"]):
                folder, part = _place(self.result, at)
                for key in (at, *([] if part else [folder + "/"])):
                    out[ecosystem, key][name].add(version)
        return out

    def may_have_brought(self, package: tuple[str, str], version: str) -> Iterator[tuple[str, set[str]]]:
        """The packages, with their versions, that were with a package of npm or PyPI where it is not known, or not in full,
        what brought that in: a lock file or an environment whose packages do not all tell what they require, and installed
        copies without a lock file beside them."""
        ecosystem, item = package[0], self.components[package][version]
        stated = item.get("introduced_by") or ()
        told = {INSTALLED_INTO.sub("", folder_in(self.result, entry["lockfile"])) for entry in stated if "lockfile" in entry}
        environments = tuple(entry["environment"] + "/" for entry in stated if "environment" in entry)
        for at in item["locations"]:
            folder, part = _place(self.result, at)
            if not part and folder not in told and not at.startswith(environments):
                yield from self.beside[ecosystem, folder + "/"].items()
        for entry in (entry for entry in stated if entry.get("requirements_unknown")):
            files = {entry.get("lockfile"), *entry.get("installed_with", ())}
            for (kind, at), names in list(self.beside.items()):
                if kind == ecosystem and (at in files or not at.endswith("/") and "environment" in entry and at.startswith(entry["environment"] + "/")):
                    yield from names.items()

    @cached_property
    def listed_by(self) -> dict[str, dict[str, tuple[set[str], set[str]]]]:
        """By the folder of a project: each Python package that something there has, with its versions in what tells all that
        there is, and in files of requirements, which need not."""
        out: dict[str, dict[str, tuple[set[str], set[str]]]] = defaultdict(lambda: defaultdict(lambda: (set(), set())))
        for (ecosystem, name), by_version in self.components.items():
            for version, item in by_version.items() if ecosystem == "pypi" else ():
                for at in item["locations"]:
                    out[_project(self.result, at)][name][_is_list(at)].add(identity("pypi", version))
        return out

    @cached_property
    def requires(self) -> dict[tuple[str, str], set[str | None]]:
        """(folder of a project, package) -> the ranges in which its files of requirements ask for it without a version, None
        for one from an address."""
        out = defaultdict(set)
        for entry in self.result.get("unpinned_requirements") or []:
            for text in entry["requirements"]:
                if name := requirement_name(text):
                    # One that pip would refuse ("django 3.2.0") has no range.
                    out[_project(self.result, entry["file"]), name].add((requirement(text) or (name, (), "*"))[2])
        for entry in self.result.get("outside_registry") or []:
            for at in entry["locations"] if entry["ecosystem"] == "pypi" else ():
                if _is_list(at):
                    out[_project(self.result, at), entry["package"]].add(None)
        return out

    @cached_property
    def taken_for_own(self) -> set[tuple[str, str]]:
        """The packages that the scan found and did not look up, for they are from a host that has no public ones, or what was
        delivered itself, under a name that is on no public list."""
        return {(entry["ecosystem"], entry["package"]) for entry in self.result.get("kept_back") or [] if entry["status"] == OWN} | {
            ("maven", one["name"]) for one in self.result.get("applications") or () if one["why_no_component"] == maven_names.NAME}

    def delivers(self, package: tuple[str, str], versions: set[str]) -> list[dict]:
        """The components of the package at one of the versions, however it is written ("3.2" and "3.2.0")."""
        return [item for version, item in self.components.get(package, {}).items() if _is_among(package, version, versions)]

    def has_file_of(self, items: list[dict]) -> bool:
        return any(digest in self.identified for item in items for digest in _digests(item))


def _whatever_version(result: dict, location: str) -> str:
    """Where something lies, as it is called in the delivery of any version."""
    return "/".join(VERSION_IN_NAME.sub("", part.lower()) for part in (*folder_in(result, location).split("/"), posixpath.basename(location)))


def _digests(item: dict) -> set[str]:
    return {file["sha1"] for file in item.get("files") or [] if file.get("sha1")}


def _is_among(package: tuple[str, str], version: str, versions: set[str]) -> bool:
    # Two builds of one Python version, 2.0.1+cpu and 2.0.1+cu118, are two things to deliver.
    return version in versions or any(
        identity("pypi", version) == identity("pypi", other) if package[0] == "pypi" else compare(package[0], version, other) == 0
        for other in versions)


def compare_results(old: dict, new: dict) -> dict:
    for name, result in (("old", old), ("new", new)):
        if not result["options"].get("vulnerabilities", True):
            raise ValueError(f"the {name} scan did not look up vulnerabilities (--no-vulns)")
    delivered: dict[str, set[str]] = defaultdict(set)
    for result in (old, new):
        for one in result.get("applications") or ():
            delivered[one["name"]] |= {_whatever_version(result, at) for at in one["locations"]}
    before, after = _Scan(old, delivered), _Scan(new, delivered)
    same = _same_findings(old["vulnerabilities"], new["vulnerabilities"])
    same_folders = _same_folders(new, old)
    lost = _not_covered_only_in(new, old, same_folders)
    gained = _not_covered_only_in(old, new, {there: here for here, there in same_folders.items()})
    hidden = _Hidden(before, after, lost, same_folders)
    findings, matched, fixed_in = [], set(), set()
    for (key, package), versions in before.affected.items():
        was = old["vulnerabilities"][key]
        now = {(k, package) for k in same[key]} & after.affected.keys()
        matched |= now
        # An advisory that was given several CVEs is a finding for each of them.
        for pair in sorted(now):
            left = after.affected[pair]
            reason = ("same-version" if any(_is_among(package, version, versions) for version in left)
                      else "still-affected-at-new-version")
            findings.append(_row("remaining", reason, new["vulnerabilities"][pair[0]], after, package, versions, left, (), was))
        if now:
            continue
        status, reason = _gone(package, versions, before, after, hidden)
        if status == "fixed" and package[0] == "npm":
            fixed_in |= {_place(old, at)[0] for version in versions for at in before.components[package][version]["locations"]
                         if not at.lower().endswith(".js")}
        elsewhere = {ref for k in same[key] for ref in new["vulnerabilities"][k]["affects"]} - {
            item["purl"] for item in after.components.get(package, {}).values()}
        findings.append(_row(status, reason, was, before, package, versions, after.components.get(package, ()), elsewhere, was))
    for (key, package), versions in after.affected.items():
        if (key, package) not in matched:
            finding = new["vulnerabilities"][key]
            reason = _brought(finding, package, versions, [after.components[package][v] for v in versions], before,
                              old.get("finished") or "")
            findings.append(_row("new", reason, finding, after, package, before.components.get(package, ()), versions, (), None))
    findings = _one_row_each(findings)
    to_do = remedies.Remedies(new, "upgrades.csv of the new scan") if any(f["status"] in ("new", "remaining") for f in findings) else None
    for row in findings:
        if row["status"] in ("new", "remaining"):
            of_it = after.components[row["ecosystem"], row["package"]]
            row["what_to_do"] = [entry for version in row["new_versions"] for entry in to_do.of(row["id"], of_it[version]["purl"])]
    findings.sort(key=lambda f: (list(STATUSES).index(f["status"]), not f["malicious"], not f["known_exploited_since"],
                                 SEVERITIES.index(f["severity"]), f["package"], f["id"]))
    return {"tool": {"name": "binwitness", "version": __version__}, "old": described(old), "new": described(new),
            "summary": _summary(findings), "findings": findings,
            "components": _component_changes(before, after),
            "not_recognised": coverage.not_recognised(old, new),
            **({"products": told} if (told := _products(old, new)) else {}),
            "candidates": _candidates(before, after),
            "notes": _notes(old, new, lost, gained, _missing_only_in(new, old, same_folders),
                            hidden.not_packed_again(fixed_in))}


def _products(old: dict, new: dict) -> list[dict]:
    """The products that the user named in both scans, or in one of them, with what NVD has of each at its versions. Apart from
    the findings, as in a scan."""
    named: list[dict[str, dict[str, dict]]] = []        # by product and version, for each scan
    for result in (old, new):
        held: dict[str, dict[str, dict]] = {}
        for one in result.get("products") or ():
            held.setdefault(one["product"], {})[one["version"]] = one
        named.append(held)
    before, after = named
    out = []
    for product in sorted(before.keys() | after.keys()):
        versions = [sorted(held.get(product, ())) for held in named]
        told = {"product": product, "old_versions": versions[0], "new_versions": versions[1]}
        if not all(versions):
            out.append({**told, "compared": False, "why": f"named in the {'old' if versions[0] else 'new'} scan only"})
            continue
        entries, affected = {}, defaultdict(lambda: (set(), set()))
        for side, held in enumerate((before, after)):
            for version, one in held[product].items():
                for entry in one["vulnerabilities"]:
                    entries[entry["id"]] = entry
                    affected[entry["id"]][side].add(version)
        rows = []
        for ident, (were, are) in affected.items():
            entry = entries[ident]
            if were and are:
                status, reason = "remaining", "same-version" if were & are else "still-affected-at-new-version"
            elif were:
                status, reason = ("no-longer-reported", "advisory-data-changed") if were.intersection(versions[1]) else ("fixed", "version-changed")
            elif are.intersection(versions[0]):
                recent = (entry["published"] or "")[:10] > (old.get("finished") or "")[:10]
                status, reason = "new", "published-since" if recent else "advisory-data-changed"
            else:
                status, reason = "new", "version-changed"
            rows.append({"status": status, "reason": reason, "id": ident, "severity": entry["severity"],
                         "known_exploited_since": entry["kev_date_added"], "flags": entry["flags"], "summary": entry["description"]})
        rows.sort(key=lambda row: (list(STATUSES).index(row["status"]), SEVERITIES.index(row["severity"]), row["id"]))
        out.append({**told, "compared": True, "summary": {status: sum(row["status"] == status for row in rows) for status in STATUSES},
                    "vulnerabilities": rows})
    return out


def _candidates(before: _Scan, after: _Scan) -> dict:
    """The NVD candidates that only the new scan has, by CVE and package. Apart from the findings: they are product names that
    match, not known to be of the component."""
    looked = {name: ((scan.result.get("summary") or {}).get("candidates") or {}).get("checked") for name, scan in (("old", before), ("new", after))}
    if not all(looked.values()):
        lacking = [name for name, checked in looked.items() if not checked]
        return {"compared": False, "looked_for": {name: bool(checked) for name, checked in looked.items()},
                "why": f"not looked for in the {' and the '.join(lacking)} scan"}
    were, are = ({} for _ in range(2))
    for scan, held in ((before, were), (after, are)):
        named = {item["purl"]: (package, version) for package, by_version in scan.components.items() for version, item in by_version.items()}
        for key, candidate in (scan.result.get("candidates") or {}).items():
            for package, version in (named[ref] for ref in candidate["affects"] if ref in named):
                held.setdefault((key, package), set()).add(version)
    known = {name for key, finding in before.result["vulnerabilities"].items() for name in ids_of(key, finding)}
    rows = []
    for (key, package), versions in are.items():
        if (key, package) not in were:
            candidate = after.result["candidates"][key]
            rows.append({"id": candidate["id"], "severity": candidate["severity"], "known_exploited_since": candidate["kev_date_added"],
                         "ecosystem": package[0], "package": package[1], "old_versions": sorted(before.components.get(package, ())),
                         "new_versions": sorted(versions), "a_finding_before": key in known, "summary": candidate["description"]})
    rows.sort(key=lambda row: (SEVERITIES.index(row["severity"]), row["package"], row["id"]))
    return {"compared": True, "summary": {"new": len(rows), "remaining": len(are.keys() & were.keys()), "gone": len(were.keys() - are.keys())},
            "new": rows}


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
            row["old_severity"] = min(row["old_severity"], f["old_severity"], key=SEVERITIES.index)
            if row["old_known_exploited_since"] is None:
                row["old_known_exploited_since"] = f["old_known_exploited_since"]
    return list(rows.values())


def _same_findings(old: dict, new: dict) -> dict[str, set[str]]:
    """The new scan's keys for each of the old's: a finding keeps its other ids when it is given a CVE."""
    by_id: dict[str, set[str]] = {}
    for key, finding in new.items():
        for name in ids_of(key, finding):
            by_id.setdefault(name, set()).add(key)

    def is_the_same(key: str, now: str) -> bool:
        """Two CVEs with an advisory in common are two flaws, unless there is only one of them left, and it is said to be
        the other as well."""
        return now == key or not (key.startswith("CVE-") and now.startswith("CVE-")) or key not in new and (
            key in new[now].get("aliases", ()) or now not in old and now in old[key].get("aliases", ()))
    return {key: {now for name in ids_of(key, finding) for now in by_id.get(name, ()) if is_the_same(key, now)}
            for key, finding in old.items()}


def ids_of(key: str, finding: dict) -> set[str]:
    """What else a finding is called."""
    # A record may list several CVEs: the one a finding is keyed by is the only one that tells it from the others.
    return {key, *(i for i in [*finding.get("aliases", []), *finding.get("osv_ids", [])]
                   if not (i.startswith("CVE-") and key.startswith("CVE-")))}


class _Hidden:
    """What the new scan does not show: the projects that only it did not cover, and what became of a copy that it does
    not list. A file or a package of one project says nothing of another's, so that all is told folder by folder."""

    def __init__(self, before: _Scan, after: _Scan, lost: dict[str, list[str]], same_folders: dict[str, str]):
        self.before, self.after, self.lost = before, after, lost
        self.was_at = same_folders
        self.now_at = {there: here for here, there in same_folders.items()}
        # The places where it lists anything of an ecosystem, and where each package.
        self.shown, self.shown_there = set(), set()
        for package, versions in after.components.items():
            for at in {at for item in versions.values() for at in item["locations"]}:
                places = {_place(after.result, at, unpacked) for unpacked in (False, True)}
                self.shown |= {(package[0], *place) for place in places}
                self.shown_there |= {(package, *place) for place in places}
        self.files = {(folder_in(after.result, at), posixpath.basename(at)) for versions in after.components.values()
                      for item in versions.values() for at in item["locations"]}
        # One that lists nothing any more tells as much of its project as any other.
        for at in after.result.get("lockfiles_without_packages") or []:
            self.shown.add(("npm", *_place(after.result, at)))
            self.files.add((folder_in(after.result, at), posixpath.basename(at)))
        # Where it lists something from a file that the old scan had nothing from.
        listed = {(self.now_at.get(folder_in(before.result, at)), posixpath.basename(at)) for versions in before.components.values()
                  for item in versions.values() for at in item["locations"]}
        self.newly_listed = {(ecosystem, _place(after.result, at)[0]) for (ecosystem, _), versions in after.components.items()
                             for item in versions.values() for at in item["locations"]
                             if (folder_in(after.result, at), posixpath.basename(at)) not in listed}
        self.holding = Counter(at for (ecosystem, _), versions in before.components.items() if ecosystem == "maven"
                               for at in {at for item in versions.values() for at in item["locations"]})
        self.folders = {kind: {folder_in(after.result, at) for at in found_at} for kind, found_at in lost.items()}
        self.above_now = {(kind, up) for kind, folders in self.folders.items() for folder in folders for up in folders_above(folder)}
        # Where they were in the old scan; None for one that was not there, or not there under that name. What a Java
        # project's build made can be anywhere, so that its build file was there says nothing.
        # The folder of a package that is without its metadata now had nothing to tell of before: its environment had.
        self.were = {kind: {None if kind == "Java" else same_folders.get(INSTALLED_INTO.sub("", folder)) for folder in folders}
                     for kind, folders in self.folders.items()}
        self.above = {kind: {up for folder in were if folder is not None for up in folders_above(folder)}
                      for kind, were in self.were.items()}
        # Where the projects that neither scan covered were in the old one.
        self.never = {kind: {same_folders.get(folder_in(after.result, at)) for at in found_at}
                      & {folder_in(before.result, at) for at in (before.result.get("not_covered") or {}).get(kind) or ()}
                      for kind, found_at in (after.result.get("not_covered") or {}).items()}
        # The files of requirements that have a package from a folder or a repository, and did not before: only where pip
        # builds it is it told what it is called and what it brings in.
        had_it = {(name, folder_in(before.result, at), posixpath.basename(at)) for name, at in _from_elsewhere(before.result)}
        self.from_elsewhere = [at for name, at in _from_elsewhere(after.result)
                               if (name, same_folders.get(folder_in(after.result, at)), posixpath.basename(at)) not in had_it]
        self.packed, self.packed_before = packed_places(after.result), packed_places(before.result)
        self.newly_packed = _newly_packed(before, after, self.packed)
        # Installed packages that only scripts are left of: those of one that has its package.json are not listed.
        self.untold = {installed.group() for kind in ("unmatched_scripts", "bundled_scripts", "project_scripts") for at in after.result.get(kind) or []
                       if (installed := INSTALLED_PACKAGE.match(folder_in(after.result, at)))}
        taken_before, taken, elsewhere = ({(kind, folder_in(scan.result, at)) for kind, found_at in (scan.result.get(told) or {}).items()
                                           for at in found_at} for scan, told in (
            (before, "taken_for_covered"), (after, "taken_for_covered"), (after, "covered_from_elsewhere")))
        # The folders with a project of npm's that something says a lock file above it is for.
        told_elsewhere = {folder for kind, folder in elsewhere - taken if kind == "npm"}
        self.spoken_for = {up for folder in told_elsewhere for up in folders_above(folder)}
        # Those of which something tells what they have now.
        self.told = told_elsewhere | {folder for kind, folder, part in self.shown if kind == "npm" and not part}
        # Where the projects that are taken for covered were, whether they were before, and whether they were not covered
        # then. As above, for a Java project that was neither, its place says nothing.
        self.taken: dict[str, set[tuple[str | None, bool, bool]]] = defaultdict(set)
        uncovered_before = {(kind, folder_in(before.result, at)) for kind, found_at in (before.result.get("not_covered") or {}).items()
                            for at in found_at}
        for kind, folder in taken:
            was = same_folders.get(folder)
            known, had_none = (kind, was) in taken_before, (kind, was) in uncovered_before
            self.taken[kind].add((was if known or had_none or kind != "Java" else None, known, had_none))
        # What each project asks for that only the new scan did not cover, or whose lock file only that could not read, unless
        # the old one shows that it had its own of it, and what was not found for those that it alone takes for covered.
        as_before = taken_before | uncovered_before
        newly_taken = {(kind, folder) for kind, folder in taken if (kind, same_folders.get(folder)) not in as_before}
        had = defaultdict(set)
        for (ecosystem, name), versions in before.components.items():
            for version, item in versions.items():
                for at in item["locations"]:
                    had[NOT_COVERED.get(ecosystem), _place(before.result, at)[0], name].add(version)

        # A result of a version before 1.9.0 does not say what they asked for.
        says_what = "not_covered_asks" in before.result
        asked_before = defaultdict(set)
        for told_in in ("not_covered_asks", "missing_dependencies"):
            for kind, files in (before.result.get(told_in) or {}).items():
                for at, asks in files.items():
                    for name, wanted in asks.items():
                        asked_before[kind, folder_in(before.result, at), name].add(wanted)
        never_covered = {(kind, folder_in(after.result, at)) for kind, found_at in (after.result.get("not_covered") or {}).items() for at in found_at}

        def only_now(kind: str, folder: str) -> bool:
            return says_what or folder in self.folders.get(kind, ()) or (kind, folder) not in taken | never_covered

        def its_own(kind: str, folder: str, name: str, wanted: str | None) -> bool:
            versions = had.get((kind, same_folders.get(folder), name), ())
            return kind in ACCEPTS and any(wanted is None or ACCEPTS[kind](wanted, version) is not False for version in versions)
        # By ecosystem: the package, in which range, and in which ranges it was asked for before; and the packages of which the
        # project states the version that it gets.
        self.asks: dict[str, list[tuple[str, str | None, Collection[str | None], Collection[str]]]] = defaultdict(list)
        for kind, files in (after.result.get("not_covered_asks") or {}).items():
            for at, asks in files.items():
                folder = folder_in(after.result, at)
                anew = (kind, folder) in newly_taken
                if anew or only_now(kind, folder):
                    self.asks[kind] += [(name, wanted, asked_before.get((kind, same_folders.get(folder), name), ()), ())
                                        for name, wanted in asks.items() if anew or not its_own(kind, folder, name, wanted)]
        # What the others ask for that was found nowhere. What they had, as far as the old scan tells, if only for a package
        # of theirs, may be what they have.
        for kind, files in (after.result.get("missing_dependencies") or {}).items():
            for at, asks in files.items():
                folder = folder_in(after.result, at)
                if says_what or (kind, same_folders.get(folder)) not in uncovered_before:
                    self.asks[kind] += [(name, wanted, () if its_own(kind, folder, name, wanted) else asked_before.get(
                        (kind, same_folders.get(folder), name), ()), ()) for name, wanted in asks.items()]
        # A project at a new place may be one that is gone from where it was.
        moved = defaultdict(set)
        for (project, name), ranges in before.requires.items():
            if project not in self.now_at:
                moved[name] |= ranges
        for (project, name), ranges in after.requires.items():
            stated, was = after.listed_by.get(project, {}), same_folders.get(project)
            if name not in stated:
                known = moved[name] if was is None else before.requires.get((was, name), ())
                self.asks["Python"] += [(name, wanted, known, stated) for wanted in ranges]
        # The lists of requirements, and whether each has what it did not; and the projects that a lock file tells everything of.
        lists_before = {(folder_in(before.result, at), posixpath.basename(at)): names for at, names in _lists(before.result).items()}
        self.lists = [(at, was is None or not names <= was) for at, names in _lists(after.result).items()
                      for was in [lists_before.get((same_folders.get(folder_in(after.result, at)), posixpath.basename(at)))]]
        self.locked = {_project(after.result, at) for (ecosystem, _), versions in after.components.items() if ecosystem == "pypi"
                       for item in versions.values() for at in item["locations"] if pypi.is_lock(posixpath.basename(at).lower())}
        # Those that the old scan had as well too: they may match what has another name now.
        self.told_to_pass_over = after.result["options"].get("exclude") or ()
        self.unread = {(folder_in(after.result, at), _stem(at)): at for at in after.result.get("not_read") or []}
        # Those that only it could not read, or not in full: the lock files and lists by ecosystem, the others under None. A
        # result of a version before 1.8.0 has only how many there are.
        no_news = {(folder_in(before.result, at), _stem(at)) for at in before.result.get("not_read") or []}
        self.newly_unread: dict[str | None, list[str]] = defaultdict(list)
        for (folder, stem), at in self.unread.items():
            if (same_folders.get(folder), stem) not in no_news:
                self.newly_unread[_lists_packages_of(at)].append(at)
        if "not_read" not in after.result:
            counted = (after.result.get("summary") or {}).get("incomplete") or {}
            for of, count in ((None, "files_not_read"), ("npm", "lockfiles_not_read"), ("pypi", "lockfiles_not_read")):
                self.newly_unread[of] += [""] * bool(counted.get(count))
        # Anything may have been put into an archive since.
        self.archives_unread = [at for at in self.newly_unread[None] if at and _may_hold_others(at)]
        self.locks_not_read = {(ecosystem, folder) for folder, at in ((folder_in(after.result, at), posixpath.basename(at).lower())
                                                                      for at in after.result.get("not_read") or [])
                               for ecosystem, is_one in (("npm", at in LOCKFILES), ("pypi", pypi.is_lock(at))) if is_one}
        # One that only it could not read may have any package, unless its project, or one of its workspaces, says what it asks for.
        says = {(kind, up) for kind, files in (after.result.get("not_covered_asks") or {}).items() for at in files
                for up in folders_above(folder_in(after.result, at))}
        self.may_have_any = {ecosystem for ecosystem, unread in self.newly_unread.items() for at in unread
                             if ecosystem and at and (NOT_COVERED[ecosystem], _project(after.result, at)) not in says}

    def may_be_in_what_was_not_looked_up(self, ecosystem: str) -> bool:
        """Whether the new scan could not look up something in which a component that is gone may be. Of scripts a result has no digests."""
        return bool(self.after.not_looked_up.get(ecosystem)) and (ecosystem != "maven" or self.jars_that_may_be_new)

    @cached_property
    def jars_that_may_be_new(self) -> bool:
        """Whether one of the jars that were not looked up may be there for the first time. Only the same bytes tell that one is not:
        another build under the same name can have anything in it."""
        jars = [jar for jar in self.after.result.get("unidentified") or [] if lookup_failed(jar)]
        known = {jar.get("sha1") for jar in self.before.jars}
        # A result may have been cut to the number alone, or have something else where the digests were.
        return len(jars) < self.after.not_looked_up["maven"] or not all(SHA1.fullmatch(str(digest)) for digest in known) or any(
            jar.get("sha1") not in known for jar in jars)

    def read_again(self, location: str) -> bool:
        """Whether the new scan has something from the file: what it does not have from it is gone from it."""
        here = self.now_at.get(folder_in(self.before.result, location))
        return here is not None and (here, posixpath.basename(location)) in self.files

    def looked_into(self, ecosystem: str, location: str) -> bool:
        """Whether the new scan has something from where the copy was: from the file that listed it, or, for one that was
        there itself, from the folder it was in."""
        folder = folder_in(self.before.result, location)
        alone = ecosystem == "maven" or INSTALLED_INTO.search(folder)
        return self.read_again(location) or bool(alone) and (ecosystem, self.now_at.get(INSTALLED_INTO.sub("", folder)), "") in self.shown

    def passed_over(self, location: str) -> bool:
        """Whether the new scan was told to leave out the file, or a folder or an archive that it is in, which the old one
        has looked into: what is there now in its place says nothing of it."""
        if not self.told_to_pass_over:
            return False
        folder, inputs = folder_in(self.before.result, location), self.after.result["inputs"]
        # Where it would be now: nothing may be left of the folder.
        up = next((up for up in folders_above(folder) if up in self.now_at), None)
        now = folder if up is None else posixpath.join(self.now_at[up], folder[len(up):].lstrip("/"))
        places = {location, posixpath.join(now, posixpath.basename(location))}
        if len(inputs) == len(self.before.result["inputs"]) == 1:
            # A folder may have become an archive.
            places = {posixpath.join(inputs[0]["name"] + into, at, posixpath.basename(location)) for into in ("", "!") for at in (folder, now)}
        return any(fnmatch(part, pattern) for place in places for up in folders_above(place) for part in (up, up.rstrip("!"))
                   for pattern in self.told_to_pass_over)

    def could_not_read(self, package: tuple[str, str], location: str) -> bool:
        """Whether the file that had the copy is there and was not read, or in part, or the lock file that is there now. A
        library's own that tells its version was read as far as it matters here."""
        at = self.unread.get((self.now_at.get(folder_in(self.before.result, location)), _stem(location)))
        if at is not None and not (package[0] == "maven" and any(
                at in item["locations"] for item in self.after.components.get(package, {}).values())):
            return True
        folder, part = _place(self.before.result, location)
        return not part and (package[0], self.now_at.get(folder)) in self.locks_not_read

    def may_be_in_an_unread_archive(self, package: tuple[str, str]) -> bool:
        """Whether one that was not read, or in part, may have what is gone. What was read of it may be the package itself."""
        now = [at for item in self.after.components.get(package, {}).values() for at in item["locations"]]
        return any(not any(at == archive or at.startswith(archive + "!/") for at in now) for archive in self.archives_unread)

    def lost_its_own(self, ecosystem: str, location: str) -> bool:
        """Whether the project may have come without what listed the copy, being taken for covered by what is elsewhere and
        has all that it asks for. That one need not be about it. The project is where it was, or below it, or at a new place.
        One that was taken for covered before as well had no jar of its own, and has from a lock file above it what it asks
        for: from another there now, if that one gave way to it. So does one that was not covered."""
        project = _project(self.before.result, location)
        gave_way = (ecosystem, self.now_at.get(_place(self.before.result, location)[0])) in self.newly_listed
        return any(was is None or not (known and ecosystem == "maven" or (known or had_none) and gave_way) and (
            project in folders_above(was) or not known and was in folders_above(project))
            for was, known, had_none in self.taken[NOT_COVERED.get(ecosystem, "")])

    def is_named_at(self, location: str, files: list[str], unseen: bool) -> bool:
        """Whether one of the files, which name the package of the copy and not its version, is of the project that the copy
        was of, or, where nothing shows what became of that, of one below it, which may have had it from there."""
        project = _project(self.before.result, location)
        named = {self.was_at.get(_project(self.after.result, at)) for at in files} - {None}
        return project in named or unseen and any(project in folders_above(folder) for folder in named)

    def is_from_elsewhere(self, location: str, unseen: bool) -> bool:
        """Whether a list of the project that the copy was of has a package from a folder or a repository in its place. One for
        development only does not have what the project is delivered with."""
        used = _is_list(location) and lists_what_is_used(location)
        return self.is_named_at(location, [at for at in self.from_elsewhere if not used or lists_what_is_used(at)], unseen)

    def is_left_to_a_list(self, location: str) -> bool:
        """Whether a list of requirements may be what there is now of the project that a copy was of, which is gone with the
        lock file or the environment that had it: one that was there as well, or one that is new or has more than it had."""
        return self.now_at.get(_project(self.before.result, location)) not in self.locked and any(
            has_more or self.is_named_at(location, [at], True) for at, has_more in self.lists)

    def was_never_covered(self, ecosystem: str, location: str) -> bool:
        """Whether the copy was in a project that neither scan covered. What an npm project has is in its folder itself."""
        folder = INSTALLED_INTO.sub("", folder_in(self.before.result, location))
        return not self.never.get(NOT_COVERED.get(ecosystem), set()).isdisjoint([folder] if ecosystem == "npm" else folders_above(folder))

    def replaced(self, package: tuple[str, str], location: str) -> bool:
        """Whether, for every copy of the package that is gone from where one was, there is one at another version. One
        that was beside it before says nothing of it."""
        folder, part = _place(self.before.result, location)
        were = _copies(self.before, package, folder, part)
        now = _copies(self.after, package, self.now_at.get(folder), part)
        versions, versions_now = {version for version, _ in were}, {version for version, _ in now}
        return (sum(version not in versions for version, _ in now)
                >= sum(version not in versions_now for version, _ in were))

    def holder_is_there(self, item: dict, location: str) -> bool:
        """Whether the new scan has the file, at whatever version, that a component was merged or packed into, or the library
        that the file came in."""
        holders = {(held["ecosystem"], held["name"]) for versions in self.before.components.values() for held in versions.values()
                   if held["purl"] in (item.get("contained_in") or ())}
        return not holders.isdisjoint(self.after.components) or _script(location) in self.names[location.lower().endswith(".js")]

    @cached_property
    def names(self) -> dict[bool, set[str]]:
        """The names, without a version, of the scripts (True) and of the jars that the new scan tells of."""
        result = self.after.result
        listed = {at for item in result["components"] for at in [*item["locations"], *(
            at for file in item.get("files") or [] for at in file["locations"])]}
        listed.update(at for kind in (*UNNAMED_SCRIPTS, "packed_scripts") for at in result.get(kind) or ())
        listed.update(at for jar in result.get("first_party") or [] for at in jar.get("locations") or ())
        return {script: {_script(at) for at in listed if at.lower().endswith(".js") == script} for script in (True, False)}

    def one_more(self, now: list[tuple[str, str]], before: list[tuple[str, str]], accounted_for: bool) -> bool:
        """Whether the new scan found one of the things, each with its location, in more files of a folder. One in a new
        folder may have been in one that is gone, if it is known what became of the copies that are asked about
        (``accounted_for``), and may be one of them if not."""
        here = Counter((what, self.was_at.get(folder_in(self.after.result, at))) for what, at in now)
        folders = [(what, folder_in(self.before.result, at)) for what, at in before]
        return bool(here - Counter((what, folder if folder in self.now_at else None) for what, folder in folders
                                   if accounted_for or folder in self.now_at))

    def may_be_packed(self, package: tuple[str, str], location: str) -> bool:
        """Whether what a lock file or a node_modules listed, which is gone, may be in packed scripts now. Those of another
        project are not made of it, unless that is one above it, for what is below often builds into a folder of that, or a
        new one, which it may have become. A new one below it has the part of it that is there, and tells of that: of scripts
        where that part had some before, if those of the parts that nothing tells of now were others. A project of which
        nothing tells any more what it has may have been built into any (a server's public folder), but for those that had
        some when it had its own, and none that was the same."""
        folder = INSTALLED_INTO.sub("", folder_in(self.before.result, location))
        here = self.now_at.get(folder)
        built = {at: folders_above(folder_in(self.before.result, at)) for (project, _), scripts in self.packed_before.items()
                 if project == folder for at in scripts}
        its_own = _held(self.before.result, built)
        untold = {at for at, above in built.items() if not any(self.now_at.get(up) in self.told for up in above[:above.index(folder)])}
        had_its_own = any(project == folder for project, _ in self.packed_before)
        # The parts of it that nothing tells of now, and that had no script of their own: another may have had theirs.
        parts = {folder_in(self.before.result, at) for at in (self.before.result.get("covered_from_elsewhere") or {}).get("npm") or ()}
        went_elsewhere = any(folder in folders_above(part)[1:] and self.now_at.get(part) not in self.told
                             and not any(part in above for above in built.values()) for part in parts)
        for (project, below), scripts in self.packed.items():
            if project is None:
                return True
            if (package, project, "") in self.shown_there and below in self.spoken_for:
                continue
            was = self.was_at.get(project)
            if here is not None and here in folders_above(project)[1:] and ("npm", f"{was}/") not in self.before.beside:
                there = {at for at, above in built.items() if self.was_at.get(below) in above}
                if there and not went_elsewhere and _held(self.before.result, untold).isdisjoint(
                        _held(self.before.result, there) | _held(self.after.result, scripts)):
                    continue
            were = self.packed_before.get((was, self.was_at.get(below)))
            if was in folders_above(folder)[1:] or here not in self.told and not (
                    had_its_own and were and its_own.isdisjoint(_held(self.before.result, were) | _held(self.after.result, scripts))):
                return True
        return False

    def not_packed_again(self, folders: Collection[str]) -> dict[str | None, list[str]]:
        """Of the projects that were in the folders, those of which each packed script holds what one of theirs did before.
        One that has none beside it may be what those are of that have no project (None): a front end in a server's jar."""
        with_scripts = {self.was_at.get(project): project for project, _ in self.packed if project is not None}
        out, known = {}, self.after.result.get("packed_scripts") or {}
        for was in {folder if folder in with_scripts else None for folder in folders}:
            project = with_scripts.get(was)
            now, were = ({at for (its, _), scripts in places.items() if its == where for at in scripts}
                         for places, where in ((self.packed, project), (self.packed_before, was)))
            if now and now <= known.keys() and _held(self.after.result, now) <= _held(self.before.result, were):
                out[project] = nearest_first(now)
        return out

    def is_there_without_its_manifest(self, location: str) -> bool:
        """Whether there are scripts in the folder that a package was installed in, and no package.json that tells of it."""
        return bool(INSTALLED_INTO.search(folder := folder_in(self.before.result, location))) and self.now_at.get(folder) in self.untold

    def may_be_merged(self, package: tuple[str, str], gone: Iterable[str]) -> bool:
        """Whether a copy of the package that was a script of its own, and is ``gone``, may be in a packed one now. Each copy
        at a new place is what became of one, and one that is installed what became of them all."""
        around = {up for at in gone if at.lower().endswith(".js") for up in folders_above(folder_in(self.before.result, at))}
        if not around or not any(project is None or self.was_at.get(project) in around for project in self.newly_packed):
            return False
        were, now = ([at for item in scan.components.get(package, {}).values() for at in item["locations"]] for scan in (self.before, self.after))
        places = {(folder_in(self.before.result, at), posixpath.basename(at)) for at in were}
        scripts = {place for place in places if place[1].lower().endswith(".js")}
        places_now = Counter((self.was_at.get(folder_in(self.after.result, at)), posixpath.basename(at)) for at in set(now))
        new = [at for at in now if (self.was_at.get(folder_in(self.after.result, at)), posixpath.basename(at)) not in places]
        return all(at.lower().endswith(".js") for at in new) and len(set(new)) < len(scripts - places_now.keys())

    def may_hold(self, package: tuple[str, str], versions: set[str]) -> bool:
        """Whether one of the versions may still be delivered in such a project, though the package is seen elsewhere at
        another: where it was is one, or shows nothing now and one is above it, below it or at a new place."""
        kind = NOT_COVERED.get(package[0])
        if kind not in self.lost:
            return False
        for folder, part, project in {(*_place(self.before.result, at, self.holding[at] > 1), project_folder(at)) for version in versions
                                      for at in self.before.components[package][version]["locations"]}:
            here = self.now_at.get(folder)
            if here in self.folders[kind]:
                return True
            if (package[0], here, part) in self.shown:
                shows_it = (package, here, part) in self.shown_there
                # An environment that does not have it any more, of a project that is not covered now, or that one below it
                # had its packages from.
                whose = folder_in(self.before.result, posixpath.join(project, "file"))
                if kind == "Python" and not shows_it and (self.now_at.get(whose) in self.folders[kind] or (
                        kind, self.now_at.get(whose)) in self.above_now and self.had_from(whose, kind)):
                    return True
                # A lock file has the versions of the projects below it too, until they are taken out of it, or it has
                # others than they ask for. The jars beside a build file are in folders below it, and it is not covered
                # once one that it asks for is gone; a folder of jars that is in no archive can be any project's.
                if part != "a script" and (
                        not shows_it and (self.lies_in_a_folder(folder, part) or not self.folders[kind].isdisjoint(folders_above(here)))
                        if kind == "Java" else (kind, here) in self.above_now and (not shows_it or self.had_from(folder, kind))):
                    return True
            elif None in self.were[kind] or folder in self.above[kind] or not self.were[kind].isdisjoint(folders_above(folder)):
                return True
        return False


    def is_asked_for(self, package: tuple[str, str], versions: set[str]) -> bool:
        """Whether a project that only the new scan did not cover, or not in full, asks for one of the versions, or for
        what brought it in the old one: a project that was split off, for one. An upgrade elsewhere says nothing of what
        it gets."""
        asked = self.asks.get(NOT_COVERED.get(package[0], ""))
        if not asked:
            return False
        items = {item["purl"]: item for by_version in self.before.components.values() for item in by_version.values()}
        users = defaultdict(set)
        for purl, item in items.items():
            for needed in item.get("depends_on") or ():
                users[needed].add(purl)
        waiting = [self.before.components[package][version]["purl"] for version in versions]
        brings = set(waiting)
        while waiting:
            more = users[waiting.pop()] - brings
            brings |= more
            waiting += more
        named = defaultdict(set)
        for purl in brings & items.keys():
            named[items[purl]["name"].rpartition(":")[2]].add(items[purl]["version"])
        if package[0] != "maven":
            for name, there in (each for version in versions for each in self.before.may_have_brought(package, version)):
                named[name] |= there
        for entry in (entry for version in versions for entry in self.before.components[package][version].get("introduced_by") or ()):
            if entry["paths_total"] > len(entry["paths"]) and "through" not in entry:
                return True     # a result of a version before 1.9.0 does not say what else brought it
            for label in {*entry.get("through", ()), *(step for way in entry["paths"] for step in way["path"]),
                          *(need.get(who) for need in entry["required_by"] for who in ("package", "bundled_in"))} - {None}:
                name, _, version = label.rpartition("@")
                named[name].add(version)
        # What a Java project asks for besides what it names was not in an application of another's.
        any_others = package[0] != "maven" or any(
            self.lies_in_a_folder(*_place(self.before.result, at, self.holding[at] > 1)) for version in versions
            for at in self.before.components[package][version]["locations"])
        return any(any_others and None not in before if name == "*" else package[1] not in stated and any(
            _gets_now(package[0], wanted, before, version) for version in named.get(name, ())) for name, wanted, before, stated in asked)

    def is_required_anew(self, package: tuple[str, str], versions: set[str]) -> bool:
        """Whether a file of requirements asks for the package itself, without a version, and takes now what it did not."""
        return package[0] == "pypi" and any(
            name == package[1] and _gets_now("pypi", wanted, before, version) for name, wanted, before, _ in self.asks.get("Python", ())
            if before for version in versions)

    def is_brought_still(self, package: tuple[str, str], versions: set[str]) -> bool:
        """Whether a file of requirements has what brought the package in, in the version that did, and nothing there says which
        version of the package itself comes with it. Where that was so before, the package was from elsewhere."""
        ways = [[step.rpartition("@")[::2] for step in reversed(way)] for version in versions
                for entry in self.before.components[package][version].get("introduced_by") or ()
                if (sure := {need["package"] for need in entry["required_by"] if need["package"]})
                for way in [*([step] for step in sure), *(way["path"][:-1] for way in entry["paths"] if way["path"][-2:-1] and way["path"][-2] in sure),
                            # The other ways are not told, only who is on them.
                            *([far, *sure] for far in entry.get("through", ()) if entry["paths_total"] > len(entry["paths"]))]]

        def brings(listed: dict[str, tuple[set[str], set[str]]]) -> bool:
            nearest = (next((version in listed[name][True] and not listed[name][False] for name, version in (
                (name, identity("pypi", version)) for name, version in way) if name in listed), False) for way in ways)
            return package[1] not in listed and any(nearest)
        return package[0] == "pypi" and bool(ways) and any(
            brings(listed) and not brings(self.before.listed_by.get(self.was_at.get(project), {})) for project, listed in self.after.listed_by.items())

    @staticmethod
    def lies_in_a_folder(folder: str, part: str) -> bool:
        """Whether a jar is one of a folder of them, which can be any project's, and in no archive."""
        return not part and not re.search("[!>]", folder)

    def had_from(self, folder: str, kind: str) -> bool:
        """Whether one of the projects that only the new scan did not cover may have had its packages from the folder's
        lock file before. A result of a version before 1.8.0 does not say which had."""
        elsewhere = self.before.result.get("covered_from_elsewhere")
        if elsewhere is None:
            return True
        now = {self.now_at.get(was) for was in (folder_in(self.before.result, at) for at in elsewhere.get(kind) or ())
               if folder in folders_above(was)}
        return not now.isdisjoint(self.folders[kind]) or None in now and None in self.were[kind]


def _gets_now(ecosystem: str, wanted: str | None, before: Collection[str | None], version: str) -> bool:
    """Whether what is asked for may be the version, and what was asked for before may not. What came from an address then,
    and is the registry's now, is another matter."""
    accepts = ACCEPTS.get(NOT_COVERED[ecosystem], lambda wanted, version: None)

    def may_get(wanted: str | None) -> bool:
        return wanted is None or accepts(wanted, version) is not False
    return may_get(wanted) and not any(was == wanted or was is not None and may_get(was) for was in before)


def _missing_only_in(result: dict, other: dict, same_folders: dict[str, str]) -> dict[str, dict[str, dict[str, str | None]]]:
    """What the projects of the one ask for and it has nowhere, less what the other did not have for them either."""
    known = {(kind, folder_in(other, at), name) for kind, files in (other.get("missing_dependencies") or {}).items()
             for at, asks in files.items() for name in asks}
    out: dict[str, dict[str, dict[str, str | None]]] = {}
    for kind, files in (result.get("missing_dependencies") or {}).items():
        for at, asks in files.items():
            was = same_folders.get(folder_in(result, at))
            if more := {name: wanted for name, wanted in asks.items() if (kind, was, name) not in known}:
                out.setdefault(kind, {})[at] = more
    return out


def _from_elsewhere(result: dict) -> list[tuple[str, str]]:
    return [(entry["package"], at) for kind in ("outside_registry", "from_a_folder") for entry in result.get(kind) or []
            if entry["ecosystem"] == "pypi" for at in entry["locations"] if _is_list(at)]


def _lists(result: dict) -> dict[str, set[str | None]]:
    """The files of requirements, each with the names of the packages in it."""
    out: dict[str, set[str | None]] = defaultdict(set)
    for name, at in [*((item["name"], at) for item in result["components"] if item["ecosystem"] == "pypi" for at in item["locations"]),
                     *_named_without_version("pypi", result), *((None, entry["file"]) for entry in result.get("unpinned_requirements") or []),
                     *_from_elsewhere(result)]:
        if _is_list(at):
            out[at].add(name)
    return out


def _lists_packages_of(location: str) -> str | None:
    """The ecosystem of a lock file, or of a list of requirements, by its name; None for any other file."""
    name = posixpath.basename(location).lower()
    return "npm" if name in LOCKFILES else "pypi" if pypi.is_lock(name) or pypi.is_requirements(location.lower().split("/")) else None


def _held(result: dict, scripts: Iterable[str]) -> set[str]:
    """What is in the scripts, by its SHA-256. A result of a version before 1.9.1 does not say."""
    known = result.get("packed_scripts") or {}
    return {known[at] for at in scripts if at in known}


def _newly_packed(before: _Scan, after: _Scan, places: Iterable[tuple[str | None, str]]) -> set[str | None]:
    """The projects (see ``uncovered.packed_places``) with a packed script that is new, or holds something else than it did.
    A result of a version before 1.9.1 does not say what they held: then only one that is named by its content is known
    to be the same."""
    held = before.result.get("packed_scripts")
    names = {posixpath.basename(at) for kind in ("bundled_scripts", "unmatched_scripts") for at in before.result.get(kind) or []
             if staticjs.is_named_by_its_content(at)} if held is None else set()
    known = set((held or {}).values())
    new = {up for at, digest in (after.result.get("packed_scripts") or {}).items()
           if digest not in known and posixpath.basename(at) not in names for up in folders_above(folder_in(after.result, at))}
    return {project for project, folder in places if folder in new}


def _copies(scan: _Scan, package: tuple[str, str], folder: str | None, part: str) -> set[tuple]:
    """(version, location) of each copy of the package in the folder."""
    return {(identity(package[0], version), at) for version, item in scan.components.get(package, {}).items()
            for at in item["locations"] if _place(scan.result, at) == (folder, part)}


def _project(result: dict, location: str) -> str:
    """The folder of the project that a file is about."""
    return folder_in(result, posixpath.join(listed_for(location), "file"))


def _place(result: dict, location: str, unpacked: bool = False) -> tuple[str, str]:
    """The folder of the project that has a component at the location, and the file in it when that speaks for itself
    alone: a script lying there, or a jar with libraries unpacked into it."""
    part = "a script" if location.lower().endswith(".js") else f"in {_stem(location)}" if unpacked else ""
    return INSTALLED_INTO.sub("", folder_in(result, location)), part


def _gone(package: tuple[str, str], versions: set[str], before: _Scan, after: _Scan, hidden: _Hidden) -> tuple[str, str]:
    ecosystem, name = package
    delivered = after.components.get(package)
    were = [before.components[package][version] for version in versions]
    if any(item.get("vulnerabilities_checked") is False for item in (delivered or {}).values()) or package in after.taken_for_own:
        return "unconfirmed", "not-checked"
    if delivered:
        if after.delivers(package, versions):
            return "no-longer-reported", "same-version"
    if after.has_file_of(were):
        return "no-longer-reported", "identified-differently"

    copies = {at for item in were for at in item["locations"]}
    replaced = {at for at in copies if delivered and hidden.replaced(package, at)}
    shown = bool(delivered) and all(at in replaced or hidden.read_again(at) for at in copies)

    def there(listed) -> bool:
        """Whether the new scan lists something that may be one that is gone. The version seen may be another copy's:
        what the old scan had as well says nothing of it."""
        now = listed(after.result)
        return hidden.one_more(now, listed(before.result), shown) if delivered else bool(now)

    # The file itself, or for a library inside another's jar the file that holds it.
    locations = {at for item in were for at in [*item["locations"], *(
        at for file in item.get("files") or [] for at in file["locations"])]}
    held_it = set().union(*map(before.held if ecosystem == "maven" else _digests, were))
    if any(jar.get("sha1") in held_it for jar in after.result.get("unidentified") or []) \
            or there(_unidentified_jars({_stem(at) for at in locations})) \
            or ecosystem == "npm" and (there(_unidentified_scripts(name, locations, before, hidden))
                                       or any(map(hidden.is_there_without_its_manifest, copies - replaced))) \
            or _is_unidentified_now(package, versions, before, after, hidden):
        return "unconfirmed", "file-unidentified"
    if any(jar.get("sha1") in held_it for jar in after.result.get("first_party") or []):
        return "unconfirmed", "not-checked"
    lost = copies - replaced
    if any(item.get("confidence") == "trace" and hidden.holder_is_there(item, at) for item in were for at in item["locations"]
           if at in lost):
        return "unconfirmed", "no-longer-stated"
    unseen = [at for at in lost if not hidden.looked_into(ecosystem, at)]
    # A file that states a version now, and did not before, may do so for the others of its project.
    stated = {(hidden.now_at.get(folder_in(before.result, at)), posixpath.basename(at)) for item in before.components[package].values()
              for at in item["locations"]}
    newly_stated = {_project(after.result, at) for item in (delivered or {}).values() for at in item["locations"]
                    if (folder_in(after.result, at), posixpath.basename(at)) not in stated}
    nameless = [at for named, at in _named_without_version(ecosystem, after.result) if named == name and ecosystem == "pypi"
                and _project(after.result, at) not in newly_stated]
    if there(lambda result: [found for found in _named_without_version(ecosystem, result) if found[0] == name]) or any(
            hidden.is_named_at(at, nameless, at in unseen) for at in lost) or (
            hidden.is_required_anew(package, versions) or hidden.is_brought_still(package, versions)):
        return "unconfirmed", "version-not-stated"
    if there(foreign := lambda result: [
            (name, at) for kind in ("outside_registry", "version_from_elsewhere", "from_a_folder") for entry in result.get(kind) or []
            if (entry["ecosystem"], entry["package"]) == package for at in entry["locations"]]) or any(
            hidden.is_named_at(at, [at for _, at in foreign(after.result)], False) for at in unseen) or \
            ecosystem == "pypi" and there(lambda result: [(name, entry["location"]) for entry in result.get("distribution_packages") or []
                                                          if entry["package"] == name]):
        return "unconfirmed", "not-from-the-registry"
    # A lock file or an environment that is read again tells of everything that it has.
    if ecosystem == "pypi" and any(hidden.is_from_elsewhere(at, at in unseen) for at in lost if at in unseen or _is_list(at)):
        return "unconfirmed", "not-from-the-registry"
    if ecosystem == "npm" and (any(not at.lower().endswith(".js") and hidden.may_be_packed(package, at) for at in unseen)
                               or hidden.may_be_merged(package, lost)):
        return "unconfirmed", "only-in-packed-scripts"
    if not shown and _leaves_out_more(ecosystem, before.result["options"], after.result["options"]) or any(map(hidden.passed_over, copies)):
        return "unconfirmed", "scanned-differently"
    incomplete = (after.result.get("summary") or {}).get("incomplete") or {}
    # Of a lock file, a part may have been read.
    if not shown and (hidden.newly_unread[None] or hidden.may_be_in_what_was_not_looked_up(ecosystem)) or (
            hidden.newly_unread[ecosystem] and replaced != copies) or (
            hidden.may_hold(package, versions) if delivered else NOT_COVERED.get(ecosystem) in hidden.lost) or any(
            # A file of requirements has some of what its project asks for, and that one is gone from it says no more.
            hidden.was_never_covered(ecosystem, at) for at in (lost if ecosystem == "pypi" else unseen)
            if at in unseen or not INSTALLED_INTO.search(posixpath.dirname(at))) or any(
            hidden.lost_its_own(ecosystem, at) for at in unseen) or any(hidden.could_not_read(package, at) for at in copies) or (
            ecosystem in hidden.may_have_any or hidden.may_be_in_an_unread_archive(package)) or (
            hidden.is_asked_for(package, versions)) or (
            # What was not told of the packages in one can bring in what it listed itself before, or a lock file that is gone.
            ecosystem == "pypi" and incomplete.get("requirements_not_looked_up") and any(
                _is_list(at) or at in unseen and hidden.is_left_to_a_list(at) for at in lost)):
        return "unconfirmed", "files-not-looked-up"
    return "fixed", "version-changed" if delivered else "component-removed"


def _is_list(location: str) -> bool:
    """Whether a file with Python packages is a list of requirements. One that another takes in may have any name."""
    name = posixpath.basename(location).lower()
    return not (pypi.is_lock(name) or name in ("metadata", "pkg-info") or name.endswith((".dist-info", ".egg-info")) or INSTALLED_INTO.search(location))


def _may_hold_others(unread: str) -> bool:
    folder, name = posixpath.split(unread.lower())
    return not (posixpath.splitext(name)[1][1:] in SINGLE_FILES or name in SINGLE_NAMES
                or posixpath.basename(folder) == "node_modules" or posixpath.basename(folder).startswith("@"))


def _unidentified_jars(names: set[str]) -> Callable[[dict], list[tuple[str, str]]]:
    return lambda result: [(_stem(at), at) for jar in result.get("unidentified") or []
                           for at in jar.get("locations") or [jar["filename"]] if _stem(at) in names]


def _unidentified_scripts(package: str, locations: set[str], before: _Scan, hidden: _Hidden) -> Callable[[dict], list[tuple[str, str]]]:
    """Those named for the package, and those that are under the name of one it was found as where that was. Any project
    has a main.js."""
    scripts = [at for at in locations if at.lower().endswith(".js")]
    were = {(_script(at), folder_in(before.result, at)) for at in scripts}
    own = {package.rpartition("/")[2].lower()} if scripts else set()

    def listed(result: dict) -> list[tuple[str, str]]:
        def was_at(at):
            folder = folder_in(result, at)
            return folder if result is before.result else hidden.was_at.get(folder)
        return [(name, at) for kind in UNNAMED_SCRIPTS if scripts
                for at in result.get(kind) or [] if (name := _script(at)) in own or (name, was_at(at)) in were]
    return listed


def _is_unidentified_now(package: tuple[str, str], versions: set[str], before: _Scan, after: _Scan, hidden: _Hidden) -> bool:
    """Whether a file that had another version of the package is there and no longer tells what it is, or has in it."""
    had = {(folder_in(before.result, at), _script(at)) for version, item in before.components[package].items()
           if version not in versions for at in item["locations"]}
    known = {at for item in after.components.get(package, {}).values() for at in item["locations"]}
    now = [at for jar in after.result.get("unidentified") or [] if not jar.get("embedded_coordinates")
           for at in jar.get("locations") or []] if package[0] == "maven" else [
        at for kind in UNNAMED_SCRIPTS for at in after.result.get(kind) or [] if package[0] == "npm"]
    return bool(had) and any(at not in known and (hidden.was_at.get(folder_in(after.result, at)), _script(at)) in had for at in now)


def _script(location: str) -> str:
    return re.sub(r"[-.](?:min|slim)$", "", _stem(location))


def _named_without_version(ecosystem: str, result: dict) -> list[tuple[str, str]]:
    """The packages that a file names so, each with the file."""
    if ecosystem == "pypi":
        return [(name, entry["file"]) for entry in result.get("unpinned_requirements") or []
                for name in {requirement_name(text) for text in entry["requirements"]} if name]
    return [(entry["package"], at) for entry in result.get("scripts_without_version") or [] if ecosystem == "npm"
            for at in entry["locations"]]


def _leaves_out_more(ecosystem: str, old: dict, new: dict) -> bool:
    search = SEARCHES.get(ecosystem)
    return any(set(new.get(name) or ()) - set(old.get(name) or ()) for name in LEAVE_OUT.get(ecosystem, ())) or bool(
        search and old.get(search, True) and not new.get(search, True))


def _not_covered_only_in(one: dict, other: dict, same_folders: dict[str, str]) -> dict[str, list[str]]:
    """The projects that ``one`` names as not covered (they came without what states their versions) and ``other``
    does not, by ecosystem. A project is told by its folder."""
    out: dict[str, list[str]] = {}
    for ecosystem, found_at in (one.get("not_covered") or {}).items():
        told = {folder_in(other, at) for at in (other.get("not_covered") or {}).get(ecosystem) or ()}
        only = {}
        for at in found_at:
            if same_folders.get(folder_in(one, at)) not in told:
                only.setdefault(folder_in(one, at), at)
        if only:
            out[ecosystem] = list(only.values())
    return out


def _source_only_in(one: dict, other: dict) -> list[str]:
    """What ``one`` says of source code in folders of which ``other`` does not say it."""
    out = []
    same_folders = _same_folders(one, other, with_source=True) if source_only.of(one) and source_only.of(other) else {}
    for ecosystem, told in source_only.of(one).items():
        known = {folder_in(other, f"{folder}/") for folder in (source_only.of(other).get(ecosystem) or {"folders": ()})["folders"]}
        if folders := [folder for folder in told["folders"] if same_folders.get(folder_in(one, f"{folder}/")) not in known]:
            out.append(f"{source_only.what(ecosystem, {'folders': {folder: told['folders'][folder] for folder in folders}})} ({first_few(folders)})")
    return out


def _same_folders(one: dict, other: dict, with_source: bool = False) -> dict[str, str]:
    """The folders of ``one`` that ``other`` has as well, each with its path there. ``with_source``: those that have nothing but source
    code as well, which no verdict goes by."""
    here, there = _tree(one, with_source), _tree(other, with_source)
    # An archive often has everything in one folder, which is no level of its own beside the same files unpacked.
    tops = [("", ""), *((name, "") for name in here[""] if len(here[""]) == 1),
            *(("", name) for name in there[""] if len(there[""]) == 1)]
    return max((_matched(here, there, *top) for top in tops), key=len)


def _tree(result: dict, with_source: bool = False) -> dict[str, set[str]]:
    """The names in every folder that leads to something the scan found."""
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
    """From the top down, a folder is the one of the same name. Of those left, it is the one whose name differs in a
    version, when there is one such on either side: which of two became which is not known. An image is the one of the same
    repository, and the only one is the only one that there is now."""
    matched, left = {}, [(top, their_top)]
    while left:
        mine, theirs = left.pop()
        matched[mine] = theirs
        pairs = [(name, name) for name in here[mine] & there[theirs]]
        for known_by in (lambda name: VERSION_IN_NAME.sub("", name.lower()), _repository):
            renamed: dict[str | None, tuple[list[str], list[str]]] = defaultdict(lambda: ([], []))
            for side, names in enumerate((here[mine], there[theirs])):
                for name in names - {pair[side] for pair in pairs}:
                    renamed[known_by(name)][side].append(name)
            pairs += [(a[0], b[0]) for key, (a, b) in renamed.items() if key is not None and len(a) == len(b) == 1]
        images = [[name for name in names if IMAGE.match(name)] for names in (here[mine], there[theirs])]
        if len(images[0]) == len(images[1]) == 1:
            pairs = [pair for pair in pairs if not IMAGE.match(pair[0])] + [(images[0][0], images[1][0])]
        left += [(posixpath.join(mine, a), posixpath.join(theirs, b)) for a, b in pairs]
    return matched


def _stem(location: str) -> str:
    """A file's name without its version: a library rebuilt at another version is still that library."""
    name = re.sub(r"\.[a-z]+$", "", posixpath.basename(location.lower()))
    return re.sub(r"[-_.]v?\d.*$", "", name) or name


def _was_not_looked_for(item: dict, old: dict) -> bool:
    """Whether the version of binwitness that made the old scan could not have found a component by what it is known by now."""
    summary = old.get("summary") or {}
    if item.get("confidence") == "trace":
        return "known_by_a_trace" not in (summary.get("vulnerabilities") or {})
    # Where the old scan was asked not to look scripts up, that is told as an option that differs.
    looked = "scripts" not in summary or "scripts_in_published_jars" in summary or not (old.get("options") or {}).get("scan_js", True)
    return (not looked and item["ecosystem"] == "npm" and only_in_hosts(item)
            and all(host.startswith("pkg:maven/") for host in item["contained_in"]))


def _brought(finding: dict, package: tuple[str, str], versions: set[str], items: list[dict], before: _Scan,
             scanned: str) -> str:
    held = before.delivers(package, versions)
    if not held:
        if before.has_file_of(items):
            return "identified-differently"
        if all(_was_not_looked_for(item, before.result) for item in items):
            return "not-looked-for-before"
        return "version-changed" if package in before.components else "new-component"
    if any(item.get("vulnerabilities_checked") is False for item in held):
        return "not-checked-before"
    return "published-since" if (finding.get("published") or "")[:10] > scanned[:10] else "advisory-data-changed"


def _row(status, reason, finding, scan: _Scan, package, old_versions, new_versions, elsewhere, was: dict | None) -> dict:
    here = {item["purl"] for item in scan.components.get(package, {}).values()}
    return {"status": status, "reason": reason, "id": finding["id"], "aliases": finding.get("aliases", []),
            "severity": finding["severity"], "ecosystem": package[0], "package": package[1],
            "old_versions": sorted(old_versions), "new_versions": sorted(new_versions),
            "known_exploited_since": finding.get("kev_date_added"), "malicious": bool(finding.get("malicious")),
            # Not in the results of versions before 1.5.0.
            "dev_only": dev_only(finding, scan.scopes),
            # Of this package: another that the finding is of may be known by better means.
            "trace_only": trace_only({"affects": {ref: x for ref, x in finding["affects"].items() if ref in here}}, scan.by_a_trace),
            "same_vulnerability_in": sorted(elsewhere),
            # What the old scan said of it: a finding that is still there can have become a worse one.
            "old_severity": was["severity"] if was else None,
            "old_known_exploited_since": was.get("kev_date_added") if was else None,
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


def described(result: dict) -> dict:
    return {"inputs": [i["name"] for i in result["inputs"]], "finished": result.get("finished"),
            "scanned_by": f"binwitness {result['tool']['version']}", "components": len(result["components"]),
            "vulnerabilities": len(result["vulnerabilities"]), "unidentified_jars": len(result.get("unidentified") or []),
            "components_not_checked": coverage.unchecked(result),
            **({"components_not_asked": held_back} if (held_back := sum(map(is_not_asked, result["components"]))) else {}),
            "incomplete": (result.get("summary") or {}).get("incomplete") or {}}


def _notes(old: dict, new: dict, lost: dict[str, list[str]], gained: dict[str, list[str]],
           missing: dict[str, dict[str, dict[str, str | None]]], not_packed_again: dict[str | None, list[str]]) -> list[str]:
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
        incomplete = (result.get("summary") or {}).get("incomplete") or {}
        not_checked = incomplete.get("vulnerabilities_not_checked", 0) + incomplete.get("names_not_sent", 0)
        if not_checked:
            notes.append(f"the {name} scan did not check the vulnerabilities of {not_checked} "
                         f"component{'' if not_checked == 1 else 's'}")
        notes += [f"in the {name} scan, {gap.text}" for gap in coverage.not_asked(result)]
    for only, this, that, means in (
            (lost, "new", "old", "what they ask for is not in the new result, so a component of theirs that is gone may "
                                 "still be there"),
            (gained, "old", "new", "what the new scan finds there may have been there before")):
        files, folders = projects_and_packages(only)
        if folders:
            notes.append(f"{without_metadata(folders)}, which only the {this} scan names: "
                         + ("a package that is gone may be one of them" if only is lost else "one that is new may have been one of them"))
        if files:
            listed = "; ".join(f"{ecosystem}: {first_few(found_at)}" for ecosystem, found_at in files.items())
            notes.append(f"not covered by the {this} scan, and not named as such by the {that} one: {listed}; {means}")
    for this, one, other, means in (("new", new, old, "a component that is gone may still be used there"),
                                    ("old", old, new, "what the new scan finds may have been used there before")):
        notes += [f"named by the {this} scan alone: {what}; {means}" for what in _source_only_in(one, other)]
    for ecosystem, files in missing.items():
        notes.append(f"{ecosystem} packages that projects of the new delivery ask for and that were not found in it, unlike in the old "
                     f"one: {first_few(sorted({name for asks in files.values() for name in asks}))} ({first_few(list(files))}); they may "
                     "still be there")
    if not_packed_again:
        listed = first_few(nearest_first(at for scripts in not_packed_again.values() for at in scripts))
        notes.append(f"packed scripts are the same as in the old delivery, though findings of npm packages are fixed: {listed}. If they "
                     "were built from those packages, they were not built again and still hold the old versions")
    return notes


def _what_to_do(row: dict) -> str:
    """By component, where there are several."""
    by_component: dict[str, list[dict]] = defaultdict(list)
    for entry in row.get("what_to_do", ()):
        by_component[entry["component"]].append(entry)
    return "; ".join((f"{ref}: " if len(by_component) > 1 else "") + remedies.in_words(entries) for ref, entries in by_component.items())


def write(compared: dict, out_dir: Path, accepted: dict[tuple[str, str, str], str] | None = None) -> list[Path]:
    """``accepted``: by id, ecosystem and package, what a gate was told of a finding's acceptance."""
    out_dir.mkdir(parents=True, exist_ok=True)
    document, table = out_dir / "comparison.json", out_dir / "comparison.csv"
    document.write_text(json.dumps(compared, ensure_ascii=False, indent=1), "utf-8")
    with table.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = _Sheet(handle)
        writer.writerow(COLUMNS)
        writer.writerows([f["status"], REASONS[f["reason"]], f["id"], " ".join(f["aliases"]), f["severity"], f["package"],
                          f["ecosystem"], " ".join(f["old_versions"]), " ".join(f["new_versions"]),
                          f["known_exploited_since"] or "", "yes" if f["malicious"] else "",
                          "yes" if f["dev_only"] else "", "yes" if f["trace_only"] else "", " ".join(f["same_vulnerability_in"]), f["summary"],
                          f["old_severity"] or "", (accepted or {}).get((f["id"], f["ecosystem"], f["package"]), ""), _what_to_do(f)]
                         for f in compared["findings"])
        for one in compared.get("products") or ():
            writer.writerows([row["status"], REASONS[row["reason"]], row["id"], "", row["severity"], one["product"], NAMED_BY_THE_USER,
                              " ".join(one["old_versions"]), " ".join(one["new_versions"]), row["known_exploited_since"] or "", "", "", "", "",
                              row["summary"], "", "", ""] for row in one.get("vulnerabilities") or ())
        writer.writerows([NEW_CANDIDATE, "", row["id"], "", row["severity"], row["package"], row["ecosystem"], " ".join(row["old_versions"]),
                          " ".join(row["new_versions"]), row["known_exploited_since"] or "", "", "", "", "", row["summary"], "", "", ""]
                         for row in compared["candidates"].get("new") or ())
    return [document, table]


# Rows named under each count: what is left to do is named further than what is done.
SHOWN = {"remaining": 20, "new": 20, "unconfirmed": 10, "no-longer-reported": 5, "fixed": 0}


def render(compared: dict, written_to: Path | None = None) -> str:
    """``written_to``: the directory that the files of :func:`write` are in."""
    lines, missing, unopened = [], [], []
    rest = f"all of them are in {written_to / 'comparison.csv'}" if written_to else "-o DIR writes all of them"
    for name in ("old", "new"):
        scan = compared[name]
        not_there = coverage.missing_from(scan["components_not_checked"], scan["components"], scan["incomplete"])
        missing += [f"; in the {name} scan {', '.join(not_there)}"] * bool(not_there)
        unopened += [f"; in the {name} scan {part}" for part in coverage.missing_from(0, 0, scan["incomplete"])]
        lines.append(f"{name + ' scan':12} {', '.join(scan['inputs'])}: {scan['components']} components, "
                     f"{scan['vulnerabilities']} vulnerabilities ({scan['scanned_by']}, {(scan['finished'] or '?')[:10]})"
                     + "".join(f"; {part}" for part in not_there))
    changes = compared["components"]
    lines.append(f"components   {len(changes['changed'])} at other versions, {len(changes['removed'])} removed, "
                 f"{len(changes['added'])} added" + "".join(unopened))
    for status in ("fixed", "remaining", "new", "unconfirmed", "no-longer-reported"):
        counts = compared["summary"][status]
        if not counts["total"] and status in ("unconfirmed", "no-longer-reported"):
            continue
        label = "not reported" if status == "no-longer-reported" else status
        rows = [f for f in compared["findings"] if f["status"] == status]
        elsewhere = sum(bool(f["same_vulnerability_in"]) for f in rows) if status == "fixed" else 0
        lines.append(f"{label:12} {counts['total']}" + (
            ": " + _listing((s.lower(), n) for s, n in counts["by_severity"].items())
            + " (" + _listing((REASONS[r], n) for r, n in counts["by_reason"].items()) + "), each a vulnerability in a package" if counts["total"] else "")
            + (f"; {elsewhere} of them still in the delivery in another package (same_vulnerability_in)" if elsewhere else "") + "".join(missing))
        if counts["total"] and status in ("unconfirmed", "no-longer-reported"):
            lines.append(f"             {STATUSES[status]}")
        for f in rows[:SHOWN[status]]:
            was_at, is_at = (", ".join(f[key]) for key in ("old_versions", "new_versions"))
            versions = is_at
            if f["reason"] == "still-affected-at-new-version":
                versions = f"{was_at} -> {is_at}"
            elif status in ("unconfirmed", "no-longer-reported"):
                # The new versions are those of the package here, which nothing says to have the finding.
                versions = was_at + (f" (delivered now: {is_at})" if is_at and is_at != was_at else "")
            was = f["old_severity"] if status == "remaining" and f["old_severity"] != f["severity"] else None
            lines.append(f"  {f['severity'].lower():8} {f['id']:20} {f['package']} {versions}" + (f" (was {was.lower()})" if was else "")
                         + (" MALICIOUS" if f["malicious"] else "") + (" KEV" if f["known_exploited_since"] else "")
                         + (" [dev only]" if f["dev_only"] else "") + (" [trace]" if f["trace_only"] else ""))
        if SHOWN[status] and len(rows) > SHOWN[status]:
            lines.append(f"  ... {len(rows) - SHOWN[status]} more ({rest})")
    for one in compared.get("products") or ():
        was, now = (", ".join(one[key]) for key in ("old_versions", "new_versions"))
        if not one["compared"]:
            lines.append(f"product      {one['product']} {was or now}: {one['why']}, so not compared")
            continue
        counts = one["summary"]
        lines.append(f"product      {one['product']} {was}" + (f" -> {now}" if now != was else "") + f", {NAMED_BY_THE_USER}, not counted above: "
                     + _listing([("fixed", counts["fixed"]), ("remaining", counts["remaining"]), ("new", counts["new"]),
                                 ("not reported any more", counts["no-longer-reported"])]))
        left = [row for row in one["vulnerabilities"] if row["status"] in ("remaining", "new")]
        lines += [f"  {row['severity'].lower():8} {row['id']:20} {row['status']}" + (" KEV" if row["known_exploited_since"] else "")
                  for row in left[:SHOWN["remaining"]]]
        if len(left) > SHOWN["remaining"]:
            lines.append(f"  ... {len(left) - SHOWN['remaining']} more ({rest})")
    candidates = compared["candidates"]
    if candidates["compared"]:
        counts, rows = candidates["summary"], candidates["new"]
        if any(counts.values()):
            lines.append(f"candidates   {counts['new']} new, {counts['remaining']} remaining, {counts['gone']} gone: NVD candidates, not counted above")
        lines += [f"  {row['severity'].lower():8} {row['id']:20} {row['package']} {', '.join(row['new_versions'])}"
                  + (" KEV" if row["known_exploited_since"] is not None else "") for row in rows[:SHOWN["unconfirmed"]]]
        if len(rows) > SHOWN["unconfirmed"]:
            lines.append(f"  ... {len(rows) - SHOWN['unconfirmed']} more ({rest})")
    elif any(candidates["looked_for"].values()):
        lines.append(f"candidates   not compared: {candidates['why']}")
    if unknown := compared["not_recognised"]:
        lines.append("not known    " + "; ".join(f"{one['what']} " + " -> ".join(
            "?" if number is None else str(number) for number in (one["old"], one["new"])) for one in unknown))
        if any("scripts" in one["kind"] and one["old"] != one["new"] for one in unknown):
            lines.append("             scripts are counted by where they are: a build that splits its files in another way changes these numbers, and "
                         "more of them does not say that less was covered")
    lines += [f"note         {note}" for note in compared["notes"]]
    lines.append("             counted per vulnerability and package")
    return lines_shown(lines)
