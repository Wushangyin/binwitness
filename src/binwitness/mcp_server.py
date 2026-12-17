"""MCP server: an AI assistant starts scans and reads their results through the Model Context Protocol.

``binwitness mcp`` serves it over stdio. Only :func:`build_server` touches the MCP SDK (the ``mcp`` extra);
the service is plain Python, so the scanner itself never needs the SDK.

Answers are sized for a model's context: lists are paged, file locations are counted rather than listed
unless asked for, and every answer about a result starts with what the result does not cover.
"""
# No ``from __future__ import annotations`` here: the SDK reads the tool signatures in build_server at runtime.
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from binwitness import __version__, reachability, upgrades, vulns
from binwitness.crosscheck import CLASSES, crosscheck, load_other
from binwitness.localdb import LocalDb
from binwitness.maven import CENTRAL
from binwitness.net import Net, NetError, default_cache_dir
from binwitness.output import (INCOMPLETE, families_of, finding_advice, reach_across, shown_component,
                               upgrade_text, worst_findings)
from binwitness.vulns import SEVERITIES

# In the order of what leaves the machine: nothing, what the local datasets lack, everything.
LOOKUPS = ("local", "auto", "online")
PAGE = 20
MAX_PAGE = 100
LOCATIONS_SHOWN = 200
DETAILS_SHOWN = 4000
REFERENCES_SHOWN = 20
DESCRIPTION_BRIEF = 300
SCAN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")

STATEMENT = ("Findings are the advisories OSV attributes to the components that were identified, as of the dates "
             "in data_sources. A component without findings has no such advisory as of then, which is not evidence "
             "that it has no flaws. Jars and scripts counted under not_identified are not covered, and first-party "
             "jars are not looked up. A finding means the version is affected. Its reachability annotation says "
             "only whether the application's classes can call the classes the finding is about (see "
             "reachability in coverage); it never removes, downgrades or filters a finding.")
CANDIDATE_NOTE = ("Candidates are CVE records that no advisory in the local OSV data attributes to a package. Each "
                  "reaches a component through a CPE (an NVD product name) learned from the CVEs OSV does attribute "
                  "to it, and NVD's version range for that CPE; or, for a record NVD has given no CPE yet, through "
                  "what its CNA's own record names (a package, a CPE, or a product name learned the same way) and "
                  "the CNA's versions; or through a vendor's advisory that names the module, with its versions. "
                  "They are leads for manual review: they are not findings, are not counted with them, and a "
                  "product name can stand for something (a server, a driver for another language) wider than the "
                  "component.")
CANDIDATE_JUDGING = [
    "Read the description: does it name this library or a module of it, or another product of the vendor, a "
    "binding for another language, or software that only bundles it?",
    "versions is the affected range, and versions_from says whose it is: NVD's for the CPE, the CNA's record's, "
    "or the vendor's advisory's. conditional means NVD lists the CPE only together with another product (a "
    "platform), and the record applies only there. below_listed_lines means the version is affected only by a "
    "range from the first version up, on a release line older than the lines the vendor lists: one it no longer "
    "supports and did not look at, so the range may be wider than the flaw. A line a record does not list is not "
    "thereby safe either.",
    "links show how each CPE was learned. single_cve means one CVE of the package carries it: a weak link. "
    "packages above 1 means the CPE stands for several packages, so the record may concern another of them. "
    "basis named means the record names this module (groupId:artifactId, or an artifactId with a build such as "
    "-fips or -jdk18on, in any build), and the CPE was learned for others of its project. basis advisory means "
    "the vendor's own advisory of the CVE names this module (advisory_modules lists the modules it names). "
    "For a record NVD has given no CPE yet (record_from cna): basis cna_package means the CNA's record names the "
    "package (or another build of its module), cna_cpe a CPE in it that is linked with the package, cna_learned "
    "its product name (cna_product), linked with the package the way CPEs are; advisory_direct means the "
    "vendor's advisory names the module, with versions of its own. basis sibling means OSV attributes the CVE to "
    "another module of the project (attributed_to) whose advisory lists this version, and the CVE reaches this "
    "package through its own CPE link: sibling aggregate means that module publishes a jar and this one holds its "
    "code (sibling_evidence: fixed_classes, named_classes, or listing for at least half its classes); sibling "
    "umbrella means it publishes no jar at this version (the project's release as a whole), and the CVE is put on "
    "one module: the one the record names (modules_named), holds the classes (fixed_classes, named_classes), or "
    "else the project's main module (main_module, flagged sibling_module_undetermined).",
    "flags are facts for the reviewer, not verdicts: same_flaw_as lists findings of the component whose record "
    "refers to this CVE or the other way round (a copy of a flaw in another product gets its own CVE); "
    "other_language_only means the record names bindings for other languages and not the component's; "
    "classes_in_jar and classes_not_in_jar compare the classes the record names with the component's jar (a "
    "deserialization record names other libraries' classes, and a class added in a later version is missing from "
    "an earlier one); classes_not_in_jar is empty when the jar holds, or may hold, any of them, since a record also "
    "names the JDK's classes a flaw goes through; advisory_names_another_module means the vendor's advisory names other modules of the "
    "project and not this one. A vendor may name the module a feature is used through while the flaw is in a "
    "shared module it depends on, so the pair is kept: check which module holds the code the fix changed.",
    "fixed_classes are the classes changed by the GitHub commits the record cites as its fix (fix_commits; those "
    "NVD tagged as the patch when it tagged any, fixed_classes_from says which), by their names before the fix; "
    "classes_added_by_fix were new in it, and an affected version does not hold them. fixed_classes_not_in_jar "
    "means the component's jar holds none of them (fixed_classes_in_jar lists those it holds): the flaw is likely "
    "in another module. It is not certain: a class may have had another name in an older version, one commit may "
    "change several modules, and a commit a record cites is not always the fix. fix_source_directories names "
    "where the changed sources were (java, or a build variant's own such as jdk1.4); fix_commits_elsewhere are "
    "commits of other projects the record cites, not read.",
    "corroborated means the pair stands on more than the learned link: a record (NVD's, the advisory its versions "
    "are from, or the CNA's own when it is about one product) states where the affected versions begin, on the "
    "component's own major line; no flag points elsewhere; and, as corroborated_by tells, either the jar holds "
    "classes that the commits tagged as the fix changed (fixed_classes; for basis sibling, classes of the module "
    "OSV names) or the vendor's own advisory names this module (vendor_advisory). It is still not a reviewed "
    "advisory on the package, and class members are not compared: say so when reporting one.",
    "status is NVD's analysis state (Not in NVD when NVD does not have the record yet); cna is the organisation "
    "that published the record; disputed means the record says the CVE is disputed.",
    "Say which way you judged and why, that it is a first pass from the record's text, and that candidates are "
    "not counted in the findings.",
]
PLAN_NOTES = {
    "compatibility": "Each target is the nearest published version outside the package's advisories. Whether the "
                     "application builds and works with it is not checked, and the plan does not weigh findings "
                     "by reachability.",
    "bom-managed": "A Maven dependency's version is often set by a BOM or parent POM (a framework's dependency "
                   "management): change it there, or override it in dependencyManagement, rather than in the module "
                   "that uses it.",
    "family": "A release family is the artifacts of one group at one version (spring-core, spring-web and "
              "spring-beans 5.3.4): they are released together, so the plan gives them one step and one target that "
              "every member is published at, weighed by the advisories of all of them. per_member keeps what each "
              "artifact would need alone.",
    "transitive-npm": "An npm package may be a dependency of a dependency: upgrade the package that requires it, "
                      "or pin it with overrides (npm) or resolutions (yarn).",
}
SENDS_SCAN = ("Network use follows the lookup level: local sends nothing; auto asks public services only what the "
              "local datasets (binwitness db sync) lack; online asks them everything. What is sent: SHA-1 hashes of "
              "jars and SHA-256 hashes of JavaScript files that may be copied libraries (deps.dev, Maven Central, "
              "jsDelivr), component "
              "coordinates and versions (OSV, Maven Central, npm registry, license sources), the fix commits and pull "
              "requests the findings' advisories cite (GitHub, for reachability, unless the local fixes dataset holds "
              "them as this version reads them), and with class_search one class name per jar nothing else identified. File contents are never "
              "sent.")


class Refused(Exception):
    """A request the server does not carry out; the message says why and what to do instead."""


def default_results_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "binwitness" / "scans"


@dataclass
class Config:
    lookup: str = "auto"  # the most a tool call may use; a call can ask for less
    roots: tuple = ()
    results: Path = field(default_factory=default_results_dir)
    allow_class_search: bool = False
    cache_dir: Path | None = None
    db_dir: Path | None = None
    maven_mirror: str | None = None
    maven_repos: tuple = ()
    workers: int = 16
    max_age: float = 12.0


@dataclass
class _Job:
    directory: Path
    process: subprocess.Popen
    started: float


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_job(path: Path, record: dict):
    # A status request may read the job while another request records its exit code.
    temporary = path.with_suffix(f".{secrets.token_hex(8)}.tmp")
    try:
        temporary.write_text(json.dumps(record, indent=1), "utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _page(items: list, offset: int, limit: int) -> tuple[list, dict]:
    if offset < 0 or limit < 1:
        raise Refused("offset must be 0 or more and limit 1 or more")
    limit = min(limit, MAX_PAGE)
    shown = items[offset:offset + limit]
    return shown, {"total": len(items), "offset": offset, "returned": len(shown),
                   "remaining": max(0, len(items) - offset - len(shown))}


def _rank(severity: str | None) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


def _threshold(min_severity: str | None) -> int:
    if min_severity is None:
        return len(SEVERITIES)
    if min_severity.upper() not in SEVERITIES:
        raise Refused(f"min_severity is one of {', '.join(s.lower() for s in SEVERITIES)}")
    return SEVERITIES.index(min_severity.upper())


class Service:
    """What the MCP tools do, without the protocol. Each public method answers one tool call."""

    def __init__(self, config: Config, net: Net | None = None, db: LocalDb | None = None,
                 launch=subprocess.Popen):
        if config.lookup not in LOOKUPS:
            raise ValueError(f"lookup is one of {', '.join(LOOKUPS)}")
        self.config = config
        self.roots = tuple(Path(root).resolve() for root in config.roots)
        self.results = Path(config.results)
        mirrors = {CENTRAL: config.maven_mirror.rstrip("/")} if config.maven_mirror else {}
        self.net = net or Net(cache_dir=config.cache_dir or default_cache_dir(), offline=config.lookup == "local",
                              max_age_hours=config.max_age, mirrors=mirrors)
        self._db = db
        self._launch = launch
        self._jobs: dict[str, _Job] = {}
        self._opened: dict[str, Path] = {}
        self._loaded: dict[Path, tuple[tuple, dict]] = {}
        self._lock = threading.Lock()

    # ---- scans --------------------------------------------------------------------------------------

    def start_scan(self, paths: list[str], lookup: str | None = None, vulnerabilities: bool = True,
                   licenses: bool = True, upgrade_advice: bool = True, javascript: bool = True,
                   class_search: bool = False, first_party_groups: list[str] | None = None,
                   first_party_jars: list[str] | None = None, first_party_npm: list[str] | None = None,
                   exclude: list[str] | None = None, reachability_analysis: bool = True) -> dict:
        lookup = self._lookup(lookup)
        if class_search and not self.config.allow_class_search:
            raise Refused("class search sends class names to Maven Central and is off on this server; it is "
                          "turned on by starting the server with --allow-class-search")
        if not paths:
            raise Refused("give at least one file or directory to scan")
        inputs = [str(self._under_root(p, "scan")) for p in paths]
        with self._lock:
            running = [i for i, job in self._jobs.items() if job.process.poll() is None]
            if running:
                raise Refused(f"scan {running[0]} is still running and this server runs one at a time; "
                              f"scan_status tells when it is done")
            scan_id = f"{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
            directory = self.results / scan_id
            directory.mkdir(parents=True)
            command = [sys.executable, "-m", "binwitness", "scan", *inputs, f"--out={directory}",
                       f"--lookup={lookup}", f"--workers={self.config.workers}", f"--max-age={self.config.max_age}"]
            for flag, value in (("--cache-dir", self.config.cache_dir), ("--db-dir", self.config.db_dir),
                                ("--maven-mirror", self.config.maven_mirror)):
                if value:
                    command.append(f"{flag}={value}")
            for flag, values in (("--maven-repo", self.config.maven_repos),
                                 ("--first-party-group", first_party_groups), ("--first-party-jar", first_party_jars),
                                 ("--first-party-npm", first_party_npm), ("--exclude", exclude)):
                for value in values or ():
                    command.append(f"{flag}={value}")
            command += [flag for flag, off in (("--no-vulns", not vulnerabilities), ("--no-licenses", not licenses),
                                                ("--no-upgrades", not upgrade_advice), ("--no-js", not javascript),
                                                ("--no-reachability", not reachability_analysis),
                                                ("--class-search", class_search)) if off]
            job = {"id": scan_id, "inputs": inputs, "lookup": lookup, "class_search": class_search,
                   "started": _now(), "served_by": __version__}
            _write_job(directory / "job.json", job)
            # The protocol runs over this server's stdin and stdout, so the scan must not touch either.
            with open(directory / "summary.txt", "wb") as out, open(directory / "scan.log", "wb") as err:
                process = self._launch(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            self._jobs[scan_id] = _Job(directory, process, time.monotonic())
        return {"scan_id": scan_id, "state": "running", "lookup": lookup, "inputs": inputs,
                "result_dir": str(directory),
                "next": "call scan_status with this scan_id until the state is finished, then overview"}

    def scan_status(self, scan_id: str) -> dict:
        directory = self._directory(scan_id)
        state, detail, _ = self._state(scan_id, directory)
        answer = {"scan_id": scan_id, "state": state, **detail}
        if state == "failed":
            answer["log_tail"] = self._tail(directory / "scan.log", 20)
        elif state == "finished":
            answer["next"] = "overview gives the counts and the worst findings"
        return answer

    def open_result(self, path: str) -> dict:
        target = Path(path).expanduser()
        if target.is_dir():
            target = target / "binwitness.json"
        try:
            target = target.resolve(strict=True)
        except OSError:
            raise Refused(f"no binwitness.json at {path}") from None
        self._load(target)
        scan_id = f"opened-{secrets.token_hex(4)}"
        with self._lock:
            known = next((i for i, p in self._opened.items() if p == target), None)
            scan_id = known or scan_id
            self._opened[scan_id] = target
        return self.overview(scan_id)

    def list_scans(self) -> dict:
        scans = []
        if self.results.is_dir():
            for directory in sorted(self.results.iterdir(), reverse=True):
                if directory.is_dir() and (directory / "job.json").exists():
                    scans.append(self._listing(directory.name, directory))
        scans += [self._listing(scan_id, path.parent, path) for scan_id, path in self._opened.items()]
        return {"results_dir": str(self.results), "scans": scans,
                "scanning": "on, under " + ", ".join(map(str, self.roots)) if self.roots else
                            "off: the server was started without --root, so only open_result works"}

    # ---- reading a result ---------------------------------------------------------------------------

    def overview(self, scan_id: str) -> dict:
        path, result = self._result(scan_id)
        s = result["summary"]
        named = {c["purl"]: c for c in result["components"]}
        families = families_of(result)
        worst = []
        for entry in worst_findings(result)[:10]:
            ref, affected = shown_component(entry)
            component = named.get(ref)
            worst.append({"id": entry["id"], "severity": entry["severity"], "summary": entry["summary"],
                          "known_exploited_since": entry["kev_date_added"], "malicious": entry["malicious"],
                          "component": ref, "other_components": len(entry["affects"]) - 1,
                          "advice": finding_advice(component, entry["id"], affected,
                                                   families.get(component.get("upgrade_family"))).removeprefix(", ")
                          if component else "",
                          **_reach_of_worst(entry)})
        options = result["options"]
        upgrades_block = dict(s.get("upgrades") or {})
        if upgrades_block.get("by_verdict"):
            upgrades_block["meaning"] = {k: upgrades.VERDICT_TEXT[k] for k in upgrades_block["by_verdict"]}
        return {
            "coverage": self._coverage(result, path),
            "scan_id": scan_id,
            "inputs": result["inputs"],
            "components": s["components"],
            "jars": s["jars"],
            "vulnerabilities": s["vulnerabilities"] if options.get("vulnerabilities", True) else "not looked up",
            "worst_findings": worst,
            "worst_findings_total": len(worst_findings(result)),
            "reachability": self._reach_summary(result),
            "upgrades": upgrades_block if options.get("upgrades") else self._no_upgrades(result),
            "licenses": s["licenses"] if options.get("licenses", True) else "not looked up",
            "candidates": self._candidate_state(result),
            "warnings": {"total": len(result["warnings"]), "first": result["warnings"][:10]},
            "next": "list_components (min_severity, text), get_component, get_vulnerability, upgrade_plan; "
                    "list_candidates and get_candidate for the candidates (leads, not findings)",
        }

    def list_components(self, scan_id: str, text: str | None = None, min_severity: str | None = None,
                        ecosystem: str | None = None, license_family: str | None = None,
                        verdict: str | None = None, offset: int = 0, limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        table, threshold = result["vulnerabilities"], _threshold(min_severity)
        if verdict is not None and verdict not in upgrades.VERDICTS:
            raise Refused(f"verdict is one of {', '.join(upgrades.VERDICTS)}")
        chosen = []
        for c in sorted(result["components"], key=lambda c: c["purl"]):
            if text and text.lower() not in c["purl"].lower():
                continue
            if ecosystem and c["ecosystem"] != ecosystem.lower():
                continue
            if license_family and (c.get("license") or {}).get("family", "unknown") != license_family:
                continue
            if verdict and (c.get("upgrade") or {}).get("verdict") != verdict:
                continue
            severities = [table[k]["severity"] for k in c["vulnerabilities"]]
            if min_severity and not any(_rank(x) <= threshold for x in severities):
                continue
            chosen.append(c)
        shown, paging = _page(chosen, offset, limit)
        return {"coverage": self._coverage(result, path), **paging,
                "components": [self._brief(c, table) for c in shown]}

    def list_unidentified(self, scan_id: str, offset: int = 0, limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        shown, paging = _page(result["unidentified"], offset, limit)
        return {"coverage": self._coverage(result, path), **paging,
                "jars": [{"filename": u["filename"], "sha1": u.get("sha1"), "reason": u["reason"],
                          "declared": u.get("hint"), "hint": u.get("hint"),
                          "embedded_coordinates": u.get("embedded_coordinates", []),
                          **({"same_content_as": u["same_content_as"]} if "same_content_as" in u else {}),
                          "locations": len(u.get("locations") or [])}
                         for u in shown],
                "unmatched_scripts": len(result["unmatched_scripts"]),
                "note": "these are not covered by the findings; an unidentified jar may be first-party code, a "
                        "rebuilt library or a vendor's own release"}

    def get_component(self, scan_id: str, purl: str, include_locations: bool = False) -> dict:
        path, result = self._result(scan_id)
        table = result["vulnerabilities"]
        component = self._find(result, purl)
        family = families_of(result).get(component.get("upgrade_family"))
        out = {k: v for k, v in component.items()
               if k not in ("locations", "files", "vulnerabilities", "upgrade", "upgrade_family")}
        locations = component.get("locations") or []
        out["location_count"] = len(locations)
        if include_locations:
            out["locations"] = locations[:LOCATIONS_SHOWN]
            out["locations_not_shown"] = max(0, len(locations) - LOCATIONS_SHOWN)
        out["files"] = [{k: (v if k != "locations" or include_locations else len(v)) for k, v in f.items()}
                        for f in component["files"]]
        findings = []
        for key in sorted(component["vulnerabilities"], key=lambda k: (_rank(table[k]["severity"]), k)):
            entry, affected = table[key], table[key]["affects"].get(component["purl"], {"fixed": []})
            findings.append({"id": key, "aliases": entry["aliases"], "severity": entry["severity"],
                             "summary": entry["summary"], "known_exploited_since": entry["kev_date_added"],
                             "malicious": affected.get("malicious", entry["malicious"]), "fixed": affected["fixed"],
                             "via": affected.get("via"),
                             "advice": finding_advice(component, key, affected, family).removeprefix(", "),
                             "reachability": _reach_brief(affected.get("reachability"))})
        out["findings"] = findings
        if not findings:
            out["findings_note"] = (
                "not looked up in this scan" if not result["options"].get("vulnerabilities", True) else
                "not checked: the lookup failed or was not in the offline cache"
                if component.get("vulnerabilities_checked") is False else
                "OSV has no advisory for this version as of the dates in data_sources")
        if component.get("upgrade"):
            out["upgrade"] = {**component["upgrade"],
                              "meaning": upgrades.VERDICT_TEXT[component["upgrade"]["verdict"]]}
        if family:
            out["upgrade_family"] = {**family, "meaning": PLAN_NOTES["family"]}
        state = self._candidate_state(result)
        if state.get("checked"):
            ref = component["purl"]
            mine = sorted((c for c in result["candidates"].values() if ref in c["affects"]),
                          key=lambda c: (_rank(c["severity"]), c["id"]))
            out["candidates"] = [{"id": c["id"], "severity": c["severity"], "disputed": c["disputed"],
                                  **{k: c["affects"][ref].get(k) for k in ("cpe", "versions", "versions_from",
                                                                           "conditional", "basis", "single_cve_link",
                                                                           "below_listed_lines", "corroborated",
                                                                           "corroborated_by")},
                                  "flags": _flags(c["affects"][ref])} for c in mine]
            out["candidates_note"] = (
                "leads, not findings; get_candidate shows one" if mine else
                "no candidate: " + ("no CPE could be learned for this package, so NVD was not checked"
                                    if ref not in (result.get("candidate_links") or {}) else
                                    "NVD has no unattributed record for its CPE at this version"))
        return {"coverage": self._coverage(result, path), "component": out}

    def get_vulnerability(self, scan_id: str, vuln_id: str) -> dict:
        path, result = self._result(scan_id)
        table = result["vulnerabilities"]
        wanted = vuln_id.strip().upper()
        key = next((k for k, v in table.items() if wanted in {k.upper(), *map(str.upper, v["aliases"]),
                                                              *map(str.upper, v.get("osv_ids", []))}), None)
        if key is None:
            if wanted in (result.get("candidates") or {}):
                raise Refused(f"{vuln_id} is not a finding but a candidate of this scan; get_candidate shows it")
            raise Refused(f"{vuln_id} is not among this scan's findings; list_components or get_component shows "
                          f"the ids found")
        entry = table[key]
        named = {c["purl"]: c for c in result["components"]}
        families = families_of(result)
        affects = [{"component": ref, "fixed": x["fixed"], "via": x.get("via"),
                    "advice": finding_advice(named[ref], key, x, families.get(named[ref].get("upgrade_family")))
                    .removeprefix(", ") if ref in named else "",
                    "reachability": x.get("reachability")}
                   for ref, x in entry["affects"].items()]
        packages = {(named[ref]["ecosystem"], named[ref]["name"]) for ref in entry["affects"] if ref in named}
        return {"coverage": self._coverage(result, path),
                "vulnerability": {k: v for k, v in entry.items() if k != "affects"}, "affects": affects,
                "advisories": [self._advisory(osv_id, packages) for osv_id in entry.get("osv_ids") or [key]]}

    def list_candidates(self, scan_id: str, text: str | None = None, min_severity: str | None = None,
                        include_disputed: bool = True, offset: int = 0, limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        state = self._candidate_state(result)
        if not state.get("checked"):
            return {"coverage": self._coverage(result, path), "candidates": state, "note": CANDIDATE_NOTE}
        threshold, wanted = _threshold(min_severity), (text or "").lower()
        chosen = []
        for c in result["candidates"].values():
            if (c["disputed"] and not include_disputed) or (min_severity and _rank(c["severity"]) > threshold):
                continue
            refs = [ref for ref, a in c["affects"].items()
                    if wanted in ref.lower() or wanted in a["cpe"].lower()
                    or wanted in (a.get("cna_product") or "").lower()]
            if refs:
                chosen.append((c, refs))
        # Leads without a flag first: a flag is a reason to look twice before spending time on one.
        chosen.sort(key=lambda x: (all(_flags(x[0]["affects"][ref]) for ref in x[1]), _rank(x[0]["severity"]),
                                   x[0]["id"]))
        shown, paging = _page(chosen, offset, limit)
        listed = []
        for c, refs in shown:
            affects = [c["affects"][ref] for ref in refs]
            description = c["description"]
            listed.append({
                "id": c["id"], "severity": c["severity"], "cvss_score": c["cvss_score"], "status": c["status"],
                "disputed": c["disputed"], "known_exploited_since": c["kev_date_added"],
                "published": (c["published"] or "")[:10], "cna": c.get("cna"),
                "cpes": sorted({a["cpe"] for a in affects if a["cpe"]}),
                "components": refs[:5], "other_components": len(refs) - 5 if len(refs) > 5 else 0,
                "only_single_cve_links": all(a["single_cve_link"] for a in affects),
                "flags": sorted({f for a in affects for f in _flags(a)}),
                "flagged_components": sum(1 for a in affects if _flags(a)),
                "corroborated_components": sum(1 for a in affects if a.get("corroborated")),
                "description": description if len(description) <= DESCRIPTION_BRIEF
                else description[:DESCRIPTION_BRIEF].rsplit(" ", 1)[0] + " ..."})
        return {"coverage": self._coverage(result, path), "note": CANDIDATE_NOTE, **paging, "candidates": listed,
                "next": "get_candidate gives the record, the CPE range and how the CPE was learned"}

    def get_candidate(self, scan_id: str, cve_id: str) -> dict:
        path, result = self._result(scan_id)
        state = self._candidate_state(result)
        if not state.get("checked"):
            raise Refused(f"candidates were not looked for in this scan: {state['not_checked']}")
        wanted = cve_id.strip().upper()
        entry = result["candidates"].get(wanted)
        if entry is None:
            table = result["vulnerabilities"]
            if any(wanted in {k.upper(), *map(str.upper, v["aliases"])} for k, v in table.items()):
                raise Refused(f"{cve_id} is a finding of this scan, not a candidate; get_vulnerability shows it")
            raise Refused(f"{cve_id} is not among this scan's candidates; list_candidates shows them")
        links = result.get("candidate_links") or {}
        named = {c["purl"]: c for c in result["components"]}
        affects, learned = [], {}
        for ref, a in entry["affects"].items():
            link = (links.get(ref) or {}).get(a["cpe"]) or {}
            component = named.get(ref) or {}
            # A link is the package's, whatever its version: given once, not once per component.
            key = f"{component.get('name', ref)} -> {a['cpe']}"
            if link and key not in learned:
                learned[key] = {"package": component.get("name"), **link,
                                "meaning": self._link_meaning(component, link)}
            affects.append({"component": ref, "scope": component.get("scope"),
                            "findings_of_the_component": len(component.get("vulnerabilities") or []),
                            **{k: v for k, v in a.items() if k not in ("related_findings", "other_language_only")},
                            "same_flaw_as": a.get("related_findings") or [],
                            "other_language_only": bool(a.get("other_language_only")),
                            "link": key if link else None, "flags": _flags(a)})
        affects.sort(key=lambda a: (bool(a["flags"]), a["component"]))
        return {"coverage": self._coverage(result, path), "note": CANDIDATE_NOTE,
                "candidate": {k: v for k, v in entry.items() if k != "affects"}, "affects": affects,
                "links": list(learned.values()), "judging": CANDIDATE_JUDGING, "data_as_of": state.get("data_as_of")}

    def upgrade_plan(self, scan_id: str, min_severity: str | None = None, offset: int = 0,
                     limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        if not result["options"].get("upgrades"):
            return {"coverage": self._coverage(result, path), "plan": [], "note": self._no_upgrades(result)}
        table, threshold = result["vulnerabilities"], _threshold(min_severity)
        steps, hosts, not_checked = [], {}, []
        families = families_of(result)
        for family in families.values():
            ids = [*family["clears"], *family["remaining"]]
            worst = min((table[k]["severity"] for k in ids if k in table), key=_rank, default=None)
            if min_severity and _rank(worst) > threshold:
                continue
            if family["verdict"] == "unverified":
                not_checked.append({"family": family["family"], "reason": family.get("reason")})
                continue
            step = {"action": self._action(family["verdict"]), "family": family["family"],
                    "members": family["members"], "verdict": family["verdict"],
                    "meaning": upgrades.VERDICT_TEXT[family["verdict"]], "target": family["target"],
                    "clears": family["clears"], "remaining": family["remaining"],
                    "introduced": family["introduced"], "worst_severity": worst,
                    "known_exploited": any(table[k]["kev_date_added"] for k in ids if k in table),
                    "caveats": [x["text"] for x in family["caveats"]],
                    # A member with no target of its own and nothing left at the family's target adds only bulk.
                    "per_member": [m for m in family["per_member"]
                                   if m["own_target"] or m["remaining"] or m["introduced"]]}
            if family.get("same_line"):
                step["same_line"] = family["same_line"]
            steps.append(step)
        for c in sorted(result["components"], key=lambda c: c["purl"]):
            block = c.get("upgrade")
            if not block or c.get("upgrade_family") in families:
                continue
            ids = [*block["clears"], *block["remaining"]]
            worst = min((table[k]["severity"] for k in ids if k in table), key=_rank, default=None)
            if min_severity and _rank(worst) > threshold:
                continue
            if block["verdict"] == "unverified":
                not_checked.append({"component": c["purl"], "reason": block.get("reason"),
                                    "osv_fixed": block.get("osv_fixed")})
                continue
            step = {"component": c["purl"], "ecosystem": c["ecosystem"], "version": c["version"],
                    "verdict": block["verdict"], "meaning": upgrades.VERDICT_TEXT[block["verdict"]],
                    "target": block["target"], "clears": block["clears"], "remaining": block["remaining"],
                    "introduced": block["introduced"], "worst_severity": worst,
                    "known_exploited": any(table[k]["kev_date_added"] for k in ids if k in table),
                    "caveats": [x["text"] for x in block["caveats"]]}
            for extra in ("same_line", "alternatives", "target_package", "same_coordinates", "osv_fixed",
                          "fix_versions_not_published"):
                if block.get(extra):
                    step[extra] = block[extra]
            if c["contained_in"] and not c["files"]:
                for host in c["contained_in"]:
                    hosts.setdefault(host, []).append(step)
            else:
                steps.append({"action": self._action(block["verdict"]), **step})
        named = {c["purl"]: c for c in result["components"]}
        for host, bundled in hosts.items():
            own = (named.get(host) or {}).get("upgrade")
            steps.append({"action": "change the host", "host": host, "bundled": bundled,
                          "host_upgrade": upgrade_text(own) if own else None,
                          "worst_severity": min((b["worst_severity"] for b in bundled), key=_rank),
                          "known_exploited": any(b["known_exploited"] for b in bundled),
                          "meaning": upgrades.CAVEATS["embedded-in-host"].format(hosts=host)})
        order = {"remove": 0}
        steps.sort(key=lambda x: (order.get(x["action"], 1), not x["known_exploited"], _rank(x["worst_severity"]),
                                  x.get("component") or x.get("family") or x.get("host")))
        shown, paging = _page(steps, offset, limit)
        ecosystems = {c["ecosystem"] for c in result["components"] if c.get("upgrade")}
        notes = [PLAN_NOTES["compatibility"]] + [PLAN_NOTES[k] for k, e in (("bom-managed", "maven"),
                                                                             ("transitive-npm", "npm"))
                                                 if e in ecosystems] + ([PLAN_NOTES["family"]] if families else [])
        return {"coverage": self._coverage(result, path), **paging, "plan": shown, "notes": notes,
                "not_checked": {"total": len(not_checked), "first": not_checked[:PAGE]},
                "by_verdict": result["summary"].get("upgrades", {}).get("by_verdict", {})}

    def crosscheck(self, scan_id: str, other_path: str, limit: int = PAGE) -> dict:
        if self.config.lookup == "local":
            raise Refused("crosscheck asks GitHub's advisory database and OSV about each finding the two tools "
                          "disagree on; this server runs with --lookup local, so it sends nothing")
        path, result = self._result(scan_id)
        other = self._under_root(other_path, "read")
        try:
            findings = load_other(str(other))
        except (ValueError, KeyError, UnicodeDecodeError) as error:
            raise Refused(f"cannot read {other_path} as CycloneDX JSON or a component,version,vulnerability CSV: "
                          f"{error}") from None
        report = crosscheck(result, findings, self.net, workers=min(self.config.workers, 4))
        directory = self.results / scan_id
        directory.mkdir(parents=True, exist_ok=True)
        saved = directory / f"crosscheck-{other.stem}.json"
        saved.write_text(json.dumps(report, ensure_ascii=False, indent=1), "utf-8")
        s = report["summary"]
        failed = s["only_theirs_by_class"].get("lookup-failed", 0)
        examples = {}
        for finding in report["only_theirs"]:
            examples.setdefault(finding["class"], [])
            if len(examples[finding["class"]]) < limit:
                examples[finding["class"]].append(finding)
        return {"coverage": self._coverage(result, path), "summary": s,
                "classes": {k: CLASSES[k] for k in s["only_theirs_by_class"]},
                "only_theirs": examples, "identification": report["identification"],
                "incomplete": {"lookup_failed": failed, "note": (
                    f"{failed} findings could not be classified (GitHub lookups failed"
                    + ("; without a token GitHub allows 60 lookups an hour: set GITHUB_TOKEN or run gh auth login"
                       if not s["github_token"] else "") + ")") if failed else None},
                "report": str(saved)}

    # ---- internals ----------------------------------------------------------------------------------

    def _lookup(self, lookup: str | None) -> str:
        ceiling = self.config.lookup
        if lookup is None:
            return ceiling
        if lookup not in LOOKUPS:
            raise Refused(f"lookup is one of {', '.join(LOOKUPS)}")
        if LOOKUPS.index(lookup) > LOOKUPS.index(ceiling):
            raise Refused(f"this server allows lookups up to {ceiling!r}; {lookup!r} would send more than that")
        return lookup

    def _under_root(self, path: str, purpose: str) -> Path:
        if not self.roots:
            raise Refused(f"the server was started without --root, so it does not {purpose} files; start it with "
                          f"--root DIR to allow files under DIR")
        try:
            resolved = Path(path).expanduser().resolve(strict=True)
        except OSError:
            raise Refused(f"not found: {path}") from None
        if not any(resolved == root or resolved.is_relative_to(root) for root in self.roots):
            raise Refused(f"{path} is outside the directories this server may {purpose} "
                          f"({', '.join(map(str, self.roots))})")
        return resolved

    def _directory(self, scan_id: str) -> Path:
        if scan_id in self._opened:
            return self._opened[scan_id].parent
        if not SCAN_ID.match(scan_id or "") or not (self.results / scan_id / "job.json").exists():
            raise Refused(f"no scan {scan_id!r}; list_scans shows the known ones")
        return self.results / scan_id

    def _state(self, scan_id: str, directory: Path) -> tuple[str, dict, dict]:
        job = self._jobs.get(scan_id)
        record_path = directory / "job.json"
        try:
            record = {} if scan_id in self._opened else json.loads(record_path.read_text("utf-8"))
            if not isinstance(record, dict):
                raise ValueError("expected a JSON object")
        except (OSError, ValueError, RecursionError) as error:
            return "unreadable", {"error": f"cannot read {record_path}: {error}"}, {}
        if job is not None:
            code = job.process.poll()
            elapsed = round(time.monotonic() - job.started)
            if code is None:
                progress = self._tail(directory / "scan.log", 1)
                return "running", {"elapsed_seconds": elapsed, "progress": progress}, record
            if "exit_code" not in record:
                record.update(exit_code=code, finished=_now(), elapsed_seconds=elapsed)
                _write_job(record_path, record)
        if (directory / "binwitness.json").exists():
            return "finished", {key: record.get(key) for key in ("elapsed_seconds", "finished")}, record
        if "exit_code" in record:
            return "failed", {"exit_code": record["exit_code"]}, record
        note = "started by an earlier server process that has since stopped; no result yet"
        return "unknown", {"note": note}, record

    def _listing(self, scan_id: str, directory: Path, path: Path | None = None) -> dict:
        state, detail, record = self._state(scan_id, directory) if path is None else ("opened", {}, {})
        entry = {"scan_id": scan_id, "state": state, "inputs": record.get("inputs"),
                 "started": record.get("started")}
        if state == "unreadable":
            return {**entry, **detail}
        result_path = path or directory / "binwitness.json"
        if result_path.exists():
            try:
                result = self._load(result_path)
            except Refused as error:
                entry["error"] = str(error)
            else:
                s = result["summary"]
                entry.update(inputs=entry["inputs"] or [i["name"] for i in result["inputs"]],
                             finished=result.get("finished"), components=s["components"]["total"],
                             vulnerabilities=s["vulnerabilities"]["total"],
                             lookups_complete=not s.get("incomplete"), result=str(result_path))
        return entry

    def _result(self, scan_id: str) -> tuple[Path, dict]:
        directory = self._directory(scan_id)
        path = self._opened.get(scan_id) or directory / "binwitness.json"
        if not path.exists():
            state = self._state(scan_id, directory)[0]
            raise Refused(f"scan {scan_id} is {state} and has no result yet; scan_status tells more")
        return path, self._load(path)

    def _load(self, path: Path) -> dict:
        stat = path.stat()
        stamp = (stat.st_mtime_ns, stat.st_size)
        with self._lock:
            held = self._loaded.get(path)
            if held and held[0] == stamp:
                return held[1]
        try:
            result = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError) as error:
            raise Refused(f"cannot read {path} as JSON: {error}") from None
        if not (isinstance(result, dict) and (result.get("tool") or {}).get("name") == "binwitness"
                and "components" in result):
            raise Refused(f"{path} is not a binwitness result")
        with self._lock:
            self._loaded[path] = (stamp, result)
        return result

    def _coverage(self, result: dict, path: Path) -> dict:
        s, options = result["summary"], result["options"]
        incomplete = s.get("incomplete") or {}
        off = [label for label, on in (("vulnerability lookup", options.get("vulnerabilities", True)),
                                       ("license lookup", options.get("licenses", True)),
                                       ("vendored JavaScript lookup", options.get("scan_js", True)),
                                       ("upgrade advice", options.get("upgrades", False)))
               if not on]
        return {
            "lookups_complete": not incomplete,
            "not_checked": {k: {"count": n, "meaning": INCOMPLETE.get(k, k).format(n=n)}
                            for k, n in incomplete.items()},
            "not_identified": {"unidentified_jars": len(result["unidentified"]),
                               "unmatched_scripts": len(result["unmatched_scripts"]),
                               "bundled_scripts": len(result.get("bundled_scripts") or []),
                               "scripts_without_version": len(result.get("scripts_without_version") or []),
                               "first_party_jars": len(result["first_party"])},
            # Ecosystems binwitness does not read, by the dependency files found: their dependencies are absent.
            "not_covered": {k: len(v) for k, v in (result.get("not_covered") or {}).items()},
            "turned_off": off,
            "candidates": self._candidate_brief(result),
            "reachability": self._reach_coverage(result),
            "statement": STATEMENT,
            "lookup": options.get("lookup"),
            "data_sources": result.get("data_sources"),
            "scanned_by": f"binwitness {result['tool']['version']}",
            "served_by": f"binwitness {__version__}",
            "scan_finished": result.get("finished"),
            "result": str(path),
        }

    @staticmethod
    def _reach_coverage(result: dict) -> dict:
        """What the reachability annotations rest on and leave out, once for every answer; in the same shape when
        nothing was analysed, so that a client reads ``completeness`` alike."""
        account = result.get("reachability")
        if account is None:
            return {"analysed": False,
                    "not_analysed": f"this result was made by binwitness {result['tool']['version']}, before 1.3.0",
                    "completeness": {"complete": False, "gaps": {"made_before_the_analysis": True}}}
        out = {"analysed": bool(account.get("analysed"))}
        if not out["analysed"]:
            out["not_analysed"] = account.get("not_analysed", "turned off")
        out |= {k: account[k] for k in ("statement", "not_covered", "classes", "classes_reached", "entry_classes",
                                       "entries_by_kind", "unreadable_classes", "unreadable_by_reason",
                                       "unreadable_resources", "unreadable_resource_examples")
               if k in account}
        out["applications"] = [{k: v for k, v in a.items() if k != "application_units"}
                               for a in account.get("applications", [])]
        # Apart from lookups_complete, which is about the lookups: what the annotations could not take into account.
        found = (result.get("summary") or {}).get("reachability") or {}
        gaps = {"pairs_not_analysed": found.get("not_analysed", 0),
                "pairs_fix_partly_unread": found.get("fix_partly_unread", 0),
                "pairs_targets_partly_searched": found.get("targets_partly_searched", 0),
                "pairs_applications_partly_searched": found.get("applications_partly_searched", 0),
                "unreadable_classes": account.get("unreadable_classes", 0),
                "unreadable_resources": account.get("unreadable_resources", 0)}
        if not out["analysed"] and not found.get("pairs"):
            gaps["not_analysed"] = True
        out["completeness"] = {"complete": not any(gaps.values()), "gaps": gaps}
        return out

    @staticmethod
    def _reach_summary(result: dict) -> dict | str:
        found = (result.get("summary") or {}).get("reachability")
        account = result.get("reachability") or {}
        if not found:
            return "not analysed"
        return {**found, "meaning": account.get("findings"), "evidence": account.get("evidence"),
                "insufficient_evidence": account.get("insufficient_evidence")}

    @classmethod
    def _candidate_brief(cls, result: dict) -> str:
        state = cls._candidate_state(result)
        if not state["checked"]:
            return f"not checked: {state['not_checked']}"
        counts = state["components"]
        return (f"{state['total']} candidates (leads, not findings; list_candidates), looked for in "
                f"{counts['with_link']} components; {counts['without_link'] + counts['not_checked']} not checked")

    @staticmethod
    def _candidate_state(result: dict) -> dict:
        summary = (result.get("summary") or {}).get("candidates")
        if summary is None:
            return {"checked": False, "not_checked": f"this result was made by binwitness "
                                                     f"{result['tool']['version']}, before candidates existed; "
                                                     f"scan again for them"}
        if not summary.get("checked"):
            return {"checked": False, "not_checked": summary.get("not_checked")}
        keep = ("total", "pairs", "by_severity", "disputed", "known_exploited", "only_from_single_cve_links",
                "pairs_flagged", "pairs_reached_by_name", "pairs_left_out", "links_refused",
                "links_shared_by_relocation", "relocations_not_read", "siblings_not_read", "components",
                "components_not_checked_because", "nvd_records_without_cpe", "data_as_of", "corroborated",
                "pairs_corroborated", "pairs_corroborated_by", "pairs_by_basis", "records_from_cna", "fix_commits")
        return {"checked": True, **{k: summary[k] for k in keep if summary.get(k) is not None}}

    @staticmethod
    def _link_meaning(component: dict, link: dict) -> str:
        name = link.get("learned_for") or component.get("name", "the package")
        return (("" if "learned_for" not in link else f"learned for {name}, which {link['relocated_by']} relocates "
                 f"to or from {component.get('name', 'the package')}: ")
                + f"{link['shared']} of the {link['package_cves']} CVEs OSV attributes to {name} that NVD gives a CPE "
                f"carry {link['cpe']}; of that CPE's CVEs OSV attributes to any package, {link['product_same_project']}"
                f" of {link['product_attributed']} are of the same project or a subproject of it; "
                f"{link['project_shared']} of the "
                f"project's {link['project_cves']} such CVEs carry it; {link['packages']} package"
                f"{'' if link['packages'] == 1 else 's'} linked with it"
                + (f"; NVD's versions overlap OSV's on {link['ranges_meet']} of the "
                   f"{link['ranges_meet'] + link['ranges_apart']} CVEs it was learned from that give versions"
                   if "ranges_meet" in link else ""))

    @staticmethod
    def _no_upgrades(result: dict) -> str:
        if "upgrades" not in result["options"]:
            return (f"this result was made by binwitness {result['tool']['version']}, before upgrade advice "
                    f"existed; scan again for it")
        return "upgrade advice was not computed (no vulnerability lookup, or turned off)"

    @staticmethod
    def _action(verdict: str) -> str:
        return {"remove-malicious": "remove", "no-published-fix": "replace or remove"}.get(verdict, "upgrade")

    @staticmethod
    def _brief(c: dict, table: dict) -> dict:
        counts: dict[str, int] = {}
        for key in c["vulnerabilities"]:
            counts[table[key]["severity"]] = counts.get(table[key]["severity"], 0) + 1
        return {"purl": c["purl"], "scope": c["scope"], "confidence": c["confidence"],
                "license": (c.get("license") or {}).get("family", "unknown"),
                "findings": {k: counts[k] for k in SEVERITIES if k in counts},
                "known_exploited": any(table[k]["kev_date_added"] for k in c["vulnerabilities"]),
                "vulnerabilities_checked": c.get("vulnerabilities_checked"),
                "upgrade": upgrade_text(c["upgrade"]) if c.get("upgrade") else None,
                "upgrade_family": c.get("upgrade_family"),
                "published": sorted({f["published"] for f in c["files"]}),
                "contained_in": len(c["contained_in"]),
                "locations": len(c.get("locations") or [])}

    @staticmethod
    def _find(result: dict, wanted: str) -> dict:
        """A purl, or a name with or without its version: group:artifact, the artifactId alone, an npm name
        (@scope/name too). Several exact matches are refused by name. A part of a name is never taken as the
        component: "log4j:log4j" is inside "org.apache.logging.log4j:log4j-api", and answering with that would
        hand over another library's findings, so the names containing it are offered instead."""
        components = result["components"]
        exact = [c for c in components if c["purl"] == wanted]
        if exact:
            return exact[0]
        bare = wanted.removeprefix("pkg:")
        at = bare.rfind("@")
        name, version = (bare[:at], bare[at + 1:]) if at > 0 else (bare, "")

        def of_version(found):
            return [c for c in found if not version or c["version"] == version]

        stages = (of_version([c for c in components if c["name"] == name]),
                  of_version([c for c in components if c["ecosystem"] == "maven" and c["name"].split(":", 1)[1] == name]))
        for found in stages:
            if len(found) == 1:
                return found[0]
            if found:
                raise Refused(f"{wanted} matches {len(found)} components: "
                              + ", ".join(c["purl"] for c in found[:10]) + "; give the version or the full purl")
        part = name.lower()
        containing = [c["purl"] for c in components if part in c["name"].lower()]
        if containing:
            raise Refused(f"no component {wanted} in this scan; {len(containing)} name{'s' if len(containing) > 1 else ''} "
                          f"contain{'' if len(containing) > 1 else 's'} it, which may be other libraries: "
                          + ", ".join(containing[:10]) + ("" if len(containing) <= 10 else ", ...")
                          + "; ask for one of them by its full name")
        raise Refused(f"no component {wanted} in this scan; list_components finds it by part of its name")

    def _local_db(self) -> LocalDb | None:
        if self._db is None and self.config.lookup != "online":
            self._db = LocalDb.open(self.config.db_dir)
        return self._db

    def _advisory(self, osv_id: str, packages: set) -> dict:
        record, source = None, None
        db = self._local_db()
        if db is not None:
            for ecosystem, name in sorted(packages):
                if db.has(upgrades.OSV_DATASET[ecosystem]):
                    record = next((r for r in db.osv_records(ecosystem, name) if r.get("id") == osv_id), None)
                    if record:
                        dataset = upgrades.OSV_DATASET[ecosystem]
                        source = f"local {dataset} copy, data as of {db.data_as_of(dataset)}"
                        break
        if record is None and self.config.lookup != "local":
            try:
                record = self.net.get_json(f"{vulns.OSV}/vulns/{osv_id}")
                source = "api.osv.dev"
            except NetError as error:
                return {"id": osv_id, "note": f"the OSV record could not be fetched: {error}"}
        if record is None:
            return {"id": osv_id, "note": "the OSV record is not in the local datasets, and this server runs with "
                                          "--lookup local" if self.config.lookup == "local" else "OSV has no such record"}
        details = record.get("details") or ""
        return {"id": osv_id, "source": source, "summary": record.get("summary"),
                "details": details[:DETAILS_SHOWN], "details_truncated": len(details) > DETAILS_SHOWN,
                "aliases": record.get("aliases", []), "published": record.get("published"),
                "modified": record.get("modified"),
                "cwe_ids": (record.get("database_specific") or {}).get("cwe_ids", []),
                "references": [r.get("url") for r in record.get("references", [])[:REFERENCES_SHOWN]],
                "affected": [{"package": a.get("package"), "ranges": a.get("ranges"),
                              "versions_listed": len(a.get("versions") or [])}
                             for a in record.get("affected", [])
                             if (a.get("package") or {}).get("name") in {n for _, n in packages}]}

    @staticmethod
    def _tail(path: Path, lines: int) -> list[str] | str:
        try:
            with path.open("rb") as handle:
                handle.seek(max(0, path.stat().st_size - 16384))
                text = handle.read().decode("utf-8", "replace")
        except OSError:
            return [] if lines > 1 else ""
        kept = [line for line in text.splitlines() if line.strip()][-lines:]
        return kept if lines > 1 else (kept[-1] if kept else "")


INSTRUCTIONS = """\
binwitness identifies the third-party components inside delivered binaries (jars, wars, container images, \
front-end builds) with the evidence for each, and reports the advisories OSV records for them.

Typical use: start_scan, then scan_status until finished, then overview; drill down with list_components, \
get_component and get_vulnerability; upgrade_plan says which published version leaves each finding behind. \
list_candidates and get_candidate show NVD records no advisory attributes to a package, matched to components \
through a learned CPE. open_result reads a binwitness.json made earlier on the command line.

When reporting to the user:
- Lead with coverage: name what was not identified or not checked. A component without findings has no \
advisory in the data used, as of its date; do not present that as proof of absence.
- A finding means the version is affected. Its reachability annotation answers one question only, at the \
level of classes: can the application's code call the classes the fix changed or the advisory names \
(potential_path, with the chain and how strong its evidence is; no_path_found; not_analysed, with why). Whether \
attacker input reaches that code, and whether configuration or environment allow the flaw, is not judged. Never \
present no_path_found as "not exploitable" or use it to drop or downgrade a finding; name what the search does \
not cover (coverage.reachability.not_covered).
- An upgrade target's compatibility with the application is not checked; say so when recommending it.
- Candidates are leads, not findings: keep them out of finding counts, and when you judge one, say it is a \
first pass from the NVD record and why (get_candidate lists what to check).
"""


def _flags(affected: dict) -> list[str]:
    """The flags of a candidate's component pair (see CANDIDATE_JUDGING)."""
    flags = []
    if affected.get("related_findings"):
        flags.append("same_flaw_as_a_finding")
    if affected.get("other_language_only"):
        flags.append("other_language_only")
    if affected.get("classes_not_in_jar") and not affected.get("classes_in_jar"):
        flags.append("named_classes_not_in_jar")
    if affected.get("advisory_names_another_module"):
        flags.append("advisory_names_another_module")
    if affected.get("fixed_classes_not_in_jar"):
        flags.append("fixed_classes_not_in_jar")
    if affected.get("below_listed_lines"):
        flags.append("below_listed_lines")
    if affected.get("sibling_evidence") == "main_module":
        flags.append("sibling_module_undetermined")
    return flags


def build_server(service: Service):
    """The MCP server around a service. Raises ImportError when the ``mcp`` extra is not installed."""
    from typing import Annotated, Any, Literal

    from mcp.server import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import ToolAnnotations
    from pydantic import Field

    server = MCPServer("binwitness", title="binwitness", version=__version__, instructions=INSTRUCTIONS)
    reading = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
    ScanId = Annotated[str, Field(description="scan id from start_scan, open_result or list_scans")]
    Offset = Annotated[int, Field(description="skip this many entries", ge=0)]
    Limit = Annotated[int, Field(description=f"entries to return (at most {MAX_PAGE})", ge=1)]
    Severity = Annotated[Literal["critical", "high", "medium", "low"] | None,
                         Field(description="only entries with a finding at or above this severity")]
    lookup_note = {"local": "this server sends nothing", "auto": "local, or auto (the default)",
                   "online": "local, auto or online (the default)"}[service.config.lookup]

    async def call(method, *args, **kwargs) -> dict[str, Any]:
        import anyio
        try:
            return await anyio.to_thread.run_sync(lambda: method(*args, **kwargs))
        except Refused as refusal:
            raise ToolError(str(refusal)) from None
        except Exception as error:  # the model needs the reason to recover; a bare "error executing" gives none
            raise ToolError(f"{type(error).__name__}: {error}") from None

    @server.tool(title="Start a scan", structured_output=True,
                 annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False,
                                             openWorldHint=service.config.lookup != "local"),
                 description="Scan files or directories (archives, images, builds) in the background and return a "
                             "scan id at once; the result is written to the server's results directory, the inputs "
                             f"are only read. {SENDS_SCAN} Allowed lookup levels: {lookup_note}.")
    async def start_scan(
            paths: Annotated[list[str], Field(description="files or directories under the server's --root "
                                                          "directories")],
            lookup: Annotated[Literal["local", "auto", "online"] | None,
                              Field(description="how much may be asked of online services; default: the server's "
                                                "setting")] = None,
            vulnerabilities: Annotated[bool, Field(description="look up advisories")] = True,
            licenses: Annotated[bool, Field(description="resolve licenses")] = True,
            upgrade_advice: Annotated[bool, Field(description="find the published version that leaves each "
                                                              "finding behind")] = True,
            javascript: Annotated[bool, Field(description="look up vendored JavaScript files")] = True,
            class_search: Annotated[bool, Field(description="identify rebuilt jars by one class name each; sends "
                                                            "those class names to Maven Central; only when the "
                                                            "server allows it")] = False,
            first_party_groups: Annotated[list[str] | None, Field(description="Maven groupId prefixes of the "
                                                                              "user's own code")] = None,
            first_party_jars: Annotated[list[str] | None, Field(description="jar file name prefixes of the "
                                                                            "user's own code")] = None,
            first_party_npm: Annotated[list[str] | None, Field(description="npm name prefixes of the user's own "
                                                                           "code, e.g. @acme/")] = None,
            exclude: Annotated[list[str] | None, Field(description="glob patterns of locations to skip")] = None,
            reachability: Annotated[bool, Field(description="annotate each Java finding with whether the "
                                                            "application's classes can call the classes it is "
                                                            "about")] = True,
    ) -> dict[str, Any]:
        return await call(service.start_scan, paths, lookup, vulnerabilities, licenses, upgrade_advice, javascript,
                          class_search, first_party_groups, first_party_jars, first_party_npm, exclude, reachability)

    @server.tool(title="Scan status", structured_output=True, annotations=reading,
                 description="State of a scan started with start_scan: running (with elapsed time and the last "
                             "progress line), finished, failed (with the end of its log), or unreadable "
                             "(with the job.json error). Sends nothing.")
    async def scan_status(scan_id: ScanId) -> dict[str, Any]:
        return await call(service.scan_status, scan_id)

    @server.tool(title="Open a result", structured_output=True, annotations=reading,
                 description="Register a binwitness.json made earlier (by the command line or another server) and "
                             "return its overview. Takes the file or the directory holding it. Sends nothing.")
    async def open_result(path: Annotated[str, Field(description="binwitness.json or its directory")]
                          ) -> dict[str, Any]:
        return await call(service.open_result, path)

    @server.tool(title="List scans", structured_output=True, annotations=reading,
                 description="Scans in the server's results directory and results opened in this session, newest "
                             "first. A damaged job.json marks that scan unreadable. Sends nothing.")
    async def list_scans() -> dict[str, Any]:
        return await call(service.list_scans)

    @server.tool(title="Overview", structured_output=True, annotations=reading,
                 description="Coverage, counts by ecosystem, confidence and severity, the worst findings with "
                             "advice, upgrade verdicts and license families of a scan. Sends nothing.")
    async def overview(scan_id: ScanId) -> dict[str, Any]:
        return await call(service.overview, scan_id)

    @server.tool(title="List components", structured_output=True, annotations=reading,
                 description="Identified components in purl order, one line each (findings per severity, upgrade "
                             "verdict, license family, location count), paged. Sends nothing.")
    async def list_components(
            scan_id: ScanId,
            text: Annotated[str | None, Field(description="part of the purl, any case")] = None,
            min_severity: Severity = None,
            ecosystem: Annotated[Literal["maven", "npm"] | None, Field(description="only this ecosystem")] = None,
            license_family: Annotated[str | None, Field(description="e.g. permissive, weak-copyleft, "
                                                                    "strong-copyleft, unknown")] = None,
            verdict: Annotated[Literal[upgrades.VERDICTS] | None,  # type: ignore[valid-type]
                               Field(description="only components with this upgrade verdict")] = None,
            offset: Offset = 0, limit: Limit = PAGE) -> dict[str, Any]:
        return await call(service.list_components, scan_id, text, min_severity, ecosystem, license_family,
                          verdict, offset, limit)

    @server.tool(title="List unidentified jars", structured_output=True, annotations=reading,
                 description="Jars the scan could not name, with the reason, paged. The manifest hint (also in "
                             "declared), embedded_coordinates and any same_content_as matches are clues only. "
                             "These jars are outside the findings. Sends nothing.")
    async def list_unidentified(scan_id: ScanId, offset: Offset = 0, limit: Limit = PAGE) -> dict[str, Any]:
        return await call(service.list_unidentified, scan_id, offset, limit)

    @server.tool(title="Component details", structured_output=True, annotations=reading,
                 description="One component: identification evidence, files and how they compare with the "
                             "published artifact, license, each finding with its fixed versions and advice, and "
                             "the upgrade advice. Sends nothing.")
    async def get_component(
            scan_id: ScanId,
            purl: Annotated[str, Field(description="the component's purl, its name (group:artifact, the artifactId "
                                                   "alone, an npm name) with or without @version; a part of a name "
                                                   "is answered with the names that contain it")],
            include_locations: Annotated[bool, Field(description=f"list where it was found (up to "
                                                                 f"{LOCATIONS_SHOWN})")] = False) -> dict[str, Any]:
        return await call(service.get_component, scan_id, purl, include_locations)

    @server.tool(title="Vulnerability details", structured_output=True,
                 annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True,
                                             openWorldHint=service.config.lookup != "local"),
                 description="One finding of a scan (by CVE, GHSA or OSV id): severity, affected components with "
                             "advice, and the OSV record (details, ranges, references). The record comes from the "
                             "local datasets; when they lack it and the server allows lookups, the advisory id is "
                             "sent to api.osv.dev.")
    async def get_vulnerability(scan_id: ScanId,
                                vuln_id: Annotated[str, Field(description="CVE, GHSA or OSV id")]) -> dict[str, Any]:
        return await call(service.get_vulnerability, scan_id, vuln_id)

    @server.tool(title="Candidates", structured_output=True, annotations=reading,
                 description="CVE records that no advisory in the local OSV data attributes to a package, matched to "
                             "components through a CPE learned from the CVEs OSV does attribute to them, or, while "
                             "NVD has given a record no CPE, through what its CNA's record names; and vendor "
                             "advisories that name a module: leads for manual review, not findings. Worst first. "
                             "Sends nothing.")
    async def list_candidates(scan_id: ScanId,
                              text: Annotated[str | None, Field(description="part of a component's purl, of the "
                                                                            "CPE (vendor:product) or of the product "
                                                                            "the CNA's record names")] = None,
                              min_severity: Annotated[Literal["critical", "high", "medium", "low"] | None,
                                                      Field(description="only candidates at or above this NVD "
                                                                        "severity")] = None,
                              include_disputed: Annotated[bool, Field(description="include records NVD marks "
                                                                                  "disputed")] = True,
                              offset: Offset = 0, limit: Limit = PAGE) -> dict[str, Any]:
        return await call(service.list_candidates, scan_id, text, min_severity, include_disputed, offset, limit)

    @server.tool(title="Candidate details", structured_output=True, annotations=reading,
                 description="One candidate: the record as stored at the last sync (status, description, CVSS, "
                             "CWE, references), the components it reaches with the version range and whose it is, "
                             "how each CPE was learned, and what to check before taking it as a finding. Sends "
                             "nothing.")
    async def get_candidate(scan_id: ScanId,
                            cve_id: Annotated[str, Field(description="CVE id of the candidate")]) -> dict[str, Any]:
        return await call(service.get_candidate, scan_id, cve_id)

    @server.tool(title="Upgrade plan", structured_output=True, annotations=reading,
                 description="What to change, worst first: remove malicious packages, upgrade to the nearest "
                             "published version outside the advisories (one step and one target for the artifacts "
                             "of a release family), move to the new coordinates of a relocated artifact, replace "
                             "what has no published fix, or change the host jar of bundled components. Each step "
                             "lists what it clears, what remains and its caveats. Sends nothing.")
    async def upgrade_plan(scan_id: ScanId, min_severity: Severity = None, offset: Offset = 0,
                           limit: Limit = PAGE) -> dict[str, Any]:
        return await call(service.upgrade_plan, scan_id, min_severity, offset, limit)

    if service.config.lookup != "local":
        @server.tool(title="Cross-check another scanner", structured_output=True,
                     annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True,
                                                 openWorldHint=True),
                     description="Classify another scanner's findings (CycloneDX JSON, or CSV with columns "
                                 "component,version,vulnerability) against a scan, finding by finding. Sends the "
                                 "CVE and GHSA ids the two tools disagree on to GitHub's advisory API and the "
                                 "groupIds involved to OSV. Writes the full report next to the scan.")
        async def crosscheck(scan_id: ScanId,
                             other_path: Annotated[str, Field(description="the other tool's export, under the "
                                                                          "server's --root directories")],
                             limit: Annotated[int, Field(description="examples per class", ge=1)] = PAGE
                             ) -> dict[str, Any]:
            return await call(service.crosscheck, scan_id, other_path, limit)

    return server


def serve(service: Service):
    build_server(service).run(transport="stdio")


def _reach_of_worst(finding: dict) -> dict:
    """The strongest reachability annotation of a finding over the components it affects, the component it is of,
    and how many got each."""
    strongest, counts, ref = reach_across(finding)
    out = {"reachability": reachability.brief(strongest) or None}
    if sum(counts.values()) > 1:
        # Not always "component": that is the first the finding affects, which the advice is about.
        out["reachability_component"] = ref
        out["reachability_by_component"] = counts
    return out


def _reach_brief(found: dict | None) -> dict | None:
    """A finding's reachability without the whole chain (get_vulnerability has it)."""
    if not found:
        return None
    out = {k: v for k, v in found.items() if k not in ("chain", "reached", "targets", "fix")}
    if found.get("fix", {}).get("not_read"):
        out["fix_not_read"] = len(found["fix"]["not_read"])
    if "if_created" in out:
        out["if_created"] = {k: v for k, v in out["if_created"].items() if k != "chain"}
    out["text"] = reachability.brief(found)
    return out
