"""MCP server: an AI assistant starts scans and reads their results through the Model Context Protocol.

``binwitness mcp`` serves it over stdio. Only :func:`build_server` touches the MCP SDK (the ``mcp`` extra);
the service is plain Python, so the scanner itself never needs the SDK.

Answers are sized for a model's context: lists are paged, file locations are counted rather than listed
unless asked for, and every answer about a result starts with what the result does not cover.
"""
# No ``from __future__ import annotations`` here: the SDK reads the tool signatures in build_server at runtime.
import functools
import inspect
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote
from typing import Any

from binwitness import (__version__, basis, codesearch, codestore, coverage, disassembly, evidence as checks, facts, licenses, masking, pages, products, reachability, registries,
                        reviews, source_only, uncovered, upgrades, vulns)
from binwitness.archive import PAGES
from binwitness.crosscheck import CLASSES, crosscheck, load_other
from binwitness.localdb import LocalDb
from binwitness.maven import CENTRAL
from binwitness.net import Net, NetError, default_cache_dir
from binwitness.nvd import flags_of
from binwitness.output import finding_advice, reach_across, shown_component, worst_findings
from binwitness.places import public_sources
from binwitness.plan import families_of, family_text, plan, rank, upgrade_text
from binwitness.scan import dev_only, known_by_a_trace, scopes_of, trace_only
from binwitness.tree import brought_in
from binwitness.vulns import SEVERITIES
from binwitness.wording import without_codes

# In the order of what leaves the machine: nothing, what the local datasets lack, everything.
LOOKUPS = ("local", "auto", "online")
# In the order of how much code and configuration the server exposes from a scan's code store.
CODE_ACCESS = ("none", "library", "masked", "full")
CODE_ACCESS_LEVELS = {
    "none": "code tools are off; start binwitness mcp with --code-access library|masked|full to enable them",
    "library": "the classes of the libraries verified as published, and local facts",
    "masked": "library + finding chain application classes (and nested classes) and application resources, masked; "
              "all tool outputs are scrubbed of application names and literals",
    "full": "everything in the code store, raw: classes of the application and the libraries, resources, scripts and pages, local "
            "facts",
}
PAGE = 20
MAX_PAGE = 100
LOCATIONS_SHOWN = 200
DETAILS_SHOWN = 4000
REFERENCES_SHOWN = 20
SCRIPTS_SHOWN = 20
SCRIPTS_IN_QUEUE = 5
DESCRIPTION_BRIEF = 300
IDS_SHOWN = 300
CHAIN_STEPS_SHOWN = 40
QUEUE_FINDINGS_SHOWN = 20
METHODS_PER_STEP = 30
REFS_PER_METHOD = 20
CLASS_FIELDS_SHOWN = 100
CLASS_METHODS_SHOWN = 100
METHOD_INSTRUCTIONS_SHOWN = 500
RESOURCE_CHARS_SHOWN = 16000
WITHHELD_REASON = ("no code store for this scan, so reachability chain, reached and entry fields are withheld at "
                   "masked access; rescan with --keep-code")
SCAN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")

STATEMENT = ("Findings are the advisories OSV attributes to the components that were identified, as of the dates "
             "in data_sources. A component without findings has no such advisory as of then, which is not evidence "
             "that it has no flaws. Jars and scripts counted under not_identified are not covered, nor are the "
             "projects, and Python packages without metadata, counted under not_covered, the packages under missing_dependencies and what the "
             "source files under source_only use (named in "
             "overview's warnings), and first-party "
             "jars are not looked up. A finding means that package and version match an advisory. Its reachability annotation says "
             "only whether the application's classes can call the classes the finding is about (see "
             "reachability in coverage); it never removes, downgrades or filters a finding.")
# Beside the advisory's text, which often names one product more narrowly than the packages it is recorded for.
MATCHED_BY = ("The scan matched a package and version against OSV's affected data. Naming a product or platform does not by "
              "itself limit the issue to it. Check the code or any available fix for scope, and verify any required conditions "
              "against the delivery. If the evidence is inconclusive, answer unsure.")
CALL_IS_NO = (
    "call is no when the flawed method's callers were searched level by level (search_code with kind call, in the application and "
    "with unit libraries), every search was complete, and at the end there is neither a class of the application's own nor one that "
    "its configuration names. Reflection is not seen by a search: that goes into assumes, and is no reason to answer unsure. It is "
    "not the end where the JDK passes the call on: through a service declaration (META-INF/services), an SPI or deserialization.")
CANDIDATE_NOTE = ("Candidates are CVE records that no advisory in the local OSV data attributes to a package. Each "
                  "reaches a component through a CPE (an NVD product name) learned from the CVEs OSV does attribute "
                  "to it, and NVD's version range for that CPE; or, for a record NVD has given no CPE yet, through "
                  "what its CNA's own record names (a package, a CPE, or a product name learned the same way) and "
                  "the CNA's versions; or through a vendor's advisory that names the module, with its versions; or "
                  "through OSV's advisory for another module of its project; or where NVD's versions for the package "
                  "hold the component's and OSV's do not. "
                  "They are leads for manual review: they are not findings, are not counted with them, and a "
                  "product name can stand for something (a server, a driver for another language) wider than the "
                  "component.")
UNPLACED_NOTE = ("Advisories on the project of a delivered library whose own coordinate was not delivered (a parent POM, a module "
                 "renamed or split off), where nothing tells which module has the flaw. They are neither findings nor candidates. "
                 "packages: what the advisory names, and whether that has a jar. components: what was delivered, with the parent "
                 "POMs that it states (not at masked access); same_project true means that those lead to the advisory's coordinate, "
                 "null that it is not known. Read the vendor's advisory and tell the user whether a module delivered has the flawed code, or that it "
                 "stays open.")
CANDIDATE_LEAD = ("A lead for manual review, not a finding and not counted with them: no advisory in the local OSV data "
                  "attributes this CVE to the package. list_candidates says how candidates are matched.")
# What to check of a candidate, each with the terms it explains: a field that is set, or a field and its value.
# None: for every candidate.
CANDIDATE_JUDGING = [
    (None, "Read the description: does it name this library or a module of it, or another product of the vendor, a "
           "binding for another language, or software that only bundles it?"),
    (None, "versions is the affected range, and versions_from says whose it is: nvd, NVD's for the CPE; cna, that of the "
           "CNA's record; advisory, that of the vendor's advisory; osv, OSV's for another module of the project. A line "
           "that a record does not list is not thereby safe."),
    ("conditional", "conditional means NVD lists the CPE only together with another product (a platform), and the record "
                    "applies only there."),
    ("below_listed_lines", "below_listed_lines means the version is affected only by a range from the first version up, "
                           "on a release line older than the lines the vendor lists: one it no longer supports and did "
                           "not look at, so the range may be wider than the flaw."),
    ("links", "links show how each CPE was learned. packages above 1 means the CPE stands for several packages, so the "
              "record may concern another of them."),
    (("single_cve", "single_cve_link"), "single_cve (single_cve_link) means one CVE of the package carries the CPE: a weak "
                                        "link."),
    ("basis named", "basis named means the record names this module (groupId:artifactId, or an artifactId with a build "
                    "such as -fips or -jdk18on, in any build), and the CPE was learned for others of its project."),
    ("basis advisory", "basis advisory means the vendor's own advisory of the CVE names this module (advisory_modules "
                       "lists the modules it names)."),
    ("basis cna_package", "basis cna_package means NVD has given the record no CPE yet, and the CNA's record names the "
                          "package or another build of its module."),
    ("basis cna_cpe", "basis cna_cpe means NVD has given the record no CPE yet, and the CNA's record has one that is "
                      "linked with the package."),
    ("basis cna_learned", "basis cna_learned means NVD has given the record no CPE yet, and the product name of the CNA's "
                          "record (cna_product) is linked with the package the way CPEs are."),
    ("basis advisory_direct", "basis advisory_direct means NVD has given the record no CPE yet, and the vendor's advisory "
                              "names the module, with versions of its own."),
    ("basis sibling", "basis sibling means OSV attributes the CVE to another module of the project (attributed_to) whose "
                      "advisory covers this version, and sibling_evidence tells why it may be in this one."),
    ("basis ranges_differ", "basis ranges_differ means NVD's versions (versions) hold this one, and those of OSV's advisory for the "
                            "same package (osv_versions) do not; cna_versions are those of the vendor's own record. OSV is right "
                            "more often: compare the ranges with the vendor's advisory and with the fix."),
    ("sibling aggregate", "sibling aggregate means that module publishes a jar and this one holds its code "
                          "(sibling_evidence: fixed_classes, named_classes, or listing for at least half its classes), is another "
                          "build of it (another_build), is named by the vendor or the record (modules_named), or holds classes that "
                          "the fix changed while that module's own jar holds none of them (fixed_classes_not_in_sibling)."),
    ("sibling umbrella", "sibling umbrella means that module publishes no jar at this version (it is the project's release "
                         "as a whole, or was split off later), and the CVE is put on the module that the vendor or the record names "
                         "(modules_named) or that holds the classes (fixed_classes, named_classes)."),
    ("sibling unknown", "sibling unknown means it was not found out whether that module publishes a jar at this version."),
    ("sibling_not_compared", "sibling_not_compared means the jar holds classes that the fix changed (sibling_evidence "
                             "fixed_classes_only), and the other module's own were not read, to see that they are its too: read the "
                             "fix before you rely on it."),
    ("flags", "flags are facts for the reviewer, not verdicts."),
    ("same_flaw_as_a_finding", "same_flaw_as_a_finding: same_flaw_as lists findings of the component whose record refers to "
                               "this CVE or the other way round (a copy of a flaw in another product gets its own CVE)."),
    ("other_language_only", "other_language_only means the record names bindings for other languages and not the "
                            "component's."),
    (("classes_in_jar", "classes_not_in_jar", "named_classes_not_in_jar"),
     "classes_in_jar and classes_not_in_jar compare the classes the record names with the component's jar (a "
     "deserialization record names other libraries' classes, and a class added in a later version is missing from an "
     "earlier one). classes_not_in_jar is empty when the jar holds, or may hold, any of them, since a record also names the "
     "JDK's classes a flaw goes through; named_classes_not_in_jar flags that it holds none."),
    ("advisory_names_another_module", "advisory_names_another_module means the vendor's advisory names other modules of "
                                      "the project and not this one. A vendor may name the module a feature is used "
                                      "through while the flaw is in a shared module it depends on, so the pair is kept: "
                                      "check which module holds the code the fix changed."),
    ("sibling_module_undetermined", "sibling_module_undetermined means nothing tells which module of the project holds the "
                                    "flaw: a binwitness before 1.19 put it on the main one (sibling_evidence main_module)."),
    ("fixed_classes", "fixed_classes are the classes changed by the GitHub commits the record cites as its fix "
                      "(fix_commits; those NVD tagged as the patch when it tagged any, fixed_classes_from says which), by "
                      "their names before the fix."),
    ("classes_added_by_fix", "classes_added_by_fix were new in the fix, and an affected version does not hold them."),
    ("fixed_classes_not_in_jar", "fixed_classes_not_in_jar means the component's jar holds none of the classes the fix "
                                 "changed: the flaw is likely in another module. It is not certain: a class may have had "
                                 "another name in an older version, one commit may change several modules, and a commit a "
                                 "record cites is not always the fix."),
    ("fix_source_directories", "fix_source_directories names where the changed sources were (java, or a build variant's own "
                               "such as jdk1.4)."),
    ("fix_commits_elsewhere", "fix_commits_elsewhere are commits of other projects the record cites, not read."),
    ("corroborated", "corroborated means the pair stands on more than the learned link: a record (NVD's, the advisory its "
                     "versions are from, or the CNA's own when it is about one product) states where the affected versions "
                     "begin, on the component's own major line; no flag points elsewhere; and, as corroborated_by tells, "
                     "either the jar holds classes that the commits tagged as the fix changed (fixed_classes; for basis "
                     "sibling, classes of the module OSV names) or the vendor's own advisory names this module "
                     "(vendor_advisory). It is still not a reviewed advisory on the package, and class members are not "
                     "compared: say so when reporting one."),
    (None, "status is NVD's analysis state (Not in NVD when NVD does not have the record yet); cna is the organisation that "
           "published the record."),
    ("disputed", "disputed means the record says the CVE is disputed."),
    (None, "Say which way you judged and why, that it is a first pass from the record's text, and that candidates are not "
           "counted in the findings."),
]


def candidate_judging(answer: dict) -> list[str]:
    """What to check of the candidate in an answer: it explains the terms that this one has, not all there are."""
    held = {key for key, value in answer.items() if value}
    for part in (answer["candidate"], *answer["affects"], *answer["links"]):
        held |= {key for key, value in part.items() if value}
        held |= {f"{key} {value}" for key, value in part.items() if isinstance(value, str)}
        held.update(part.get("flags") or ())
    return [text for terms, text in CANDIDATE_JUDGING
            if terms is None or not held.isdisjoint((terms,) if isinstance(terms, str) else terms)]


STATIC_REFERENCES = ("static_references are the src= found in the scripts and pages of the code store. That none is found does not "
                     "mean that a script is not used: a tag library, a template or a loader can put it into a page. read_resource "
                     "reads these files, and search_code with kind script searches them")
OF_SCRIPTS = """
- A library found as a script file (jquery.min.js) is judged from the scripts and pages: scripts in get_vulnerability says where it \
is and which pages refer to it, search_code with kind script finds a text in them, list_resources with kind script lists them, and \
read_resource reads one from a line and a character on. Look for the function that the advisory names as pages call it, and for \
what they pass to it. Other libraries there may call it too. A no needs a line that shows it, quoted as {resource, line, text}."""
QUEUE_KINDS = ("potential_path", "not_analysed", "no_path_found", "candidate")
MEANWHILE = "the scan, or a file that is cited, was changed while the review was checked; look again and record it anew"
NOT_CONFIRMED_MEANS = ("answers without evidence, or whose evidence could not be compared with this scan, or cites files that are not "
                       "known to be those that were scanned: they count as reviewed and are not listed here. list_reviews shows them "
                       "by evidence_now, with the reason")
QUEUE_JUDGING = [
    "Where the upgrade clears a component's findings on the same line, upgrading is usually less work than judging them: "
    "say so first.",
    "Judge a component's findings together when one reason answers them all (record_review takes a list of ids), and "
    "apart when the advisories name different functions: get_vulnerability has what each says.",
    "call: is the flawed code called, in the way the advisory describes? For Java: get_chain, then get_method. For a "
    "library found as a script file (scripts in its entry, at full code access): search_code with kind script and "
    "read_resource show the application's pages and scripts that call it, and with what. For npm "
    "and Python projects: read the project's own files with your own tools, find what imports the package, and compare with what "
    "the advisory names. A package that others bring in (brought_in_by) is called by them: that the project does not name "
    "it settles nothing.",
    CALL_IS_NO,
    "applies: is the record about this component at this version? The question for a candidate (get_candidate has "
    "the points to check), and for a finding whose advisory gives no upper bound.",
    "A review whose evidence_now is changed was given on something else than what is there now: answer it again. unchanged "
    "is no confirmation of the conclusion.",
    "yes and no need evidence that binwitness can check; record unsure when there is none, and say with missing what would "
    "settle it. What an answer takes for granted about the deployment goes into assumes. A wrong no hides a flaw, a wrong yes "
    "costs a look.",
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
    "transitive-pypi": "A Python package may be a dependency of a dependency: the caveats within-ranges and held-by-range "
                       "say whether the packages requiring it accept the target version. With neither, check it (uv lock "
                       "--upgrade-package, poetry update, pip check).",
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
    """A request the server does not carry out; the message says why and what to do instead. ``settled``: parts of it that
    are as the access level may see them and are not to be scrubbed again."""

    def __init__(self, message: str, *settled: str):
        super().__init__(message)
        self.settled = settled


class RefusedAtFull(Refused):
    """Raised only where nothing is masked: its words need not be among those that a masked answer may have."""


def _lower_in_words(told):
    """The same without what each lower fixed version of a large family still has, which can be more than all else in the answer."""
    if isinstance(told, dict):
        return {key: upgrades.lower_texts(value, uncovered.first_few) if key == "lower_fixed_versions" else _lower_in_words(value)
                for key, value in told.items()}
    return [_lower_in_words(one) for one in told] if isinstance(told, list) else told


def _scrubbed(error: Exception) -> Exception:
    """An error whose text is what the client may see, with the client's own words put back into it: scrubbed again, a name
    that was guessed right would become its token, and one that was guessed wrong would not."""
    error.is_scrubbed = True
    return error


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
    code_access: str = "none"  # none | library | masked | full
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


def _published(record: Any) -> frozenset[str]:
    """The prose and the addresses in advisories and CVE records, which are public as they are. A value that is one word
    is not among them: it could stand elsewhere in the answer as a name of the application's."""
    if isinstance(record, str):
        return frozenset({record} if " " in record.strip() or "://" in record else ())
    within = record.values() if isinstance(record, dict) else record if isinstance(record, list) else ()
    return frozenset().union(*map(_published, within))


def _texts(value: Any) -> frozenset[str]:
    """Every string in what is said of a product, which is public but for the components that a record is of as well."""
    if isinstance(value, str):
        return frozenset({value})
    within = [held for key, held in value.items() if key != "also_of"] if isinstance(value, dict) else value if isinstance(value, list) else ()
    return frozenset().union(*map(_texts, within))


def _product_brief(entry: dict) -> dict:
    description = entry["description"]
    return {"id": entry["id"], "severity": entry["severity"], "cvss_score": entry["cvss_score"],
            "known_exploited_since": entry["kev_date_added"], "versions": entry["versions"], "flags": entry["flags"],
            "also_of": entry["also_of"], "description": description if len(description) <= DESCRIPTION_BRIEF
            else description[:DESCRIPTION_BRIEF].rsplit(" ", 1)[0] + " ..."}


def _numbered(lines: list[tuple[int, str]], line: int, character: int) -> tuple[str, dict]:
    """A page of a text from a line on, each line with its number in the file, and where the next page starts. A line
    longer than a page is read on by ``character``."""
    shown, room = [], RESOURCE_CHARS_SHOWN
    for number, text in lines:
        if number < line:
            continue
        rest = text[character:] if number == line else text
        if len(rest) + 1 > room and shown:
            return "\n".join(shown), {"next_line": number}
        cut = rest[:room]
        shown.append(f"{number}: {cut}")
        if len(cut) < len(rest):
            return "\n".join(shown), {"next_line": number, "next_character": len(text) - len(rest) + len(cut)}
        room -= len(cut) + 1
    return "\n".join(shown), {}


def _of_library(store: codestore.CodeStore, script: str) -> dict:
    return {"of": of} if (of := store.scripts[script].get("of")) else {}


def _scripts_of(store: codestore.CodeStore, component: dict, shown: int, explained: bool = True) -> dict:
    """Where the scripts of a component are in the code store, and which pages name them."""
    places = pages.of_component(component, store)
    missing = {at: left["why"] for left in store.scripts_left_out for at in component.get("locations") or () if left["name"] == at}
    if not places and not missing:
        return {}
    told: dict = {"in_the_code_store": places[:shown]}
    if len(places) > shown:
        told["places_not_shown"] = len(places) - shown
    if missing:
        told["not_in_the_code_store"] = [{"resource": at, "why": why} for at, why in sorted(missing.items())[:shown]]
    if places:
        found = [(script, *where) for place in places for script in store.scripts_in(place)
                 for where in store.script_references().to(script)]
        told["static_references"] = [{"script": script, "resource": page, "line": line} for script, page, line in found[:shown]]
        if len(found) > shown:
            told["static_references_not_shown"] = len(found) - shown
        if explained:
            told["meaning"] = STATIC_REFERENCES
    return {"scripts": told}


def _script_hits_shown(store: codestore.CodeStore, hits: list[dict], length: int) -> list[dict]:
    """Each with what its line has around it: taken here, as only some of the hits are shown."""
    read: dict[str, pages.LineStarts] = {}
    shown = []
    for hit in hits:
        at = hit["script"]
        if (content := store.scripts[at]["content"]) not in read:
            read[content] = pages.LineStarts(store.page_text(at)[0])
        shown.append({"resource": at, "line": hit["line"], "character": hit["character"],
                      "text": read[content].around(hit["line"], hit["character"], length), **_of_library(store, at)})
    return shown


def _existing(path: str | Path) -> Path | None:
    try:
        return Path(path).expanduser().resolve(strict=True)
    except (OSError, ValueError, RuntimeError):     # also a name that is too long, a null character in it, the home of nobody
        return None


def _threshold(min_severity: str | None) -> int:
    if min_severity is None:
        return len(SEVERITIES)
    if min_severity.upper() not in SEVERITIES:
        raise Refused(f"min_severity is one of {', '.join(s.lower() for s in SEVERITIES)}")
    return SEVERITIES.index(min_severity.upper())


def _late(compared: list[tuple[str, str | None]]) -> dict[str, int]:
    late = sum(state == basis.NOT_COMPARED for state, _ in compared)
    return {"not_compared_yet": late} if late else {}


def _pair_of(record: dict) -> tuple[str, str, str]:
    """What a review judges: a vulnerability, a component, and whether the scan finds it or NVD only names it."""
    return record["vuln_id"], record["component"], record.get("kind", "finding")


def _named_as_shown(component: dict, masker: masking.Masker | None) -> dict:
    """The component by what a client may know of it: a match with a name that is masked would tell the name."""
    shown = masker.purls.get(component["purl"]) if masker else None
    if shown is None:
        return component
    name, _, version = shown.partition("/")[2].partition("@")
    return {**component, "purl": shown, "name": ":".join(name.rsplit("/", 1)) if component["ecosystem"] == "maven" else name, "version": version}


def _is_called(component: dict, text: str, masker: masking.Masker | None = None) -> bool:
    """Whether ``text``, in lower case, is part of its purl, as written or with the %40 of an npm scope read, or of its
    name: the purl puts a slash between the group and the artifact, everything else a colon."""
    component = _named_as_shown(component, masker)
    purl = component["purl"].lower()
    return any(text in called for called in (purl, unquote(purl), component["name"].lower()))


class Service:
    """What the MCP tools do, without the protocol. Each public method answers one tool call."""

    def __init__(self, config: Config, net: Net | None = None, db: LocalDb | None = None,
                 launch=subprocess.Popen):
        if config.lookup not in LOOKUPS:
            raise ValueError(f"lookup is one of {', '.join(LOOKUPS)}")
        if config.code_access not in CODE_ACCESS:
            raise ValueError(f"code_access is one of {', '.join(CODE_ACCESS)}")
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
        self._maskers: dict[Path, tuple[dict, masking.Masker]] = {}
        self._stores: dict[Path, tuple[tuple, codestore.CodeStore]] = {}
        self._opening: dict[Path, threading.Lock] = {}
        self._compared: dict[Path, tuple[codestore.CodeStore | None, dict]] = {}
        self._lock = threading.Lock()

    # ---- scans --------------------------------------------------------------------------------------

    def start_scan(self, paths: list[str], lookup: str | None = None, vulnerabilities: bool = True,
                   licenses: bool = True, upgrade_advice: bool = True, javascript: bool = True,
                   class_search: bool = False, first_party_groups: list[str] | None = None,
                   first_party_jars: list[str] | None = None, first_party_npm: list[str] | None = None,
                   exclude: list[str] | None = None, reachability_analysis: bool = True,
                   named_products: list[str] | None = None, first_party_pypi: list[str] | None = None,
                   public_mirrors: list[str] | None = None, public_npm: list[str] | None = None,
                   public_pypi: list[str] | None = None) -> dict:
        lookup = self._lookup(lookup)
        if named_products:
            if not vulnerabilities:
                raise Refused("a scan without the vulnerability lookup cannot look up what the user named either")
            try:
                products.of_the_store(self._local_db(), named_products)
            except ValueError as error:
                raise Refused(str(error)) from None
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
                                 ("--first-party-npm", first_party_npm), ("--first-party-pypi", first_party_pypi),
                                 ("--public-mirror", public_mirrors), ("--public-npm", public_npm),
                                 ("--public-pypi", public_pypi), ("--exclude", exclude),
                                 ("--product", named_products)):
                for value in values or ():
                    command.append(f"{flag}={value}")
            keep_code = self.config.code_access != "none" and reachability_analysis
            command += [flag for flag, off in (("--no-vulns", not vulnerabilities), ("--no-licenses", not licenses),
                                                ("--no-upgrades", not upgrade_advice), ("--no-js", not javascript),
                                                ("--no-reachability", not reachability_analysis),
                                                ("--keep-code", keep_code),
                                                ("--class-search", class_search)) if off]
            job = {"id": scan_id, "inputs": inputs, "lookup": lookup, "class_search": class_search,
                   "started": _now(), "served_by": __version__}
            if keep_code:
                job["keep_code"] = True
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
        if self.config.code_access == "masked":
            # A scan without a result has no list of the application's names, and its log can say any of them.
            said = masking.Masker(frozenset(), frozenset()).places
            for key in ("progress", "log_tail", "error"):
                if key in answer:
                    lines = answer[key]
                    answer[key] = said.sentence(lines) if isinstance(lines, str) else [said.sentence(line) for line in lines]
        masker, _ = self._masked_context(scan_id)
        return masker.scrub_value(answer) if masker else answer

    def open_result(self, path: str) -> dict:
        target = _existing(path)
        if target is not None and target.is_dir():
            target = _existing(target / "binwitness.json")
        if target is None:
            raise Refused(f"no binwitness.json at {path}")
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
        if self.config.code_access == "masked":
            scans = [self._listing_masked(entry) for entry in scans]
        return {"results_dir": str(self.results), "scans": scans,
                "scanning": "on, under " + ", ".join(map(str, self.roots)) if self.roots else
                            "off: the server was started without --root, so only open_result works"}

    # ---- reading a result ---------------------------------------------------------------------------

    def overview(self, scan_id: str) -> dict:
        path, result = self._result(scan_id)
        masker, withhold = self._masked_context(scan_id)
        s = result["summary"]
        named = {c["purl"]: c for c in result["components"]}
        families = families_of(result)
        worst, scopes, by_a_trace = [], scopes_of(result), known_by_a_trace(result)
        for entry in worst_findings(result)[:10]:
            ref, affected = shown_component(entry)
            component = named.get(ref)
            worst.append({"id": entry["id"], "severity": entry["severity"], "summary": entry["summary"],
                          "known_exploited_since": entry["kev_date_added"], "malicious": entry["malicious"],
                          "only_in_development_dependencies": dev_only(entry, scopes),
                          "only_in_components_known_by_a_trace": trace_only(entry, by_a_trace),
                          "component": ref, "other_components": len(entry["affects"]) - 1,
                          "advice": finding_advice(component, entry["id"], affected,
                                                   families.get(component.get("upgrade_family"))).removeprefix(", ")
                          if component else "",
                          **_reach_of_worst(entry, masker=masker, withhold=withhold)})
        options = result["options"]
        upgrades_block = dict(s.get("upgrades") or {})
        if upgrades_block.get("by_verdict"):
            upgrades_block["meaning"] = {k: upgrades.VERDICT_TEXT[k] for k in upgrades_block["by_verdict"]}
        inputs_out = result["inputs"]
        if masker is not None:
            inputs_out = [
                {**inp, "name": "<masked-directory>" if inp.get("type") == "directory"
                 else masker.scrub_text(inp["name"])}
                if isinstance(inp, dict) and isinstance(inp.get("name"), str) else inp
                for inp in inputs_out
            ]
        out = {
            "coverage": self._coverage(result, path, masker),
            "scan_id": scan_id,
            "inputs": inputs_out,
            "components": s["components"],
            "jars": s["jars"],
            "vulnerabilities": s["vulnerabilities"] if options.get("vulnerabilities", True) else "not looked up",
            "worst_findings": worst,
            "worst_findings_total": len(worst_findings(result)),
            "reachability": self._reach_summary(result),
            "upgrades": upgrades_block if options.get("upgrades") else self._no_upgrades(result),
            "licenses": s["licenses"] if options.get("licenses", True) else "not looked up",
            "candidates": self._candidate_state(result),
            **self._as_a_product(result, masker),
            "warnings": {"total": len(result["warnings"]),
                         "first": [masker.places.sentence(text) if masker else text for text in result["warnings"][:10]]},
            "next": "list_components (min_severity, text), get_component, get_vulnerability, upgrade_plan; "
                    "list_candidates and get_candidate for the candidates (leads, not findings)",
        }
        # What the user named is a name of NVD's, and so is what is said of it.
        public = _published([finding.get("summary") for finding in worst]) | _texts([out.get("products"), out.get("application")])
        return masker.scrub_value(out, public) if masker else out

    @staticmethod
    def _as_a_product(result: dict, masker: masking.Masker | None) -> dict:
        """What NVD has of the products that the user named, or that the application was not looked up as one."""
        out: dict = {}
        if told := products.told(result, masker.places.sentence if masker else str):
            out["application"] = {"not_checked": told, "hint": products.HINT}
        for one, counted in zip(result.get("products") or (), (result["summary"] or {}).get("products") or ()):
            entries = one["vulnerabilities"]
            out.setdefault("products", []).append({
                **counted, "named_by": "the user", "basis": one["basis"],
                "flagged": {flag: {"count": n, "meaning": products.FLAGS[flag]} for flag, n in counted["flagged"].items()},
                "worst": [_product_brief(entry) for entry in entries[:10]],
                "ids": [entry["id"] for entry in entries[:IDS_SHOWN]], "ids_not_shown": max(0, len(entries) - IDS_SHOWN),
                "records_without_version": one["records_without_version"][:IDS_SHOWN],
                "note": "not counted with the vulnerabilities of the components; get_vulnerability opens each"})
        return out

    def list_components(self, scan_id: str, text: str | None = None, min_severity: str | None = None,
                        ecosystem: str | None = None, license_family: str | None = None,
                        verdict: str | None = None, offset: int = 0, limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        masker, _ = self._masked_context(scan_id)
        self._unscrub_text(text, masker)        # refuses a token there is not
        min_severity = self._unscrub_text(min_severity, masker)
        ecosystem = self._unscrub_text(ecosystem, masker)
        license_family = self._unscrub_text(license_family, masker)
        verdict = self._unscrub_text(verdict, masker)
        table, threshold = result["vulnerabilities"], _threshold(min_severity)
        if verdict is not None and verdict not in upgrades.VERDICTS:
            raise Refused(f"verdict is one of {', '.join(upgrades.VERDICTS)}")
        if license_family is not None and license_family not in (*licenses.FAMILIES, licenses.UNKNOWN):
            raise Refused(f"license_family is one of {', '.join((*licenses.FAMILIES, licenses.UNKNOWN))}")
        for given, name, option, looked_up in (
                (min_severity, "min_severity", "vulnerabilities", "vulnerability"),
                (license_family, "license_family", "licenses", "license")):
            if given and not result["options"].get(option, True):
                raise Refused(f"this scan was made without {looked_up} lookup, so {name} has nothing to go by; scan "
                              f"again with it, or ask without {name}")
        chosen = []
        for c in sorted(result["components"], key=lambda c: c["purl"]):
            if text and not _is_called(c, text.lower(), masker):
                continue
            if ecosystem and c["ecosystem"] != ecosystem.lower():
                continue
            if license_family and (c.get("license") or {}).get("family", "unknown") != license_family:
                continue
            if verdict and (c.get("upgrade") or {}).get("verdict") != verdict:
                continue
            severities = [table[k]["severity"] for k in c["vulnerabilities"]]
            if min_severity and not any(rank(x) <= threshold for x in severities):
                continue
            chosen.append(c)
        shown, paging = _page(chosen, offset, limit)
        out = {"coverage": self._coverage(result, path, masker), **paging,
               "components": [self._brief(c, table) for c in shown]}
        return masker.scrub_value(out) if masker else out

    def list_unidentified(self, scan_id: str, offset: int = 0, limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        masker, _ = self._masked_context(scan_id)
        scrubbing = self.config.code_access == "masked"
        shown, paging = _page(result["unidentified"], offset, limit)
        jars_out = []
        for u in shown:
            if scrubbing:
                fname = masker.mask_jar(u["filename"]) if masker else "<masked>"
                hint_val = "<masked>" if u.get("hint") else None
                embedded = [
                    coord if (masker and masker.places.shows_coordinate(coord)) else "<masked>"
                    for coord in (u.get("embedded_coordinates") or ())
                ]
                reason = _scrub_unidentified_reason(u["reason"], masker)
            else:
                fname = u["filename"]
                hint_val = u.get("hint")
                embedded = u.get("embedded_coordinates", [])
                reason = u["reason"]
            jars_out.append({
                "filename": fname, "sha1": u.get("sha1"), "reason": reason,
                "declared": hint_val, "hint": hint_val,
                "embedded_coordinates": embedded,
                **({"same_content_as": u["same_content_as"]} if "same_content_as" in u else {}),
                "locations": len(u.get("locations") or []),
            })
        out = {"coverage": self._coverage(result, path, masker), **paging,
               "jars": jars_out,
               "unmatched_scripts": len(result["unmatched_scripts"]),
               "scripts_that_tell_of_themselves": self._script_hints(result),
               "note": "these are not covered by the findings; an unidentified jar may be first-party code, a "
                       "rebuilt library or a vendor's own release"}
        return masker.scrub_value(out) if masker else out

    def _script_hints(self, result: dict) -> dict:
        """What is known of scripts without a match. At masked access only how many: a script of the application's own can
        call itself by its name."""
        hints = result.get("script_hints") or {}
        out: dict = {"total": len(hints)}
        if self.config.code_access != "masked":
            out["first"] = [{"filename": at.rpartition("/")[2], **hint} for at, hint in list(hints.items())[:PAGE]]
            out["meaning"] = ("says: the name and version in the file's opening comment, which npm does not confirm; same_as: a package that has "
                              "the same file only among its examples, its tests or what it carries of others")
        return out

    def get_component(self, scan_id: str, purl: str, include_locations: bool = False) -> dict:
        path, result = self._result(scan_id)
        masker, withhold = self._masked_context(scan_id)
        table = result["vulnerabilities"]
        component = self._find(result, purl or "", masker)
        family = families_of(result).get(component.get("upgrade_family"))
        out = {k: v for k, v in component.items()
               if k not in ("locations", "files", "merged_copies", "vulnerabilities", "upgrade", "upgrade_family")}
        if masker and component["purl"] in masker.purls:
            if component["ecosystem"] != "maven":
                out["name"] = _named_as_shown(component, masker)["name"]
            elif isinstance(out.get("name"), str):
                parts = out["name"].split(":")
                out["name"] = ":".join(
                    masker.packages.get(p.replace(".", "/"), masker.config_keys.get(p, masker.scrub_text(p)))
                    for p in parts
                )
            if isinstance(out.get("version"), str) and out["version"] in masker.config_keys:
                out["version"] = masker.config_keys[out["version"]]
            if isinstance(out.get("group"), str):
                out["group"] = masker.packages.get(
                    out["group"].replace(".", "/"),
                    masker.config_keys.get(out["group"], masker.scrub_text(out["group"])),
                )
        locations = component.get("locations") or []
        out["location_count"] = len(locations)
        if include_locations:
            out["locations"] = locations[:LOCATIONS_SHOWN]
            out["locations_not_shown"] = max(0, len(locations) - LOCATIONS_SHOWN)
        if component.get("introduced_by"):
            out["introduced_by"] = [
                {**{k: v for k, v in entry.items() if k not in ("through", "installed_with") and (k not in ("lockfile", "environment") or include_locations)},
                 "required_by": entry["required_by"][:PAGE], "required_by_total": len(entry["required_by"])}
                for entry in component["introduced_by"][:LOCATIONS_SHOWN]]
            out["introduced_by_not_shown"] = max(0, len(component["introduced_by"]) - LOCATIONS_SHOWN)
        out["files"] = [{k: (v if k != "locations" or include_locations else len(v)) for k, v in f.items()}
                        for f in component["files"]]
        if masker:
            for file in out["files"]:
                if needed := file.get("dependencies"):
                    # Without the parents: those of a library from a repository of its owner's are the owner's too.
                    file["dependencies"] = {**{key: said for key, said in needed.items() if key != "also_from"},
                                            "declared": [*map(masker.places.coordinate, needed["declared"])]}
        findings = []
        for key in sorted(component["vulnerabilities"], key=lambda k: (rank(table[k]["severity"]), k)):
            entry, affected = table[key], table[key]["affects"].get(component["purl"], {"fixed": []})
            findings.append({"id": key, "aliases": entry["aliases"], "severity": entry["severity"],
                             "summary": entry["summary"], "known_exploited_since": entry["kev_date_added"],
                             "malicious": affected.get("malicious", entry["malicious"]), "fixed": affected["fixed"],
                             "via": affected.get("via"),
                             "advice": finding_advice(component, key, affected, family).removeprefix(", "),
                             "reachability": _reach_brief(affected.get("reachability"),
                                                          masker=masker, withhold=withhold)})
        out["findings"] = findings
        if not findings:
            out["findings_note"] = (
                "not looked up in this scan" if not result["options"].get("vulnerabilities", True) else
                vulns.NOT_ASKED if vulns.is_not_asked(component) else
                "not checked: the lookup failed or was not in the offline cache"
                if component.get("vulnerabilities_checked") is False else
                "OSV has no advisory for this version as of the dates in data_sources")
        if component.get("upgrade"):
            out["upgrade"] = {**_lower_in_words(component["upgrade"]),
                              "meaning": upgrades.meaning_of(component["upgrade"]["verdict"], component["ecosystem"], component["version"],
                                                             component["upgrade"].get("target"))}
        if family:
            out["upgrade_family"] = {**_lower_in_words(family), "meaning": PLAN_NOTES["family"]}
        state = self._candidate_state(result)
        if state.get("checked"):
            ref = component["purl"]
            mine = sorted((c for c in result["candidates"].values() if ref in c["affects"]),
                          key=lambda c: (rank(c["severity"]), c["id"]))
            out["candidates"] = [{"id": c["id"], "severity": c["severity"], "disputed": c["disputed"],
                                  **{k: c["affects"][ref].get(k) for k in ("cpe", "versions", "versions_from",
                                                                           "conditional", "basis", "single_cve_link",
                                                                           "below_listed_lines", "corroborated",
                                                                           "corroborated_by")},
                                  "flags": flags_of(c["affects"][ref])} for c in mine]
            if not_checked := next((row["text"] for row in products.not_checked(result) if row["purl"] == ref), None):
                out["as_a_product"] = {"not_checked": not_checked, "hint": products.HINT}
            out["candidates_note"] = (
                "leads, not findings; get_candidate shows one" if mine else
                "no candidate: " + ("no CPE could be learned for this package, so NVD was not checked"
                                    if ref not in (result.get("candidate_links") or {}) else
                                    "NVD has no unattributed record for its CPE at this version"))
        payload = {"coverage": self._coverage_in_brief(result, findings), "component": out}
        return masker.scrub_value(payload, _published([finding["summary"] for finding in findings])) if masker else payload

    def get_vulnerability(self, scan_id: str, vuln_id: str) -> dict:
        path, result = self._result(scan_id)
        masker, withhold = self._masked_context(scan_id)
        vuln_id = self._unscrub_text(vuln_id, masker) or ""
        table = result["vulnerabilities"]
        wanted = vuln_id.strip().upper()
        key = next((k for k, v in table.items() if wanted in {k.upper(), *map(str.upper, v["aliases"]),
                                                              *map(str.upper, v.get("osv_ids", []))}), None)
        of_products = [(one, entry) for one in result.get("products") or () for entry in one["vulnerabilities"]
                       if entry["id"] in ({key, *table[key]["aliases"]} if key else {wanted})]
        named_by_the_user = [{"product": one["product"], "version": one["version"], "basis": one["basis"], "versions": entry["versions"],
                              "flags": {flag: products.FLAGS[flag] for flag in entry["flags"]}, "also_of": entry["also_of"]}
                             for one, entry in of_products]
        if key is None and of_products:
            record = {k: v for k, v in of_products[0][1].items() if k not in ("versions", "flags", "also_of")}
            payload = {"coverage": self._coverage_in_brief(result), "vulnerability": record, "products_named_by_the_user": named_by_the_user,
                       "note": "of a product that the user named, not of a component: it is not among the findings, no published package "
                               "is looked for that has a fix, whether the application's code calls it was not analysed, and "
                               "record_review does not take it"}
            return masker.scrub_value(payload, _texts(payload)) if masker else payload
        if key is None:
            if wanted in (result.get("candidates") or {}):
                raise Refused(f"{vuln_id} is not a finding but a candidate of this scan; get_candidate shows it")
            raise Refused(f"{vuln_id} is not among this scan's findings; list_components or get_component shows "
                          f"the ids found")
        entry = table[key]
        named = {c["purl"]: c for c in result["components"]}
        families = families_of(result)
        store = self._store_of_scripts(scan_id)
        affects = [{"component": ref, "scope": (named.get(ref) or {}).get("scope"),
                    "confidence": (named.get(ref) or {}).get("confidence"), "fixed": x["fixed"],
                    "via": x.get("via"),
                    "advice": finding_advice(named[ref], key, x, families.get(named[ref].get("upgrade_family")))
                    .removeprefix(", ") if ref in named else "",
                    "reachability": _prepare_reachability(x.get("reachability"), masker=masker, withhold=withhold),
                    **(_scripts_of(store, named[ref], SCRIPTS_SHOWN) if store and ref in named else {})}
                   for ref, x in entry["affects"].items()]
        packages = {(named[ref]["ecosystem"], named[ref]["name"]) for ref in entry["affects"] if ref in named}
        record = {k: v for k, v in entry.items() if k != "affects"}
        payload = {"coverage": self._coverage_in_brief(result, affects), "vulnerability": record, "matched_by": MATCHED_BY,
                   "affects": affects, **({"products_named_by_the_user": named_by_the_user} if of_products else {}),
                   "advisories": [self._advisory(osv_id, packages) for osv_id in entry.get("osv_ids") or [key]]}
        shown = masker.scrub_value(payload, _published([record, payload["advisories"]]) | _texts(named_by_the_user)) if masker else payload
        return self._with_reviews(shown, scan_id, path, key)

    def list_candidates(self, scan_id: str, text: str | None = None, min_severity: str | None = None,
                        include_disputed: bool = True, offset: int = 0, limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        masker, _ = self._masked_context(scan_id)
        self._unscrub_text(text, masker)        # refuses a token there is not
        min_severity = self._unscrub_text(min_severity, masker)
        state = self._candidate_state(result)
        if not state.get("checked"):
            payload = {"coverage": self._coverage(result, path, masker), "candidates": state, "note": CANDIDATE_NOTE}
            return masker.scrub_value(payload) if masker else payload
        threshold, wanted = _threshold(min_severity), (text or "").lower()
        called = {c["purl"]: c for c in result["components"]}
        chosen = []
        for c in result["candidates"].values():
            if (c["disputed"] and not include_disputed) or (min_severity and rank(c["severity"]) > threshold):
                continue
            refs = [ref for ref, a in c["affects"].items()
                    if wanted in a["cpe"].lower() or wanted in c["id"].lower()
                    or _is_called(called.get(ref) or {"purl": ref, "name": ref}, wanted, masker)
                    or wanted in (a.get("cna_product") or "").lower()]
            if refs:
                chosen.append((c, refs))
        # Leads without a flag first: a flag is a reason to look twice before spending time on one.
        chosen.sort(key=lambda x: (all(flags_of(x[0]["affects"][ref]) for ref in x[1]), rank(x[0]["severity"]),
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
                "flags": sorted({f for a in affects for f in flags_of(a)}),
                "flagged_components": sum(1 for a in affects if flags_of(a)),
                "corroborated_components": sum(1 for a in affects if a.get("corroborated")),
                "description": description if len(description) <= DESCRIPTION_BRIEF
                else description[:DESCRIPTION_BRIEF].rsplit(" ", 1)[0] + " ..."})
        unplaced = [] if offset else self._unplaced(result, called, wanted, threshold if min_severity else None, masker)
        payload = {"coverage": self._coverage(result, path, masker), "note": CANDIDATE_NOTE, **paging, "candidates": listed,
                   "next": "get_candidate gives the record, the CPE range and how the CPE was learned",
                   **({"unplaced_advisories": unplaced[:PAGE], "unplaced_advisories_mean": UNPLACED_NOTE,
                       **({"unplaced_advisories_not_shown": len(unplaced) - PAGE} if len(unplaced) > PAGE else {})} if unplaced else {})}
        public = _published([row["description"] for row in listed]) | _texts([[row["packages"], row["advisories"]] for row in unplaced])
        return masker.scrub_value(payload, public) if masker else payload

    @staticmethod
    def _unplaced(result: dict, called: dict[str, dict], wanted: str, threshold: int | None, masker) -> list[dict]:
        """The rows of advisories that nothing places on a module, with those of their advisories that were asked for."""
        rows = []
        for row in result.get("unplaced_advisories") or ():
            is_named = any(wanted in p["name"].lower() for p in row["packages"]) or any(
                _is_called(called.get(c["purl"]) or {"purl": c["purl"], "name": c["name"]}, wanted, masker) for c in row["components"])
            chosen = [a for a in row["advisories"] if (is_named or wanted in a["id"].lower())
                      and (threshold is None or rank(a["severity"]) <= threshold)]
            if chosen:
                # An application's version may tell whose it is, as its name does.
                hidden = {c["version"]: _named_as_shown({**c, "ecosystem": "maven"}, masker)["version"] for c in row["components"]
                          if masker and c["purl"] in masker.purls}
                chosen = [{**a, "delivered_versions": sorted({hidden.get(v, v) for v in a["delivered_versions"]})} for a in chosen]
                rows.append({"packages": row["packages"], "advisories": chosen, "components": [
                    # The parents of a library from a repository of its owner's are the owner's too.
                    {"component": c["purl"], "same_project": c["same_project"], **({} if masker else {"parents": c["parents"]})}
                    for c in row["components"]]})
        return rows

    def get_candidate(self, scan_id: str, cve_id: str) -> dict:
        path, result = self._result(scan_id)
        masker, _ = self._masked_context(scan_id)
        cve_id = self._unscrub_text(cve_id, masker) or ""
        state = self._candidate_state(result)
        if not state.get("checked"):
            raise Refused(f"candidates were not looked for in this scan: {state['not_checked']}")
        wanted = cve_id.strip().upper()
        entry = result["candidates"].get(wanted)
        if entry is None:
            table = result["vulnerabilities"]
            if any(wanted in {k.upper(), *map(str.upper, v["aliases"])} for k, v in table.items()):
                raise Refused(f"{cve_id} is a finding of this scan, not a candidate; get_vulnerability shows it")
            if any(a["id"] == wanted for row in result.get("unplaced_advisories") or () for a in row["advisories"]):
                raise Refused(f"{cve_id} is no candidate: nothing tells which part of the project has the flaw; list_candidates with it "
                              "as text shows what is known")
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
                            "link": key if link else None, "flags": flags_of(a)})
        affects.sort(key=lambda a: (bool(a["flags"]), a["component"]))
        record = {k: v for k, v in entry.items() if k != "affects"}
        payload = {"coverage": self._coverage_in_brief(result), "note": CANDIDATE_LEAD, "candidate": record, "affects": affects,
                   "links": list(learned.values()), "data_as_of": state.get("data_as_of")}
        payload["judging"] = candidate_judging(payload)
        shown = masker.scrub_value(payload, _published(record)) if masker else payload
        return self._with_reviews(shown, scan_id, path, wanted, "candidate")

    def _with_reviews(self, payload: dict, scan_id: str, path: Path, key: str, kind: str = "finding") -> dict:
        try:
            stored = [r for r in reviews.load_reviews(path.parent)
                      if r.get("vuln_id") == key and r.get("kind", "finding") == kind]
        except reviews.ReviewError:
            return payload
        if not stored:
            return payload
        seen = self._seen(scan_id, basis.SECONDS)
        return {**payload, **self._reviews_shown(scan_id, seen, stored, basis.compare_all(seen, stored), reviews.latest_answers(stored))}

    def _reviews_shown(self, scan_id: str, seen: basis.Seen, stored: list[dict], compared: list[tuple[str, str | None]],
                       latest: dict[tuple, str]) -> dict:
        level = self.config.code_access
        store = seen.store if level != "full" else None
        without_store = self._masker_without_store(scan_id) if level == "masked" and store is None else None
        shown = []
        for record, (state, because) in zip(stored, compared):
            shown.append({**reviews.format_review_for_output(record, store=store, level=level, components=seen.components,
                                                             without_store=without_store, of_this_scan=basis.recorded_in(record) == seen.scan),
                          **({"superseded_by": by} if (by := latest[reviews.question(record)]) != record["id"] else {}),
                          "evidence_now": state, **({"evidence_now_because": because} if because else {})})
        return {"reviews": shown, **({"evidence_now_means": basis.ONLY_CITED} if shown else {}), **_late(compared)}

    def _seen(self, scan_id: str, seconds: float = float("inf")) -> basis.Seen:
        """The scan as it is now, to keep what a review cites or to compare it."""
        until = time.monotonic() + seconds      # to open a large code store takes its part of it, once
        path, result = self._result(scan_id)
        try:
            store = self._try_store(scan_id)
        except Refused:
            store = None
        with self._lock:
            for_store, known = self._compared.get(path, (None, {}))
            if for_store is not store:
                known = {}
            self._compared[path] = store, known
        return basis.Seen(result=result, store=store, project=checks.Project(result, self.roots, self._started_with(scan_id), path.parent),
                          advisories=basis.at_hand(self.net, self._local_db()), until=until, known=known)

    def upgrade_plan(self, scan_id: str, min_severity: str | None = None, offset: int = 0,
                     limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        masker, _ = self._masked_context(scan_id)
        min_severity = self._unscrub_text(min_severity, masker)
        if not result["options"].get("upgrades"):
            payload = {"coverage": self._coverage(result, path, masker), "plan": [], "note": self._no_upgrades(result)}
            return masker.scrub_value(payload) if masker else payload
        steps, not_checked = plan(result, _threshold(min_severity))
        shown, paging = _page(steps, offset, limit)
        ecosystems = {c["ecosystem"] for c in result["components"] if c.get("upgrade")}
        notes = [PLAN_NOTES["compatibility"]] + [PLAN_NOTES[k] for k, e in (("bom-managed", "maven"),
                                                                             ("transitive-npm", "npm"), ("transitive-pypi", "pypi"))
                                                 if e in ecosystems] + ([PLAN_NOTES["family"]] if families_of(result) else [])
        payload = {"coverage": self._coverage(result, path, masker), **paging, "plan": _lower_in_words(shown), "notes": notes,
                   "not_checked": {"total": len(not_checked), "first": not_checked[:PAGE]},
                   "by_verdict": result["summary"].get("upgrades", {}).get("by_verdict", {})}
        # What the user named is a name of NVD's.
        return masker.scrub_value(payload, _texts([step for step in shown if "product" in step])) if masker else payload

    def crosscheck(self, scan_id: str, other_path: str, limit: int = PAGE) -> dict:
        if self.config.lookup == "local":
            raise Refused("crosscheck asks GitHub's advisory database and OSV about each finding the two tools "
                          "disagree on; this server runs with --lookup local, so it sends nothing")
        path, result = self._result(scan_id)
        masker, _ = self._masked_context(scan_id)
        other_path = self._unscrub_text(other_path, masker) or ""
        other = self._under_root(other_path, "read")
        try:
            findings = load_other(str(other))
        except (ValueError, KeyError, UnicodeDecodeError) as error:
            raise Refused(f"cannot read {other_path} as CycloneDX JSON or a component,version,vulnerability CSV: "
                          f"{error}") from None
        report = crosscheck(result, findings, self.net, workers=min(self.config.workers, 4), db_dir=self.config.db_dir)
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
        payload = {"coverage": self._coverage(result, path, masker), "summary": s,
                   "classes": {k: CLASSES[k] for k in s["only_theirs_by_class"]},
                   "only_theirs": examples, "identification": report["identification"],
                   "incomplete": {"lookup_failed": failed, "note": (
                       f"{failed} findings could not be classified (GitHub lookups failed"
                       + ("; without a token GitHub allows 60 lookups an hour: set GITHUB_TOKEN or run gh auth login"
                          if not s["github_token"] else "") + ")") if failed else None},
                   "report": str(saved)}
        if groups := report.get("groups_not_asked"):
            payload["groups_not_asked"] = {
                "count": len(groups), **({} if masker else {"first": groups[:limit]}),
                "meaning": "groupIds on no public list, so they were not sent to ask for the advisories of the same project"}
        if not masker:
            return payload
        places = masker.places
        payload["only_theirs"] = {kind: [places.reported(finding) for finding in found] for kind, found in examples.items()}
        for kind in ("theirs_other_version", "theirs_not_ours"):
            payload["identification"][kind] = [places.reported_component(name) for name in payload["identification"][kind]]
        return masker.scrub_value(payload)

    # ---- code inspection (code store, section 3 & 7) ------------------------------------------------

    def get_chain(self, scan_id: str, vuln_id: str, component: str | None = None,
                  access: str | None = None) -> dict:
        effective = self._access(access, minimum="library")
        scrub = self._scrub_needed(effective)
        path, result = self._result(scan_id)
        store = self._store(scan_id)
        masker = store.masker if scrub else None
        vuln_id = self._unscrub_text(vuln_id, masker) or ""

        table = result["vulnerabilities"]
        wanted = vuln_id.strip().upper()
        key = next((k for k, v in table.items() if wanted in {k.upper(), *map(str.upper, v["aliases"]),
                                                              *map(str.upper, v.get("osv_ids", []))}), None)
        if key is None:
            raise Refused(f"{vuln_id} is not among this scan's findings")
        entry = table[key]
        affects = entry.get("affects") or {}
        if component is not None:
            comp_purl = component if component in affects else self._find(result, component, masker)["purl"]
            if comp_purl not in affects:
                raise Refused(f"{key} does not affect {comp_purl}")
        elif len(affects) == 1:
            comp_purl = next(iter(affects))
        else:
            with_path = [ref for ref, a in affects.items()
                         if (a.get("reachability") or {}).get("finding") == "potential_path"]
            if len(with_path) == 1:
                comp_purl = with_path[0]
            else:
                raise Refused(f"{key} affects {len(affects)} components ({', '.join(sorted(affects)[:10])}); "
                              f"pass component to choose one")

        reach = (affects[comp_purl].get("reachability") or {})
        finding_kind = reach.get("finding", "not_analysed")
        if finding_kind != "potential_path":
            reason = reach.get("reason") or ("no path found within class-level reachability"
                                             + (", which was only partly searched" if reachability.partly_searched(reach) else "")
                                             if finding_kind == "no_path_found" else "not analysed")
            raise Refused(f"{key} on {comp_purl} has reachability {finding_kind!r}, not 'potential_path': {reason}")

        chain = reach.get("chain") or []
        shown_chain = chain[:CHAIN_STEPS_SHOWN]
        steps_out = []
        app_label = reach.get("application")
        prev_real: str | None = None

        for idx, step in enumerate(shown_chain):
            cls_dot = step["class"]
            cls_internal = cls_dot.replace(".", "/")
            uid = store.resolve_unit_for_step(cls_internal, step.get("in"), app_label)
            is_app = store.is_application_class(uid, cls_internal) if uid else (cls_internal in store.application_classes)

            step_out: dict = {
                "step": idx,
                "class": masker.mask_class(cls_internal, dotted=True) if masker else cls_dot,
                "in": masker.scrub_text(step["in"]) if (masker and isinstance(step.get("in"), str)) else step.get("in"),
                "application": is_app,
            }
            if "evidence" in step:
                step_out["evidence"] = step["evidence"]
            if "how" in step:
                step_out["how"] = masker.scrub_chain_step(step, prev_real).get("how") if masker else step["how"]

            if idx + 1 < len(chain):
                next_step = chain[idx + 1]
                next_internal = next_step["class"].replace(".", "/")
                next_evidence = next_step.get("evidence")
                if next_evidence != "bytecode":
                    step_out["next_transition"] = next_evidence or "non_bytecode"
                elif is_app and effective == "library":
                    step_out["note"] = "application class: needs masked or full"
                elif uid is not None:
                    parsed = store.disassemble(uid, cls_internal)
                    methods_list, methods_not_shown, hierarchy = _methods_referring_to(
                        parsed, next_internal, masker=masker
                    )
                    step_out["methods"] = methods_list
                    if methods_not_shown:
                        step_out["methods_not_shown"] = methods_not_shown
                    if hierarchy:
                        step_out["hierarchy"] = hierarchy
            steps_out.append(step_out)
            prev_real = cls_internal

        app_shown = masker.scrub_text(app_label) if (masker and isinstance(app_label, str)) else app_label
        payload = {
            "scan_id": scan_id,
            "vuln_id": key,
            "component": comp_purl,
            "access": effective,
            "server_access": self.config.code_access,
            "application": app_shown,
            "chain": steps_out,
            "not_shown": max(0, len(chain) - len(shown_chain)),
        }
        disclosed = [
            {"class": step["class"], **({"in": step["in"]} if step.get("in") else {})}
            for step in shown_chain
        ]
        self._log_disclosure(path.parent, tool="get_chain", access=effective, items=disclosed, response=payload)
        return payload

    def get_class(self, scan_id: str, class_name: str, access: str | None = None, unit: str | None = None) -> dict:
        effective = self._access(access, minimum="library")
        scrub = self._scrub_needed(effective)
        path, _ = self._result(scan_id)
        store = self._store(scan_id)
        masker = store.masker if scrub else None
        real_internal = self._unscrub_class(class_name, masker)
        uid, copies = self._resolve_class_for_access(store, class_name, real_internal, effective, unit)
        is_app = store.is_application_class(uid, real_internal)
        parsed = store.disassemble(uid, real_internal)
        view = masker.mask_class_ast(parsed) if masker else parsed

        fields_shown = view.fields[:CLASS_FIELDS_SHOWN]
        methods_shown = view.methods[:CLASS_METHODS_SHOWN]
        raw_unit_label = store.unit_name(uid)

        out: dict = {
            "scan_id": scan_id,
            "access": effective,
            "server_access": self.config.code_access,
            "class": view.name.replace("/", "."),
            "unit": self._unit_shown(store, uid, masker),
            **self._copies_shown(store, copies, masker),
            "application": is_app,
            "access_flags": disassembly.format_flags(view.flags, "class"),
            "super": view.super_name.replace("/", ".") if view.super_name else None,
            "interfaces": [iface.replace("/", ".") for iface in view.interfaces],
            "annotations": [disassembly.render_annotation(a) for a in view.annotations],
            "fields": [
                {
                    "name": f.name,
                    "descriptor": f.descriptor,
                    "access": disassembly.format_flags(f.flags, "field"),
                    **({"constant": disassembly.render_constant(f.constant_value)}
                       if f.constant_value is not None else {}),
                    **({"annotations": [disassembly.render_annotation(a) for a in f.annotations]}
                       if f.annotations else {}),
                }
                for f in fields_shown
            ],
            "fields_not_shown": max(0, len(view.fields) - len(fields_shown)),
            "methods": [
                {
                    "name": m.name,
                    "descriptor": m.descriptor,
                    "access": disassembly.format_flags(m.flags, "method"),
                    "instruction_count": len(m.instructions),
                    **({"annotations": [disassembly.render_annotation(a) for a in m.annotations]}
                       if m.annotations else {}),
                }
                for m in methods_shown
            ],
            "methods_not_shown": max(0, len(view.methods) - len(methods_shown)),
        }
        if not scrub and view.source_file:
            out["source_file"] = view.source_file
        self._log_disclosure(
            path.parent,
            tool="get_class",
            access=effective,
            items=[{"class": real_internal.replace("/", "."), "unit": raw_unit_label}],
            response=out,
        )
        return out

    def get_method(self, scan_id: str, class_name: str, method: str, descriptor: str | None = None,
                   access: str | None = None, unit: str | None = None, from_at: int = 0) -> dict:
        effective = self._access(access, minimum="library")
        scrub = self._scrub_needed(effective)
        path, _ = self._result(scan_id)
        store = self._store(scan_id)
        masker = store.masker if scrub else None
        real_internal = self._unscrub_class(class_name, masker)
        uid, copies = self._resolve_class_for_access(store, class_name, real_internal, effective, unit)
        is_app = store.is_application_class(uid, real_internal)
        method = method.strip()
        self._unscrub_method(real_internal, method, masker)     # refuses a token there is not
        real_descriptor = self._unscrub_descriptor(descriptor, masker) if descriptor is not None else None

        parsed = store.disassemble(uid, real_internal)
        # By the name that is shown: at masked access the real one is not told, nor that a guess of it is right.
        same_name = [m for m in parsed.methods
                     if (masker.mask_method_name(real_internal, m.name, m.flags) if masker else m.name) == method]
        matched = [m for m in same_name if real_descriptor is None or m.descriptor == real_descriptor]
        if not matched:
            if same_name:
                sigs = [masker.mask_descriptor(m.descriptor) if masker else m.descriptor for m in same_name[:10]]
                raise Refused(f"no overload of {method} with descriptor {descriptor!r}; available: {', '.join(sigs)}",
                              ", ".join(sigs))
            there = {masker.mask_method_name(real_internal, m.name, m.flags) if masker else m.name for m in parsed.methods}
            declared = codesearch.some(sorted(there))
            raise Refused(f"no method {method!r} in class; it declares: {declared}", declared)
        if from_at and len(matched) > 1:
            raise Refused(f"from_at reads on in one method and there are {len(matched)} named {method!r}: give its descriptor")

        methods_out = []
        disclosed_methods = []
        budget = METHOD_INSTRUCTIONS_SHOWN
        overloads_not_shown = 0
        for idx, m in enumerate(matched):
            if idx > 0 and budget <= 0:
                overloads_not_shown = len(matched) - idx
                break
            disclosed_methods.append({
                "class": real_internal.replace("/", "."),
                "unit": store.unit_name(uid),
                "method": m.name,
                "descriptor": m.descriptor,
            })
            view_name = masker.mask_method_name(real_internal, m.name, m.flags) if masker else m.name
            view_desc = masker.mask_descriptor(m.descriptor) if masker else m.descriptor
            view_anns = tuple(masker.mask_annotation(a) for a in m.annotations) if masker else m.annotations
            view_panns = (
                tuple(tuple(masker.mask_annotation(a) for a in group) for group in m.parameter_annotations)
                if masker else m.parameter_annotations
            )
            ins_all = masker.mask_instructions(m.instructions) if masker else m.instructions
            ahead = sum(1 for ins in ins_all if ins.offset < from_at)
            take = ins_all[ahead:ahead + budget]
            budget -= len(take)
            entry_out: dict = {
                "name": view_name,
                "descriptor": view_desc,
                "access": disassembly.format_flags(m.flags, "method"),
                "instruction_count": len(ins_all),
                "instructions": [disassembly.render_instruction(ins) for ins in take],
                "instructions_not_shown": len(ins_all) - len(take),
            }
            if ahead + len(take) < len(ins_all):
                entry_out["next_from_at"] = ins_all[ahead + len(take)].offset
            if view_anns:
                entry_out["annotations"] = [disassembly.render_annotation(a) for a in view_anns]
            if any(view_panns):
                entry_out["parameter_annotations"] = [
                    [disassembly.render_annotation(a) for a in group] for group in view_panns
                ]
            methods_out.append(entry_out)

        payload = {
            "scan_id": scan_id,
            "access": effective,
            "server_access": self.config.code_access,
            "class": masker.mask_class(real_internal, dotted=True) if masker else real_internal.replace("/", "."),
            "unit": self._unit_shown(store, uid, masker),
            **self._copies_shown(store, copies, masker),
            "application": is_app,
            "methods": methods_out,
            "overloads_not_shown": overloads_not_shown,
        }
        self._log_disclosure(path.parent, tool="get_method", access=effective, items=disclosed_methods, response=payload)
        return payload

    def list_resources(self, scan_id: str, offset: int = 0, limit: int = PAGE, access: str | None = None,
                       kind: str | None = None) -> dict:
        effective = self._access(access, minimum="masked")
        if kind is not None and effective != "full":
            raise Refused("this kind needs 'full' access")
        if kind not in (None, "script"):
            raise RefusedAtFull("kind is 'script', or left out for the files that are not scripts or pages")
        scrub = self._scrub_needed(effective)
        path, _ = self._result(scan_id)
        store = self._store(scan_id)
        if kind:
            return self._scripts_listed(scan_id, path, store, offset, limit)
        masker = store.masker if scrub else None

        entries = []
        for res_key, meta in store.resources.items():
            logical = store.resource_name(res_key)
            display_path = masker.mask_resource_name(logical) if masker else logical
            raw_unit = store.unit_name(meta["unit"])
            unit_label = self._unit_shown(store, meta["unit"], masker)
            entries.append({
                "resource": display_path,
                "size": meta.get("size", 0),
                "unit": unit_label,
                "_sort": (display_path, unit_label, res_key),
                "_real_path": logical,
                "_real_unit": raw_unit,
            })
        entries.sort(key=lambda e: e["_sort"])
        shown_raw, paging = _page(entries, offset, limit)
        disclosed = [{"resource": e["_real_path"], "unit": e["_real_unit"]} for e in shown_raw]
        shown = [{k: v for k, v in e.items() if not k.startswith("_")} for e in shown_raw]
        payload = {
            "scan_id": scan_id,
            "access": effective,
            "server_access": self.config.code_access,
            "masked": scrub,
            **paging,
            "resources": shown,
            **({"scripts_and_pages": f"{len(store.scripts)}, listed with kind 'script'"} if effective == "full" and store.scripts else {}),
        }
        self._log_disclosure(path.parent, tool="list_resources", access=effective, items=disclosed, response=payload)
        return payload

    def _scripts_listed(self, scan_id: str, path: Path, store: codestore.CodeStore, offset: int, limit: int) -> dict:
        if store.scripts is None:
            raise RefusedAtFull(codesearch.NO_SCRIPTS)
        shown, paging = _page(sorted(store.scripts, key=lambda at: ("of" in store.scripts[at], at)), offset, limit)
        payload = {
            "scan_id": scan_id,
            "access": "full",
            "server_access": self.config.code_access,
            "masked": False,
            **paging,
            "resources": [{"resource": at, "size": store.scripts[at]["size"], **_of_library(store, at)} for at in shown],
        }
        if store.scripts_left_out:
            why = Counter()
            for left in store.scripts_left_out:
                why[left["why"]] += left.get("number", 1)
            payload["not_in_the_code_store"] = dict(why)
        self._log_disclosure(path.parent, tool="list_resources", access="full", items=[{"resource": at} for at in shown], response=payload)
        return payload

    def _is_known_without_contents(self, store: codestore.CodeStore, asked: str, masker: masking.Masker) -> bool:
        """Whether a search of the file's name tells of it at 'masked' access. That takes a name that frameworks define, alone or behind the
        unit as the search shows it: an answer of its own for another place would tell what the delivery calls its archives."""
        folder, _, name = codesearch.as_a_path(asked).rpartition("/")
        if name.lower() not in masking.PUBLIC_FILES:
            return False
        without = [hit for hit in codesearch.search(store, "file", name.lower(), None, "masked").hits if "resource" not in hit]
        return bool(without) and (not folder or folder in {codesearch.as_a_path(self._unit_shown(store, hit["unit"], masker)) for hit in without})

    def read_resource(self, scan_id: str, resource: str, access: str | None = None, line: int = 1, character: int = 0) -> dict:
        effective = self._access(access, minimum="masked")
        scrub = self._scrub_needed(effective)
        path, _ = self._result(scan_id)
        store = self._store(scan_id)
        masker = store.masker if scrub else None

        cleaned = resource.strip()
        if not cleaned:
            raise Refused("resource path is required")
        if masker is not None:
            try:
                real_path = masker.unscrub_resource(cleaned)
            except masking.UnknownToken as error:
                raise Refused(str(error)) from None
        else:
            real_path = cleaned

        res_keys = store.resource_keys(real_path)
        if not res_keys and effective == "full" and (pages_named := store.pages_named(real_path)):
            return self._page_read(scan_id, path, store, resource, pages_named, line, character)
        if not res_keys and effective == "full" and store.scripts is None and real_path.lower().endswith(PAGES):
            raise RefusedAtFull(codesearch.NO_SCRIPTS)
        if not res_keys and effective == "full":
            res_keys, without = codesearch.files_meant(store, real_path)
            if without:
                others = f"; {codesearch.some([store.resource_name(key) for key in res_keys])} can be read" if res_keys else ""
                raise RefusedAtFull(f"the delivery has {codesearch.some([place + (f' ({why})' if why else '') for place, why in without])}, but the "
                                    f"contents were not kept, so that they cannot be read here{others}")
        if not res_keys:
            if effective != "full" and self._is_known_without_contents(store, cleaned, masker):
                raise Refused(f"the delivery has a file of the name {cleaned.rpartition('/')[2].lower()}, but what is in it was not kept, so that it "
                              f"cannot be read here")
            not_there = "is not in this scan's code store" if effective == "full" else f"cannot be read at {effective!r} access"
            raise Refused(f"resource {resource!r} {not_there}; list_resources shows what can be read, and a "
                          f"search of kind file the names of the others")
        if len(res_keys) > 1:
            names = [store.resource_name(key) for key in res_keys]
            raise Refused(f"resource {resource!r} is in {len(res_keys)} places; read one of: "
                          f"{', '.join(masker.mask_resource_name(name) if masker else name for name in names)}")
        if line < 1 or character < 0:
            raise Refused("line must be 1 or more and character 0 or more")
        res_key = res_keys[0]
        meta = store.resources[res_key]
        logical = store.resource_name(res_key)
        try:
            source = masking.lines_of(store.read_resource_text(res_key))
            lines = store.masked_lines(res_key) if masker else list(enumerate(source, 1))
        except codestore.StoreError as error:
            raise Refused(str(error)) from None

        shown_text, following = _numbered(lines, line, character)
        payload = {
            "scan_id": scan_id,
            "access": effective,
            "server_access": self.config.code_access,
            "resource": masker.mask_resource_name(logical) if masker else logical,
            "unit": self._unit_shown(store, meta["unit"], masker),
            "masked": scrub,
            "total_lines": len(source),
            "content": shown_text,
            **following,
        }
        self._log_disclosure(
            path.parent,
            tool="read_resource",
            access=effective,
            items=[{"resource": logical, "unit": store.unit_name(meta["unit"]), "line": line}],
            response=payload,
        )
        return payload

    def _page_read(self, scan_id: str, path: Path, store: codestore.CodeStore, resource: str, places: list[str], line: int,
                   character: int) -> dict:
        if len(places) > 1:
            raise Refused(f"resource {resource!r} is in {len(places)} places; read one of: {codesearch.some(places)}")
        if line < 1 or character < 0:
            raise Refused("line must be 1 or more and character 0 or more")
        at = places[0]
        try:
            text, doubt = store.page_text(at)
        except codestore.StoreError as error:
            raise Refused(str(error)) from None
        lines = masking.lines_of(text)
        shown, following = _numbered(list(enumerate(lines, 1)), line, character)
        payload = {
            "scan_id": scan_id,
            "access": "full",
            "server_access": self.config.code_access,
            "resource": at,
            **_of_library(store, at),
            "masked": False,
            "total_lines": len(lines),
            "content": shown,
            **following,
            **({"encoding": "not known: letters that are not ASCII may be read wrong"} if doubt else {}),
        }
        self._log_disclosure(path.parent, tool="read_resource", access="full",
                             items=[{"resource": at, "line": line, **({"character": character} if character else {})}], response=payload)
        return payload

    def search_code(self, scan_id: str, kind: str, query: str, unit: str | None = None, offset: int = 0, limit: int = PAGE,
                    access: str | None = None) -> dict:
        effective = self._access(access, minimum="library")
        path, _ = self._result(scan_id)
        store = self._store(scan_id)
        masker = store.masker if self._scrub_needed(effective) else None
        try:
            answer = codesearch.search(store, kind, query, unit, effective)
        except codesearch.SearchRefused as refusal:
            raise Refused(str(refusal), *refusal.settled) from None
        except codestore.StoreError as error:
            raise Refused(str(error)) from None
        located = [hit for hit in answer.hits if codesearch.located(store, hit, effective)]
        shown, paging = _page(located, offset, limit)
        unplaced = {}
        if len(located) < len(answer.hits):
            jars = sorted({self._unit_shown(store, hit["unit"], masker) for hit in answer.hits
                           if not codesearch.located(store, hit, effective)})
            # A total of 0 beside them reads as nothing found.
            paging = {"total_shown" if key == "total" else key: number for key, number in paging.items()}
            unplaced["hits_not_shown"] = {
                "units": jars, "meaning": "there are hits in these, in code or text that this access level does not show: "
                                          "they count as found, only their place is not told"}
        payload = {
            "scan_id": scan_id,
            "access": effective,
            "server_access": self.config.code_access,
            "kind": kind,
            "query": answer.query,
            "found": answer.found,
            "complete": answer.complete,
            **unplaced,
            "scope": masker.scrub_text(answer.scope) if masker and answer.units else answer.scope,
            "searched": {key: number for key, number in (("classes", answer.classes), ("files", answer.files)) if number},
            **paging,
            "hits": _script_hits_shown(store, shown, len(answer.query)) if kind == "script" else
                    [self._hit_shown(store, hit, masker) for hit in shown],
        }
        if answer.gaps:
            def unit_shown(uid: str) -> str:
                return self._unit_shown(store, uid, masker) if uid in store.units else masker.scrub_text(uid) if masker else uid

            def why_shown(why: str) -> str:
                # That a name is not held repeats the name asked for, which is masked like the query is.
                return masker.places.sentence(why) if masker and not why.endswith(codesearch.NOT_HELD) else why

            def names_shown(uid: str, why: str) -> dict:
                names = sorted(answer.names.get((uid, why), ()))
                if not names or not (effective == "full" and masker is None or store.units.get(uid, {}).get("published")):
                    return {}
                return {"names": names[:codesearch.NAMES_SHOWN],
                        **({"names_not_shown": len(names) - codesearch.NAMES_SHOWN} if len(names) > codesearch.NAMES_SHOWN else {})}

            payload["not_searched"] = [
                {**({"place" if kind == "script" else "unit": unit_shown(uid)} if uid else {}), "why": why_shown(why),
                 **({"number": number} if number > 1 else {}), **names_shown(uid, why)}
                for (uid, why), number in sorted(answer.gaps.items())[:codesearch.NAMES_SHOWN]]
            if len(answer.gaps) > codesearch.NAMES_SHOWN:
                payload["not_searched_not_shown"] = len(answer.gaps) - codesearch.NAMES_SHOWN
            if kind == "script":
                payload["not_searched_total"] = sum(answer.gaps.values())
        if answer.unresolved:
            known = [name for name in sorted(answer.unresolved) if masker is None or masker.is_kept_class(name)]
            some = codesearch.some([name.replace("/", ".") for name in known])
            payload["may_be_related"] = {
                "classes": some if len(known) == len(answer.unresolved) else
                f"{some}, and classes of the application's own" if known else "classes of the application's own",
                "meaning": "a method of this name is called on them, and what they extend is not known: search them too"}
        if answer.notes:
            payload["notes"] = [masker.scrub_text(note) for note in answer.notes] if masker else answer.notes
        payload["cannot_see"] = codesearch.CANNOT_SEE[kind]
        disclosed = [{"search": kind, "query": query, **({"unit": unit} if unit else {})}]
        for hit in shown:
            if "script" in hit:
                disclosed.append({"resource": hit["script"], "line": hit["line"], "character": hit["character"]})
                continue
            place = {"class": hit["class"].replace("/", ".")} if "class" in hit else \
                {"resource": store.resource_name(hit["resource"])} if "resource" in hit else {"file": hit["file"]}
            disclosed.append({**place, **{key: hit[key] for key in ("method", "at", "line") if hit.get(key) is not None},
                              "unit": store.unit_name(hit["unit"])})
        self._log_disclosure(path.parent, tool="search_code", access=effective, items=disclosed, response=payload)
        return payload

    def _hit_shown(self, store: codestore.CodeStore, hit: dict, masker: masking.Masker | None) -> dict:
        shown: dict = {}
        if "class" in hit:
            name = hit["class"]
            shown["class"] = masker.mask_class(name, dotted=True) if masker else name.replace("/", ".")
            if member := hit.get("method"):
                field = not (hit.get("descriptor") or "").startswith("(")
                shown["field" if field else "method"] = member if masker is None else \
                    masker.mask_field_name(name, member) if field else masker.mask_method_name(name, member, hit.get("flags"))
                shown["descriptor"] = masker.mask_descriptor(hit["descriptor"]) if masker else hit["descriptor"]
        elif "resource" in hit:
            resource = store.resource_name(hit["resource"])
            shown["resource"] = masker.mask_resource_name(resource) if masker else resource
        if "file" in hit:
            public = masker is None or store.units[hit["unit"]].get("published")
            shown["file"] = hit["file"] if public else hit["file"].rpartition("/")[2]
        if "member" in hit:
            owner, member, descriptor = hit["member"]
            shown["calls"] = f"{owner.replace('/', '.')}.{member}{descriptor}" if masker is None else \
                f"{masker.mask_class(owner, dotted=True)}.{masker.mask_method_name(owner, member)}{masker.mask_descriptor(descriptor)}"
        if between := hit.get("overridden_in"):
            shown["overridden_in"] = masker.mask_class(between, dotted=True) if masker else between.replace("/", ".")
        shown |= {key: hit[key] for key in ("at", "opcode", "through", "made_into", "as", "line", "text", "key", "shadowed")
                  if hit.get(key) is not None}
        if hit.get("entry") and (masker is None or store.units[hit["unit"]].get("published")):
            shown["entry"] = hit["entry"]
        if hit.get("times", 1) > 1:
            shown["times"] = hit["times"]
        if hit.get("application") is False:
            shown["application"] = False
        return {**shown, "unit": self._unit_shown(store, hit["unit"], masker)}

    def get_facts(self, scan_id: str, offset: int = 0, limit: int = MAX_PAGE, access: str | None = None) -> dict:
        effective = self._access(access, minimum="library")
        scrub = self._scrub_needed(effective)
        path, result = self._result(scan_id)
        store = self._store(scan_id)
        computed = facts.compute_facts(store, result)
        shown_pairs, paging = _page(computed, offset, limit)
        shown = [
            facts.format_fact(fid, raw_fact, store.masker, effective, scrub)
            for fid, raw_fact in shown_pairs
        ]
        payload = {
            "scan_id": scan_id,
            "access": effective,
            "server_access": self.config.code_access,
            "masked": scrub,
            **paging,
            "facts": shown,
        }
        disclosed = []
        for fid, raw_fact in shown_pairs:
            item: dict = {"fact": fid, "kind": raw_fact.kind}
            if raw_fact.internal_class:
                item["class"] = raw_fact.internal_class.replace("/", ".")
                if raw_fact.method:
                    item["method"] = raw_fact.method
            elif raw_fact.resource:
                item["resource"] = raw_fact.resource
                if raw_fact.line is not None:
                    item["line"] = raw_fact.line
            disclosed.append(item)
        self._log_disclosure(path.parent, tool="get_facts", access=effective, items=disclosed, response=payload)
        return payload

    def record_review(
        self,
        scan_id: str,
        vuln_id: str | list[str],
        component: str,
        aspect: str,
        verdict: str,
        reason: str,
        evidence: list[dict],
        access: str | None = None,
        client: dict | None = None,
        missing: str | None = None,
        assumes: str | None = None,
        recheck: bool = False,
    ) -> dict:
        ceiling = self.config.code_access
        if access is None:
            effective = ceiling
        else:
            if access not in CODE_ACCESS:
                raise Refused(f"access is one of {', '.join(CODE_ACCESS)}")
            if CODE_ACCESS.index(access) > CODE_ACCESS.index(ceiling):
                raise Refused(f"this server allows code access up to {ceiling!r}; {access!r} is above that")
            effective = access

        if aspect not in reviews.ASPECTS:
            raise Refused(f"aspect is one of {', '.join(reviews.ASPECTS)}")
        if verdict not in reviews.VERDICTS:
            raise Refused(f"verdict is one of {', '.join(reviews.VERDICTS)}")
        if not isinstance(reason, str) or not reason.strip():
            raise Refused("reason must be a non-empty string")
        if len(reason) > reviews.REASON_MAX_CHARS:
            raise Refused(f"reason is {len(reason)} characters; maximum is {reviews.REASON_MAX_CHARS}")
        if missing is not None:
            if not isinstance(missing, str) or missing not in reviews.MISSING:
                raise Refused(f"missing is one of {', '.join(reviews.MISSING)}")
            if verdict != "unsure":
                raise Refused("missing says what an answer of unsure lacks; what a yes or no rests on goes into assumes")
        if assumes is not None and (not isinstance(assumes, str) or len(assumes) > reviews.ASSUMES_MAX_CHARS):
            raise Refused(f"assumes is a text of at most {reviews.ASSUMES_MAX_CHARS} characters")
        assumes = (assumes or "").strip()

        scrub = self._scrub_needed(effective)
        path, result = self._result(scan_id)
        store = self._try_store(scan_id)
        seen = self._seen(scan_id)      # what is checked is what is kept: another scan may be written meanwhile
        if seen.result is not result or seen.store is not store:
            raise Refused(MEANWHILE)
        masker = (store.masker if store is not None else self._masker_without_store(scan_id)) if scrub else None

        asked = [vuln_id] if isinstance(vuln_id, str) else vuln_id
        if not isinstance(asked, list) or not asked or len(asked) > MAX_PAGE or not all(isinstance(v, str) for v in asked):
            raise Refused(f"vuln_id is one id, or a list of at least one and at most {MAX_PAGE}")
        named = [self._findings_and_candidates(result, self._unscrub_text(v, masker) or "", v) for v in asked]
        about = self._find(result, component or "", masker)
        comp_purl = about["purl"]
        table, kinds = {}, {}
        for entries in named:
            key, kind, entry = next((e for e in entries if comp_purl in e[2]["affects"]), entries[0])
            if comp_purl not in entry["affects"]:
                raise Refused(f"{key} does not affect {comp_purl}")
            table[key], kinds[key] = entry, kind
        first = next(iter(table))

        try:
            judged = reviews.Judged(
                component=about, aspect=aspect,
                project=seen.project,
                texts=functools.cache(lambda key: self._said(table[key], kinds[key], comp_purl, about)),
                ids={i.upper(): k for k, e in table.items() for i in (k, *e.get("aliases", ()), *e.get("osv_ids", ()))},
                flags=[f for f in checks.flags_of_pair(kinds[first], table[first]["affects"][comp_purl], about)
                       if all(f in checks.flags_of_pair(kinds[k], e["affects"][comp_purl], about) for k, e in table.items())])
            resolved_evidence = reviews.validate_and_resolve_evidence(
                evidence,
                verdict=verdict,
                effective_access=effective,
                scrub=scrub,
                store=store,
                result=result,
                judged=judged,
            )
            before = self._answered_unsure(path.parent, comp_purl, aspect, kinds) if recheck else {}
            records = []
            for key in table:
                mine = reviews.evidence_for(resolved_evidence, key, verdict, judged)
                record_fields: dict = {
                    "vuln_id": key,
                    **({"kind": kinds[key]} if kinds[key] != "finding" else {}),
                    "component": comp_purl,
                    "aspect": aspect,
                    "verdict": verdict,
                    **({"recheck_of": before[key]} if recheck else {}),
                    **({"missing": missing} if missing else {}),
                    "reason": reason,
                    "reason_resolved": reviews.resolve_reason_tokens(reason, store.masker if store is not None else None),
                    **({"assumes": assumes, "assumes_resolved": reviews.resolve_reason_tokens(
                        assumes, store.masker if store is not None else None)} if assumes else {}),
                    "evidence": mine,
                    "access": effective,
                    "server_access": ceiling,
                }
                cautions = [judged.caution] if judged.caution else []
                if verdict == "no" and kinds[key] == "finding" and all(item.keys() & {"record", "flag"} for item in mine):
                    cautions.append(reviews.ONLY_QUOTED)
                if cautions:
                    record_fields["caution"] = "; ".join(cautions)
                if client:
                    record_fields["client"] = client
                record_fields["basis"] = basis.take(seen, record_fields)
                records.append(record_fields)
            if self._result(scan_id)[1] is not result or self._try_store(scan_id) is not store:
                raise basis.Meanwhile
            stored = reviews.append_reviews(path.parent, records)
        except reviews.ReviewError as error:
            raise Refused(str(error)) from None
        except basis.Meanwhile:
            raise Refused(MEANWHILE) from None

        hint = {"hint": reviews.HINT} if verdict == "unsure" and not missing else {}
        shown = [{**reviews.format_review_for_output(r, store=store, level=effective, components=seen.components, own=True,
                                                     without_store=masker, of_this_scan=True), **hint} for r in stored]
        return {"scan_id": scan_id, **({"review": shown[0]} if isinstance(vuln_id, str) else {"reviews": shown})}

    def list_reviews(self, scan_id: str, vuln_id: str | None = None, offset: int = 0, limit: int = PAGE,
                     component: str | None = None, aspect: str | None = None, verdict: str | None = None,
                     missing: str | None = None, evidence_now: str | None = None, to_recheck: bool = False) -> dict:
        path, result = self._result(scan_id)
        masker, _ = self._masked_context(scan_id)
        vuln_arg = self._unscrub_text(vuln_id, masker)

        try:
            all_reviews = reviews.load_reviews(path.parent)
        except reviews.ReviewError as error:
            raise Refused(str(error)) from None
        reviews_there, latest = all_reviews, reviews.latest_answers(all_reviews)

        if vuln_arg is not None and vuln_arg.strip():
            wanted = vuln_arg.strip().upper()
            table = result["vulnerabilities"]
            key = next((k for k, v in table.items() if wanted in {k.upper(), *map(str.upper, v["aliases"]),
                                                                  *map(str.upper, v.get("osv_ids", []))}), None)
            ids = {wanted, (key or wanted).upper()}
            all_reviews = [r for r in all_reviews if (r.get("vuln_id") or "").upper() in ids]
        for name, value, allowed in (("aspect", aspect, reviews.ASPECTS), ("verdict", verdict, reviews.VERDICTS),
                                     ("missing", missing, reviews.MISSING)):
            if value is not None:
                if not isinstance(value, str) or value not in allowed:
                    raise Refused(f"{name} is one of {', '.join(allowed)}")
                all_reviews = [r for r in all_reviews if r.get(name) == value]
        if component is not None and component.strip():
            purl = self._find(result, component.strip(), masker)["purl"]
            all_reviews = [r for r in all_reviews if r.get("component") == purl]

        seen = self._seen(scan_id, basis.SECONDS)
        if to_recheck:
            wanted = {r["id"] for r in self._to_recheck(self._judged_on_other_evidence(seen, reviews_there)[3])}
            all_reviews = [r for r in all_reviews if r["id"] in wanted]
        if evidence_now is None:
            shown, paging = _page(all_reviews, offset, limit)
            return {"scan_id": scan_id, **paging, **self._reviews_shown(scan_id, seen, shown, basis.compare_all(seen, shown), latest)}
        if evidence_now not in basis.STATES:
            raise Refused(f"evidence_now is one of {', '.join(basis.STATES)}")
        # Those that review_queue counts: an answer that a later one replaced is not judged again for it.
        answers = [r for r in all_reviews if latest[reviews.question(r)] == r["id"]]
        compared = list(zip(answers, basis.compare_all(seen, answers)))
        shown, paging = _page([(r, told) for r, told in compared if told[0] == evidence_now], offset, limit)
        return {"scan_id": scan_id, **paging,
                **self._reviews_shown(scan_id, seen, [r for r, _ in shown], [told for _, told in shown], latest),
                **_late([told for _, told in compared])}

    def review_queue(self, scan_id: str, kind: str | None = None, text: str | None = None,
                     min_severity: str | None = None, offset: int = 0, limit: int = PAGE) -> dict:
        path, result = self._result(scan_id)
        masker, _ = self._masked_context(scan_id)
        self._unscrub_text(text, masker)        # refuses a token there is not
        text = (text or "").lower()
        threshold = _threshold(self._unscrub_text(min_severity, masker))
        if kind is not None and kind not in QUEUE_KINDS:
            raise Refused(f"kind is one of {', '.join(QUEUE_KINDS)}")
        try:
            stored = reviews.load_reviews(path.parent)
        except reviews.ReviewError as error:
            raise Refused(str(error)) from None
        judged = {_pair_of(r) for r in stored}
        again, not_confirmed, earlier, unsure = self._judged_on_other_evidence(self._seen(scan_id, basis.SECONDS), stored)
        named = {c["purl"]: c for c in result["components"]}
        families = families_of(result)
        counts = {k: {"pairs": 0, "reviewed": 0} for k in QUEUE_KINDS}
        groups: dict[tuple[str, str], list[tuple[dict, dict]]] = {}
        nothing_left = True
        for candidate, table in ((False, result["vulnerabilities"]), (True, result.get("candidates") or {})):
            for key, entry in table.items():
                for ref, pair in (entry.get("affects") or {}).items():
                    of = "candidate" if candidate else (pair.get("reachability") or {}).get("finding", "not_analysed")
                    counts[of]["pairs"] += 1
                    if (pair_id := (key, ref, "candidate" if candidate else "finding")) in judged and pair_id not in again:
                        counts[of]["reviewed"] += 1
                        if pair_id in not_confirmed:
                            counts[of]["of_these_not_confirmed"] = counts[of].get("of_these_not_confirmed", 0) + 1
                        continue
                    if ref not in named:
                        continue
                    asked_for = of != "no_path_found" or pair_id in again
                    nothing_left = nothing_left and not asked_for
                    if (of == kind if kind else asked_for) and (min_severity is None or rank(entry["severity"]) <= threshold) \
                            and (_is_called(named[ref], text, masker) or any(text in name.lower() for name in
                                 (key, *(entry.get("aliases") or []), *(entry.get("osv_ids") or [])))):
                        groups.setdefault((ref, of), []).append((entry, pair))

        def order(group):
            (ref, of), found = group
            urgent = any(e["kev_date_added"] or e.get("malicious") for e, _ in found)
            flagged = of == "candidate" and all(flags_of(p) for _, p in found)
            return (of == "candidate", flagged, named[ref]["scope"] == "dev", not urgent,
                    min(rank(e["severity"]) for e, _ in found), named[ref]["confidence"] == "trace", QUEUE_KINDS.index(of), ref)
        shown, paging = _page(sorted(groups.items(), key=order), offset, limit)
        queue, store = [], self._store_of_scripts(scan_id)
        for (ref, of), found in shown:
            component = named[ref]
            what = "candidate" if of == "candidate" else "finding"
            found.sort(key=lambda x: ((x[0]["id"], ref, what) not in again, not (x[0]["kev_date_added"] or x[0].get("malicious")),
                                      rank(x[0]["severity"]), x[0]["id"]))
            listed = []
            for entry, pair in found[:max(QUEUE_FINDINGS_SHOWN, sum((e["id"], ref, what) in again for e, _ in found))]:
                row = {"id": entry["id"], "severity": entry["severity"]}
                if entry["kev_date_added"]:
                    row["known_exploited_since"] = entry["kev_date_added"]
                if entry.get("malicious"):
                    row["malicious"] = True
                if changed := again.get((entry["id"], ref, what)):
                    row["evidence_changed_for"] = changed
                if of == "candidate":
                    row |= {"versions": pair["versions"], "flags": flags_of(pair), "corroborated": bool(pair.get("corroborated"))}
                else:
                    row |= {"summary": entry.get("summary"), "fixed": pair.get("fixed") or []}
                listed.append(row)
            entry_out = {"component": ref, "kind": of, "scope": component["scope"], "confidence": component["confidence"], "findings": listed,
                         "findings_not_shown": len(found) - len(listed)}
            if of == "not_analysed":
                why = Counter((reach.get("reason_code"), reach.get("no_target_because"))
                              for reach in (pair.get("reachability") or {} for _, pair in found))
                entry_out["not_analysed_because"] = {
                    reachability.why_not(code, kind) if code else "the result says nothing of reachability": n
                    for (code, kind), n in why.items()}
            if of != "candidate" and component.get("upgrade"):
                family = families.get(component.get("upgrade_family"))
                entry_out["upgrade"] = family_text(family) if family else upgrade_text(component["upgrade"])
            entry_out |= _scripts_of(store, component, SCRIPTS_IN_QUEUE, explained=False) if store else {}
            ways = brought_in(component)
            if ways["direct"] or ways["paths"]:
                others = [way for way in ways["paths"] if len(way) > 1]  # a path of one is what "direct" says
                entry_out["brought_in_by"] = {"direct": ways["direct"], "paths": [" > ".join(way) for way in others[:3]],
                                              "total": ways["total"] - len(ways["paths"]) + len(others)}
            queue.append(entry_out)
        payload = {"coverage": self._coverage(result, path, masker), "scan_id": scan_id, "counts": counts,
                   **({"reviews_of_an_earlier_scan": earlier, "evidence_now_means": basis.ONLY_CITED} if earlier else {}),
                   **({"not_confirmed": dict(Counter(not_confirmed.values())), "not_confirmed_means": NOT_CONFIRMED_MEANS}
                      if not_confirmed else {}),
                   **(self._second_look(self._to_recheck(unsure)) if nothing_left else {}), **paging,
                   "queue": queue, **({"static_references_mean": STATIC_REFERENCES} if any("scripts" in entry for entry in queue) else {}),
                   "judging": QUEUE_JUDGING,
                   "statement": "What the rules leave open, not a list of false alarms: every finding here is of a "
                                "version that an advisory names as affected. no_path_found is left out unless asked for "
                                "by kind, or answered on evidence that has changed; it is not proof that the flaw cannot be "
                                "used."}
        summaries = _published([finding.get("summary") for entry in queue for finding in entry["findings"]])
        return masker.scrub_value(payload, summaries) if masker else payload

    # ---- internals ----------------------------------------------------------------------------------

    @staticmethod
    def _answered_unsure(directory: Path, component: str, aspect: str, kinds: dict[str, str]) -> dict[str, str]:
        """By vulnerability, the review that was unsure of the question last. ``kinds``: what each of them is now, a finding or a candidate."""
        latest = {reviews.question(r): r for r in reviews.load_reviews(directory)}
        found = {}
        for key, kind in kinds.items():
            answer = latest.get((key, component, aspect))
            if answer is None or answer["verdict"] != "unsure" or _pair_of(answer) != (key, component, kind):
                raise Refused(f"{key}: the answer to {aspect} is not unsure, or there is none: nothing to look at again")
            found[key] = answer["id"]
        return found

    @staticmethod
    def _to_recheck(unsure: list[dict]) -> list[dict]:
        """Of the latest answers that are unsure, those to look at a second time: not again those that were, nor what only
        who runs the application knows."""
        return [r for r in unsure if "recheck_of" not in r and r.get("missing") != "deployment"]

    @staticmethod
    def _second_look(answers: list[dict]) -> dict:
        if not answers:
            return {}
        missing = Counter(r.get("missing") or "not said" for r in answers)
        return {"unsure_to_look_at_again": {"answers": len(answers), "missing": dict(missing.most_common()), "how": SECOND_LOOK}}

    @staticmethod
    def _judged_on_other_evidence(seen: basis.Seen, stored: list[dict]) \
            -> tuple[dict[tuple, list[str]], dict[tuple, str], dict[str, int], list[dict]]:
        """The pairs with an answer whose evidence is another now, each with its questions; those with one of which that is not
        known, each with the state of it; how many of the answers from before this scan are in which state; and the latest answers
        that are unsure on evidence that is not another now."""
        answers: dict[tuple, list[dict]] = {}       # to each question, the latest first
        for r in reversed(stored):
            told = answers.setdefault(reviews.question(r), [])
            # One that nothing confirms does not settle that the evidence of the one before it is another now.
            if not told or any(basis.unconfirmed(told[-1])):
                told.append(r)
        chosen = [told[0] for told in answers.values()] + [r for told in answers.values() for r in told[1:]]
        chosen = [r for r in chosen if basis.recorded_in(r) != seen.scan or not r["evidence"]
                  or any("file" in i or "absent" in i for i in r["evidence"])]
        states = {r["id"]: state for r, (state, _) in zip(chosen, basis.compare_all(seen, chosen))}
        again: dict[tuple, list[str]] = {}
        not_confirmed: dict[tuple, str] = {}
        earlier: Counter = Counter()
        unsure = []
        for told in answers.values():
            latest, state = told[0], states.get(told[0]["id"])
            if any(states.get(r["id"]) == basis.CHANGED for r in told):
                again.setdefault(_pair_of(latest), []).append(latest["aspect"])
            else:
                if state in (basis.NOT_CHECKABLE, basis.NOT_COMPARED):
                    not_confirmed[_pair_of(latest)] = state
                if latest["verdict"] == "unsure":
                    unsure.append(latest)
            if basis.recorded_in(latest) != seen.scan:
                earlier[state] += 1
        return again, {pair: state for pair, state in not_confirmed.items() if pair not in again}, dict(earlier), unsure

    @staticmethod
    def _findings_and_candidates(result: dict, wanted: str, given: str) -> list[tuple[str, str, dict]]:
        """What an id stands for: one CVE may be a finding of one component and a candidate of another."""
        wanted = wanted.strip().upper()
        found = [(key, "finding", entry) for key, entry in result["vulnerabilities"].items()
                 if wanted in {i.upper() for i in (key, *entry["aliases"], *entry.get("osv_ids", ()))}]
        if wanted in (result.get("candidates") or {}):
            found.append((wanted, "candidate", result["candidates"][wanted]))
        if not found:
            if any(entry["id"] == wanted for one in result.get("products") or () for entry in one["vulnerabilities"]):
                raise Refused(f"{given} affects what the user named the application to be, not a component: a review is of a component's finding")
            raise Refused(f"{given} is not among this scan's findings or candidates")
        return found

    def _started_with(self, scan_id: str) -> list[str]:
        """The full paths of what start_scan was given: the result has only their names."""
        if scan_id in self._opened:
            return []
        inputs = self._state(scan_id, self._directory(scan_id))[2].get("inputs")
        return [i for i in inputs if isinstance(i, str)] if isinstance(inputs, list) else []

    def _said(self, entry: dict, kind: str, ref: str, component: dict) -> list[str]:
        """The texts of a record that a client was shown, to check a quote against."""
        if kind == "candidate":
            return checks.said_by_nvd(entry, entry["affects"][ref])
        texts = [entry.get("summary") or "", *(entry["affects"][ref].get("fixed") or [])]
        for osv_id in entry.get("osv_ids") or [entry["id"]]:
            advisory = self._advisory(osv_id, {(component["ecosystem"], component["name"])})
            texts += [advisory.get("summary") or "", advisory.get("details") or "",
                      *(r for r in advisory.get("references") or () if r)]
        return texts

    def _log_disclosure(self, scan_dir: Path, *, tool: str, access: str, items: list[dict], response: dict):
        reviews.log_disclosure(
            scan_dir,
            tool=tool,
            access=access,
            server_access=self.config.code_access,
            items=items,
            characters=len(json.dumps(response, ensure_ascii=False)),
        )

    def _access(self, access: str | None, *, minimum: str = "library") -> str:
        ceiling = self.config.code_access
        if ceiling == "none":
            raise Refused("code access is off on this server; start `binwitness mcp` with "
                          "--code-access library|masked|full to enable code tools")
        if access is None:
            effective = ceiling
        else:
            if access not in CODE_ACCESS:
                raise Refused(f"access is one of {', '.join(CODE_ACCESS)}")
            if CODE_ACCESS.index(access) > CODE_ACCESS.index(ceiling):
                raise Refused(f"this server allows code access up to {ceiling!r}; {access!r} is above that")
            effective = access
        if CODE_ACCESS.index(effective) < CODE_ACCESS.index(minimum):
            raise Refused(f"this tool needs code access {minimum!r} or higher; effective level is {effective!r}")
        return effective

    def _scrub_needed(self, effective_access: str | None = None) -> bool:
        return self.config.code_access == "masked" or effective_access == "masked"

    def _typed(self, scan_id: str | None, access: str | None) -> masking.Typed | None:
        if not self._scrub_needed(access):
            return None
        masker = None
        if scan_id:
            try:
                store = self._try_store(scan_id)
                masker = store.masker if store else self._masker_without_store(scan_id)
            except Refused:
                pass            # the call itself says so
        return masking.Typed(masker)

    def _scrub_error_message(
        self,
        message: str,
        *,
        scan_id: str | None = None,
        access: str | None = None,
        args: tuple = (),
        kwargs: dict | None = None,
    ) -> str:
        """Central refusal/error scrubber for every tool when scrubbing is in force."""
        if not message or not self._scrub_needed(access):
            return message
        store: codestore.CodeStore | None = None
        if isinstance(scan_id, str) and scan_id:
            try:
                store = self._try_store(scan_id)
            except Exception:  # noqa: BLE001
                store = None
            if store is not None:
                pairs = store.masker.collect_unscrubbed_pairs((args, kwargs or {}))
                return store.masker.scrub_error_text(message, pairs)
            # Masked server + scan without code store: scrub anything the withhold rule covers.
            try:
                _, result = self._result(scan_id)
            except Exception:  # noqa: BLE001
                result = None
            if isinstance(result, dict) and (masker := self._masker_without_store(scan_id)) is not None:
                return masker.scrub_error_text(_scrub_withheld_error(message, result), masker.collect_unscrubbed_pairs((args, kwargs or {})))
            return message
        # No scan_id (e.g. open_result/start_scan/list_scans): scrub with any cached scan maskers.
        with self._lock:
            stores = [entry[1] for entry in self._stores.values()]
        out = message
        for cached in stores:
            pairs = cached.masker.collect_unscrubbed_pairs((args, kwargs or {}))
            out = cached.masker.scrub_error_text(out, pairs)
        return out

    def _scrub_error_for_call(self, error: Exception, method, args: tuple, kwargs: dict) -> str:
        """The text of what a tool call raised, scrubbed where the tool's own wrapper did not get to it."""
        if getattr(error, "is_scrubbed", False):
            return str(error)
        scan_id, access = _extract_call_context(method, args, kwargs)
        return self._scrub_error_message(str(error), scan_id=scan_id, access=access, args=args, kwargs=kwargs)

    def _store(self, scan_id: str) -> codestore.CodeStore:
        directory = self._directory(scan_id)
        signature = codestore.signature(directory / codestore.CODE_DIR_NAME)
        try:
            result = self._result(scan_id)[1]
        except Refused:
            result = None       # without its result nothing names a folder of the scan

        def held() -> codestore.CodeStore | None:
            with self._lock:
                of, store = self._stores.get(directory, (None, None))
            return store if signature and of == signature and (result is None or store.is_of(result)) else None
        if store := held():
            return store
        with self._lock:
            opening = self._opening.setdefault(directory, threading.Lock())
        with opening:       # a large one takes seconds and memory to open, which calls that come together need once
            if store := held():
                return store
            try:
                if result is not None:
                    store = codestore.CodeStore.of_scan(directory, result)
                else:
                    store = codestore.CodeStore.open(directory)
                    store.number_names()
            except codestore.StoreError as error:
                raise Refused(str(error)) from None
            with self._lock:
                self._stores[directory] = (signature, store)
            return store

    def _try_store(self, scan_id: str) -> codestore.CodeStore | None:
        try:
            return self._store(scan_id)
        except Refused as refusal:
            if "no code store" in str(refusal):
                return None
            raise

    def _store_of_scripts(self, scan_id: str) -> codestore.CodeStore | None:
        """The code store where a tool without an access of its own may say what scripts are in it."""
        store = self._try_store(scan_id) if self.config.code_access == "full" else None
        return store if store and store.scripts else None

    def _masked_context(self, scan_id: str) -> tuple[masking.Masker | None, bool]:
        """Return ``(masker, withhold_reachability)`` for existing tools on a ``masked`` server."""
        if self.config.code_access != "masked":
            return None, False
        store = self._try_store(scan_id)
        if store is None:
            return self._masker_without_store(scan_id), True
        return store.masker, False

    def _masker_without_store(self, scan_id: str) -> masking.Masker | None:
        """For a result by itself, which has the names of jars, coordinates and places, but none of those in the code."""
        try:
            path, result = self._result(scan_id)
        except Refused:
            return None
        with self._lock:
            held = self._maskers.get(path)
            if held is None or held[0] is not result:
                held = self._maskers[path] = (result, codestore.masker_without_store(result))
        return held[1]

    @staticmethod
    def _unscrub_text(value: str | None, masker: masking.Masker | None) -> str | None:
        if value is None or masker is None:
            return value
        try:
            return masker.unscrub_text(value)
        except masking.UnknownToken as error:
            raise Refused(str(error)) from None

    @staticmethod
    def _unscrub_class(class_name: str, masker: masking.Masker | None) -> str:
        cleaned = class_name.strip()
        if not cleaned:
            raise Refused("class_name is required")
        if masker is None:
            return cleaned.replace(".", "/")
        try:
            return masker.unscrub_class(cleaned)
        except masking.UnknownToken as error:
            raise Refused(str(error)) from None

    @staticmethod
    def _unscrub_method(real_internal: str, method_name: str, masker: masking.Masker | None) -> str:
        cleaned = method_name.strip()
        if not cleaned:
            raise Refused("method is required")
        if masker is None:
            return cleaned
        try:
            return masker.unscrub_method(real_internal, cleaned)
        except masking.UnknownToken as error:
            raise Refused(str(error)) from None

    @staticmethod
    def _unscrub_descriptor(descriptor: str, masker: masking.Masker | None) -> str:
        if masker is None:
            return descriptor
        try:
            return masker.unscrub_descriptor(descriptor)
        except masking.UnknownToken as error:
            raise Refused(str(error)) from None

    @staticmethod
    def _unit_shown(store: codestore.CodeStore, uid: str, masker: masking.Masker | None) -> str:
        return masker.scrub_text(store.unit_name(uid)) if masker else store.unit_name(uid)

    def _copies_shown(self, store: codestore.CodeStore, copies: list[str], masker: masking.Masker | None) -> dict:
        return {"other_copies": [self._unit_shown(store, uid, masker) for uid in copies]} if copies else {}

    @staticmethod
    def _resolve_class_for_access(store: codestore.CodeStore, asked: str, real_internal: str, effective: str,
                                  unit: str | None = None) -> tuple[str, list[str]]:
        """The unit whose copy of ``real_internal`` is shown and the others with one, or a refusal that does not tell
        what there is above ``effective``. ``asked`` is the name as the client gave it."""
        try:
            allowed = codesearch.copies(store, real_internal, effective, unit)
        except codesearch.SearchRefused as refusal:
            raise Refused(str(refusal), *refusal.settled) from None
        if allowed:
            return allowed[0], allowed[1:]
        # A token's class is the application's own, and which public names are like it would tell what it is called.
        similar = codesearch.similar(store, real_internal, effective) if asked.strip().replace(".", "/") == real_internal else []
        named = [codesearch.some(similar)] if similar and effective != "full" else []       # public ones, below full
        there = f"; there is {codesearch.some(similar)}" if similar else ""
        within = " in that unit" if unit else ""
        if effective == "library":
            if store.is_chain_step_or_nested(real_internal):
                raise Refused("this class is an application class on a finding chain; needs 'masked' or 'full' access")
            raise Refused(f"class is not available{within} at 'library' access (only library classes are served at "
                          f"'library'; application classes need 'masked' or 'full'){there}", *named)
        if effective == "masked":
            raise Refused(f"class is not available{within} at 'masked' access (only library classes and finding chain "
                          f"application classes are served at 'masked'; other application classes need 'full'){there}",
                          *named)
        raise Refused(f"class {real_internal.replace('/', '.')} is not in this scan's code store{within}"
                      + (there or "; a search of kind class finds a name by a part of it"))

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
        resolved = _existing(path)
        if resolved is None:
            raise Refused(f"not found: {path}")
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

    def _listing_masked(self, entry: dict) -> dict:
        """``entry`` without the folders that inputs and result are in, whose names a client that started none of the scans has not
        seen."""
        masker = self._masked_context(entry["scan_id"])[0] if entry["state"] != "unreadable" else None
        places = (masker or masking.Masker(frozenset(), frozenset())).places
        shown = {key: value for key, value in entry.items() if key != "result"}
        if entry["inputs"]:
            # An image is named in angle brackets, with slashes of its own.
            names = [name if name.startswith("<") else re.split(r"[/\\]", name.rstrip("/\\"))[-1] for name in entry["inputs"]]
            shown["inputs"] = [places.shown(name, certain=True) or "<name>" for name in names]
        if "error" in entry:
            shown["error"] = places.sentence(entry["error"])
        return shown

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
        result = without_codes(result)
        with self._lock:
            held = self._loaded.get(path)
            if held and held[0] == stamp:
                return held[1]
            self._loaded[path] = (stamp, result)
        return result

    def _coverage(self, result: dict, path: Path, masker: masking.Masker | None) -> dict:
        s, options = result["summary"], result["options"]
        incomplete = s.get("incomplete") or {}
        return {
            "lookups_complete": not incomplete,
            "not_checked": {k: {"count": n, "meaning": coverage.INCOMPLETE.get(k, k).format(n=n)}
                            for k, n in incomplete.items()},
            **({"to_install": to_install} if (to_install := coverage.to_install(result)) else {}),
            "not_identified": {"unidentified_jars": len(result["unidentified"]),
                               "unmatched_scripts": len(result["unmatched_scripts"]),
                               "bundled_scripts": len(result.get("bundled_scripts") or []),
                               "packed_scripts_of_unknown_contents": len(uncovered.packed_alone(result)),
                               "scripts_without_version": len(result.get("scripts_without_version") or []),
                               "unmatched_scripts_of_published_jars": (s.get("scripts_in_published_jars") or {}).get("unmatched", 0),
                               "requirements_without_version": sum(
                                   len(entry["requirements"]) for entry in result.get("unpinned_requirements") or []),
                               "packages_outside_registries": len(result.get("outside_registry") or []),
                               "packages_taken_for_the_deliverers_own": sum(
                                   entry["status"] == registries.OWN for entry in result.get("kept_back") or []),
                               "linux_distribution_python_packages": len(result.get("distribution_packages") or []),
                               "first_party_jars": len(result["first_party"])},
            # In these the packages of the operating system were not looked at.
            **({"container_images": len(images)} if (images := result.get("images")) else {}),
            # Lookups that were not due: what nothing shows to be public is not sent to public services.
            **({"not_asked": not_asked} if (not_asked := self._not_asked(result)) else {}),
            # Projects whose dependencies are absent, by ecosystem: one binwitness does not read, or a project that
            # came without its build or lock file; for Python also the installed packages without their metadata.
            "not_covered": {k: len(v) for k, v in (result.get("not_covered") or {}).items()},
            # Packages that a project asks for and that neither its lock file nor what is installed has.
            "missing_dependencies": {k: len({name for asks in files.values() for name in asks})
                                     for k, files in (result.get("missing_dependencies") or {}).items()},
            # Files of source code that came without what is built from them or a list of their packages, by ecosystem.
            **({"source_only": {k: source_only.files(source) for k, source in found.items()}} if (found := source_only.of(result)) else {}),
            "turned_off": self._turned_off(options),
            "candidates": self._candidate_brief(result),
            "reachability": self._reach_coverage(result, masker),
            "statement": STATEMENT,
            "lookup": options.get("lookup"),
            "data_sources": self._sources(result),
            "scanned_by": f"binwitness {result['tool']['version']}",
            "served_by": f"binwitness {__version__}",
            "scan_finished": result.get("finished"),
            # The folders above it are named by whoever runs the server.
            **({} if self.config.code_access == "masked" else {"result": str(path)}),
        }

    @staticmethod
    def _not_asked(result: dict) -> list[dict]:
        return [{"count": gap.count, "meaning": f"{gap.what}{f'; {gap.follows}' if gap.follows else ''}"} for gap in coverage.not_asked(result)]

    def _sources(self, result: dict) -> Any:
        """When the data is from; at ``masked`` without the host of a mirror, which is the client's."""
        sources = result.get("data_sources")
        return public_sources(sources) if self.config.code_access == "masked" else sources

    @staticmethod
    def _turned_off(options: dict) -> list[str]:
        return [label for label, on in (("vulnerability lookup", options.get("vulnerabilities", True)),
                                        ("license lookup", options.get("licenses", True)),
                                        ("vendored JavaScript lookup", options.get("scan_js", True)),
                                        ("upgrade advice", options.get("upgrades", False)))
                if not on]

    def _coverage_in_brief(self, result: dict, findings: list[dict] | None = None) -> dict:
        """For an answer about one item, of which a client asks for tens. ``findings``: those the answer gives; what
        their reachability cannot say, or as of when there are none, stays part of it."""
        incomplete = result["summary"].get("incomplete") or {}
        reach = self._reach_coverage(result)
        brief = {"lookups_complete": not incomplete, "not_checked": dict(incomplete),
                 "reachability_complete": reach["completeness"]["complete"],
                 "in_full": "overview has it: what was not identified or not covered, the data's dates, what the result "
                            "cannot say"}
        if not_asked := self._not_asked(result):
            brief["not_asked"] = not_asked
        if not result["options"].get("vulnerabilities", True):
            brief["turned_off"] = self._turned_off(result["options"])
        if any((f.get("reachability") or {}).get("finding") == "no_path_found" for f in findings or ()):
            brief["reachability_not_covered"] = reach.get("not_covered")
        if findings == []:
            brief["data_sources"] = self._sources(result)
        return brief

    @staticmethod
    def _reach_coverage(result: dict, masker: masking.Masker | None = None) -> dict:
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
        if masker and out.get("unreadable_resource_examples"):
            out["unreadable_resource_examples"] = [
                {"file": masker.places.place(example["file"]), "why": masker.places.sentence(example["why"])}
                for example in out["unreadable_resource_examples"]]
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
                "pairs_corroborated", "pairs_corroborated_by", "pairs_by_basis", "records_from_cna",
                "records_from_osv", "fix_commits", "pairs_not_told_because", "unplaced_advisories")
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
    def _brief(c: dict, table: dict) -> dict:
        counts: dict[str, int] = {}
        for key in c["vulnerabilities"]:
            counts[table[key]["severity"]] = counts.get(table[key]["severity"], 0) + 1
        return {"purl": c["purl"], "scope": c["scope"], "confidence": c["confidence"],
                "license": (c.get("license") or {}).get("family", "unknown"),
                "findings": {k: counts[k] for k in SEVERITIES if k in counts},
                "known_exploited": any(table[k]["kev_date_added"] is not None for k in c["vulnerabilities"]),
                "vulnerabilities_checked": c.get("vulnerabilities_checked"),
                **({"vulnerabilities_not_asked": c["vulnerabilities_not_asked"]} if vulns.is_not_asked(c) else {}),
                "upgrade": upgrade_text(c["upgrade"]) if c.get("upgrade") else None,
                "upgrade_family": c.get("upgrade_family"),
                "published": sorted({f["published"] for f in c["files"]}),
                "contained_in": len(c["contained_in"]),
                "locations": len(c.get("locations") or [])}

    @staticmethod
    def _find(result: dict, wanted: str, masker: masking.Masker | None = None) -> dict:
        """A purl, or a name with or without its version: group:artifact, the artifactId alone, an npm name
        (@scope/name too). Several exact matches are refused by name. A part of a name is never taken as the
        component: "log4j:log4j" is inside "org.apache.logging.log4j:log4j-api", and answering with that would
        hand over another library's findings, so the names containing it are offered instead."""
        Service._unscrub_text(wanted, masker)       # refuses a token there is not
        whole = {}
        for component in result["components"]:
            whole.setdefault(_named_as_shown(component, masker)["purl"], component)
        if wanted in whole:
            return whole[wanted]
        components = [_named_as_shown(c, masker) for c in result["components"]]
        bare = wanted.removeprefix("pkg:")
        at = bare.rfind("@")
        name, version = (bare[:at], bare[at + 1:]) if at > 0 else (bare, "")

        def of_version(found):
            return [c for c in found if not version or c["version"] == version]

        stages = (of_version([c for c in components if c["name"] == name]),
                  of_version([c for c in components if c["ecosystem"] == "maven" and c["name"].split(":", 1)[1] == name]))
        for found in stages:
            if len(found) == 1:
                return whole[found[0]["purl"]]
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
                record = self.net.get_json(f"{vulns.OSV}/vulns/{osv_id}", kind=vulns.record_of(osv_id))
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


def _extract_call_context(func, args: tuple, kwargs: dict) -> tuple[str | None, str | None]:
    """Pull ``scan_id`` and ``access`` out of a tool invocation without failing on bad arguments."""
    scan_id = kwargs.get("scan_id") if isinstance(kwargs.get("scan_id"), str) else None
    access = kwargs.get("access") if isinstance(kwargs.get("access"), str) else None
    try:
        bound = inspect.signature(func).bind_partial(*args, **kwargs)
    except Exception:  # noqa: BLE001
        return scan_id, access
    if scan_id is None and isinstance(bound.arguments.get("scan_id"), str):
        scan_id = bound.arguments["scan_id"]
    if access is None and isinstance(bound.arguments.get("access"), str):
        access = bound.arguments["access"]
    return scan_id, access


def _scrub_withheld_error(message: str, result: dict) -> str:
    """When a masked server serves a scan without a code store, scrub withheld names from errors."""
    terms: set[str] = set()

    def add_name(value):
        if not isinstance(value, str):
            return
        s = value.strip()
        if not s:
            return
        terms.add(s)
        if "." in s and "/" not in s and not s.endswith((".jar", ".war", ".ear", ".zip", ".class")):
            terms.add(s.replace(".", "/"))
            terms.add(s.replace(".", "/") + ".class")
            simple = s.rsplit(".", 1)[-1]
            if len(simple) >= 3:
                terms.add(simple)
        if "!/" in s:
            left, _, right = s.partition("!/")
            add_name(left)
            if right:
                terms.add(right)

    def add_reach(reach):
        if not isinstance(reach, dict):
            return
        add_name(reach.get("application"))
        entry = reach.get("entry")
        if isinstance(entry, dict):
            add_name(entry.get("class"))
            add_name(entry.get("in"))
            add_name(entry.get("inferred_from"))
        for step in reach.get("chain") or ():
            if isinstance(step, dict):
                add_name(step.get("class"))
                add_name(step.get("in"))
                add_name(step.get("unit"))
                for extra in step.get("also_in") or ():
                    add_name(extra)
        for item in reach.get("reached") or ():
            if isinstance(item, dict):
                add_name(item.get("class"))
            elif isinstance(item, str):
                add_name(item)
        if isinstance(reach.get("if_created"), dict):
            add_reach(reach["if_created"])

    for finding in (result.get("vulnerabilities") or {}).values():
        if isinstance(finding, dict):
            for affected in (finding.get("affects") or {}).values():
                if isinstance(affected, dict):
                    add_reach(affected.get("reachability"))
    for app in ((result.get("reachability") or {}).get("applications") or ()):
        if isinstance(app, dict):
            add_name(app.get("application"))
    for entry in (*(result.get("first_party") or ()), *(result.get("unidentified") or ())):
        if isinstance(entry, dict):
            add_name(entry.get("filename"))
            add_name(entry.get("purl"))
    for entry in result.get("applications") or ():
        if isinstance(entry, dict):
            add_name(entry.get("name"))
    for comp in (result.get("components") or ()):
        if isinstance(comp, dict) and not codestore._is_public_coordinate(comp):
            add_name(comp.get("purl"))
            add_name(comp.get("name"))
            for file_entry in (comp.get("files") or ()):
                if isinstance(file_entry, dict):
                    add_name(file_entry.get("filename"))
    out = message
    for term in sorted((t for t in terms if len(t) >= 3), key=len, reverse=True):
        if term in out:
            out = masking._replace_bounded(out, term, "<withheld>", ignore_case=False)
    return out


SECOND_LOOK = (
    "The queue is empty. These answers of unsure can be looked at a second time, best in another session and a dozen at a time: "
    "list_reviews with to_recheck gives them, record_review with recheck answers one. The reason given before is a lead, not "
    "evidence: read the advisory and the code anew. For a yes or a no the reason says which evidence is new, or what was overlooked "
    "before. Without new grounds unsure stays the right answer, and what is only guessed of the deployment stays unsure")
EVIDENCE_HELP = (
    "evidence items. From the code store: {class, method[, descriptor, at, unit]}, {fact}, {resource, line} of a configuration "
    "file, {resource, line, text} of a script or a page, text being a part of that line exactly as it is written there, of 16 "
    "characters or more, and "
    "{search: {kind, query[, unit]}, found}, a search_code that is made again: found false only where it is complete, and "
    "not as the only evidence for a no. From the "
    "project's files under --root (not on a masked server), paths starting at the scanned directory's name (app/src/x.js) "
    "or absolute, each file as it was scanned: {file, line, text}, text being the whole line, or an exact part of one that is "
    f"longer than {checks.LINE_MAX_CHARS} characters, of an installed dependency's file as well; {{absent[, in]}}, one name as "
    "code writes it (the module's: "
    "yaml, not PyYAML) that no file has as a whole word, comments and built files included, dependency folders, lock files "
    "and dependency tables aside, in being a directory. From the scan: {record, text}, a quote of the "
    "advisory or CVE record word for word; {flag}, one of a candidate's flags, corroborated or dev_only. A no to call, input or "
    "configuration about a component that was found as a script file needs at least one line of what is there, of a script, a page, "
    "a configuration file or the code: quotes of the advisory, flags, absent names and searches do not show it")


# Not looked up among the names of a scan: what a client says of itself, texts that are stored, paths of this machine, and what
# has to be one of a few fixed words, which an application may have a package of ("config").
NOT_GUESSED = frozenset({"scan_id", "access", "client", "reason", "path", "paths", "other_path", "kind", "aspect", "verdict",
                         "min_severity", "ecosystem", "license_family"})
ECHOED = frozenset({"scan_id", "access", "path", "paths", "other_path"})


def _queries(given: dict) -> list[str]:
    """What a client wrote to be searched for. A name that it guesses right is replaced by a longer one, and must not be refused
    for that."""
    evidence = given.get("evidence")
    cited = [item.get("search") for item in evidence if isinstance(item, dict)] if isinstance(evidence, list) else []
    return [query for query in (given.get("query"), *(search.get("query") for search in cited if isinstance(search, dict)))
            if isinstance(query, str)]


def _wrap_service_tools(cls):
    """Wrap every public tool method on ``Service`` so refusals and errors are scrubbed centrally."""
    for name, attr in list(vars(cls).items()):
        if name.startswith("_") or not callable(attr) or isinstance(attr, (staticmethod, classmethod)):
            continue
        sig = inspect.signature(attr)

        def _make_wrapper(fn, signature):
            @functools.wraps(fn)
            def wrapped(self, *args, **kwargs):
                scan_id, access = _extract_call_context(fn, (self, *args), kwargs)
                typed = self._typed(scan_id, access)
                try:
                    given = signature.bind(self, *args, **kwargs).arguments
                except TypeError:
                    given = {}
                queries = _queries(given)
                if typed is not None:
                    for key in given.keys() - {"self", *NOT_GUESSED}:
                        given[key] = typed.taken(given[key])
                    for key in given.keys() & ECHOED:
                        typed.echoes(given[key])
                    if given:
                        args, kwargs = (), {key: value for key, value in given.items() if key != "self"}
                try:
                    if not all(map(codesearch.is_of_a_length, queries)):
                        raise Refused(codesearch.LENGTH)
                    answer = fn(self, *args, **kwargs)
                    return typed.restored(answer) if typed is not None else answer
                except Refused as refusal:
                    message = typed.hold(str(refusal), refusal.settled) if typed is not None else str(refusal)
                    cleaned = self._scrub_error_message(message, scan_id=scan_id, access=access, args=args, kwargs=kwargs)
                    cleaned = typed.restored(cleaned) if typed is not None else cleaned
                    if cleaned != str(refusal):
                        raise _scrubbed(Refused(cleaned)) from None
                    raise _scrubbed(refusal)
                except Exception as error:
                    original = str(error)
                    message = typed.hold(original) if typed is not None else original
                    cleaned = self._scrub_error_message(message, scan_id=scan_id, access=access, args=args, kwargs=kwargs)
                    cleaned = typed.restored(cleaned) if typed is not None else cleaned
                    if cleaned != original:
                        try:
                            error.args = (cleaned,)
                        except Exception:  # noqa: BLE001
                            pass
                        if str(error) != cleaned:
                            raise _scrubbed(RuntimeError(f"{type(error).__name__}: {cleaned}")) from None
                    raise _scrubbed(error)

            wrapped.__signature__ = signature
            return wrapped

        setattr(cls, name, _make_wrapper(attr, sig))


_wrap_service_tools(Service)


INSTRUCTIONS = """\
binwitness identifies the third-party components inside delivered binaries (jars, wars, container images, \
front-end builds) with the evidence for each, and reports the advisories OSV records for them.

Typical use: start_scan, then scan_status until finished, then overview; drill down with list_components, \
get_component and get_vulnerability; upgrade_plan says which published version leaves each finding behind. \
list_candidates and get_candidate show NVD records no advisory attributes to a package, matched to components \
through a learned CPE. open_result reads a binwitness.json made earlier on the command line. When overview says \
that the application was not looked up as a product, ask the user what it is and give start_scan that in products; do not guess it.

When reporting to the user:
- Lead with coverage: name what was not identified, not covered (a project that came without its \
build or lock file, an ecosystem not read: overview's warnings name them) or not checked. A component without findings has no \
advisory in the data used, as of its date; do not present that as proof of absence.
- A finding records a package and version match in OSV data. Distinguish products and platforms merely named from \
conditions the issue requires. Neither the match nor a call establishes that those conditions hold. The finding's \
reachability annotation answers one question only, at the \
level of classes: can the application's code call the classes the fix changed or the advisory names \
(potential_path, with the chain and how strong its evidence is; no_path_found; not_analysed, with why). Whether \
attacker input reaches that code, and whether configuration or environment allow the flaw, is not judged. Never \
present no_path_found as "not exploitable" or use it to drop or downgrade a finding; name what the search does \
not cover (coverage.reachability.not_covered in overview).
- An upgrade target's compatibility with the application is not checked; say so when recommending it.
- Candidates are leads, not findings: keep them out of finding counts, and when you judge one, say it is a \
first pass from the NVD record and why (get_candidate lists what to check).
- review_queue lists what the rules leave open; record_review stores a judgement of one with evidence that is \
checked. A review is yours, not binwitness's: report it as such, and never take a finding out of the counts for it.
"""


def build_server(service: Service):
    """The MCP server around a service. Raises ImportError when the ``mcp`` extra is not installed."""
    from typing import Annotated, Any, Literal

    import mcp
    del mcp
    from mcp.server import MCPServer
    from mcp.server.mcpserver import Context
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import ToolAnnotations
    from pydantic import Field

    server_instructions = INSTRUCTIONS + "\n" + _code_access_instructions(service.config.code_access)
    server = MCPServer("binwitness", title="binwitness", version=__version__, instructions=server_instructions)
    reading = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
    ScanId = Annotated[str, Field(description="scan id from start_scan, open_result or list_scans")]
    Offset = Annotated[int, Field(description="skip this many entries", ge=0)]
    Limit = Annotated[int, Field(description=f"entries to return (at most {MAX_PAGE})", ge=1)]
    Severity = Annotated[Literal["critical", "high", "medium", "low"] | None,
                         Field(description="only entries with a finding at or above this severity")]
    Access = Annotated[Literal["none", "library", "masked", "full"] | None,
                       Field(description=f"code access level for this call (server level: {service.config.code_access}; "
                                         f"may ask for less, never more)")]
    Unit = Annotated[str | None, Field(description="only in this jar or folder, where several have it: the unit or one of "
                                                   "other_copies in an answer, a jar's file name, purl or group:artifact")]
    SearchUnit = Annotated[str | None, Field(description="where to search instead of the application's own code: "
                                                         "'libraries' for all of them, or one jar by its file name, purl or "
                                                         "group:artifact; for kind script a file, a folder or an archive by its "
                                                         "place")]
    lookup_note = {"local": "this server sends nothing", "auto": "local, or auto (the default)",
                   "online": "local, auto or online (the default)"}[service.config.lookup]
    access_note = f"Server code_access is {service.config.code_access!r}: {CODE_ACCESS_LEVELS[service.config.code_access]}."

    async def call(method, *args, **kwargs) -> dict[str, Any]:
        import anyio
        try:
            return await anyio.to_thread.run_sync(lambda: method(*args, **kwargs))
        except Refused as refusal:
            raise ToolError(service._scrub_error_for_call(refusal, method, args, kwargs)) from None
        except Exception as error:  # the model needs the reason to recover; a bare "error executing" gives none
            cleaned = service._scrub_error_for_call(error, method, args, kwargs)
            raise ToolError(f"{type(error).__name__}: {cleaned}") from None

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
                                                                              "user's own code. Needed when it is on "
                                                                              "Maven Central too: without it, it is "
                                                                              "read as third-party")] = None,
            first_party_jars: Annotated[list[str] | None, Field(description="jar file name prefixes of the "
                                                                            "user's own code")] = None,
            first_party_npm: Annotated[list[str] | None, Field(description="npm name prefixes of the user's own "
                                                                           "code, e.g. @acme/")] = None,
            exclude: Annotated[list[str] | None, Field(description="glob patterns of locations to skip")] = None,
            reachability: Annotated[bool, Field(description="annotate each Java finding with whether the "
                                                            "application's classes can call the classes it is "
                                                            "about")] = True,
            products: Annotated[list[str] | None, Field(description="what the user says the delivery is, as NVD names it: "
                                                                    "vendor:product:version. Its CVEs are listed apart "
                                                                    "from the findings. A name that NVD does not have is "
                                                                    "refused with similar ones")] = None,
            first_party_pypi: Annotated[list[str] | None, Field(description="Python package name prefixes of the user's "
                                                                            "own code, e.g. acme-")] = None,
            public_mirrors: Annotated[list[str] | None, Field(description="hosts in the lock files or requirements that the "
                                                                          "user says have public packages only")] = None,
            public_npm: Annotated[list[str] | None, Field(description="npm packages that the user says are public, of those that "
                                                                      "a scan did not look up because no list has their names. "
                                                                      "@acme/ for a whole scope")] = None,
            public_pypi: Annotated[list[str] | None, Field(description="the same for Python packages")] = None,
    ) -> dict[str, Any]:
        return await call(service.start_scan, paths, lookup, vulnerabilities, licenses, upgrade_advice, javascript,
                          class_search, first_party_groups, first_party_jars, first_party_npm, exclude, reachability, products, first_party_pypi, public_mirrors,
                          public_npm, public_pypi)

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
            text: Annotated[str | None, Field(description="part of the name or the purl, any case")] = None,
            min_severity: Severity = None,
            ecosystem: Annotated[Literal["maven", "npm", "pypi"] | None, Field(description="only this ecosystem")] = None,
            license_family: Annotated[Literal[(*licenses.FAMILIES, licenses.UNKNOWN)] | None,  # type: ignore[valid-type]
                                      Field(description="only components with a license of this family")] = None,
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
                             "advice, and the OSV record (details, ranges, references); at full code access also where the "
                             "code store has the script that a component was found as, and the pages that refer to it. The record comes from the "
                             "local datasets; when they lack it and the server allows lookups, the advisory id is "
                             "sent to api.osv.dev.")
    async def get_vulnerability(scan_id: ScanId,
                                vuln_id: Annotated[str, Field(description="CVE, GHSA or OSV id")]) -> dict[str, Any]:
        return await call(service.get_vulnerability, scan_id, vuln_id)

    @server.tool(title="Candidates", structured_output=True, annotations=reading,
                 description="CVE records that no advisory in the local OSV data attributes to a package, matched to "
                             "components through a CPE learned from the CVEs OSV does attribute to them, or, while "
                             "NVD has given a record no CPE, through what its CNA's record names; and vendor "
                             "advisories that name a module: leads for manual review, not findings. Worst first. With "
                             "them the advisories on a delivered library's project that nothing places on a module. "
                             "Sends nothing.")
    async def list_candidates(scan_id: ScanId,
                              text: Annotated[str | None, Field(description="part of a component's name or purl, of the id, of the "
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
                             "what has no published fix, or change the host jar of bundled components. Products that "
                             "the user named are steps too. Each step lists what it clears, what remains and why, and "
                             "its caveats. The order and the content are those of upgrades.csv. Sends nothing.")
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

    @server.tool(title="Inspect reachability chain", structured_output=True, annotations=reading,
                 description="For a potential_path finding, list the methods along each bytecode step that refer to "
                             "the next class in the chain (offsets and referenced members). Needs library, masked or "
                             f"full code access. {access_note} Sends nothing.")
    async def get_chain(
            scan_id: ScanId,
            vuln_id: Annotated[str, Field(description="CVE, GHSA or OSV id of a potential_path finding")],
            component: Annotated[str | None, Field(description="component purl or name when the finding affects "
                                                               "several components")] = None,
            access: Access = None,
    ) -> dict[str, Any]:
        return await call(service.get_chain, scan_id, vuln_id, component, access)

    @server.tool(title="Inspect class outline", structured_output=True, annotations=reading,
                 description="Outline of a class in the scan's code store, which has all classes of the application "
                             "and of its libraries: supertypes, annotations, fields (with constant values) and methods "
                             "(descriptor, flags, instruction count). Library classes "
                             "require library+; chain-step application classes require masked+; other application "
                             f"classes require full. {access_note} Sends nothing.")
    async def get_class(
            scan_id: ScanId,
            class_name: Annotated[str, Field(description="class name (dotted, internal or masking token such as C1)")],
            access: Access = None,
            unit: Unit = None,
    ) -> dict[str, Any]:
        return await call(service.get_class, scan_id, class_name, access, unit)

    @server.tool(title="Disassemble method", structured_output=True, annotations=reading,
                 description="Bytecode disassembly of a method (or all overloads when descriptor is omitted), "
                             f"{METHOD_INSTRUCTIONS_SHOWN} instructions at a time. Same class visibility as get_class. "
                             f"{access_note} Sends nothing.")
    async def get_method(
            scan_id: ScanId,
            class_name: Annotated[str, Field(description="class name (dotted, internal or masking token such as C1)")],
            method: Annotated[str, Field(description="method name (or masking token such as m1 at masked access)")],
            descriptor: Annotated[str | None, Field(description="JVM method descriptor to pick one overload")] = None,
            access: Access = None,
            unit: Unit = None,
            from_at: Annotated[int, Field(description="read on from this bytecode offset, the next_from_at of the page before",
                                          ge=0)] = 0,
    ) -> dict[str, Any]:
        return await call(service.get_method, scan_id, class_name, method, descriptor, access, unit, from_at)

    @server.tool(title="List application resources", structured_output=True, annotations=reading,
                 description="List the application's configuration and other text files in the scan's code store: those "
                             "in its jars, and those in the folders conf, config and etc beside the program. Paths are "
                             "masked at masked access. With kind script, at full access only: the scripts and pages (.js, "
                             ".html, .jsp and others) by their place in the delivery, the application's own first; of names the "
                             "public package that one is from. Needs masked or full code access. "
                             f"{access_note} Sends nothing.")
    async def list_resources(
            scan_id: ScanId,
            offset: Annotated[int, Field(description="start at this item", ge=0)] = 0,
            limit: Annotated[int, Field(description="page size, up to 100", ge=1)] = PAGE,
            access: Access = None,
            kind: Annotated[Literal["script"] | None, Field(description="script: scripts and pages instead")] = None,
    ) -> dict[str, Any]:
        return await call(service.list_resources, scan_id, offset, limit, access, kind)

    @server.tool(title="Read application resource", structured_output=True, annotations=reading,
                 description="Read an application text resource, or at full access a script or a page, from the scan's "
                             "code store, each line with its number in "
                             f"the file, {RESOURCE_CHARS_SHOWN} characters at a time (masked, and without comments and "
                             "blank lines, at masked access). Needs masked or full code access. "
                             f"{access_note} Sends nothing.")
    async def read_resource(
            scan_id: ScanId,
            resource: Annotated[str, Field(description="resource path from list_resources (or masking token such as R1.xml); of a script "
                                                   "or a page its place, or the end of it that no other has")],
            access: Access = None,
            line: Annotated[int, Field(description="start at this line, the next_line of the page before", ge=1)] = 1,
            character: Annotated[int, Field(description="start at this character of the line: the next_character of the "
                                                        "page before, or somewhat before the character of a hit", ge=0)] = 0,
    ) -> dict[str, Any]:
        return await call(service.read_resource, scan_id, resource, access, line, character)

    @server.tool(title="Search code and configuration", structured_output=True, annotations=reading,
                 description="Search the scan's code store. Kinds: call (calls of a method, also through its subtypes "
                             "and supertypes), type (every reference to a class: created, extended, annotated with, named "
                             "in a string or a configuration file), string (string constants in code), class (class "
                             "names), config (lines of configuration files), file (names of files), script (a text in the "
                             "scripts and pages: .js, .html, .jsp and others; each hit with what its line has around it). Searches the "
                             "application's own code and files, or with unit the libraries; kind class searches all, "
                             "below full access published libraries alone. "
                             "The answer says what was searched; found false with complete true means that no reading of "
                             "the scope shows one, and cannot_see what no reading shows. Below full access call and type "
                             "take classes of published libraries and of the Java platform, config searches what "
                             "read_resource shows, file takes names that frameworks define, string is for libraries "
                             f"only, and script is not offered. Needs library, masked or full code access. {access_note} Sends nothing.")
    async def search_code(
            scan_id: ScanId,
            kind: Annotated[Literal["call", "type", "string", "class", "config", "file", "script"], Field(description="what to search for")],
            query: Annotated[str, Field(description="call: org.example.Foo.bar, or with its parameters "
                                                    "org.example.Foo.bar(java.lang.String, int) or its descriptor "
                                                    "org.example.Foo.bar(Ljava/lang/String;I)V; org.example.Foo.<init> for a "
                                                    "constructor. type: org.example.Foo or org.example.Foo$Bar. script: a "
                                                    "text within one line, as it is written there. Others: a part of the "
                                                    "text, in any case")],
            unit: SearchUnit = None,
            offset: Offset = 0,
            limit: Limit = PAGE,
            access: Access = None,
    ) -> dict[str, Any]:
        return await call(service.search_code, scan_id, kind, query, unit, offset, limit, access)

    @server.tool(title="Get local facts", structured_output=True, annotations=reading,
                 description="Return locally computed predicates and locations from the scan's code store (Shiro "
                             "rememberMe cipher key, Log4j2 lookup settings, Jackson default typing, Fastjson "
                             "autoType), never raw secrets. Needs library, masked or full code access. "
                             f"{access_note} Sends nothing.")
    async def get_facts(
            scan_id: ScanId,
            offset: Annotated[int, Field(description="start at this item", ge=0)] = 0,
            limit: Annotated[int, Field(description="page size, up to 100", ge=1)] = MAX_PAGE,
            access: Access = None,
    ) -> dict[str, Any]:
        return await call(service.get_facts, scan_id, offset, limit, access)

    @server.tool(title="Record a finding review", structured_output=True,
                 annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False,
                                             openWorldHint=service.config.lookup != "local"),
                 description="Record a model review verdict (yes, no, or unsure) on one aspect of a finding or a "
                             "candidate, or of several of one component at once, backed by evidence that binwitness "
                             "checks. Stored locally in reviews.json next to binwitness.json, and not deleted: to correct "
                             "one, answer the same aspect again (unsure needs no evidence), the later answer counts. Never alters "
                             "reachability labels or counts. Evidence from the project's files and from records "
                             f"needs no code access, evidence from the code store does. {access_note} Sends " +
                             ("nothing." if service.config.lookup == "local" else
                              "nothing, except the advisory id to OSV when evidence quotes a record that the local "
                              "datasets lack."))
    async def record_review(
            scan_id: ScanId,
            vuln_id: Annotated[str | list[str],
                               Field(description="CVE, GHSA or OSV id of a finding or candidate of this scan, or a "
                                                 "list of ids that the same judgement answers for the component")],
            component: Annotated[str, Field(description="affected component purl or name")],
            aspect: Annotated[Literal["call", "input", "configuration", "applies"],
                              Field(description="which question the review judges: call (is the flawed code called, in the way "
                                                "the advisory describes: with the arguments it names; no when its callers, searched "
                                                "level by level with complete answers, end without a class of the application's or one "
                                                "that its configuration names, and assumes says that reflection is not seen), "
                                                "input (does an attacker's input reach it), configuration (does the "
                                                "configuration allow it), applies (does the record cover this component "
                                                "at this version? For findings, a different product name alone does not "
                                                "invalidate the package and version match)")],
            verdict: Annotated[Literal["yes", "no", "unsure"],
                               Field(description="verdict: yes, no, or unsure (yes/no require evidence)")],
            reason: Annotated[str, Field(description=f"concise explanation (up to {reviews.REASON_MAX_CHARS} chars)")],
            evidence: Annotated[list[dict[str, Any]],
                                Field(description=EVIDENCE_HELP)],
            missing: Annotated[Literal["deployment", "unreadable", "advisory", "other"] | None,
                               Field(description="with unsure, what would settle it: deployment (how it is deployed or "
                                                 "configured where it runs is not in the scan), unreadable (code or files "
                                                 "that could not be read at this access), advisory (it does not say what "
                                                 "the flaw needs), other (none of these: the reason says what)")] = None,
            assumes: Annotated[str | None,
                               Field(description="with any verdict, the condition of the deployment that it holds under, "
                                                 f"which nothing in the scan shows (up to {reviews.ASSUMES_MAX_CHARS} chars)")] = None,
            recheck: Annotated[bool, Field(description="true for a second look at an answer of unsure, one that list_reviews gives "
                                                       "with to_recheck: once looked at again it is not listed any more. The reason "
                                                       "of a yes or a no then says which evidence is new, or what was overlooked "
                                                       "before; without either, unsure stays the right answer")] = False,
            access: Access = None,
            ctx: Context | None = None,
    ) -> dict[str, Any]:
        client_info = None
        if ctx is not None:
            try:
                params = ctx.session.client_params
                info = getattr(params, "client_info", None) or getattr(params, "clientInfo", None) if params else None
                if info is not None:
                    name = getattr(info, "name", None)
                    ver = getattr(info, "version", None)
                    if name or ver:
                        client_info = {"name": name, "version": ver}
            except Exception:
                client_info = None
        return await call(service.record_review, scan_id, vuln_id, component, aspect, verdict, reason,
                          evidence, access, client_info, missing, assumes, recheck)

    @server.tool(title="List stored reviews", structured_output=True, annotations=reading,
                 description="List stored model reviews from reviews.json for a scan, filtered by vulnerability, "
                             "component, aspect, verdict or what is missing, scrubbed when the server runs at masked code access. "
                             "Each says with evidence_now whether what it cites is the same in the scan, and in the project's files, "
                             "that are there now. Sends nothing.")
    async def list_reviews(
            scan_id: ScanId,
            vuln_id: Annotated[str | None, Field(description="optional vulnerability id to filter reviews")] = None,
            offset: Annotated[int, Field(description="start at this item", ge=0)] = 0,
            limit: Annotated[int, Field(description="page size, up to 100", ge=1)] = PAGE,
            component: Annotated[str | None, Field(description="only reviews of this component (purl or name)")] = None,
            aspect: Annotated[Literal["call", "input", "configuration", "applies"] | None,
                              Field(description="only reviews of this question")] = None,
            verdict: Annotated[Literal["yes", "no", "unsure"] | None,
                               Field(description="only reviews with this verdict")] = None,
            missing: Annotated[Literal["deployment", "unreadable", "advisory", "other"] | None,
                               Field(description="only answers of unsure for want of this")] = None,
            evidence_now: Annotated[Literal["unchanged", "changed", "not_checkable", "not_compared_yet"] | None,
                                    Field(description="only the latest answers whose evidence is in this state now")] = None,
            to_recheck: Annotated[bool, Field(description="only the answers of unsure to look at a second time, when review_queue is "
                                                          "empty: each the latest to its question, not looked at again so far, and "
                                                          "not for want of the deployment. The reason they give is a lead, not "
                                                          "evidence")] = False,
    ) -> dict[str, Any]:
        return await call(service.list_reviews, scan_id, vuln_id, offset, limit, component, aspect, verdict, missing, evidence_now,
                          to_recheck)

    @server.tool(title="List what is left to judge", structured_output=True, annotations=reading,
                 description="What the rules leave open and no review has judged yet, or judged on evidence that is another now "
                             "(evidence_changed_for, listed first), one entry per component: "
                             "findings with a potential path, findings whose reachability is not analysed (all npm "
                             "and Python ones), and NVD candidates. What ships comes before development "
                             "dependencies, known exploited and severe first, candidates last. Sends nothing.")
    async def review_queue(
            scan_id: ScanId,
            kind: Annotated[Literal["potential_path", "not_analysed", "no_path_found", "candidate"] | None,
                            Field(description="only this kind; no_path_found is listed only when asked for")] = None,
            text: Annotated[str | None, Field(description="only components whose name or purl, or findings whose id, contains this")] = None,
            min_severity: Severity = None,
            offset: Offset = 0,
            limit: Limit = PAGE,
    ) -> dict[str, Any]:
        return await call(service.review_queue, scan_id, kind, text, min_severity, offset, limit)

    return server


def serve(service: Service):
    build_server(service).run(transport="stdio")


def _code_access_instructions(level: str) -> str:
    levels = "; ".join(f"{name}: {desc}" for name, desc in CODE_ACCESS_LEVELS.items())
    said = (f"Code access on this server is {level!r}. Levels — {levels}. "
            "Code tools never use the network and read only from the scan's code store (--keep-code).")
    if level == "none":
        return said
    return said + """

Judging a finding with the code tools:
- get_chain shows one way to the library, get_method what is called with which arguments. search_code answers whether a \
call, a class, a text, a setting or a file is there at all, and where: use it before you say that something is not used \
or not configured, not the chain alone.
- "Not found" counts only with complete true, and then for what was searched: not_searched, may_be_related and \
cannot_see say what was not. Without a unit only the application's own code and files are searched; libraries can do the \
same, so ask again with unit "libraries".
- That a call is not there settles a finding only if the advisory says the flaw needs that call. Name both as evidence \
in record_review: the search ({search: {kind, query}, found: false}) and the advisory's words ({record, text}).
- What starts the program is outside the code store: JVM options, environment variables and scripts can change what a \
configuration file says.""" + (OF_SCRIPTS if level == "full" else "")


def _class_of_type(name: str) -> str:
    """Strip array dimensions and ``L...;`` wrapper from a JVM class/type descriptor."""
    stripped = name.lstrip("[")
    if stripped.startswith("L") and stripped.endswith(";"):
        return stripped[1:-1]
    return stripped


def _methods_referring_to(
    cls: disassembly.DisassembledClass,
    target_internal: str,
    *,
    masker: masking.Masker | None = None,
) -> tuple[list[dict], int, list[str]]:
    """Find methods in ``cls`` whose instructions refer to ``target_internal``."""
    hierarchy: list[str] = []
    shown_target = masker.mask_class(target_internal, dotted=True) if masker else target_internal.replace("/", ".")
    if cls.super_name == target_internal:
        hierarchy.append(f"extends {shown_target}")
    if target_internal in cls.interfaces:
        hierarchy.append(f"implements {shown_target}")

    found_methods: list[dict] = []
    for m in cls.methods:
        refs: list[dict] = []
        for ins in m.instructions:
            op = ins.operand
            matched_member: str | None = None
            if isinstance(op, disassembly.MemberRef):
                if _class_of_type(op.owner) == target_internal:
                    ref_view = masker.mask_member_ref(op) if masker else op
                    matched_member = disassembly.render_member(ref_view)
            elif ins.opcode in ("new", "anewarray", "checkcast", "instanceof") and isinstance(op, str):
                if _class_of_type(op) == target_internal:
                    matched_member = shown_target
            elif ins.opcode == "multianewarray" and isinstance(op, tuple):
                if _class_of_type(op[0]) == target_internal:
                    matched_member = shown_target
            elif isinstance(op, disassembly.ConstValue):
                if op.kind == "class" and _class_of_type(op.value) == target_internal:
                    matched_member = f"{shown_target}.class"
                elif op.kind == "method_handle" and _class_of_type(op.value.member.owner) == target_internal:
                    h_view = masker.mask_handle(op.value) if masker else op.value
                    matched_member = disassembly.render_handle(h_view)
            elif isinstance(op, disassembly.InvokeDynamic):
                if _class_of_type(op.bootstrap.member.owner) == target_internal:
                    h_view = masker.mask_handle(op.bootstrap) if masker else op.bootstrap
                    matched_member = disassembly.render_handle(h_view)
                else:
                    for arg in op.static_args:
                        if arg.kind == "method_handle" and _class_of_type(arg.value.member.owner) == target_internal:
                            h_view = masker.mask_handle(arg.value) if masker else arg.value
                            matched_member = disassembly.render_handle(h_view)
                            break
            if matched_member is not None:
                refs.append({"offset": ins.offset, "opcode": ins.opcode, "member": matched_member})
        if refs:
            m_name = masker.mask_method_name(cls.name, m.name) if masker else m.name
            m_desc = masker.mask_descriptor(m.descriptor) if masker else m.descriptor
            found_methods.append({
                "method": m_name,
                "descriptor": m_desc,
                "offsets": [r["offset"] for r in refs[:REFS_PER_METHOD]],
                "references": refs[:REFS_PER_METHOD],
                **({"references_not_shown": len(refs) - REFS_PER_METHOD} if len(refs) > REFS_PER_METHOD else {}),
            })
    shown = found_methods[:METHODS_PER_STEP]
    return shown, max(0, len(found_methods) - len(shown)), hierarchy


_COORD_IN_REASON = re.compile(r"\b[A-Za-z_][A-Za-z0-9_.\-]*:[A-Za-z0-9_.\-]+(?::[A-Za-z0-9_.\-+]+)?")


def _scrub_unidentified_reason(reason: str, masker: masking.Masker | None) -> str:
    def repl(match: re.Match) -> str:
        token = match.group(0)
        if masker and masker.places.shows_coordinate(token):
            return token
        return "<masked>"
    cleaned = _COORD_IN_REASON.sub(repl, reason)
    return masker.scrub_text(cleaned) if masker else cleaned


def _withhold_reachability(found: dict | None) -> dict | None:
    if not isinstance(found, dict):
        return found
    out = {k: v for k, v in found.items() if k not in ("chain", "reached", "entry")}
    if isinstance(out.get("if_created"), dict):
        out["if_created"] = {k: v for k, v in out["if_created"].items() if k not in ("chain", "entry")}
    if found.get("finding") in ("potential_path", "no_path_found"):
        out["withheld"] = WITHHELD_REASON
    return out


def _prepare_reachability(found: dict | None, *, masker: masking.Masker | None = None,
                          withhold: bool = False) -> dict | None:
    if not found:
        return found
    if withhold:
        return _withhold_reachability(found)
    if masker is not None:
        return masker.scrub_reachability(found)
    return found


def _reach_of_worst(finding: dict, *, masker: masking.Masker | None = None, withhold: bool = False) -> dict:
    """The strongest reachability annotation of a finding over the components it affects, the component it is of,
    and how many got each."""
    strongest, counts, ref = reach_across(finding)
    if withhold and strongest and strongest.get("finding") == "potential_path":
        brief_text = f"potential path ({WITHHELD_REASON})"
    elif masker is not None and strongest:
        brief_text = reachability.brief(masker.scrub_reachability(strongest)) or None
    else:
        brief_text = reachability.brief(strongest) or None
    out = {"reachability": brief_text}
    if sum(counts.values()) > 1:
        # Not always "component": that is the first the finding affects, which the advice is about.
        out["reachability_component"] = ref
        out["reachability_by_component"] = counts
    return out


def _reach_brief(found: dict | None, *, masker: masking.Masker | None = None, withhold: bool = False) -> dict | None:
    """A finding's reachability without the whole chain (get_vulnerability has it)."""
    if not found:
        return None
    prepared = _prepare_reachability(found, masker=masker, withhold=withhold)
    out = {k: v for k, v in prepared.items() if k not in ("chain", "reached", "targets", "fix")}
    if found.get("fix", {}).get("not_read"):
        out["fix_not_read"] = len(found["fix"]["not_read"])
    if "if_created" in out:
        out["if_created"] = {k: v for k, v in out["if_created"].items() if k != "chain"}
    if withhold and found.get("finding") == "potential_path":
        out["text"] = f"potential path ({WITHHELD_REASON})"
    elif masker is not None:
        out["text"] = reachability.brief(prepared)
    else:
        out["text"] = reachability.brief(found)
    return out
