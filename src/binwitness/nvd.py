"""NVD candidates: public CVE records that name a component's product, which no OSV advisory attributes to a package.

OSV states the affected package of each advisory precisely, but only for advisories somebody attributed to a
package; an unreviewed GitHub advisory, or a CVE GitHub never took up, reaches no package and so no scan.
NVD describes the same CVEs by product (CPE ``vendor:product`` and a version range), which is coarser: one
CPE stands for every module of a product, and NVD also lists the products that bundle a library.

So a candidate is only a lead for manual review. It is kept apart from the findings, and the link from a
package to a CPE is learned from data rather than guessed from names: when the CVEs OSV attributes to a
package mostly carry the same CPE in NVD, that CPE is the package's product. A component whose package has
no such history gets no candidates, and is counted as such.
"""
from __future__ import annotations

import functools
import io
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import asdict, dataclass, replace
from typing import NamedTuple

from binwitness import cna, fixes, unplaced, vulns
from binwitness.net import NetError, OfflineMiss, Unreadable, Withheld, map_parallel
from binwitness.public_names import JAVA_SE_PACKAGES, java_classes
from binwitness.versions import compare
from binwitness.vulns import SEVERITIES
from binwitness.wording import beside, coded, said

# Why a pair of a component and a candidate is not made, by the word that stands for it in a result.
ALL_VERSIONS = "all versions"
LEFT_OUT = {"names_another_module": "the record names another module",
            "package_name_narrows": "the CNA's package name leaves the build out",
            "versions_not_told": "the CNA's record does not tell whether the version is affected",
            "sibling_classes_not_in_jar": "the jar lacks the classes concerned, or most of those of the module OSV names",
            "sibling_not_read": "the module OSV names could not be read",
            "sibling_not_told": "nothing tells whether the jar holds the code of the module OSV names",
            "sibling_on_another_module": "the CVE is placed on another module of the project",
            "sibling_module_undetermined": "nothing tells which module of the project the CVE is in",
            "osv_range_differs": "NVD's range holds the version, OSV's for the same package does not, and no more says that it is affected"}

# Why nothing could be told of a pair of an advisory and a component (sibling_not_read, sibling_not_told).
NOT_TOLD = {"offline": "not in the cache, and the scan was offline",
            "name_not_sent": "its name was not sent, since nothing shows that it is public",
            "unreadable": "what was published could not be read",
            "failed": "the service did not answer",
            "not_published": "nothing is published under that version",
            "jar_not_opened": "the component's own jar was not opened"}

NVD_FEEDS = "https://nvd.nist.gov/feeds/json/cve/2.0"
NVD_CVE = "https://nvd.nist.gov/vuln/detail"
CVE_ORG = "https://www.cve.org/CVERecord?id="
NOT_IN_NVD = "Not in NVD"
# The ways a CNA's record or a vendor's advisory reaches a package, in the order they are tried.
CNA_PATHS = ("cna_package", "cna_cpe", "cna_learned", "advisory_direct")
FIRST_YEAR = 2002
# The four conditions for linking a CPE with a package, set on the NVD and OSV data of October 2026 (see
# Linker). Products that bundle a library (an appliance, a suite) are what they keep out.
PACKAGE_SHARE = 0.3
TOP_SHARE = 0.5
PRODUCT_SHARE = 0.5
PROJECT_SHARE = 0.25
# Enough to tell which module or language binding a record is about; Oracle's quarterly records list hundreds.
REFERENCES_KEPT = 20
# What compact() stores: 2 adds the commit references with NVD's tags (0.4.4). A copy stored otherwise is
# downloaded again, since only the records NVD changes since would be stored anew.
LAYOUT = 2
LEARNED_FROM_KEPT = 5
RELOCATION_READERS = 8
SCHEMA = """
CREATE TABLE records(id TEXT PRIMARY KEY, modified TEXT, status TEXT, body BLOB);
CREATE TABLE cpes(vendor TEXT, product TEXT, id TEXT);
CREATE TABLE unanalyzed(id TEXT PRIMARY KEY, status TEXT);
"""
# CPE target_sw values of other language runtimes: a Java library and a Node.js package can share vendor and
# product, and NVD tells them apart only here.
FOREIGN_TARGETS = {
    "maven": {"node.js", "nodejs", "python", "ruby", "rust", "go", "golang", "php", "perl", ".net", "wordpress",
              "drupal", "joomla!", "rubygems", "pypi"},
    "npm": {"java", "python", "ruby", "rust", "go", "golang", "php", "perl", ".net", "wordpress", "drupal",
            "joomla!", "rubygems", "pypi", "maven", "jenkins"},
}
_FEED_ARRAY = re.compile(r'"vulnerabilities"\s*:\s*\[')


def feed_items(stream, chunk: int = 1 << 20) -> Iterator[dict]:
    """The ``cve`` objects of an NVD JSON 2.0 feed, one at a time. A yearly feed is some 300 MB of JSON; read
    whole it would take several GB of memory, so the array is decoded entry by entry as the text arrives."""
    reader = io.TextIOWrapper(stream, encoding="utf-8")
    try:
        yield from _decode(reader, chunk)
        # Read to the end, so that a digest taken over the stream covers all of it.
        while reader.read(chunk):
            pass
    finally:
        reader.detach()


def _decode(reader, chunk: int) -> Iterator[dict]:
    decoder = json.JSONDecoder()
    buffer, ended = "", False
    while True:
        more = reader.read(chunk)
        buffer += more
        found = _FEED_ARRAY.search(buffer)
        if found:
            position = found.end()
            break
        if not more:
            raise ValueError("not an NVD JSON 2.0 feed: no vulnerabilities array")
        buffer = buffer[-64:]
    while True:
        while position < len(buffer) and buffer[position] in " \t\r\n,":
            position += 1
        if position >= len(buffer) or buffer[position] != "]":
            try:
                if position >= len(buffer):
                    raise json.JSONDecodeError("need more", buffer, position)
                item, end = decoder.raw_decode(buffer, position)
            except json.JSONDecodeError:
                if ended:
                    raise ValueError("the feed ends inside an entry") from None
                more = reader.read(chunk)
                ended = not more
                buffer, position = buffer[position:] + more, 0
                continue
            yield item.get("cve") or {}
            position = end
            if position > chunk:
                buffer, position = buffer[position:], 0
            continue
        return


# ---- CPE ------------------------------------------------------------------------------------------------

def split_cpe(name: str) -> list[str]:
    """The fields of a CPE 2.3 formatted string, unescaped (``mysql_connector\\/j`` is ``mysql_connector/j``)."""
    fields, current, escaped = [], [], False
    for character in name:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(character)
    fields.append("".join(current))
    return fields


@dataclass(frozen=True)
class Match:
    """One vulnerable CPE match of a CVE record: a product and the versions of it that are affected."""
    vendor: str
    product: str
    version: str
    update: str
    target: str
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None
    # Vulnerable only together with another product (a configuration joined by AND: "running on").
    conditional: bool = False

    @property
    def cpe(self) -> str:
        return f"{self.vendor}:{self.product}"

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, False)}

    def covers(self, ecosystem: str, version: str) -> bool:
        if self.target.lower() in FOREIGN_TARGETS.get(ecosystem, ()):
            return False
        if self.version not in ("*", ""):
            if self.version == "-":
                return False
            stated = self.version if self.update in ("*", "-", "") else f"{self.version}-{self.update}"
            return compare(ecosystem, version, stated) == 0
        if self.start_including and compare(ecosystem, version, self.start_including) < 0:
            return False
        if self.start_excluding and compare(ecosystem, version, self.start_excluding) <= 0:
            return False
        if self.end_including and compare(ecosystem, version, self.end_including) > 0:
            return False
        if self.end_excluding and compare(ecosystem, version, self.end_excluding) >= 0:
            return False
        return True

    @property
    def start(self) -> str:
        """The version the match begins at, "" when it says none: all versions up to its end."""
        if self.version not in ("*", ""):
            return self.version
        return self.start_including or self.start_excluding or ""

    def describe(self) -> str:
        if self.version not in ("*", ""):
            return f"{self.version}" + ("" if self.update in ("*", "-", "") else f" {self.update}")
        bounds = [f">= {self.start_including}" if self.start_including else "",
                  f"> {self.start_excluding}" if self.start_excluding else "",
                  f"<= {self.end_including}" if self.end_including else "",
                  f"< {self.end_excluding}" if self.end_excluding else ""]
        text = ", ".join(b for b in bounds if b) or ALL_VERSIONS
        return text + (f" ({self.target})" if self.target not in ("*", "-", "") else "")


def range_text(description: str) -> str:
    """What :meth:`Match.describe` gave, which has words in it where it has no version."""
    if description == ALL_VERSIONS:
        return said(ALL_VERSIONS)
    if description.startswith(f"{ALL_VERSIONS} (") and description.endswith(")"):
        return said("{what} ({told})", what=said(ALL_VERSIONS), told=description[len(ALL_VERSIONS) + 2:-1])
    return description


def matches(cve: dict) -> list[Match]:
    """The vulnerable application CPEs of a record. Platforms in an AND configuration (an operating system the
    application runs on) are not vulnerable themselves and are left out; the application is marked as
    conditional."""
    # Keyed, not listed: a record for a whole product family has thousands of matches.
    out: dict[Match, None] = {}
    for configuration in cve.get("configurations") or []:
        joined = (configuration.get("operator") or "OR").upper() == "AND"
        for node in configuration.get("nodes") or []:
            if node.get("negate"):
                continue
            entries = node.get("cpeMatch") or []
            conditional = joined or ((node.get("operator") or "OR").upper() == "AND"
                                     and any(not entry.get("vulnerable") for entry in entries))
            for entry in entries:
                if not entry.get("vulnerable"):
                    continue
                fields = split_cpe(entry.get("criteria", ""))
                if len(fields) < 13 or fields[2] != "a":
                    continue
                match = Match(fields[3].lower(), fields[4].lower(), fields[5], fields[6], fields[10],
                              entry.get("versionStartIncluding"), entry.get("versionStartExcluding"),
                              entry.get("versionEndIncluding"), entry.get("versionEndExcluding"), conditional)
                out[match] = None
    return list(out)


# ---- records --------------------------------------------------------------------------------------------

def _english(entries: list[dict]) -> str:
    return next((e.get("value", "") for e in entries or [] if e.get("lang") == "en"), "")


def score(cve: dict) -> dict | None:
    """The CVSS rating NVD itself assigned where there is one (type Primary), else the CNA's; newest version
    first."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        rated = sorted(metrics.get(key) or [], key=lambda m: m.get("type") != "Primary")
        if rated:
            data = rated[0].get("cvssData") or {}
            severity = (data.get("baseSeverity") or rated[0].get("baseSeverity") or "").upper()
            return {"version": data.get("version"), "vector": data.get("vectorString"),
                    "score": data.get("baseScore"), "severity": severity or None,
                    "source": rated[0].get("source"), "type": rated[0].get("type")}
    return None


def _fix_refs(cve: dict) -> list[list]:
    """The commit and pull request references, beyond the references kept, each with whether NVD tagged it as the
    patch."""
    tagged: dict[str, bool] = {}
    for reference in cve.get("references") or []:
        url = reference.get("url") or ""
        if fixes.COMMIT.match(url) or fixes.PULL.match(url):
            tagged[url] = tagged.get(url, False) or "Patch" in (reference.get("tags") or [])
    return [[url, patch] for url, patch in tagged.items()]


def compact(cve: dict) -> dict:
    """What a candidate needs of a record, a tenth of its size."""
    tags = {t for entry in cve.get("cveTags") or [] for t in entry.get("tags") or []}
    cwes = sorted({d.get("value") for w in cve.get("weaknesses") or [] for d in w.get("description") or []
                   if (d.get("value") or "").startswith("CWE-")})
    return {
        "id": cve.get("id"), "status": cve.get("vulnStatus"), "published": cve.get("published"),
        "modified": cve.get("lastModified"), "disputed": "disputed" in tags,
        "description": _english(cve.get("descriptions")), "cvss": score(cve), "cwe": cwes,
        "kev_date_added": cve.get("cisaExploitAdd"),
        "references": list(dict.fromkeys(r["url"] for r in cve.get("references") or [] if r.get("url")))[
            :REFERENCES_KEPT],
        "fix_refs": _fix_refs(cve),
        "matches": [m.as_dict() for m in matches(cve)],
    }


def match_of(stored: dict) -> Match:
    return Match(**stored)


def cve_ids(record: dict) -> set[str]:
    """CVE ids an OSV record stands for: its own id or its aliases."""
    return {i for i in [record.get("id", ""), *record.get("aliases", [])] if i.startswith("CVE-")}


# ---- learning which CPE names a package ---------------------------------------------------------------

def project(ecosystem: str, name: str) -> str:
    """The publisher a package belongs to: a Maven groupId, an npm scope, or an unscoped npm package itself.
    Ends in the separator when it stands for several packages."""
    if ecosystem == "maven":
        return name.split(":", 1)[0] + ":"
    return name.split("/", 1)[0] + "/" if name.startswith("@") else name


def family(ecosystem: str, name: str) -> str:
    """A project together with its subprojects: a Maven groupId cut to its first three parts, so that
    Tomcat's embedded jars (org.apache.tomcat.embed) count as Tomcat's."""
    if ecosystem == "maven":
        return ".".join(name.split(":", 1)[0].split(".")[:3]) + ":"
    return project(ecosystem, name)


def _dicts(listed: object) -> list[dict]:
    return [one for one in listed if isinstance(one, dict)] if isinstance(listed, list) else []


def osv_affected(records: list[dict], ecosystem: str, name: str,
                 cve: str) -> tuple[list[tuple[str, str | None, bool]], set[str]]:
    """What the OSV records of one CVE say of one package: version intervals (introduced, end or None, end
    included) and the versions they list."""
    intervals, listed = [], set()
    for record in records:
        if cve not in cve_ids(record):
            continue
        for affected in _dicts(record.get("affected")):
            package = affected.get("package")
            if not isinstance(package, dict) or package.get("ecosystem") != vulns.OSV_ECOSYSTEM[ecosystem] or package.get("name") != name:
                continue
            listed |= {version for version in affected.get("versions") or [] if isinstance(version, str)}
            for found in _dicts(affected.get("ranges")):
                if found.get("type") in ("ECOSYSTEM", "SEMVER"):
                    intervals.extend(vulns.intervals(ecosystem, _dicts(found.get("events"))))
    return intervals, listed


GITHUB = "GitHub_M"     # the short name of GitHub as a CNA, which writes the advisories (GHSA) in OSV too


class Advised(NamedTuple):
    """What OSV's advisories of a CVE say of one package, all of them together."""
    intervals: list[tuple[str, str | None, bool]]
    listed: set[str]
    readable: bool = True       # whether each tells its versions in a form that can be read
    ids: tuple[str, ...] = ()
    title: str = ""
    severity: str = "UNKNOWN"

    def covers(self, ecosystem: str, version: str) -> bool:
        return _osv_covers(ecosystem, self.intervals, self.listed, version)


NOT_ADVISED = Advised([], set())


def _osv_covers(ecosystem: str, intervals, listed, version: str) -> bool:
    return version in listed or vulns.covers_version(ecosystem, intervals, version)


def _release(version: str | None) -> tuple:
    """The leading numbers of a version, trailing zeros dropped: 9.3.24.v20180605 and 9.3.24 are one release."""
    numbers = []
    for token in re.findall(r"\d+|[A-Za-z]+", version or ""):
        if not token.isdigit():
            break
        numbers.append(int(token))
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def _major(version: str | None) -> int | None:
    found = re.match(r"\D*(\d+)", version or "")
    return int(found.group(1)) if found else None


def _same_line(start: str | None, version: str) -> bool:
    """Whether a range begins on the version's own major line: one from an earlier line, or from the first version on, covers
    the version without anyone having said so of it."""
    return _major(start) is not None and _major(start) == _major(version)


def ranges_meet(ecosystem: str, intervals, listed, found: list[Match]) -> bool | None:
    """Whether OSV's account of a CVE for a package and NVD's for a CPE affect a version in common; None when
    either gives no versions. They meet on the same fix, however each spells it, or on a version either side
    names (a bound, a listed version) that both cover. Two ranges open at the bottom with different fixes do
    not meet: the early versions they share are what a product numbering its own releases shares as well."""
    found = [m for m in found if m.version != "-"]
    if not found or not (intervals or listed):
        return None
    stated = set(listed) | {v for start, end, _ in intervals for v in (start, end) if v and v != "0"}
    top = max((m for m in map(_major, stated) if m is not None), default=None)
    points, usable = set(stated), []
    for m in found:
        if m.version not in ("*", ""):
            points.add(m.version if m.update in ("*", "-", "") else f"{m.version}-{m.update}")
        points |= {v for v in (m.start_including, m.start_excluding, m.end_including, m.end_excluding) if v}
        # "Before 12.2.0.1.22" covers every early version of any package; it says nothing of a package two
        # major versions short of it (a suite that bundles a 2.x library numbers its own releases).
        end = m.end_excluding or m.end_including
        if m.version in ("*", "") and not (m.start_including or m.start_excluding) and end and top is not None \
                and (_major(end) or 0) > top + 1:
            continue
        usable.append(m)
    if any(m.version in ("*", "") and not any((m.start_including, m.start_excluding, m.end_including,
                                                m.end_excluding)) and m.covers(ecosystem, "0") for m in usable):
        return True  # NVD gives every version
    # The same fix on both sides ("before 4.1.125" and "fixed in 4.1.125.Final"), however each spells it.
    ends = {_release(end) for _, end, _ in intervals if end} - {()}
    if any(_release(m.end_excluding or m.end_including) in ends for m in usable):
        return True
    return any(_osv_covers(ecosystem, intervals, listed, p) and any(m.covers(ecosystem, p) for m in usable)
               for p in points)


@dataclass
class Link:
    """The evidence for a link between a package and a CPE, as counts of CVEs."""
    cpe: str
    shared: int  # the package's CVEs that carry the CPE
    package_cves: int  # the package's CVEs that NVD gives any CPE
    product_same_project: int  # the CPE's CVEs that OSV attributes to a package of the same project
    product_attributed: int  # the CPE's CVEs that OSV attributes to any package
    project_shared: int  # the project's CVEs that carry the CPE
    project_cves: int  # the project's CVEs that NVD gives any CPE
    learned_from: list[str]  # the newest of the package's CVEs that carry the CPE, OSV-attributed to it
    ranges_meet: int = 0  # of the package's CVEs that carry the CPE: where NVD's and OSV's versions overlap
    ranges_apart: int = 0  # ... and where they have no version in common
    packages: int = 0  # packages linked with the same CPE

    @property
    def single(self) -> bool:
        """Learned from one CVE of the package only: the weakest link there is."""
        return self.shared == 1

    def as_dict(self) -> dict:
        return {**asdict(self), "single_cve": self.single}


def _cve_order(ident: str) -> tuple:
    parts = ident.split("-")
    return (int(parts[1]), int(parts[2])) if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit() \
        else (0, 0)


class Linker:
    """Learns which CPE stands for a package, from the CVEs that OSV attributes to it and NVD gives a CPE.

    A CPE is linked with a package when

    1. it is on at least 30% of the package's CVEs, and on at least half as many as the package's most
       frequent CPE (one product can go by several names: Oracle has listed Connector/J under three);
    2. at least half of its CVEs that OSV attributes to any package belong to the package's project or a
       subproject of it: a product that bundles libraries collects the CVEs of many projects;
    3. it is on at least a quarter of the project's CVEs: a bundling product that shipped one module of a large
       project can carry most of that module's few CVEs, never most of the project's;
    4. on no fewer of those CVEs than not, NVD's versions for the CPE overlap OSV's for the package: a product
       that bundles the package numbers its own releases, which no version of the package falls in.
    """

    def __init__(self, db):
        self.db = db
        self._links: dict[tuple[str, str], dict[str, Link]] = {}
        self._apart: dict[tuple[str, str], list[str]] = {}
        self._products: dict[str, tuple[list[str], dict[str, set]]] = {}
        self._projects: dict[tuple[str, str], tuple[Counter, int]] = {}
        self._records: dict[str, dict | None] = {}
        self._modules: dict[str, dict[str, str]] = {}

    def record(self, ident: str) -> dict | None:
        if ident not in self._records:
            self._records[ident] = self.db.nvd_record(ident)
        return self._records[ident]

    def product(self, cpe: str) -> tuple[list[str], dict[str, set]]:
        """The CPE's CVE ids, and the packages (ecosystem, name) OSV attributes each of them to."""
        if cpe not in self._products:
            ids = self.db.nvd_ids(cpe)
            self._products[cpe] = (ids, self.db.osv_attribution(ids))
        return self._products[cpe]

    def _counts(self, cves) -> tuple[Counter, int]:
        cpes = self.db.nvd_cpes(cves)
        return Counter(q for c in cpes for q in cpes[c]), len(cpes)

    def _project(self, ecosystem: str, key: str) -> tuple[Counter, int]:
        if (ecosystem, key) not in self._projects:
            self._projects[(ecosystem, key)] = self._counts(self.db.osv_project_cves(ecosystem, key))
        return self._projects[(ecosystem, key)]

    def links(self, ecosystem: str, name: str) -> dict[str, Link]:
        if (ecosystem, name) in self._links:
            return self._links[(ecosystem, name)]
        cpes = self.db.nvd_cpes(self.db.osv_cves(ecosystem, name))
        counts, total = Counter(q for c in cpes for q in cpes[c]), len(cpes)
        top = max(counts.values(), default=0)
        own, home = project(ecosystem, name), family(ecosystem, name)
        found, apart, records = {}, [], None
        for cpe, shared in sorted(counts.items()):
            if shared < PACKAGE_SHARE * total or shared < TOP_SHARE * top:
                continue
            ids, attributed = self.product(cpe)
            named = [c for c in ids if attributed.get(c)]
            same = sum(1 for c in named if any(e == ecosystem and family(e, n) == home for e, n in attributed[c]))
            if not named or same < PRODUCT_SHARE * len(named):
                continue
            in_project, project_total = self._project(ecosystem, own)
            if in_project[cpe] < PROJECT_SHARE * project_total:
                continue
            carrying = sorted((c for c in cpes if cpe in cpes[c]), key=_cve_order)
            if records is None:
                records = self.db.osv_records(ecosystem, name)
            meet = Counter(ranges_meet(ecosystem, *osv_affected(records, ecosystem, name, c),
                                       [m for m in map(match_of, (self.record(c) or {}).get("matches", []))
                                        if m.cpe == cpe]) for c in carrying)
            if meet[False] > meet[True]:
                apart.append(cpe)
                continue
            found[cpe] = Link(cpe, shared, total, same, len(named), in_project[cpe], project_total,
                              carrying[-LEARNED_FROM_KEPT:][::-1], ranges_meet=meet[True], ranges_apart=meet[False])
        self._links[(ecosystem, name)], self._apart[(ecosystem, name)] = found, apart
        return found

    def apart(self, ecosystem: str, name: str) -> list[str]:
        """CPEs that met the first three conditions for the package but whose versions never meet its own."""
        self.links(ecosystem, name)
        return self._apart[(ecosystem, name)]

    def packages(self, ecosystem: str, cpe: str) -> int:
        """How many packages the CPE is linked with: a product's CPE stands for all of its modules."""
        ids, attributed = self.product(cpe)
        names = sorted({n for c in ids for e, n in attributed.get(c, ()) if e == ecosystem})
        return sum(1 for n in names if cpe in self.links(ecosystem, n))

    def modules(self, home: str) -> dict[str, str]:
        """artifactId -> groupId of the Maven packages of a family (see :func:`family`) that OSV has advisories for."""
        if home not in self._modules:
            base = home[:-1]
            names = self.db.osv_names("maven", base + ":") + self.db.osv_names("maven", base + ".")
            self._modules[home] = {n.split(":", 1)[1]: n.split(":", 1)[0] for n in names
                                   if ":" in n and family("maven", n) == home}
        return self._modules[home]


# ---- what a record's text names -------------------------------------------------------------------------

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
# groupId:artifactId, the way some CNAs name the one module of a project a record is about.
_COORDINATE = re.compile(r"(?<![\w.:/-])([a-z][\w-]*(?:\.[\w-]+)+):([A-Za-z][\w.-]*[A-Za-z0-9])(?![\w:])")
# A module is published in several builds, told apart by a suffix: bcpkix-jdk18on and bcpkix-fips are both bcpkix.
_BUILD = re.compile(r"(?:-(?:fips|jdk\d+(?:on|to\d+)?|lts\d+on|jre\d+))+$")
_ARTIFACT = re.compile(r"(?<![\w./:@-])([a-z][a-z0-9]*(?:[-_.][a-z0-9]+)+)(?![\w-])")
# The Scala version that a module was built for: kafka_2.13.
_SCALA_BUILD = re.compile(r"_[23](?:\.\d+)*$")
# The folder of a module in the project's repository, which is most often named like it: the flaw is in
# aws-android-sdk-core/src/main/java/com/amazonaws/util/XpathUtils.java.
_MODULE_FOLDER = re.compile(r"(?<![\w.-])([A-Za-z][\w.-]*)/src/main/")
_QUALIFIED_CLASS = re.compile(r"(?<![\w.$/])((?:[a-z_][a-z0-9_]*\.){2,}[A-Z][\w$]*)")
_WORD = re.compile(r"(?<![\w.$])([A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*)(?![\w$])")
# A name followed by one of its members (HTTP2Flusher.terminated, Parser.parse()): a class, however short.
_MEMBER = re.compile(r"(?<![\w.$])([A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*)\.([A-Za-z_]\w*)(\()?")
_HUMP = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_LANGUAGES = {
    "Java": r"\bJava\b(?!\s*Script|\s?ME\b)|\bJVM\b|Connector/J\b",
    "Java ME": r"\bJava\s?ME\b",
    "Kotlin": r"\bKotlin\b", "Scala": r"\bScala\b", "Groovy": r"\bGroovy\b",
    "JavaScript": r"\bJavaScript\b|\bTypeScript\b|\bJS\b",
    "Node.js": r"\bNode\.?js\b|Connector/Node\.js",
    "Go": r"\bGo\b|\bgolang\b", "C++": r"C\+\+", "C#": r"C#", ".NET": r"\.NET\b|Connector/NET\b",
    "C": r"\bc_glib\b|\bC/GLib\b|Connector/C\b(?!\+)|Connector/ODBC\b|\bC (?:client|cli|library|bindings?|API)\b",
    "D": r"\bD (?:lang(?:uage)?|bindings?)\b",
    "Python": r"\bPython\b", "Ruby": r"\bRuby\b", "Rust": r"\bRust\b", "PHP": r"\bPHP\b", "Perl": r"\bPerl\b",
    "Haskell": r"\bHaskell\b", "Erlang": r"\bErlang\b", "Lua": r"\bLua\b", "Swift": r"\bSwift\b",
    "Dart": r"\bDart\b", "Delphi": r"\bDelphi\b",
}
_LANGUAGE_PATTERNS = {label: re.compile(pattern) for label, pattern in _LANGUAGES.items()}
# Where bindings are named, a name in lower case is a language all the same (Apache Thrift's "go bindings").
_LANGUAGE_PATTERNS_ANY_CASE = {label: re.compile(pattern, re.I) for label, pattern in _LANGUAGES.items()}
_BINDINGS = re.compile(r"\bbindings\b", re.I)
# What a list of bindings cannot reach back past: a sentence, or the "in" of "vulnerability in Apache Thrift ...".
_CLAUSE = re.compile(r"\.\s|[;:\n]|\b(?:in|of|for|with|from|by)\s", re.I)
BINDINGS_REACH = 120
# A package's own languages, and the ones that say nothing about a binding when named (a cross-site scripting
# record of a Java library speaks of JavaScript): JavaScript named as bindings still does.
OWN_LANGUAGES = {"maven": {"Java", "Kotlin", "Scala", "Groovy"}, "npm": {"JavaScript", "Node.js"}}
NEUTRAL_LANGUAGES = {"maven": {"JavaScript", "Node.js"}, "npm": set()}
CLASS_WORD_HUMPS = 3


def module_of(artifact: str) -> str:
    """An artifactId without the build it names."""
    return _BUILD.sub("", artifact) or artifact


def speaks_for(named: set[str], name: str) -> bool:
    """Whether a record that names these modules (``groupId:artifactId``) speaks for a package: one of them is
    a build of it, or names a module the package's own name begins with (bc-fips, the provider of the FIPS
    edition, for bcprov). A near miss keeps a module rather than leaving it out."""
    own = module_of(name.split(":", 1)[-1])
    return any(own.startswith(module_of(m.split(":", 1)[-1])) for m in named)


def _humps(word: str) -> int:
    """Words a camel-case name is made of: IESEngine has two, UrlFilenameViewController four."""
    return sum(1 for part in _HUMP.findall(word) if not part.isdigit())


def _bound_languages(text: str) -> list[str]:
    """The languages a text names bindings of, in any case: "Thrift nodejs and D lang bindings"."""
    found = []
    for match in _BINDINGS.finditer(text):
        reach = max(0, match.start() - BINDINGS_REACH)
        start = max((c.end() for c in _CLAUSE.finditer(text, reach, match.start())), default=reach)
        phrase = text[start:match.end()]
        found += [label for label, pattern in _LANGUAGE_PATTERNS_ANY_CASE.items() if pattern.search(phrase)]
    return list(dict.fromkeys(found))



@dataclass(frozen=True)
class Naming:
    """What a record's description names: Maven modules, languages, Java classes, other CVEs. ``builds`` are
    artifactIds named with a build (bcpkix-fips), or as the folder of a source file, and no groupId: whose they are is up
    to the family at hand."""
    modules: tuple[str, ...]
    builds: tuple[str, ...]
    languages: tuple[str, ...]
    classes: tuple[str, ...]
    cves: frozenset
    # Names known to be classes, by a member named after them or by a fix that changed a class of that name: missing
    # from a jar, one of two words counts as well.
    confirmed: tuple[str, ...] = ()
    # Languages named as bindings: never neutral (Apache Thrift's "all JS bindings").
    bound: tuple[str, ...] = ()
    # Of the classes, the Java platform's: a jar that lacks one lacks nothing.
    platform: frozenset[str] = frozenset()

    @classmethod
    def of(cls, record: dict | None, is_class=None, fixed: Iterable[str] = ()) -> "Naming":
        """``is_class``: whether a word is the simple name of a class in some jar at hand, which makes a
        two-word name (CertificatePinner) count; without it only longer names do. ``fixed``: the classes the
        record's fix changed, which make a two-word name count too (MqttEncoder, when no jar at hand has it)."""
        text = (record or {}).get("description") or ""
        modules = tuple(dict.fromkeys(f"{g}:{a}" for g, a in _COORDINATE.findall(text)))
        builds = tuple(dict.fromkeys([a for a in _ARTIFACT.findall(text) if module_of(a) != a] + _MODULE_FOLDER.findall(text)))
        bound = _bound_languages(text)
        languages = tuple(dict.fromkeys(
            [label for label, pattern in _LANGUAGE_PATTERNS.items() if pattern.search(text)] + bound))
        qualified = list(dict.fromkeys(_QUALIFIED_CLASS.findall(text)))
        tails = {q.rsplit(".", 1)[1] for q in qualified}
        # A member of 2-4 letters is more often a domain or a file type (Node.js, Socket.IO) than a field; a Java
        # source file (UserController.java) is a class's.
        referenced = {w for w, member, call in _MEMBER.findall(text)
                      if call or len(member) >= 5 or any(c.isupper() for c in member) or member == "java"}
        changed = {f.rsplit(".", 1)[-1] for f in fixed}
        referenced |= changed
        # A bare word counts when it reads as a class name (UrlFilenameViewController), or when it is one in a
        # jar at hand, or is followed by a member; WebFlux or GitHub could as well be a product or a concept.
        words = [w for w in dict.fromkeys(_WORD.findall(text)) if w not in tails and (
                 _humps(w) >= CLASS_WORD_HUMPS or _humps(w) == 2 and (
                     w in referenced or is_class is not None and is_class(w)))]
        return cls(modules, builds, languages, tuple(qualified + words),
                   frozenset(_CVE.findall(text)) - {(record or {}).get("id")},
                   tuple(w for w in words if w in referenced), tuple(bound),
                   frozenset(n for n in qualified + words if n not in changed and _is_platform(n)))

    def modules_of(self, ecosystem: str, home: str, group_of=None) -> set[str]:
        """The modules named that belong to a family: the record is about those, not the family's others.
        ``group_of(artifact)``: the groupId of the family's module by that artifactId or another build of it, None
        when the family has no such module; builds are read only with it."""
        if ecosystem != "maven":
            return set()
        named = {m for m in self.modules if family(ecosystem, m) == home}
        if group_of:
            named |= {f"{group}:{a}" for a in self.builds for group in [group_of(a)] if group}
        return named

    def other_language_only(self, ecosystem: str) -> bool:
        named = set(self.languages) - NEUTRAL_LANGUAGES.get(ecosystem, set()) | set(self.bound)
        own = OWN_LANGUAGES.get(ecosystem, set())
        return bool(named) and not named & own

    def placed(self, classes: set[str] | None, unsure: set[str] = frozenset()) -> tuple[list[str] | None,
                                                                                      list[str] | None]:
        """(named classes the jar holds, named classes it does not); None for both when its entries are
        unknown. ``unsure``: entries it may or may not hold (a shaded library's, see scan._Listings). A relocated
        (shaded) copy of a class counts as held, and the case of a name is not trusted. The classes it does not
        hold are none when it holds, or may hold, any of them: a record names the classes a flaw goes through too."""
        if classes is None:
            return None, None
        own, maybe = _class_index(classes), _class_index(unsure)
        held, missing, may_hold = [], [], False
        for name in self.classes:
            # A two-word name missing from the jar says little: WebFlux is a product; unless it is known to be a class
            # (``confirmed``).
            if _holds(own, name):
                held.append(name)
            elif _holds(maybe, name):
                may_hold = True
            elif name in self.platform:
                continue
            elif "." in name or _humps(name) >= CLASS_WORD_HUMPS or name in self.confirmed:
                missing.append(name)
        return held, [] if held or may_hold else missing


@functools.cache
def _platform_simple_names() -> frozenset[str]:
    return frozenset(name.rsplit("/", 1)[-1].lower() for name in java_classes())


def _is_platform(name: str) -> bool:
    """Whether a name is a class of the Java platform: one that is written with its package only by the whole name, as
    com.acme.OutOfMemoryError is somebody's own."""
    if "." in name:
        return name.startswith(JAVA_SE_PACKAGES) or name.replace(".", "/") in java_classes()
    known, lowered = _platform_simple_names(), name.lower()
    # A record writes OutOfMemoryException for the OutOfMemoryError that a flaw ends in.
    return lowered in known or lowered.endswith("exception") and lowered[:-len("exception")] + "error" in known


def _class_index(entries: set[str]) -> tuple[set[str], set[str]]:
    # Records misspell the case now and then (UrlFileNameViewController).
    lowered = {e.lower() for e in entries}
    return lowered, {part for entry in lowered for part in entry.rsplit("/", 1)[-1][:-len(".class")].split("$")}


def _holds(index: tuple[set[str], set[str]], name: str) -> bool:
    lowered, simple = index
    if "." in name:
        path = name.replace(".", "/").lower() + ".class"
        return any(e == path or e.endswith("/" + path) for e in lowered)
    return name.lower() in simple


def _file_index(entries: set[str]) -> dict[str, list[str]]:
    """A jar's class files (given lowercase) by their name and each part of it (Outer and Inner of Outer$Inner)."""
    # Lists, and the entries themselves: the jars of a large delivery hold some 100,000 classes.
    index: dict[str, list[str]] = {}
    for entry in entries:
        stem = entry.rsplit("/", 1)[-1][:-len(".class")]
        index.setdefault(stem, []).append(entry)
        if "$" in stem:
            for key in set(stem.split("$")):
                index.setdefault(key, []).append(entry)
    return index


def _code_roots(classes: list[str]) -> set[str]:
    """The folders that tell the project of qualified classes: the first three parts of the package (org/jboss/netty/),
    or all of it when shorter (org/xnio/)."""
    return {"/".join(name.split(".")[:-1][:3]) + "/" for name in classes if "." in name}


def _folder_runs(entries: set[str]) -> set[str]:
    """Each run of one to three folders in a jar's entry paths (org/, org/xnio/, xnio/nio/...): a project's folders
    wherever they are, also relocated (shaded) below others."""
    runs = set()
    for folder in {e.rsplit("/", 1)[0] for e in entries if "/" in e}:
        parts = folder.split("/")
        for start in range(len(parts)):
            for size in (1, 2, 3):
                if start + size <= len(parts):
                    runs.add("/".join(parts[start:start + size]) + "/")
    return runs


def _is_fips(name: str) -> bool:
    return "fips" in name.split(":", 1)[-1].split("-")


def _why_unread(answers: list) -> str:
    """Why a module's jar or POM told nothing, from what reading each of them gave."""
    for kind, why in ((OfflineMiss, "offline"), (Withheld, "name_not_sent"), (Unreadable, "unreadable"), (NetError, "failed")):
        if any(isinstance(answer, kind) for answer in answers):
            return why
    return "not_published" if None in answers else "jar_not_opened"


def _files_at(path: str, index: dict[str, list[str]]) -> set[str]:
    """The class files of an index at a path (lowercase), also below a folder it was relocated (shaded) into."""
    return {e for e in index.get(path.rsplit("/", 1)[-1][:-len(".class")], ()) if e == path or e.endswith("/" + path)}


def _files_of(name: str, index: dict[str, list[str]]) -> set[str]:
    """The class files of an index that are a class a record names: a plain name by name, a qualified one by path."""
    if "." in name:
        return _files_at(name.replace(".", "/").lower() + ".class", index)
    return set(index.get(name.lower(), ()))


NOT_LOOKED_FOR = coded("not-in-python", "candidates are looked for in Java and npm packages, not in Python ones")


# ---- candidates -----------------------------------------------------------------------------------------

def not_looked_for(db, ecosystem: str, datasets: dict[str, str]) -> str | None:
    """Why there are no candidates for the packages of an ecosystem, if so."""
    return NOT_LOOKED_FOR if ecosystem == "pypi" else db.cve_index_missing(datasets.get(ecosystem))


def attach(db, items: list[dict], vulnerabilities: dict, kev_dates: dict, datasets: dict[str, str],
           reason: str | None, listings=None, moved_to=None, jar_entries=None,
           packaging=None, parent_of=None, unplaced_advisories: dict | None = None) -> tuple[dict, dict, dict]:
    """(candidates by CVE id, links by purl, summary). ``datasets``: ecosystem -> its OSV dataset name;
    ``reason``: why candidates cannot be looked for at all, if so; ``listings``: the jar entries at hand, with
    ``of(item)`` (the class entries of the jar holding an item, None when unknown), ``has_class(name)`` and,
    optionally, ``unsure(item)`` (entries it may or may not hold); ``moved_to(name)``: where the latest POM of a
    Maven artifact relocates it, as (new name, which POM says so), or None; ``jar_entries(name, version)``: the
    entries of the jar a Maven artifact publishes at a version, None when it publishes none;
    ``packaging(name, version)``: the packaging its POM declares, None when no repository has the POM. All three
    raise NetError when they cannot be read. ``parent_of(name, version)``: the (name, version) of the parent that a Maven
    artifact's POM states, None when it states none, False when no POM of it is at hand. ``unplaced_advisories``: is given
    the CVEs of a delivered library's project that nothing places on one of its modules, those ``listed`` and those
    ``not_listed`` (see :mod:`binwitness.unplaced`)."""
    if reason:
        return {}, {}, {"checked": False, "not_checked": reason}
    linker = Linker(db)
    table, links_of = {}, {}
    linked = without = 0
    not_checked: Counter = Counter()
    left_out: Counter = Counter()
    refused: set = set()
    packages: dict[tuple[str, str], int] = {}
    namings: dict[str, Naming] = {}
    # Every build of a module, by family: a record that names one reaches the others.
    by_module: dict[tuple[str, str], list[dict]] = {}
    at_hand: dict[str, dict[str, str]] = {}
    for item in items:
        if item["ecosystem"] == "maven" and ":" in item["name"]:
            home = family("maven", item["name"])
            group, artifact = item["name"].split(":", 1)
            by_module.setdefault((home, module_of(artifact)), []).append(item)
            at_hand.setdefault(home, {})[artifact] = group
    named_modules: set = set()
    groups: dict[str, Callable[[str], str | None]] = {}
    named_in: dict[tuple[str, str], set[str]] = {}
    advisory_in: dict[tuple[str, str], set[str]] = {}

    held: dict[str, tuple[set | None, set]] = {}
    named_items = {item["purl"]: item for item in items}

    cna_bodies: dict[str, dict | None] = {}

    def cna_record(ident: str) -> dict | None:
        if ident not in cna_bodies:
            cna_bodies[ident] = db.cna_records([ident]).get(ident) if db.has("cvelist") else None
        return cna_bodies[ident]

    def naming(ident: str) -> Naming:
        if ident not in namings:
            is_class = listings.has_class if listings else None
            fixed = (db.fix_of(ident) or {}).get("classes", [])
            record = linker.record(ident)
            if record is not None:
                namings[ident] = Naming.of(record, is_class, fixed)
            else:
                # NVD has no text of it yet: the CNA's, with the classes its program files name.
                own = cna_record(ident) or {}
                facts = Naming.of(own, is_class, fixed)
                files = [c for c in cna.program_classes(own.get("affected") or []) if c not in facts.classes]
                namings[ident] = replace(facts, classes=facts.classes + tuple(files))
        return namings[ident]

    def group_of(home: str):
        """Finds the groupId of a family's module by artifactId, or by another build of it: among the packages OSV
        has advisories for, the jars at hand and, when installed, the hash index of Maven Central."""
        if home not in groups:
            known = {**linker.modules(home), **at_hand.get(home, {})}
            builds = {module_of(a): g for a, g in sorted(known.items())}
            groups[home] = lambda a: known.get(a) or builds.get(module_of(a)) or next(
                (g for g in db.maven_groups(a) if family("maven", f"{g}:{a}") == home), None)
        return groups[home]

    def modules_named(ident: str, ecosystem: str, home: str) -> set[str]:
        if (ident, home) not in named_in:
            named_in[(ident, home)] = naming(ident).modules_of(ecosystem, home, group_of(home))
        return named_in[(ident, home)]

    def advisory_named(ident: str, ecosystem: str, home: str) -> set[str]:
        """The family's modules that the vendor's own advisory names. A vendor may name the module a feature is
        used through rather than the shared one the flaw is in: they reach those modules, and only flag the
        others."""
        if (ident, home) not in advisory_in:
            modules = (db.advisory_modules(ident) or []) if ecosystem == "maven" else []
            advisory_in[(ident, home)] = {m for m in modules if family("maven", m) == home}
        return advisory_in[(ident, home)]

    def entries(item: dict) -> tuple[set | None, set]:
        if item["purl"] not in held:
            unsure = getattr(listings, "unsure", None)
            held[item["purl"]] = (listings.of(item), unsure(item) if unsure else set()) if listings else (None, set())
        return held[item["purl"]]

    def placed(ident: str, item: dict) -> tuple[list | None, list | None]:
        facts = naming(ident)
        return facts.placed(*entries(item)) if facts.classes else ([], [])

    def lacks_the_named(ident: str, item: dict) -> bool:
        """Whether the jar is known to lack the classes the record names. A name that is not known to be a class of the project
        does not count against a jar with all that the fix changed: records name the classes an exploit uses
        (org.apache.xbean.propertyeditor.JndiConverter for jackson-databind), or many at once (MessageBodyReaders)."""
        missing = placed(ident, item)[1]
        if not missing or set(missing) & set(naming(ident).confirmed):
            return bool(missing)
        reaching = commits_reaching(ident, item)
        return not reaching or any(lacking for _, lacking in reaching)

    def commits_reaching(ident: str, item: dict) -> list[tuple[set[str], set[str]]]:
        """(classes the jar holds, classes it lacks) for each commit that fixes no other CVE and changed a class the jar holds. One
        that changed none is of another line of the project (Tomcat 7's org.apache.naming.resources), or of another module."""
        inside = entries(item)[0]
        return [(held, classes - held) for classes in db.fixed_alone(ident) if (held := {*(fixes.held(sorted(classes), inside) or ())})]

    def hit_of(ident: str, cpe: str, ecosystem: str, version: str) -> Match | None:
        covering = (m for m in map(match_of, (linker.record(ident) or {}).get("matches", []))
                    if m.cpe == cpe and m.covers(ecosystem, version))
        return min(covering, key=lambda match: (match.conditional, not match.start), default=None)

    def add(ident: str, item: dict, cpe: str, hit: Match, basis: str, single: bool):
        entry = table.get(ident) or table.setdefault(ident, as_candidate(linker.record(ident), kev_dates))
        entry["affects"].setdefault(item["purl"], {"cpe": cpe, "versions": hit.describe(),
                                                   "conditional": hit.conditional, "basis": basis,
                                                   "single_cve_link": single, "versions_from": "nvd",
                                                   "below_listed_lines": False, "cna_product": "",
                                                   "_start": hit.start})

    # An artifact relocated to new coordinates is the same library published on under them: a CPE learned for
    # either stands for both (mysql:mysql-connector-java and com.mysql:mysql-connector-j, whose few CVEs of its own
    # teach none). Only the old coordinate's POM says so, and a POM is read for a package OSV knows by the same
    # artifactId under another groupId, or by one that differs in the end of its last word, and only when one of the
    # two has a CPE the other lacks.
    relocations: dict[str, tuple[str, str] | None] = {}
    relocations_unread: set[str] = set()
    similar: dict | None = None

    def relocated(name: str) -> tuple[str, str] | None:
        if name not in relocations:
            try:
                relocations[name] = moved_to(name)
            except NetError:
                relocations[name], _ = None, relocations_unread.add(name)
        return relocations[name]

    def others_of(item: dict, own: dict[str, Link]) -> list[tuple[str, dict[str, Link]]]:
        """The packages that may be the item's artifact at other coordinates and have a CPE it lacks, with their
        links."""
        nonlocal similar
        if similar is None:
            similar = {}
            for other in db.osv_packages("maven"):
                if ":" in other:
                    artifact = other.split(":", 1)[1]
                    similar.setdefault(artifact, []).append(other)
                    if "-" in artifact:
                        similar.setdefault(("stem", artifact.rsplit("-", 1)[0]), []).append(other)
        artifact = item["name"].split(":", 1)[1]
        last = artifact.rsplit("-", 1)[-1]
        others = similar.get(artifact, [])
        if "-" in artifact:
            for other in similar.get(("stem", artifact.rsplit("-", 1)[0]), []):
                word = other.split(":", 1)[1].rsplit("-", 1)[-1]
                if word != last and (word.startswith(last) or last.startswith(word)):
                    others = [*others, other]
        return [(other, theirs) for other in sorted(set(others) - {item["name"]})
                if set(theirs := linker.links("maven", other)) - set(own)]

    def moves(item: dict, own: dict[str, Link]) -> dict[str, tuple[Link, str, str]]:
        """CPEs learned for coordinates relocated to or from the item's: cpe -> (link, those coordinates, the POM
        that relocates them)."""
        found = {}
        for other, theirs in others_of(item, own):
            moved = relocated(other)
            if not (moved and moved[0] == item["name"]):
                moved = relocated(item["name"])
                if not (moved and moved[0] == other):
                    continue
            found |= {cpe: (link, other, moved[1]) for cpe, link in theirs.items() if cpe not in own and cpe not in found}
        return found

    def movable(item: dict) -> bool:
        return bool(moved_to) and item["ecosystem"] == "maven" and ":" in item["name"] and bool(item["version"])

    if moved_to and not db.cve_index_missing(datasets.get("maven")):
        # The POMs are read a few at a time, the others' first and then the items' own where needed: one at a
        # time, the 40 of a delivery of 1,100 jars made its scan 100 s longer.
        pending = [(item, others_of(item, linker.links("maven", item["name"]))) for item in items if movable(item)]
        map_parallel(relocated, sorted({other for _, others in pending for other, _ in others}), RELOCATION_READERS)
        map_parallel(relocated, sorted({item["name"] for item, others in pending
                                        if any((relocations[other] or ("",))[0] != item["name"] for other, _ in others)}),
                     RELOCATION_READERS)

    # OSV often attributes a CVE to another coordinate of the project only: the release as a whole, a POM or a
    # distribution that has no jar (org.apache.tomcat:tomcat), or the module the flaw is in when the delivery holds a
    # jar that bundles it (tomcat-catalina's classes in tomcat-embed-core). Such a CVE reaches a component of the
    # family through the CPE linked with it, when the advisory lists the component's version for that coordinate.
    advised_versions: dict[tuple[str, str], dict[str, Advised]] = {}
    leads: dict[tuple[str, str, str], dict[str, tuple[dict, str, Link | None, list[str]]]] = {}

    def advised(name: str, ident: str, ecosystem: str = "maven") -> Advised:
        # What the records say of the package, not the records: a family's advisories, held whole, are tens of MB.
        if (ecosystem, name) not in advised_versions:
            by_cve: dict[str, list[dict]] = {}
            for record in db.osv_records(ecosystem, name):
                for cve in cve_ids(record):
                    by_cve.setdefault(cve, []).append(record)
            advised_versions[(ecosystem, name)] = {
                cve: Advised(*osv_affected(found, ecosystem, name, cve),
                             not vulns.unreadable_records(found, ecosystem, name),
                             tuple(r["id"] for r in found), next((s for r in found if (s := r.get("summary"))), ""),
                             min((vulns.severity(r)[0] for r in found), key=SEVERITIES.index))
                for cve, found in by_cve.items()}
        return advised_versions[(ecosystem, name)].get(ident) or NOT_ADVISED

    def osv_versions(names: list[str], ident: str, ecosystem: str = "maven") -> list[cna.Range]:
        return [cna.Range("" if start == "0" else start, end, inclusive)
                for name in names for start, end, inclusive in advised(name, ident, ecosystem).intervals]

    def siblings(ident: str, item: dict, attributed: set) -> list[str]:
        """The packages of the item's family OSV attributes the CVE to whose advisory lists the item's version;
        none when OSV attributes it to a build of the item's own module, which is a judgement on it."""
        if item["ecosystem"] != "maven" or ":" not in item["name"]:
            return []
        home, module = family("maven", item["name"]), module_of(item["name"].split(":", 1)[1])
        kin = sorted(n for e, n in attributed if e == "maven" and ":" in n and family("maven", n) == home)
        if any(module_of(n.split(":", 1)[1]) == module for n in kin):
            return []
        return [n for n in kin if item["version"] in advised(n, ident).listed]

    # A coordinate read from a repository URL counts for a package known to exist: OSV or the hash index knows it,
    # or a jar here is its published artifact (an online scan finds that out without the index); not one that
    # merely says so in its pom.properties.
    published = {i["name"] for i in items if i["ecosystem"] == "maven" and i.get("confidence") in ("exact", "content")}

    def known(name: str) -> bool:
        return name in published or db.known_package(name)

    differing: set[tuple[str, str]] = set()

    def osv_tells_better(ident: str, own: Advised, hits: list[Match], version: str, ecosystem: str) -> bool:
        """Whether OSV's advisory, which does not cover the version, tells better than NVD where the flaw is on the version's major
        line: GitHub published the record as well, so that it is no second opinion, and the advisory

        - begins later on that line, and NVD's range just with the line (axios 1.0.0 for a flaw of the HTTP/2 that came with
          1.13.0), or
        - ends on that line by then, and NVD's range begins before that end: ws 5.2.3 has the fix, and NVD knows that of 6.2.2
          alone. A range that begins after the end is of another branch (postgresql 42.4 beside 42.2.27)."""
        starts = [m.start for m in hits if _same_line(m.start, version)]
        begins_later = starts and all(len(_release(start)) <= 1 for start in starts) \
            and any(_same_line(start, version) and vulns.compare(ecosystem, start, version) > 0 for start, *_ in own.intervals)
        ends_earlier = any(end and _same_line(end, version) and vulns.compare(ecosystem, end, version) <= 0
                           and any(vulns.compare(ecosystem, m.start or "0", end) < 0 for m in hits) for _, end, _ in own.intervals)
        return bool(begins_later or ends_earlier) and db.cna_meta([ident]).get(ident, ("",))[0] == GITHUB

    def add_where_osv_differs(ident: str, item: dict, cpe: str, link: Link):
        """A CVE OSV attributes to the item's own package for other versions, and NVD for the item's too. OSV is right more
        often, so it is a candidate only where NVD's range is of the item's own major line, or the vendor's record says
        itself that the version is affected, and where that record does not say that it is not."""
        ecosystem, name, version = item["ecosystem"], item["name"], item["version"]
        hits = [m for m in map(match_of, (linker.record(ident) or {}).get("matches", []))
                if m.cpe == cpe and m.covers(ecosystem, version)]
        own = advised(name, ident, ecosystem) if hits else NOT_ADVISED
        # Without an advisory left (withdrawn ones are left out), OSV has judged that the package is not affected.
        if not (own.intervals or own.listed) or own.covers(ecosystem, version):
            return
        differing.add((ident, item["purl"]))
        hits = sorted((m for m in hits if not m.conditional), key=lambda m: not _same_line(m.start, version))
        if osv_tells_better(ident, own, hits, version, ecosystem):
            return
        vendors = cna.entries_about(cna_record(ident), cpe, name, known) if hits and own.readable else []
        stated = {cna.stated_status(e, version, ecosystem) for e in vendors}
        if not hits or not own.readable or "unaffected" in stated \
                or not (_same_line(hits[0].start, version) or "affected" in stated):
            return
        add(ident, item, cpe, hits[0], "ranges_differ", link.single)
        table[ident]["affects"][item["purl"]] |= {
            "osv_versions": cna.describe_ranges(osv_versions([name], ident, ecosystem)) or ", ".join(sorted(own.listed)),
            "cna_versions": cna.describe(vendors)}

    item_links: dict[str, dict[str, Link]] = {}
    shared_links: dict[str, dict[str, tuple[str, str]]] = {}
    for item in items:
        ecosystem = item["ecosystem"]
        if problem := not_looked_for(db, ecosystem, datasets):
            not_checked[problem] += 1
            continue
        links = linker.links(ecosystem, item["name"])
        if movable(item):
            shared = moves(item, links)
            if shared:
                links = {**links, **{cpe: link for cpe, (link, _, _) in shared.items()}}
                shared_links[item["purl"]] = {cpe: (other, by) for cpe, (_, other, by) in shared.items()}
        item_links[item["purl"]] = links
        refused |= {(ecosystem, item["name"], cpe) for cpe in linker.apart(ecosystem, item["name"])}
        if not links or not item["version"]:
            without += 1
            continue
        linked += 1
        for link in links.values():
            if (ecosystem, link.cpe) not in packages:
                packages[(ecosystem, link.cpe)] = linker.packages(ecosystem, link.cpe)
            link.packages = packages[(ecosystem, link.cpe)]
        moved = shared_links.get(item["purl"], {})
        links_of[item["purl"]] = {cpe: link.as_dict() | ({"learned_for": moved[cpe][0], "relocated_by": moved[cpe][1]}
                                                         if cpe in moved else {}) for cpe, link in links.items()}
        own = _own_ids(item, vulnerabilities)
        home = family(ecosystem, item["name"])
        for cpe, link in links.items():
            ids, attributed = linker.product(cpe)
            for ident in ids:
                if ident in own:
                    continue
                if attributed.get(ident):
                    if (ecosystem, item["name"]) in attributed[ident]:
                        add_where_osv_differs(ident, item, cpe, link)
                        continue
                    kin = siblings(ident, item, attributed[ident])
                    if kin:
                        leads.setdefault((ident, home, item["version"]), {}).setdefault(
                            item["purl"], (item, cpe, link, kin))
                    continue
                hit = hit_of(ident, cpe, ecosystem, item["version"])
                if hit is None:
                    continue
                modules = modules_named(ident, ecosystem, home)
                if modules or advisory_named(ident, ecosystem, home):
                    named_modules.add((ident, cpe, ecosystem, home))
                if modules:
                    # An all-in-one jar that holds the named module's classes stays.
                    if not speaks_for(modules, item["name"]) and not placed(ident, item)[0]:
                        left_out["names_another_module"] += 1
                        continue
                add(ident, item, cpe, hit, "relocated" if cpe in moved else "learned", link.single)
                pair = table[ident]["affects"][item["purl"]]
                if pair["basis"] == "relocated":
                    pair |= {"learned_for": moved[cpe][0], "relocated_by": moved[cpe][1]}
    # A record that names its module reaches that module, in any build, even where no CPE could be learned for
    # it (a module without CVEs of its own, or one inside an all-in-one jar), through the CPE learned for the
    # others; so does the vendor's advisory of it.
    for ident, cpe, ecosystem, home in sorted(named_modules):
        stated = modules_named(ident, ecosystem, home)
        for name in sorted(stated | advisory_named(ident, ecosystem, home)):
            for item in by_module.get((home, module_of(name.split(":", 1)[1])), []):
                if not item["version"] or item["purl"] in table.get(ident, {}).get("affects", {}) \
                        or ident in _own_ids(item, vulnerabilities):
                    continue
                hit = hit_of(ident, cpe, ecosystem, item["version"])
                if hit is not None:
                    add(ident, item, cpe, hit, "named" if name in stated else "advisory", False)

    # The CNAs' own records and the vendors' advisories, for what NVD cannot tell: records it has given no CPE
    # yet, and, where a record or advisory names the package itself, records whose CPEs are not linked with it.
    reaching: dict[str, dict[str, list[tuple[str, str]]]] = {}
    for item in items:
        name = item["name"]
        if item["ecosystem"] != "maven" or ":" not in name or not item["version"] or item["purl"] not in item_links:
            continue
        module, found = cna.module_key(name), {}
        if db.has("cvelist"):
            for package, ident, how in db.cna_packages(module):
                if how == "package" or known(package):
                    found.setdefault(ident, []).append(("cna_package", package))
            for cpe in sorted(item_links[item["purl"]]):
                for ident in db.cna_cpe_ids(cpe):
                    found.setdefault(ident, []).append(("cna_cpe", cpe))
            for key in db.cna_links(name):
                for ident in db.cna_key_ids(key):
                    found.setdefault(ident, []).append(("cna_learned", key))
        for ident in db.advised(module):
            found.setdefault(ident, []).append(("advisory_direct", ""))
        if found:
            reaching[item["purl"]] = found
    every = sorted({i for found in reaching.values() for i in found})
    attribution, nvd_statuses = db.osv_attribution(every), db.nvd_status(every)
    explicit = {i for i, named_by in (db.cna_named_packages(every) if db.has("cvelist") else {}).items()
                if any(how == "package" or known(p) for p, how in named_by)}

    def candidate_of(ident: str) -> dict:
        record = linker.record(ident)
        if record is not None:
            return as_candidate(record, kev_dates)
        return _cna_candidate(cna_record(ident) or {"id": ident}, nvd_statuses.get(ident), kev_dates)

    for purl, found in sorted(reaching.items()):
        item = named_items[purl]
        name, version, own = item["name"], item["version"], _own_ids(item, vulnerabilities)
        home, linked_here = family("maven", name), item_links[purl]
        for ident, paths in sorted(found.items()):
            if ident in own or purl in table.get(ident, {}).get("affects", {}):
                continue
            if attribution.get(ident):
                # A CPE in the CNA's record carries a sibling's CVE as NVD's would, until NVD has analysed it.
                via = next((v for basis, v in sorted(paths) if basis == "cna_cpe"), None)
                if via and linker.record(ident) is None and ident not in explicit:
                    kin = siblings(ident, item, attribution[ident])
                    if kin:
                        leads.setdefault((ident, home, version), {}).setdefault(
                            purl, (item, via, linked_here[via], kin))
                continue
            record = linker.record(ident)
            nvd_cpes = {match_of(m).cpe for m in (record or {}).get("matches", [])}
            if nvd_cpes & set(linked_here):
                continue
            left = None
            undecided = False
            for basis, via in sorted(dict.fromkeys(paths), key=lambda p: CNA_PATHS.index(p[0])):
                # A product name or a CPE stands for a package only until NVD has analysed the record, and
                # not for a record that names its packages.
                if basis in ("cna_cpe", "cna_learned") and (record is not None or ident in explicit):
                    continue
                if basis == "advisory_direct":
                    advisory = db.advisory(ident)
                    status, ranges = cna.advisory_status(advisory, version), cna.advisory_ranges(advisory)
                    versions, product, single = cna.describe_ranges(ranges), advisory.get("project") or "", False
                else:
                    own_record = cna_record(ident)
                    chosen = cna.entries_for(own_record, basis, via, name, known) if own_record else []
                    if not chosen:
                        continue
                    if basis != "cna_package":
                        narrowed = [e for e in chosen if not cna.narrows(e, name)]
                        if not narrowed:
                            left = "package_name_narrows"
                            continue
                        chosen = narrowed
                        modules = modules_named(ident, "maven", home)
                        if modules and not speaks_for(modules, name) and not placed(ident, item)[0]:
                            left = "names_another_module"
                            continue
                    status = cna.told(cna.status_of(e, version) for e in chosen)
                    ranges, versions = cna.affected_ranges(chosen), cna.describe(chosen)
                    product = cna.product_text(chosen)
                    single = linked_here[via].single if basis == "cna_cpe" else \
                        basis == "cna_learned" and db.cna_links(name).get(via) == 1
                if status is None:
                    undecided = True
                    continue
                if status == "affected":
                    entry = table.get(ident) or table.setdefault(ident, candidate_of(ident))
                    entry["affects"][purl] = {
                        "cpe": via if basis == "cna_cpe" else "", "versions": versions, "conditional": False,
                        "basis": basis, "single_cve_link": single,
                        "versions_from": "advisory" if basis == "advisory_direct" else "cna",
                        "below_listed_lines": cna.below_listed_lines(ranges, version), "cna_product": product,
                        "_start": cna.start_of(ranges, version)}
                left = undecided = None
                break
            if left:
                left_out[left] += 1
            elif undecided:
                left_out["versions_not_told"] += 1
    # A sibling that publishes a jar at the version (aggregate) reaches a component whose jar holds its code: those of
    # the sibling's classes the fix changed, or else those of them the record names, or else at least half of them,
    # from its jar in the delivery or as published. A class the record names that is not the sibling's says nothing:
    # netty-codec holds the ReplayingDecoder a flaw of netty-codec-mqtt goes through. The hash index lists a jar under
    # one coordinate only (the commons-io 2.6 file under a NetBeans module), so a version it lacks is told by the
    # POM's packaging. A sibling without a jar (umbrella) reaches one module of the family at that version, unless OSV
    # attributes the CVE to a module with a jar as well (tomcat with tomcat-embed-core and tomcat-catalina), which
    # places the flaw: the one the record names, or holds the classes the fix changed or the record names. Where nothing
    # says which, no module is chosen: the CVE is told of with the coordinate OSV names (see binwitness.unplaced).
    jar_versions: dict[str, set[str]] = {}
    reads: dict[tuple[str, str, str], object] = {}
    delivered: dict[str, list[dict]] = {}
    for item in items:
        delivered.setdefault(item["name"], []).append(item)

    def read(key: tuple[str, str, str]):
        """("entries" or "packaging", name, version) -> what ``jar_entries`` or ``packaging`` says, or the NetError."""
        if key not in reads:
            reader = jar_entries if key[0] == "entries" else packaging
            try:
                reads[key] = reader(*key[1:]) if reader else NetError("not read")
            except NetError as error:
                reads[key] = error
        return reads[key]

    def versions_of(name: str) -> set[str] | None:
        """The versions the hash index has a jar of; None when it is not installed."""
        if not db.has("maven-hashes"):
            return None
        if name not in jar_versions:
            jar_versions[name] = set(db.maven_versions(*name.split(":", 1)))
        return jar_versions[name]

    def indexed(name: str, version: str) -> bool:
        return version in (versions_of(name) or ())

    def failed(keys) -> bool:
        return any(isinstance(reads.get(key), NetError) for key in keys)

    def has_jar(name: str, version: str) -> bool | None:
        if indexed(name, version):
            return True
        kind = read(("packaging", name, version))
        return None if kind is None or isinstance(kind, NetError) else kind != "pom"

    sibling_files: dict[tuple[str, str], tuple[set[str], dict] | None] = {}
    files_inside: dict[str, tuple[set[str], dict] | None] = {}
    folder_runs: dict[str, set[str]] = {}
    found_on: dict[tuple[str, str], set[str]] = {}
    for item in items:
        if item["ecosystem"] == "maven" and ":" in item["name"]:
            found_on.setdefault((family("maven", item["name"]), item["version"]), set()).update(
                _own_ids(item, vulnerabilities))

    def indexed_files(classes: set[str] | None) -> tuple[set[str], dict] | None:
        if classes is None:
            return None
        lowered = {e.lower() for e in classes}
        return lowered, _file_index(lowered)

    def delivered_classes(name: str, version: str) -> set[str] | None:
        return next((c for item in delivered.get(name, []) if item["version"] == version and (c := entries(item)[0]) is not None), None)

    def own_classes(name: str, version: str) -> tuple[set[str], dict] | None:
        """A sibling's class files: of its jar in the delivery, or else as published. Where neither is to be had, those of
        another version delivered, unless it has none: that one version is a jar without classes says nothing of another."""
        if (name, version) not in sibling_files:
            found = delivered_classes(name, version)
            if found is None:
                listing = read(("entries", name, version))
                found = None if listing is None or isinstance(listing, NetError) else \
                    {e for e in listing if e.endswith(".class")}
                if found is not None:
                    # Read once per coordinate and version: what is kept of it is its classes, indexed below.
                    reads[("entries", name, version)] = None
            if found is None:
                found = next((c for other in sorted(delivered.get(name, []), key=lambda i: i["version"]) if (c := entries(other)[0])), None)
            sibling_files[(name, version)] = indexed_files(found)
        return sibling_files[(name, version)]

    def evidence(ident: str, item: dict) -> str | bool | None:
        """How the item's jar is found to hold the flawed code from the fix and the record alone; False when the
        fix's classes are not in it, None when neither tells."""
        inside = entries(item)[0]
        fixed = (db.fix_of(ident) or {}).get("classes") or []
        if fixed and inside is not None:
            if fixes.held(fixed, inside):
                return "fixed_classes"
            # The commits cited may fix one of the classes the record names (one parser of several); and those of
            # another line of the project (Netty 3's org.jboss.netty for io.netty) say nothing of this jar.
            if placed(ident, item)[0]:
                return "named_classes"
            if item["purl"] not in folder_runs:
                folder_runs[item["purl"]] = _folder_runs(inside)
            return False if _code_roots(fixed) & folder_runs[item["purl"]] else None
        return "named_classes" if placed(ident, item)[0] else None

    def aggregate(ident: str, item: dict, whole: list[str], version: str) -> str | bool | None:
        """How the item's jar is found to hold the code of siblings that publish a jar; False when it does not,
        None when one of the siblings' classes could not be had."""
        if item["purl"] not in files_inside:
            files_inside[item["purl"]] = indexed_files(entries(item)[0])
        inside = files_inside[item["purl"]]
        if inside is None:
            return None
        theirs = [found for found in (own_classes(n, version) for n in whole) if found is not None]
        unknown = len(theirs) < len(whole)
        named = {f for _, index in theirs for name in naming(ident).classes for f in _files_of(name, index)}
        if named and not any(_files_at(f, inside[1]) for f in named):
            # The classes the record names are the sibling's, and none is here: classes of the fix this jar shares
            # with the sibling say nothing (one commit of a release fixes a dozen flaws, and netty-codec holds the
            # XmlFrameDecoder of the commit that fixes netty-codec-xml's XmlDecoder).
            return None if unknown else False
        for names, how in (((db.fix_of(ident) or {}).get("classes") or [], "fixed_classes"),
                           (naming(ident).classes, "named_classes")):
            files = {f for _, index in theirs for name in names for f in _files_of(name, index)}
            if files:
                if any(_files_at(f, inside[1]) for f in files):
                    return how
                return None if unknown else False
        if any(classes and 2 * len(classes & inside[0]) >= len(classes) for classes, _ in theirs):
            return "listing"
        return None if unknown else False

    def add_sibling(ident: str, item: dict, cpe: str, link: Link | None, kin: list[str], kind: str, how: str):
        if ident not in table:
            table[ident] = candidate_of(ident)
            if linker.record(ident) is None and not cna_record(ident):
                told = [advised(n, ident) for n in kin]
                table[ident] |= {"severity": min((a.severity for a in told), key=SEVERITIES.index),
                                 "description": next((a.title for a in told if a.title), "")}
        # OSV often writes a module's range from the first version where the vendor's record names the line.
        ranges, hit = osv_versions(kin, ident), hit_of(ident, cpe, "maven", item["version"])
        # Several may cover the version, in no order: one that begins on its own major line tells most.
        start = next((s for s in cna.starts_of(ranges, item["version"]) if _same_line(s, item["version"])), None) \
            or cna.start_of(ranges, item["version"]) or (hit.start if hit else "")
        table[ident]["affects"][item["purl"]] = {
            "cpe": cpe, "versions": cna.describe_ranges(ranges), "conditional": False, "basis": "sibling",
            "single_cve_link": link.single if link else False, "versions_from": "osv", "below_listed_lines": False,
            "cna_product": "", "sibling": kind, "attributed_to": kin, "sibling_evidence": how,
            "_start": start}

    def named_by(ident: str, item: dict) -> str | None:
        """What names the item's own module, in any build: the vendor's "advisory", a "coordinate" that the vendor's record gives
        with versions, this one among them, or the "text" of the record. A coordinate says nothing of a jar that is known to hold
        none of what the fix changed: org.apache.avro:avro stands for the project where the flaw is in avro-compiler."""
        home, module = family("maven", item["name"]), module_of(item["name"].split(":", 1)[1])

        def has_it(names: set[str]) -> bool:
            return any(module_of(n.split(":", 1)[1]) == module for n in names)

        if has_it(advisory_named(ident, "maven", home)):
            return "advisory"
        # A range from the first version on will do here, as the versions of OSV's advisory hold this one too.
        given = cna.entries_for(cna_record(ident) or {}, "cna_package", "", item["name"], known)
        if any(cna.status_of(e, item["version"]) == "affected" for e in given) and evidence(ident, item) is not False:
            return "coordinate"
        return "text" if has_it(modules_named(ident, "maven", home)) else None

    def cleared(ident: str, item: dict) -> bool:
        """Whether the vendor's advisory names the item's module and other versions, or its record says that the version is
        not affected."""
        if named_by(ident, item) == "advisory" and cna.advisory_status(db.advisory(ident), item["version"]) == "unaffected":
            return True
        return "unaffected" in {cna.stated_status(e, item["version"])
                                for e in cna.entries_about(cna_record(ident), "", item["name"], known)}

    def holds_the_fix(ident: str, item: dict) -> bool:
        """Whether the jar holds classes the fix changed and nothing in it speaks against its being the flawed one."""
        fixed = (db.fix_of(ident) or {}).get("classes")
        return bool(fixed and fixes.held(sorted(fixed), entries(item)[0])) and not lacks_the_named(ident, item)

    def holds_the_whole_fix(ident: str, item: dict) -> bool:
        """Whether the jar holds what each commit that reaches it changed, as far as it had been written: of the classes it lacks
        it has the packages. One that holds the pattern matcher (shiro-core) and has no package of the filter (shiro-web) does
        not, nor does Netty 4.0's HTTP codec for a flaw in HTTP/2, whose fix changed the parser of HTTP/1 as well. Of a commit that
        fixes several CVEs, a class tells nothing without the jar of the module that has the flaw: with HTTP/3's (netty-codec-http3)
        one fixed the Bzip2 decompressor (netty-codec)."""
        reaching = commits_reaching(ident, item)
        if not reaching or lacks_the_named(ident, item):
            return False
        folders = {entry.rsplit("/", 1)[0] for entry in entries(item)[0] if "/" in entry}
        return all(any(folder == at or folder.endswith("/" + at) for folder in folders)
                   for at in {name.rpartition(".")[0].replace(".", "/") for _, lacking in reaching for name in lacking})

    def unlike(ident: str, item: dict, whole: list[str], version: str) -> bool:
        """Whether one of the siblings' jars that could be read holds a class of the fix, or one the record names, that the
        item's does not."""
        inside = files_inside.get(item["purl"])
        classes = [*((db.fix_of(ident) or {}).get("classes") or []), *naming(ident).classes]
        return bool(inside) and any(not _files_at(f, inside[1]) for n in whole if (theirs := own_classes(n, version))
                                    for name in classes for f in _files_of(name, theirs[1]))

    # OSV's advisories for the item's own groupId, whether a CPE leads to them or not: a module is renamed, or split from
    # another, and has none of the CVEs a CPE is learned from. What a CPE vouches for in part above has to be shown here: OSV,
    # the vendor or the record names this very module, in another build maybe, or its jar holds classes the fix changed.
    of_project: dict[str, dict[str, set]] = {}
    builds: set[tuple[str, str]] = set()
    releases: dict[tuple[str, str, str], unplaced.Release] = {}

    def unsettled(ident: str, item: dict, kin: list[str], is_linked: bool = False):
        for group in sorted({project("maven", n) for n in kin}):
            key = (ident, group, item["version"])
            found = releases.get(key) or unplaced.Release(*key, [], [], frozenset())
            releases[key] = found._replace(items=found.items + [item], names=sorted({*found.names, *(n for n in kin if n.startswith(group))}),
                                           linked=found.linked | ({item["purl"]} if is_linked else set()))

    def given_up(name: str, ident: str, version: str, of_group: list[str]) -> bool:
        """Whether a coordinate covers the version only because its range has no end, where another of the group tells that the
        version's major line was fixed by then: io.netty:netty had its last version in 2012, and 4.1.68 fixed netty-codec."""
        own = advised(name, ident)
        if version in own.listed or any((start, end) != ("0", None) and vulns.covers_version("maven", [(start, end, inclusive)], version)
                                        for start, end, inclusive in own.intervals):
            return False
        return any(end and _same_line(end, version) and vulns.compare("maven", end, version) <= 0
                   for n in of_group if n != name for _, end, _ in advised(n, ident).intervals)

    fixed_since: set[tuple[str, str, str]] = set()   # (CVE, coordinate given up, version)
    for item in items:
        name, version, purl = item["name"], item["version"], item["purl"]
        if purl not in item_links or item["ecosystem"] != "maven" or ":" not in name or not version:
            continue
        own, home, group = _own_ids(item, vulnerabilities), family("maven", name), project("maven", name)
        module = module_of(name.split(":", 1)[1])
        if group not in of_project:
            of_project[group] = db.osv_attribution(db.osv_project_cves("maven", group))
        for ident, attributed_to in sorted(of_project[group].items()):
            if ident in own or purl in table.get(ident, {}).get("affects", {}) or purl in leads.get((ident, home, version), {}) \
                    or ("maven", name) in attributed_to:
                continue
            # Those of a FIPS edition are numbered on their own: bc-fips 1.0.2 is not below 1.79.
            of_group = sorted(n for e, n in attributed_to if e == "maven" and n.startswith(group)
                              and _is_fips(n) == _is_fips(name))
            kin = [n for n in of_group if advised(n, ident).covers("maven", version)]
            past = {n for n in kin if given_up(n, ident, version, of_group)}
            kin = [n for n in kin if n not in past]
            others = [n for n in of_group if n not in past and module_of(n.split(":", 1)[1]) == module]
            if others:
                kin = [n for n in others if n in kin]   # OSV's own judgement on the module
            if not kin:
                if past and not others:
                    unsettled(ident, item, sorted(past))
                    fixed_since |= {(ident, n, version) for n in past}
                continue
            if others:
                builds.add((ident, purl))
            if (others or named_by(ident, item) or holds_the_fix(ident, item)) and not cleared(ident, item):
                leads.setdefault((ident, home, version), {})[purl] = (item, "", None, kin)
            else:
                unsettled(ident, item, kin)

    def is_past(name: str, version: str, found: dict[str, tuple]) -> bool:
        """Whether the hash index would have a jar of the version, for it has one of the coordinate and is not from before
        that version came out: it has a later one, or that version of what was delivered."""
        of_it = versions_of(name)
        return bool(of_it) and (any(vulns.compare("maven", one, version) > 0 for one in of_it)
                                or any(version in (versions_of(item["name"]) or ()) for item, *_ in found.values()))

    coordinates = sorted({(n, v) for (_, _, v), found in leads.items() for *_, kin in found.values() for n in kin})
    map_parallel(read, [("packaging", n, v) for n, v in coordinates if not indexed(n, v)], RELOCATION_READERS)
    kinds = {key: has_jar(*key) for key in coordinates}
    unread = {("entries", n, version) for (_, _, version), found in leads.items() for item, *_, kin in found.values()
              if entries(item)[0] is not None for n in kin
              if kinds[(n, version)] and delivered_classes(n, version) is None}
    map_parallel(read, sorted(unread), RELOCATION_READERS)
    # A jar without a class has no flaw: reactor-netty is one from 1.0 on, and brings in reactor-netty-http. Nor has a jar
    # that was never published: reactor-netty-http before 1.0.
    empty = {(n, v) for n, v in coordinates if kinds[(n, v)] and (("entries", n, v) in unread or n in delivered)
             and (theirs := own_classes(n, v)) and not theirs[0]}
    unpublished = {(n, v) for (ident, _, v), found in leads.items() for *_, kin in found.values() for n in kin if kinds[(n, v)] is None
                   and (reads.get(("packaging", n, v), ...) is None or v not in advised(n, ident).listed and is_past(n, v, found))}
    kinds |= dict.fromkeys(empty | unpublished, False)
    unread_because: Counter = Counter()
    for (ident, home, version), found in sorted(leads.items()):
        reached = [(item, cpe, link, kin) for item, cpe, link, kin in found.values()
                   if item["purl"] not in table.get(ident, {}).get("affects", {})]
        # On one of the delivery's modules of that version by a finding (an online lookup may know an attribution the local
        # copy lacks). A finding of another line (Netty 3's netty jar) places nothing in this one.
        placed_by_a_finding = ident in found_on.get((home, version), ())
        # The coordinate OSV gives the flaw says nothing new where the record or the vendor names it too: neither an umbrella
        # (xxl-job), which speaks for every module it begins (xxl-job-core), nor a module (spring-security-crypto) for a jar that
        # holds its classes.
        stated = (modules_named(ident, "maven", home) | advisory_named(ident, "maven", home)) \
            - {n for *_, kin in found.values() for n in kin}
        rest = []

        def leave_out(why: str, *of: tuple):
            left_out[why] += sum(1 for _, _, link, _ in of if link)
            for item, *_ in of:
                unsettled(ident, item, found[item["purl"]][3])

        for one in reached:
            item, cpe, link, kin = one
            whole = [n for n in kin if kinds[(n, version)]]
            bare = [n for n in kin if kinds[(n, version)] is False]
            how = aggregate(ident, item, whole, version) if whole else None
            if how:
                add_sibling(ident, item, cpe, link, whole, "aggregate", how)
                continue
            is_open = not placed_by_a_finding and not cleared(ident, item)
            if is_open and (ident, item["purl"]) in builds and evidence(ident, item) is not False and not lacks_the_named(ident, item):
                add_sibling(ident, item, cpe, link, kin, "aggregate" if whole else "umbrella" if bare else "unknown", "another_build")
                continue
            who = named_by(ident, item) if is_open else None
            if who in ("advisory", "coordinate") or who and how is None:
                add_sibling(ident, item, cpe, link, kin, "aggregate" if whole else "umbrella" if bare else "unknown", "modules_named")
                continue
            if bare:
                rest.append((item, cpe, link, bare))
                continue
            keys = [("entries" if kinds[(n, version)] else "packaging", n, version) for n in kin]
            # spring-web holds all that was fixed for CVE-2026-41839, and spring-webflux, which OSV and Spring name, none of it.
            if (how is False or failed(keys)) and is_open and holds_the_whole_fix(ident, item) \
                    and (not stated or speaks_for(stated, item["name"])) and not unlike(ident, item, whole, version):
                add_sibling(ident, item, cpe, link, kin, "aggregate" if whole else "unknown",
                            "fixed_classes_only" if failed(keys) else "fixed_classes_not_in_sibling")
                continue
            if how is False:
                leave_out("sibling_classes_not_in_jar", one)
                continue
            if link:
                unread_because[_why_unread([reads.get(key) for key in keys])] += 1
            leave_out("sibling_not_read" if failed(keys) else "sibling_not_told", one)
        if not rest:
            continue
        if placed_by_a_finding or any(kinds[(n, version)] for *_, kin in found.values() for n in kin):
            # The flaw is placed: on a module with a jar, or by a finding. The release's CVE stays off the family's others.
            leave_out("sibling_on_another_module", *rest)
            continue
        chosen = [(r, how) for r in rest if not cleared(ident, r[0]) and (how := evidence(ident, r[0]))
                  and (r[2] and not (empty | unpublished).intersection((n, version) for n in r[3])
                       or how == "fixed_classes" and holds_the_whole_fix(ident, r[0]))
                  and (not stated or speaks_for(stated, r[0]["name"]) or how == "named_classes")]
        for (item, cpe, link, kin), how in chosen:
            add_sibling(ident, item, cpe, link, kin, "umbrella", how)
        if chosen:
            leave_out("sibling_on_another_module", *(r for r in rest if not any(r is one for one, _ in chosen)))
        elif stated and not any(speaks_for(stated, r[0]["name"]) for r in rest):
            leave_out("names_another_module", *rest)
        elif all(evidence(ident, r[0]) is False or lacks_the_named(ident, r[0]) for r in rest):
            # The fix's classes, or those the record names, are known to be missing: the flaw is in a module the delivery
            # does not hold.
            leave_out("sibling_classes_not_in_jar", *rest)
        else:
            left_out["sibling_module_undetermined"] += sum(1 for r in rest if r[2])
            for item, _, link, kin in rest:
                unsettled(ident, item, kin, bool(link))
    sibling_unread = {key[1:] for key, found in reads.items() if isinstance(found, NetError)}
    left_out["osv_range_differs"] = sum(1 for ident, purl in differing if purl not in table.get(ident, {}).get("affects", {}))
    if unplaced_advisories is not None:
        attribution = db.osv_attribution({ident for ident, _, _ in releases})
        told = {*table, *(ident for item in items for ident in _own_ids(item, vulnerabilities))}
        holders: dict[tuple[str, str], list[dict]] = {}
        for name in delivered:
            if ":" in name:
                holders.setdefault((project("maven", name), module_of(name.split(":", 1)[1])), []).extend(delivered[name])

        def reason_for(release: unplaced.Release) -> str | None:
            if release.ident in told:
                return "told_already"
            if all((release.ident, n, release.version) in fixed_since for n in release.names):
                return "version_not_affected"
            if release.linked:
                return None
            of_group = sorted(n for e, n in attribution.get(release.ident, ()) if e == "maven" and n.startswith(release.group))
            held = [item for n in of_group for item in holders.get((release.group, module_of(n.split(":", 1)[1])), ())]
            # Another build of the module, at a version that is covered: what kept it from being a candidate.
            of_release = {item["purl"] for item in release.items}
            why = [why for item in held if item["purl"] in of_release and (why := reason_for_item(release, item))]
            return min(why, key=list(unplaced.NOT_LISTED).index) if why else "module_delivered" if held else None

        def reason_for_item(release: unplaced.Release, item: dict) -> str | None:
            ident, home = release.ident, family("maven", item["name"])
            stated = (modules_named(ident, "maven", home) | advisory_named(ident, "maven", home)) - set(release.names)
            if stated and not speaks_for(stated, item["name"]):
                return "names_another_module"
            if item["purl"] not in release.linked and cleared(ident, item):
                return "version_not_affected"
            if evidence(ident, item) is False or lacks_the_named(ident, item):
                return "fixed_classes_not_delivered"
            return None

        def jar_states(pairs: set[tuple[str, str]]) -> dict[tuple[str, str], str]:
            map_parallel(read, [("packaging", *pair) for pair in sorted(pairs) if not versions_of(pair[0])], RELOCATION_READERS)
            return {pair: jar_state(*pair) for pair in pairs}

        def jar_state(name: str, version: str) -> str:
            if versions := versions_of(name):
                return "jar" if version in versions else "other_versions_only"
            kind = read(("packaging", name, version))
            if isinstance(kind, str):
                return "pom" if kind == "pom" else "jar"
            return "not_told" if versions is None else "none_known"

        def compare(item: dict, name: str) -> unplaced.Project:
            return unplaced.compared((item["name"], item["version"]), name, parent_of or (lambda *_: False),
                                     isinstance(reads.get(("packaging", name, item["version"])), str), _same_line)

        def released_with(item: dict, name: str) -> bool:
            # Of one that was renamed, flink-runtime_2.11 to flink-runtime, the versions tell nothing.
            return _SCALA_BUILD.sub("", item["name"]) == name \
                or unplaced.is_released_with(versions_of(name) or (), versions_of(item["name"]) or (), item["version"])

        listed, counted = unplaced.sorted_out(
            [releases[key] for key in sorted(releases)], reason_for, reason_for_item, versions_of, jar_states, compare, released_with,
            advised, _same_line,
            lambda names, ident: cna.describe_ranges(osv_versions(names, ident))
            or ", ".join(sorted({v for name in names for v in advised(name, ident).listed})), kev_dates)
        unplaced_advisories |= {"listed": listed, "not_listed": counted}

    named = {item["purl"]: item for item in items}
    meta = db.cna_meta(table) if db.has("cvelist") else {}
    for ident, entry in table.items():
        facts = naming(ident)
        entry["record_from"] = "nvd" if linker.record(ident) is not None else "cna" if cna_record(ident) else "osv"
        entry["cna"], entry["cna_published"], entry["cna_updated"] = meta.get(ident) or (None, None, None)
        modules = sorted({m for (i, _), found in named_in.items() if i == ident for m in found} - set(facts.modules))
        entry["modules_named"], entry["languages_named"] = [*facts.modules, *modules], list(facts.languages)
        entry["classes_named"] = list(facts.classes)
        entry["advisory_modules"] = db.advisory_modules(ident) or []
        fix = db.fix_of(ident) or {}
        entry["fix_commits"], entry["fix_commits_elsewhere"] = fix.get("commits", []), fix.get("elsewhere", [])
        entry["fixed_classes"], entry["classes_added_by_fix"] = fix.get("classes", []), fix.get("classes_added", [])
        entry["fix_source_directories"], entry["fixed_classes_from"] = fix.get("source_directories", []), \
            fix.get("classes_from")
        for ref, affected in entry["affects"].items():
            item = named[ref]
            advised = {module_of(m.split(":", 1)[1])
                       for m in advisory_named(ident, item["ecosystem"], family(item["ecosystem"], item["name"]))}
            affected["advisory_names_module"] = module_of(item["name"].split(":", 1)[-1]) in advised
            affected["advisory_names_another_module"] = bool(advised) and not affected["advisory_names_module"]
            affected["related_findings"] = _related(item, ident, facts, vulnerabilities, linker)
            affected["other_language_only"] = facts.other_language_only(item["ecosystem"])
            affected["classes_in_jar"], affected["classes_not_in_jar"] = placed(ident, item)
            # A jar of the affected versions holds what the fix changed, unless the flaw is in another module.
            own, unsure = entries(item)
            fixed = fixes.held(entry["fixed_classes"], own) if entry["fixed_classes"] else []
            affected["fixed_classes_in_jar"] = fixed
            affected["fixed_classes_not_in_jar"] = fixed == [] and bool(entry["fixed_classes"]) \
                and not fixes.held(entry["fixed_classes"], unsure)
            # NVD writes one range across the lines a CNA lists apart (8.5.0 up to 9.0.121): the CNA's own record
            # says where the component's line begins.
            starts = [affected.pop("_start", ""), *cna.starts_of(cna.one_product_ranges(cna_record(ident)),
                                                                  item["version"], item["ecosystem"])]
            affected["corroborated_by"] = _corroborated(entry, affected, item["version"], starts)
            affected["corroborated"] = affected["corroborated_by"] is not None
    table = dict(sorted(table.items()))
    pairs = [a for c in table.values() for a in c["affects"].values()]
    summary = {
        "checked": linked + without > 0, "not_checked": None if linked + without else
        beside(not_checked) if not_checked else coded("no-components", "no components"),
        "total": len(table),
        "pairs": len(pairs),
        "by_severity": {s: sum(1 for c in table.values() if c["severity"] == s) for s in SEVERITIES},
        "disputed": sum(1 for c in table.values() if c["disputed"]),
        "known_exploited": sum(1 for c in table.values() if c["kev_date_added"]),
        "only_from_single_cve_links": sum(1 for c in table.values()
                                          if all(a["single_cve_link"] for a in c["affects"].values())),
        # Flags on component pairs, for whoever reviews them: none takes a pair out.
        "pairs_flagged": {
            "same_flaw_as_a_finding": sum(1 for a in pairs if a["related_findings"]),
            "other_language_only": sum(1 for a in pairs if a["other_language_only"]),
            "named_classes_not_in_jar": sum(1 for a in pairs if a["classes_not_in_jar"] and not a["classes_in_jar"]),
            "advisory_names_another_module": sum(1 for a in pairs if a["advisory_names_another_module"]),
            "fixed_classes_not_in_jar": sum(1 for a in pairs if a["fixed_classes_not_in_jar"]),
            "below_listed_lines": sum(1 for a in pairs if a["below_listed_lines"]),
            # Until 1.18 such a CVE went to the project's main module; now it is told of apart (binwitness.unplaced).
            "sibling_module_undetermined": 0,
            "sibling_not_compared": sum(1 for a in pairs if a.get("sibling_evidence") == "fixed_classes_only"),
        },
        "corroborated": sum(1 for c in table.values() if any(a["corroborated"] for a in c["affects"].values())),
        "pairs_corroborated": sum(1 for a in pairs if a["corroborated"]),
        "pairs_corroborated_by": dict(Counter(a["corroborated_by"] for a in pairs if a["corroborated"])),
        "fix_commits": _fix_counts(table) if db.has("fixes") else None,
        "pairs_reached_by_name": sum(1 for a in pairs if a["basis"] == "named"),
        "pairs_reached_by_advisory": sum(1 for a in pairs if a["basis"] == "advisory"),
        "pairs_by_basis": dict(sorted(Counter(a["basis"] for a in pairs).items())),
        "pairs_versions_from": dict(sorted(Counter(a["versions_from"] for a in pairs).items())),
        "records_from_cna": sum(1 for c in table.values() if c["record_from"] == "cna"),
        "records_from_osv": sum(1 for c in table.values() if c["record_from"] == "osv"),
        "pairs_left_out": {k: n for k, n in sorted(left_out.items()) if n},
        "links_refused": {"version_ranges_apart": len(refused)},
        "links_shared_by_relocation": [{"component": purl, "learned_for": other, "relocated_by": by}
                                       for purl, other, by in sorted({(purl, other, by) for purl, moved in
                                                                      shared_links.items() for other, by in moved.values()})],
        "relocations_not_read": len(relocations_unread),
        "siblings_not_read": len(sibling_unread),
        "pairs_not_told_because": dict(sorted(unread_because.items())),
        "components": {"with_link": linked, "without_link": without, "not_checked": sum(not_checked.values())},
        "components_not_checked_because": dict(not_checked),
        "nvd_records_without_cpe": db.nvd_without_cpe(),
        # An online scan's findings are as of the scan; its candidates are as of these copies. A copy that was
        # installed but not read (no candidate cites a commit) is left out, as in data_sources.
        "data_as_of": {n: db.data_as_of(n) for n in ["nvd", *sorted(set(datasets.values())), "cvelist", "spring",
                                                     "fixes"] if n in db.used},
    }
    return table, links_of, summary


PATCH_COMMITS = ("patch-tagged commits", "commits, tags not known")


def _corroborated(candidate: dict, pair: dict, version: str, starts: list[str]) -> str | None:
    """What a pair stands on beyond a learned link, if anything. A record (NVD's, the advisory the pair's versions
    are from, or the CNA's when it is about one product) states where the affected versions begin, on the
    component's own major line; nothing points elsewhere; and either the jar holds classes the fix changed
    (``"fixed_classes"``) or the vendor's own advisory names this very module (``"vendor_advisory"``). A range
    open at the bottom, or one that begins on an earlier line (Tomcat 8.5.46 up to 9.0.121, for a 9.0.12), covers
    the version without anyone having said so of it; classes of commits the record cites for another reason than
    the fix (the change that introduced the flaw) place nothing. For a CVE OSV attributes to another module, the
    classes are that module's own. The vendor naming the module stands in for a link learned from one CVE alone,
    not for classes of the fix that the jar is known not to hold."""
    if candidate["disputed"] or pair["conditional"] or pair["below_listed_lines"] \
            or pair["advisory_names_another_module"] or pair["other_language_only"] or pair["related_findings"] \
            or pair["classes_not_in_jar"] and not pair["classes_in_jar"]:
        return None
    if pair["basis"] == "ranges_differ" or pair["basis"] == "sibling" and pair["sibling_evidence"] != "fixed_classes":
        return None
    if not any(_same_line(s, version) for s in starts):
        return None
    # A reviewed advisory already places a sibling's CVE in the project: any commit its record cites, the fix or
    # the change that brought the flaw in, tells which of the project's classes it is about.
    cited = candidate["fixed_classes_from"] in PATCH_COMMITS or pair["basis"] == "sibling"
    if pair["fixed_classes_in_jar"] and cited and not pair["single_cve_link"]:
        return "fixed_classes"
    if pair["advisory_names_module"] and not pair["fixed_classes_not_in_jar"]:
        return "vendor_advisory"
    return None


def _left_out_as(reason: str) -> str:
    return coded(reason.replace("_", "-"), LEFT_OUT[reason])


def siblings_left_out(summary: dict, offline: bool) -> str | None:
    """The warning for the pairs a CVE OSV attributes to another module would make and were not made: whoever
    reads the candidates sees what was not given, and an offline scan what an online one would tell."""
    left = {k: n for k, n in (summary.get("pairs_left_out") or {}).items() if k.startswith("sibling_")}
    if not left:
        return None
    unread = left.get("sibling_not_read", 0)
    values = {"n": sum(left.values()), "why": beside(coded("so-many-because", "{n} because {why}", n=n, why=_left_out_as(k)) for k, n in left.items())}
    if unread and offline:
        return coded("siblings-left-out-offline", "candidates: {n} pairs for CVEs OSV attributes to another module of the project left out ({why}); an online scan "
                     "can tell {unread} of them", unread=unread, **values)
    return coded("siblings-left-out", "candidates: {n} pairs for CVEs OSV attributes to another module of the project left out ({why})", **values)


def _fix_counts(table: dict) -> dict:
    """How far the fixes the candidates cite were read: commits by what reading them gave, and candidates by the
    commits their fixed classes come from."""
    commits = {c["url"]: c["read"] for entry in table.values() for c in entry["fix_commits"]}
    flagged = Counter(entry["fixed_classes_from"] for entry in table.values()
                      for a in entry["affects"].values() if a["fixed_classes_not_in_jar"])
    return {"candidates_citing_a_commit": sum(1 for e in table.values() if e["fix_commits"] or e["fix_commits_elsewhere"]),
            "candidates_with_fixed_classes": sum(1 for e in table.values() if e["fixed_classes"]),
            "commits": dict(sorted(Counter(commits.values()).items())),
            "commits_elsewhere": len({u for e in table.values() for u in e["fix_commits_elsewhere"]}),
            "candidates_by_classes_from": dict(sorted(Counter(e["fixed_classes_from"] for e in table.values()
                                                              if e["fixed_classes_from"]).items())),
            "pairs_flagged_by_classes_from": dict(sorted(flagged.items()))}


def _own_ids(item: dict, vulnerabilities: dict) -> set[str]:
    return {a for k in item.get("vulnerabilities") or [] for a in [k, *vulnerabilities[k]["aliases"]]}


def _related(item: dict, ident: str, facts: Naming, vulnerabilities: dict, linker: Linker) -> list[str]:
    """The component's findings that are the same flaw as a candidate, as far as either record says so (a
    copy of a flaw elsewhere gets its own CVE, which refers to the original)."""
    out = []
    for key in item.get("vulnerabilities") or []:
        ids = {a for a in [key, *vulnerabilities[key]["aliases"]] if a.startswith("CVE-")}
        if ids & facts.cves or any(ident in Naming.of(linker.record(i)).cves for i in sorted(ids)):
            out.append(key)
    return out


def _cna_candidate(record: dict, nvd_status: str | None, kev_dates: dict) -> dict:
    """A candidate from a CNA's record, for a CVE NVD has not given a CPE (``nvd_status``: NVD's status of it,
    None when NVD does not have it yet). A record not kept with its text has the id only."""
    cvss = record.get("cvss") or {}
    severity = cvss.get("severity") if cvss.get("severity") in SEVERITIES else "UNKNOWN"
    ident = record["id"]
    return {"id": ident, "status": nvd_status or NOT_IN_NVD, "disputed": bool(record.get("disputed")),
            "severity": severity, "cvss_score": cvss.get("score"), "cvss_vector": cvss.get("vector"),
            "cvss_source": cvss.get("source"), "kev_date_added": kev_dates.get(ident),
            "published": record.get("published") or None, "modified": record.get("updated") or None,
            "cwe": record.get("cwe") or [], "description": record.get("description") or "",
            "references": record.get("references") or [],
            "url": f"{NVD_CVE}/{ident}" if nvd_status else f"{CVE_ORG}{ident}", "affects": {}}


def severity_of(record: dict) -> str:
    severity = (record.get("cvss") or {}).get("severity")
    return severity if severity in SEVERITIES else "UNKNOWN"


def as_candidate(record: dict, kev_dates: dict) -> dict:
    cvss = record.get("cvss") or {}
    return {"id": record["id"], "status": record["status"], "disputed": record["disputed"],
            "severity": severity_of(record), "cvss_score": cvss.get("score"), "cvss_vector": cvss.get("vector"),
            "cvss_source": cvss.get("source"),
            "kev_date_added": record.get("kev_date_added") or kev_dates.get(record["id"]),
            "published": record.get("published"), "modified": record.get("modified"), "cwe": record["cwe"],
            "description": record["description"], "references": record["references"],
            "url": f"{NVD_CVE}/{record['id']}", "affects": {}}


def flags_of(affected: dict) -> list[str]:
    """The flags of a candidate's component pair (the MCP server's CANDIDATE_JUDGING explains them)."""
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
    if affected.get("sibling_evidence") == "main_module":       # of a result from before 1.19
        flags.append("sibling_module_undetermined")
    if affected.get("sibling_evidence") == "fixed_classes_only":
        flags.append("sibling_not_compared")
    return flags
