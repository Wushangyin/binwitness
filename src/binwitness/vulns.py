"""Known vulnerabilities from OSV.dev, severities, fixed versions and CISA KEV flags."""
from __future__ import annotations

import functools
import itertools
import math
import re
from collections.abc import Callable, Iterator

from binwitness import progress
from binwitness.net import Kind, Net, NetError, cited, map_parallel
from binwitness.outgoing import about
from binwitness.versions import compare, java_build, pypi_key, without_variant
from binwitness.wording import coded, said

OSV = "https://api.osv.dev/v1"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
# Where a severity is from, as severity() tells it.
SEVERITY_SOURCES = ("malicious package", "advisory", "CVSS v3 base score", "none")
SEVERITY_WORDS = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "unknown"}
OSV_ECOSYSTEM = {"maven": "Maven", "npm": "npm", "pypi": "PyPI"}
# A record a mirror garbled still has some of its fields; the JSON of an error has none.
RECORD = Kind("an OSV record", lambda d: isinstance(d, dict)
              and not d.keys().isdisjoint({"id", "modified", "affected", "aliases", "schema_version"}))


def severity_word(severity: str) -> str:
    return said(SEVERITY_WORDS[severity]) if severity in SEVERITY_WORDS else severity.lower()


def is_not_checked(component: dict) -> bool:
    """Whether a lookup that was due came to nothing. That of a name on no public list was not due: see :func:`is_not_asked`."""
    return component.get("vulnerabilities_checked") is False and not is_not_asked(component)


def is_not_asked(component: dict) -> bool:
    return bool(component.get("vulnerabilities_not_asked"))


NOT_ASKED = "not looked up: the name is on no public list, so it was not sent"


def record_of(vuln_id: str) -> Kind:
    """What the address of an advisory answers with: a record that says it is another one's is no answer for this one."""
    return Kind(f"the OSV record {vuln_id}", lambda d: RECORD.holds(d) and (
        not isinstance(d.get("id"), str) or d["id"] == vuln_id))


# {} for a package with none.
FINDINGS = Kind("a list of vulnerabilities", lambda d: isinstance(d, dict)
                and (not d or not d.keys().isdisjoint({"vulns", "next_page_token"})))
KEV_CATALOG = Kind("a KEV catalog", lambda d: isinstance(d, dict) and isinstance(d.get("vulnerabilities"), list))


def public(ecosystem: str, version: str) -> str:
    """The version the registry and advisories know: a Python local label (2.0.1+cu118) names a build of it."""
    return version.split("+", 1)[0] if ecosystem == "pypi" else version


def query(net: Net, packages: list[tuple[str, str, str]], workers: int = 16,
          log: Callable[[str], None] = lambda _: None) -> tuple[dict, list[str], set]:
    """(ecosystem, name, version) -> full OSV records, the failures as messages, and the packages whose
    answer is incomplete because a lookup failed: an empty list for those means "not checked", not "clean".

    Ids come from querybatch (one request per 500 packages); records are fetched by id and cached across
    scans, refetched only when querybatch reports a newer ``modified`` time than the cached copy."""
    wanted: dict[tuple, list[tuple[str, str]]] = {}
    failures = []
    incomplete = set()
    for start in range(0, len(packages), 500):
        chunk = packages[start:start + 500]
        bodies = [{"package": {"name": n, "ecosystem": OSV_ECOSYSTEM[e]}, "version": public(e, v)} for e, n, v in chunk]
        # An answer that does not cover every package asked is no answer for the ones it leaves out: taking it as "none
        # found" would report them clean.
        covering = Kind("one for every package asked", lambda d: isinstance(d, dict)
                        and isinstance(d.get("results"), list) and len(d["results"]) == len(bodies))
        try:
            results = net.post_json(f"{OSV}/querybatch", {"queries": bodies}, kind=covering)["results"]
        except NetError as error:
            failures.append(coded("osv-not-checked", (
                "OSV: vulnerabilities of {n} package not checked: {why}", "OSV: vulnerabilities of {n} packages not checked: {why}"), n=len(chunk), why=cited(error)))
            incomplete.update(chunk)
            continue
        unread = len(incomplete)
        for package, body, result in zip(chunk, bodies, results):
            if not FINDINGS.holds(result):
                # OSV answers {} for a package with none: anything else is no answer, not "none found".
                failures.append(coded("osv-no-record", "OSV {package}: the answer for it is not a record", package=f"{package[1]}@{package[2]}"))
                incomplete.add(package)
                wanted[package] = []
                continue
            hits, unnamed = _listed(result)
            try:
                for page in later_pages(net, body, result):
                    more, more_unnamed = _listed(page)
                    hits, unnamed = hits + more, unnamed + more_unnamed
            except NetError as error:
                failures.append(coded("osv-later-pages", "OSV {package} (later pages): {why}", package=f"{package[1]}@{package[2]}", why=cited(error)))
                incomplete.add(package)
            if unnamed:
                # Listed, so the package has a finding, yet with no id to fetch it by.
                failures.append(coded("osv-without-an-id", (
                    "OSV {package}: {n} vulnerability listed without an id that can be read",
                    "OSV {package}: {n} vulnerabilities listed without an id that can be read"), package=f"{package[1]}@{package[2]}", n=unnamed))
                incomplete.add(package)
            wanted[package] = hits
        if len(incomplete) > unread:
            # Kept, it would leave the same packages unchecked in every scan until the entry expires.
            net.forget("POST", f"{OSV}/querybatch", {"queries": bodies})

    def fetch(hit):
        with about(*asked_for[hit[0]]):
            return fetched(hit)

    def fetched(hit):
        vuln_id, modified = hit
        url = f"{OSV}/vulns/{vuln_id}"
        record = net.get_json(url, stable=True, kind=record_of(vuln_id))
        if isinstance(record, dict) and modified and _instant(record.get("modified")) < _instant(modified):
            if net.offline:
                outdated.add(hit)
            else:
                record = net.get_json(url, stable=True, refresh=True, kind=record_of(vuln_id))
        if record is not None and not isinstance(record.get("id"), str):
            # Fetched by its id: a record that leaves it out or garbles it is still that one.
            record = {**record, "id": vuln_id}
        return record

    asked_for: dict[str, list[str]] = {}
    for (_, name, version), hits in wanted.items():
        for vuln_id, _ in hits:
            asked_for.setdefault(vuln_id, []).append(f"{name}@{version}")
    unique = sorted({hit for hits in wanted.values() for hit in hits})
    # Those the cache holds older than OSV has listed them since: what they say is given, and may no longer be so.
    outdated: set[tuple[str, str]] = set()
    records, missing = {}, set()
    fetching = progress.Step(log, lambda done: f"vulnerabilities: {done} of {len(unique)} OSV records read")
    for hit, record in zip(unique, map_parallel(fetching.counting(_guard(fetch)), unique, workers)):
        if isinstance(record, Exception):
            failures.append(coded("osv-record-not-read", "OSV record {id}: {why}", id=hit[0], why=cited(record)))
            missing.add(hit[0])
        elif record is None:
            # Listed for a package yet not served: the package has a finding that cannot be shown.
            failures.append(coded("osv-record-not-found", "OSV record {id}: listed for a package but not found", id=hit[0]))
            missing.add(hit[0])
        else:
            records[hit[0]] = record
            if hit in outdated:
                failures.append(coded("osv-record-outdated", "OSV record {id}: changed on {changed}, and the cache has it as of {held}, before that (offline)",
                                      id=hit[0], changed=hit[1][:10], held=str(record.get("modified"))[:10]))
                missing.add(hit[0])
    incomplete.update(package for package, hits in wanted.items() if any(i in missing for i, _ in hits))
    results = {package: [records[i] for i, _ in hits if i in records and not records[i].get("withdrawn")]
               for package, hits in wanted.items()}
    return results, failures, incomplete


def records_of(net: Net, ecosystem: str, name: str) -> list:
    """Every OSV record that names the package, whichever versions it covers; for an answer that lists them in no list, a None."""
    return list(itertools.chain.from_iterable(_pages_of(net, ecosystem, name)))


def _pages_of(net: Net, ecosystem: str, name: str) -> Iterator[list]:
    body = {"package": {"name": name, "ecosystem": OSV_ECOSYSTEM[ecosystem]}}
    first = net.post_json(f"{OSV}/query", body, kind=FINDINGS)
    asked = body
    for page in itertools.chain([first], later_pages(net, body, first)):
        listed = page.get("vulns", [])
        if not isinstance(listed, list) or not all(isinstance(record, dict) for record in listed):
            net.forget("POST", f"{OSV}/query", asked)
        yield [r for r in listed if not (isinstance(r, dict) and r.get("withdrawn"))] if isinstance(listed, list) else [None]
        asked = body | {"page_token": page.get("next_page_token")}


def query_by_name(net: Net, packages: list[tuple[str, str, str]], workers: int = 16) -> tuple[dict, list[str], set, set]:
    """Same answer as :func:`query`, for packages of which OSV is told the name only: which of its records are about the version
    is found out here. With the packages that :func:`query_local` gives as well."""
    def ask(name):
        records = []
        try:
            for page in _pages_of(net, *name):
                records += page
        except NetError as error:
            return records, error
        return records, None

    names = sorted({package[:2] for package in packages})
    answers = dict(zip(names, map_parallel(ask, names, workers)))
    results, unread = _of_these_versions(lambda name: answers[name][0], packages)
    # One that names another package alone was listed for this one, and does not say which versions of it.
    strange = {name for name, (records, _) in answers.items()
               if any(isinstance(record, dict) and name[1] not in packages_of(record, name[0]) for record in records)}
    failures = [coded("osv-later-pages", "OSV {package} (later pages): {why}", package=name[1], why=cited(error)) if records else
                coded("osv-name-not-checked", "OSV: vulnerabilities of {package} not checked: {why}", package=name[1], why=cited(error))
                for name, (records, error) in answers.items() if error]
    return (results, failures, {package for package in packages if answers[package[:2]][1]},
            unread | {package for package in packages if package[:2] in strange})


def later_pages(net: Net, body: dict, page: dict) -> Iterator[dict]:
    seen = []
    while token := page.get("next_page_token"):
        if not isinstance(token, str) or token in seen:
            if seen:
                net.forget("POST", f"{OSV}/query", body | {"page_token": seen[-1]})
            raise NetError("invalid or repeated page token")
        seen.append(token)
        page = net.post_json(f"{OSV}/query", body | {"page_token": token}, kind=FINDINGS)
        yield page


def query_local(db, packages: list[tuple[str, str, str]]) -> tuple[dict, set]:
    """Same answer as :func:`query`, from a local copy of OSV; and the packages a record of which lists the versions
    it affects in a form that cannot be read (see :func:`unreadable_records`), which were not all checked."""
    return _of_these_versions(lambda name: db.osv_records(*name), packages)


def _of_these_versions(records_of_name, packages: list[tuple[str, str, str]]) -> tuple[dict, set]:
    by_name: dict[tuple[str, str], list[tuple[dict, bool]]] = {}
    results, unread = {}, set()
    for ecosystem, name, version in packages:
        if (ecosystem, name) not in by_name:
            records = records_of_name((ecosystem, name))
            unreadable = unreadable_records(records, ecosystem, name)
            by_name[(ecosystem, name)] = [(record, record in unreadable) for record in records]
        kept = []
        for record, is_unreadable in by_name[(ecosystem, name)]:
            # One that is not a record is kept, so that the scan says the package was not all checked.
            if not isinstance(record, dict) or affects(record, ecosystem, name, version):
                kept.append(record)
            elif is_unreadable:
                unread.add((ecosystem, name, version))
        results[(ecosystem, name, version)] = kept
    return results, unread


def unreadable_affected(record: dict, ecosystem: str, name: str) -> bool:
    """Whether the record may list the package's versions in a part that is not of the type it is read in: its
    ``affected`` not a list, an entry or its package not a record, or, in an entry of the package, versions that are
    not a list of text, ranges (of a version type) whose events are not records of text or lack an ``introduced``
    event, or neither versions nor a range. :func:`affects` leaves such a part out, so the record cannot be
    read as not affecting a version. One of commits alone (OSS-Fuzz has such) can: it says so of no version."""
    value = record.get("affected")
    if not isinstance(value, list):
        return True
    for entry in value:
        if not isinstance(entry, dict):
            return True
        package = entry.get("package")
        # An entry of a GIT range alone names no package.
        if package is None:
            continue
        if not isinstance(package, dict) or not all(isinstance(package.get(k), str) for k in ("ecosystem", "name")):
            return True
        if package["ecosystem"] != OSV_ECOSYSTEM[ecosystem] or package["name"] != name:
            continue
        versions, ranges = entry.get("versions"), entry.get("ranges")
        if versions is not None and not (isinstance(versions, list) and all(isinstance(v, str) for v in versions)):
            return True
        if ranges is not None and not isinstance(ranges, list):
            return True
        version_ranges = False
        for range_ in ranges or []:
            if not isinstance(range_, dict) or not isinstance(range_.get("type"), str):
                return True
            if range_["type"] in ("ECOSYSTEM", "SEMVER"):
                version_ranges = True
                events = range_.get("events")
                if not (isinstance(events, list) and all(
                        isinstance(e, dict) and all(isinstance(v, str) for v in e.values()) for e in events)) \
                        or not any("introduced" in e for e in events):
                    return True
        if not versions and not version_ranges and not (ranges and _of_commits(ranges)):
            return True
    return False


def _of_commits(ranges) -> bool:
    return isinstance(ranges, list) and all(isinstance(range_, dict) and range_.get("type") == "GIT" for range_ in ranges)


def _gives_versions(record: dict, name: str) -> bool:
    """Whether the record has versions of the package or ranges of them, in whatever form."""
    affected = record.get("affected")
    for entry in affected if isinstance(affected, list) else [None]:
        package = entry.get("package") if isinstance(entry, dict) else ""
        if package is None or isinstance(package, dict) and package.get("name") != name:
            continue
        if not isinstance(package, dict) or entry.get("versions") or not _of_commits(entry.get("ranges") or []):
            return True
    return False


def unreadable_records(records: list, ecosystem: str, name: str) -> list[dict]:
    """Those of a package's records of which :func:`unreadable_affected` holds. One that gives no versions at all, as
    PyPI's own often do at first, is none of them where another record on the same thing gives them."""
    records = [record for record in records if isinstance(record, dict)]
    unreadable = [record for record in records if unreadable_affected(record, ecosystem, name)]
    if not unreadable:
        return []

    def names(record):
        return {record["id"], *cleaned(record)["aliases"]} if isinstance(record.get("id"), str) else set()
    told = {one for record in records if _gives_versions(record, name) and record not in unreadable for one in names(record)}
    return [record for record in unreadable if _gives_versions(record, name) or not told & names(record)]


def unread_records(records: list, ecosystem: str, name: str) -> str | None:
    """Why the records of a package cannot all be read, for advice that rests on every one of them; None when
    they can."""
    if any(not isinstance(r, dict) or not isinstance(r.get("id"), str) for r in records):
        return coded("no-record-or-id", "one is not a record, or has no id that can be read")
    if unreadable_records(records, ecosystem, name):
        return coded("versions-not-readable", "one lists the versions it affects in a form that cannot be read")
    return None


def affects(record: dict, ecosystem: str, name: str, version: str, archive: bool = False) -> bool:
    """OSV's matching rule (see :func:`_covers`), less what :func:`past_its_end` tells. ``archive``: the version is not
    from the registry, but from an archive kept somewhere else."""
    entries, covering = _covering(record, ecosystem, name, version)
    return any(not _ended(ecosystem, entry, entries, version, archive) for entry in covering) or any(
        _is_in_another_build(ecosystem, entry, version, "introduced") and not _is_in_another_build(ecosystem, entry, version, "fixed")
        for entry in entries)


def lists(record: dict, ecosystem: str, name: str, version: str) -> bool:
    """Whether the record names the version itself, as one that was published, and not only a range it is in."""
    return any(version in entry["versions"] for entry in _covering(record, ecosystem, name, version)[1])


def past_its_end(record: dict, ecosystem: str, name: str, version: str, archive: bool = False) -> bool:
    """Whether OSV has the record affect a version only for want of the end its advisory gives the range, or as it is an
    earlier build of the release that has the fix."""
    return bool(_covering(record, ecosystem, name, version)[1]) and not affects(record, ecosystem, name, version, archive)


def _covering(record: dict, ecosystem: str, name: str, version: str) -> tuple[list[dict], list[dict]]:
    """The record's entries of the package, and those that cover the version."""
    entries = [entry for entry in _affected(record) if entry["package"].get("ecosystem") == OSV_ECOSYSTEM[ecosystem]
               and entry["package"].get("name") == name]
    return entries, [entry for entry in entries if _covers(entry, ecosystem, version)]


def _covers(affected: dict, ecosystem: str, version: str) -> bool:
    """OSV's matching rule (OSV schema, "Evaluation"): an enumerated version, or a version inside one of
    the ``ECOSYSTEM`` / ``SEMVER`` ranges. ``GIT`` ranges name commits, which a binary does not carry."""
    if version in affected["versions"]:
        return True
    # PEP 440 writes one version in many ways, and an advisory lists the one its package was published under.
    if ecosystem == "pypi" and (key := pypi_key(version)) and any(pypi_key(v) == key for v in affected["versions"]):
        return True
    return any(_within(ecosystem, version, r["events"]) for r in _version_ranges(affected))


def _version_ranges(affected: dict) -> list[dict]:
    return [r for r in affected["ranges"] if r.get("type") in ("ECOSYSTEM", "SEMVER")]


def _ended(ecosystem: str, entry: dict, entries: list[dict], version: str, archive: bool) -> bool:
    """Whether the version is past the end its advisory gives a range that OSV leaves open.

    An advisory of GitHub's for "< 4.0.0" that names no patched version reaches OSV as every version from the start,
    with the "< 4.0.0" kept aside. That is not taken at its word: of some of these packages the later releases are
    affected too, and nobody wrote them down. It is where the advisory itself goes on to speak of 4.0.0 or later, as one
    that treats each line of releases apart does, and for a version that is not from the registry, whose fixes the
    advisory has no way to name."""
    if _is_in_another_build(ecosystem, entry, version, "fixed"):
        return True
    aside = entry.get("database_specific")
    stated = aside.get("last_known_affected_version_range") if isinstance(aside, dict) else None
    end = re.fullmatch(r"<\s*([^\s,=]+)", stated) if isinstance(stated, str) else None
    if not end or compare(ecosystem, version, end.group(1)) < 0 or _bounds(entry, "fixed", "last_affected", "limit"):
        return False
    starts = _bounds(entry, "introduced")
    if not starts or any(_event_order(ecosystem, start, end.group(1)) >= 0 for start in starts):
        return False        # the entry speaks of more than that range
    return archive or any(_event_order(ecosystem, bound, end.group(1)) >= 0 for other in entries if other is not entry
                          for bound in _bounds(other, "introduced", "fixed", "last_affected"))


def _is_in_another_build(ecosystem: str, entry: dict, version: str, kind: str) -> bool:
    """Whether the entry names the version's release as one where a range begins or ends, by its build for another Java.

    What Microsoft fixed in 12.8.2 of its driver GitHub's advisory calls fixed in 12.8.2.jre11. In Maven's order 12.8.2.jre8
    comes before that, and 12.8.0.jre8 before the 12.8.0.jre11 that is the first one affected. So does a build that says no
    Java: XStream 1.4.14 before the 1.4.14-java7 that its advisory names."""
    return ecosystem == "maven" and any(
        bound != version and java_build(bound) is not None and without_variant(bound) == (
            version if java_build(version) is None else without_variant(version)) for bound in _bounds(entry, kind))


def _bounds(entry: dict, *kinds: str) -> list[str]:
    return [event[kind] for r in _version_ranges(entry) for event in r["events"] for kind in kinds if kind in event]


def bounds(record: dict, ecosystem: str, name: str) -> list[str]:
    """Every version at which a range that the record gives the package begins or ends."""
    return [bound for entry in _covering(record, ecosystem, name, "0")[0]
            for bound in _bounds(entry, "introduced", "fixed", "last_affected") if bound != "0"]


def _event_order(ecosystem: str, left: str, right: str) -> int:
    if left == right:
        return 0
    # "0" stands for "before the first version", whatever the ecosystem's version syntax.
    return -1 if left == "0" else 1 if right == "0" else compare(ecosystem, left, right)


def intervals(ecosystem: str, events: list[dict]) -> Iterator[tuple[str, str | None, bool]]:
    """Each introduced version and its upper bound (inclusive only for last_affected). Of several last_affected without
    another introduced between them it is the last, as in OSV's own answers."""
    key = functools.cmp_to_key(functools.partial(_event_order, ecosystem))
    # A version must lie below at least one limit. A wildcard leaves the range uncapped.
    limits = [event["limit"] for event in events if "limit" in event]
    limit = None if "*" in limits else max(limits, key=key, default=None)
    # A fix can close one interval where another starts, including a single affected version.
    kinds = ("fixed", "introduced", "last_affected")
    bounds = [(kind, event[kind]) for event in events for kind in kinds if kind in event]
    starts, last = [], None
    for kind, bound in sorted(bounds, key=lambda pair: (key(pair[1]), kinds.index(pair[0]))):
        if limit is not None and _event_order(ecosystem, bound, limit) >= 0:
            break
        if kind == "last_affected":
            last = bound
            continue
        if last is not None or kind == "fixed":
            for start in starts:
                yield (start, bound, False) if last is None else (start, last, True)
            starts.clear()
        last = None
        if kind == "introduced":
            starts.append(bound)
    for start in starts:
        yield (start, limit, False) if last is None else (start, last, True)


def _within(ecosystem: str, version: str, events: list[dict]) -> bool:
    return covers_version(ecosystem, intervals(ecosystem, events), version)


def covers_version(ecosystem: str, ranges, version: str) -> bool:
    for start, end, included in ranges:
        if start and _event_order(ecosystem, version, start) < 0:
            continue
        if end is None:
            return True
        order = _event_order(ecosystem, version, end)
        if order < 0 or (included and order == 0):
            return True
    return False


def _listed(answer: dict) -> tuple[list[tuple[str, str]], int]:
    """(id, modified) of each vulnerability an OSV answer lists, and how many it lists with no id that can be read:
    an item that is not a record, or has no id as text, or a list of them that is not a list (counted as one: a null
    too, since OSV leaves the field out when it lists none)."""
    if "vulns" not in answer:
        return [], 0
    listed = answer["vulns"]
    if not isinstance(listed, list):
        return [], 1
    hits = [(x["id"], x.get("modified") if isinstance(x.get("modified"), str) else "")
            for x in listed if isinstance(x, dict) and isinstance(x.get("id"), str)]
    return hits, len(listed) - len(hits)


def _instant(stamp) -> str:
    if not isinstance(stamp, str):
        return ""
    # querybatch states microseconds, the record itself nanoseconds ("...55.751943Z", "...55.751943207Z"). As
    # text the longer form sorts first, so every cached record looked stale and was fetched again.
    head, _, fraction = stamp.rstrip("Z").partition(".")
    return f"{head}.{fraction[:6]:0<6}"


def kev(net: Net) -> dict[str, str]:
    """CVE -> date added to CISA's Known Exploited Vulnerabilities catalog."""
    data = net.get_json(KEV, kind=KEV_CATALOG)
    if data is None:
        raise NetError("not found")
    return {v["cveID"]: v.get("dateAdded", "") for v in data["vulnerabilities"]
            if isinstance(v, dict) and isinstance(v.get("cveID"), str)}


def cleaned(record: dict) -> dict:
    """A record with the fields a scan reads in the types it expects them in. A record is an advisory database's or a
    mirror's: a field of another type costs that field, not the scan."""
    out = dict(record)
    for key in ("aliases", "related"):
        value = record.get(key)
        out[key] = [i for i in value if isinstance(i, str)] if isinstance(value, list) else []
    value = record.get("references")
    out["references"] = [r for r in value if isinstance(r, dict) and isinstance(r.get("url"), str)] \
        if isinstance(value, list) else []
    value = record.get("severity")
    out["severity"] = [s for s in value if isinstance(s, dict) and isinstance(s.get("score"), str)] \
        if isinstance(value, list) else []
    for key in ("summary", "details", "published", "modified"):
        if key in out and not isinstance(out[key], str):
            del out[key]
    if "affected" in out:
        out["affected"] = _affected(record)
    specific = record.get("database_specific")
    if not isinstance(specific, (dict, type(None))):
        del out["database_specific"]
    elif specific and "severity" in specific and not isinstance(specific["severity"], str):
        out["database_specific"] = {k: v for k, v in specific.items() if k != "severity"}
    return out


def key_of(record: dict) -> str:
    """One finding per CVE: GHSA and CVE records of the same flaw are aliases of each other."""
    ids = [record["id"], *record.get("aliases", [])]
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    return cves[0] if cves else record["id"]


def severity(record: dict) -> tuple[str, str, str | None, float | None]:
    """(label, source, vector, score)."""
    vector = next((s["score"] for s in record.get("severity", []) if s.get("type") == "CVSS_V3"), None)
    score = cvss3_score(vector) if vector else None
    if record["id"].startswith("MAL-"):
        return "CRITICAL", "malicious package", vector, score
    stated = ((record.get("database_specific") or {}).get("severity") or "").upper()
    stated = {"MODERATE": "MEDIUM"}.get(stated, stated)
    if stated in SEVERITIES[:4]:
        return stated, "advisory", vector, score
    if score is not None:
        return rating(score), "CVSS v3 base score", vector, score
    vector4 = next((s["score"] for s in record.get("severity", []) if s.get("type") == "CVSS_V4"), None)
    return "UNKNOWN", "none", vector4, None


def packages_of(record: dict, ecosystem: str) -> list[str]:
    """The packages of the ecosystem that the record names, each once."""
    return list(dict.fromkeys(name for affected in _affected(record) if affected["package"].get("ecosystem") == OSV_ECOSYSTEM[ecosystem]
                              and isinstance(name := affected["package"].get("name"), str)))


def fixed_versions(record: dict, ecosystem: str, name: str) -> list[str]:
    out = []
    for affected in _affected(record):
        package = affected["package"]
        if package.get("ecosystem") == OSV_ECOSYSTEM[ecosystem] and package.get("name") == name:
            for range_ in affected["ranges"]:
                # A GIT range's events are commits, not versions a user could move to.
                if range_.get("type") == "GIT":
                    continue
                out += [e["fixed"] for e in range_["events"] if "fixed" in e]
    return list(dict.fromkeys(out))


def _affected(record: dict) -> list[dict]:
    """The record's ``affected`` entries, each with its package, versions, ranges and their events in the types
    they are read in: what is of another type is left out (the vulnerability stays a finding, with fewer fixed
    versions known), so that it costs that part of the record, not the scan."""
    value = record.get("affected")
    out = []
    for entry in value if isinstance(value, list) else []:
        if not isinstance(entry, dict):
            continue
        package, versions, ranges = entry.get("package"), entry.get("versions"), entry.get("ranges")
        out.append({**entry, "package": package if isinstance(package, dict) else {},
                    "versions": [v for v in versions if isinstance(v, str)] if isinstance(versions, list) else [],
                    "ranges": [{**r, "events": _events(r.get("events"))}
                               for r in (ranges if isinstance(ranges, list) else []) if isinstance(r, dict)]})
    return out


def _events(value) -> list[dict]:
    return [{k: v for k, v in e.items() if isinstance(v, str)}
            for e in (value if isinstance(value, list) else []) if isinstance(e, dict)]


def rating(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW" if score > 0 else "UNKNOWN"


_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.0/v3.1 base score from a vector string (FIRST specification, section 7.1)."""
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        changed = metrics["S"] == "C"
        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[metrics["PR"]]
        impact_base = 1 - math.prod(1 - _WEIGHTS["C"][metrics[m]] for m in ("C", "I", "A"))
        exploitability = (8.22 * _WEIGHTS["AV"][metrics["AV"]] * _WEIGHTS["AC"][metrics["AC"]] * privileges
                          * _WEIGHTS["UI"][metrics["UI"]])
    except KeyError:
        return None
    impact = 7.52 * (impact_base - 0.029) - 3.25 * (impact_base - 0.02) ** 15 if changed else 6.42 * impact_base
    if impact <= 0:
        return 0.0
    total = min(1.08 * (impact + exploitability), 10) if changed else min(impact + exploitability, 10)
    return _roundup(total)


def _roundup(value: float) -> float:
    integer = round(value * 100000)
    return integer / 100000.0 if integer % 10000 == 0 else (math.floor(integer / 10000) + 1) / 10.0


def summary(record: dict) -> str:
    text = record.get("summary") or record.get("details") or ""
    return re.sub(r"\s+", " ", text).strip()[:200]


def _guard(function):
    def run(argument):
        try:
            return function(argument)
        except NetError as error:
            return error
    return run
