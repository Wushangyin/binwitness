"""The delivered application as a product: whether NVD's records about it were looked at, and the products the user names.

An advisory of a package says nothing of the application that is no package, and NVD's records are looked up only for the
products that a component could be linked with. What an application is called there is never guessed: names collide."""
from __future__ import annotations

import difflib
import functools
import posixpath
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass

from binwitness import maven_names, nvd, upgrades, vulns
from binwitness.archive import APPLICATIONS_OWN
from binwitness.uncovered import first_few
from binwitness.versions import compare, prerelease
from binwitness.vulns import SEVERITIES
from binwitness.wording import beside, coded, said

HINT = "if NVD has it as a product, --product vendor:product:version checks that (binwitness products TEXT finds the name)"
NAMED_BY_THE_USER = "product named by the user"
# How a component is known that is the application itself, in a form that has no hash.
STATED_OF_ITSELF = coded("stated-of-itself", "pom.properties of a war, or of what was unpacked")
FIRST_PARTY = "first-party"
# Where an application packed as one archive, or unpacked, keeps its classes and libraries.
_INSIDE = re.compile(r"(?:!/|/)(?:BOOT|WEB)-INF/")
# A version that is put in order as it is meant: numbers with points between them, and what follows those. In "9-4-0" and
# "release-9.4.0" the first number is not told from the rest.
_IN_ORDER = re.compile(r"v?\d+(?:(?:\.\d+)+(?:[-+_~.(]?[0-9A-Za-z][0-9A-Za-z._+~()-]*)?|(?:[-+_~.]?[A-Za-z][0-9A-Za-z._+~-]*)?)", re.I)
_LISTED = re.compile(r"(?:^|/)(?:[^/]*lock[^/]*|npm-shrinkwrap\.json|requirements[^/]*\.txt)$", re.I)


# ---- the application that was delivered ---------------------------------------------------------------

@dataclass(frozen=True)
class Application:
    name: str
    version: str | None
    known: str                      # "component", "first-party", "name-not-public", "unidentified", or "unnamed"
    location: str
    purl: str | None = None

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}" if self.version else self.name


def is_in_an_application(location: str) -> bool:
    """Whether it lies in the BOOT-INF or the WEB-INF of one, and so is a part of that."""
    return bool(_INSIDE.search(location))


def _places(result: dict) -> Iterator[str]:
    for entries in (result["components"], result["first_party"], result["unidentified"],
                    result.get("scripts_without_version") or ()):
        for entry in entries:
            yield from entry["locations"]
    for key in ("unmatched_scripts", "bundled_scripts", "project_scripts"):
        yield from result.get(key) or ()


def applications(result: dict) -> list[Application]:
    """What the delivery is itself, as far as it can be told by where things lie: what holds a BOOT-INF or WEB-INF, what
    states its own coordinates as a war does, a jar that is all there was to scan, and else the first-party jars."""
    jars: dict[str, Application] = {}
    stated: dict[str, Application] = {}
    for item in result["components"]:
        known = {"name": item["name"], "version": item["version"], "known": "component", "purl": item["purl"]}
        for file in item["files"]:
            jars.update((at, Application(location=at, **known)) for at in file["locations"])
        if any(evidence["method"] == STATED_OF_ITSELF for evidence in item["evidence"]):
            for at in item["locations"]:
                if own := APPLICATIONS_OWN.search(at):
                    stated[at[:own.start()]] = Application(location=at[:own.start()], **known)
    for kind, entries in ((FIRST_PARTY, result["first_party"]), ("unidentified", result["unidentified"])):
        for jar in entries:
            version = (jar.get("coordinate") or "").rpartition(":")[2] if kind == FIRST_PARTY else None
            jars.update((at, Application(jar["filename"], None if version and version in jar["filename"] else version or None, kind, at))
                        for at in jar["locations"])
    for one in result.get("applications") or ():
        for at in one["locations"]:
            top = at[:own.start()] if (own := APPLICATIONS_OWN.search(at)) else at
            # The user knows a jar that they named as their own by its file.
            if top not in jars or one["why_no_component"] != FIRST_PARTY:
                stated[top] = Application(one["name"], one["version"], one["why_no_component"], top)
    tops = {at[:inside.start()] for at in _places(result) if (inside := _INSIDE.search(at))}
    tops |= stated.keys()
    if len(result["inputs"]) == 1 and result["inputs"][0]["name"] in jars:
        tops.add(result["inputs"][0]["name"])
    # What lies in another of them is a part of it.
    tops = {top for top in tops if not any(top.startswith((f"{other}!/", f"{other}/")) for other in tops)}
    found = [stated.get(top) or jars.get(top) or Application(posixpath.basename(top) or top, None, "unnamed", top)
             for top in sorted(tops)]
    found += [jar for at, jar in sorted(jars.items()) if jar.known == FIRST_PARTY and at not in tops
              and not any(at.startswith((f"{top}!/", f"{top}/")) for top in tops)]
    return list({(one.label, one.known, one.purl): one for one in reversed(found)}.values())[::-1]


def _has_a_project(result: dict) -> bool:
    """Whether some of what was delivered is a project's own, and no library's."""
    return any((result.get("not_covered") or {}).values()) or any(
        result.get(key) for key in ("unmatched_scripts", "bundled_scripts", "project_scripts")) or any(
        _LISTED.search(at) for item in result["components"] for at in item["locations"])


def not_checked(result: dict) -> list[dict]:
    """The applications whose vulnerabilities as a product were not looked up, each with why, in ``text``. Empty when they
    were, when the user named a product, and when what was delivered is no more than libraries."""
    if not result["options"].get("vulnerabilities", True) or result.get("products"):
        return []
    candidates = (result.get("summary") or {}).get("candidates") or {}
    links = result.get("candidate_links") or {}
    items = {item["purl"]: item for item in result["components"]}
    found = applications(result)
    rows = []
    for one in found:
        if links.get(one.purl):
            continue
        rows.append({"application": one.label, "known_as": one.known, "purl": one.purl, "location": one.location,
                     "text": beside([_of_its_package(one, items), _as_a_product(one, items, links, candidates)])})
    if not found and _has_a_project(result):
        products = len({cpe for held in links.values() for cpe in held})
        rows.append({"application": None, "known_as": None, "purl": None, "location": None, "text":
                     said("none of the components is known to be the application itself; NVD's records about a product were looked up only "
                          "for the {number} that components are linked with", number=products) if products else
                     said("none of the components is known to be the application itself; its vulnerabilities as a product were not checked")})
    return rows


def _of_its_package(one: Application, items: dict[str, dict]) -> str:
    if one.known == "component":
        item = items[one.purl]
        if vulns.is_not_asked(item):
            return said("the name of its package is on no public list, so it was not sent to ask for advisories")
        if vulns.is_not_checked(item):
            return said("the advisories of its package could not be looked up")
        found = len(item["vulnerabilities"])
        return said(("the advisories of its package were checked, {n} applies to this version",
                     "the advisories of its package were checked, {n} apply to this version"), n=found) if found else said(
            "the advisories of its package were checked, none applies to this version")
    return said(OF_NO_PACKAGE.get(one.known, OF_NO_PACKAGE["unnamed"]))


OF_NO_PACKAGE = {
    FIRST_PARTY: "it is first-party, so advisories of a package were not looked up",
    maven_names.NAME: "the name of its package is on no public list, so there are no advisories of that to look up",
    "unidentified": "it could not be identified, so advisories of a package were not looked up",
    "unnamed": "it does not say what package it is, so advisories of one were not looked up",
}


def _as_a_product(one: Application, items: dict[str, dict], links: dict[str, dict], candidates: dict) -> str:
    if not candidates.get("checked"):
        return said("its vulnerabilities as a product were not checked (NVD's records were not looked at in this scan)")
    text = said("no NVD product is known for it, so its vulnerabilities as a product were not checked")
    if one.known == "component":
        item = items[one.purl]
        project = nvd.project(item["ecosystem"], item["name"])
        # Of the same release: what NVD has of the product may be on this one.
        sibling = next((other for ref, other in sorted(items.items()) if links.get(ref) and other["version"] == item["version"]
                        and nvd.project(other["ecosystem"], other["name"]) == project), None)
        if sibling:
            return said("{text} (those of {name}, of the same project, were, as {products})", text=text, name=f"{sibling['name']} {sibling['version']}",
                        products=beside(sorted(links[sibling["purl"]]), ", "))
    return text


def told(result: dict, shown: Callable[[str], str] = str) -> list[str]:
    """:func:`not_checked` in sentences: the applications of which the same is to be said are named together. ``shown``: how
    the name of one is written."""
    by_text: dict[str, list[str]] = {}
    for row in not_checked(result):
        by_text.setdefault(row["text"], []).append(row["application"] and shown(row["application"]))
    return [said("{what}: {outcome}", what=first_few(names), outcome=text) if any(names) else text for text, names in by_text.items()]


# ---- the products the user names ----------------------------------------------------------------------

@dataclass(frozen=True)
class Product:
    vendor: str
    product: str
    version: str

    @property
    def named(self) -> str:
        return written(self.vendor, self.product)


class UnknownProduct(ValueError):
    """The local copy of NVD has no record of a product of that name."""


def parse(text: str) -> Product:
    """``vendor:product:version``, or a CPE 2.3 name; a colon in one of the three is written ``\\:``."""
    fields = nvd.split_cpe(text.strip())
    if fields[:1] == ["cpe"]:
        if fields[1:3] != ["2.3", "a"] or len(fields) < 6:
            raise ValueError(f"{text}: only the CPE 2.3 name of an application is read (cpe:2.3:a:vendor:product:version)")
        update = fields[6] if len(fields) > 6 and fields[6] not in ("*", "-", "") else ""
        fields = [*fields[3:5], f"{fields[5]}-{update}" if update else fields[5]]
    fields = [field.strip() for field in fields]
    if len(fields) != 3 or not all(fields):
        raise ValueError(f"{text}: a product is named as vendor:product:version")
    if not re.search(r"\d", fields[2]):
        raise ValueError(f"{text}: {fields[2]} is no version")
    return Product(fields[0].lower(), fields[1].lower(), fields[2])


def written(*fields: str) -> str:
    """As :func:`parse` reads it: many a name in NVD has a colon in it."""
    return ":".join(field.replace("\\", "\\\\").replace(":", "\\:") for field in fields)


def _plain(text: str) -> str:
    return re.sub(r"[-_. ]+", "_", text.lower())


def find(store, text: str) -> list[tuple[str, str, int]]:
    """The products whose name, or whose vendor's, has the text in it, with how many records each has, in the order of how near
    they are: ``text`` may be both, as ``vendor:product``."""
    vendor, _, product = text.strip().partition(":")
    vendor, product = (_plain(vendor), _plain(product)) if product else ("", _plain(vendor))
    if not product:
        return []
    found = []
    for of_vendor, of_product, records in store.nvd_products():
        plain, by = _plain(of_product), _plain(of_vendor)
        if vendor and vendor not in by:
            continue
        near = 0 if plain == product else 1 if by == product else 2 if product in plain else 3 if product in by else None
        if near is not None:
            found.append((near, -records, of_vendor, of_product))
    return [(of_vendor, of_product, -records) for _, records, of_vendor, of_product in sorted(found)]


def similar(store, named: Product, limit: int = 8) -> list[tuple[str, str, int]]:
    """The products that may have been meant: of the same name by others, or spelled nearly so."""
    found = {row[:2]: row for row in find(store, named.product)}
    known = store.nvd_products()
    near = set(difflib.get_close_matches(_plain(named.product), {_plain(product) for _, product, _ in known}, limit, 0.8))
    of_vendor = _plain(named.vendor)
    rows = [row for row in known if _plain(row[1]) in near or row[:2] in found or _plain(row[0]) == of_vendor]
    wanted = _plain(named.product)

    def distance(row):
        plain = _plain(row[1])
        return (plain != wanted, _plain(row[0]) != of_vendor, plain not in near, row[:2] not in found, -row[2], row[:2])
    return sorted(rows, key=distance)[:limit]


def of_the_store(store, texts: Iterable[str]) -> list[Product]:
    """The products named, all of which NVD's local copy has. Raises ValueError with what is wrong with one: a name that is
    not in it must not be answered with "no vulnerability"."""
    named = [parse(text) for text in dict.fromkeys(texts)]
    if named and (store is None or not store.has("nvd")):
        raise ValueError("a product is looked up in the local nvd dataset, which is not installed (binwitness db sync nvd)")
    for one in named:
        if not store.nvd_ids_of(one.vendor, one.product):
            near = ", ".join(f"{written(vendor, product)} ({records} record{'' if records == 1 else 's'})"
                             for vendor, product, records in similar(store, one))
            raise UnknownProduct(f"NVD's local copy (of {(store.data_as_of('nvd') or '?')[:10]}) has no product {one.named}"
                                 + (f"; similar: {near}" if near else "") + "; binwitness products TEXT looks for a name")
        if not _IN_ORDER.fullmatch(one.version) and _form(one.version) not in _forms(store, one):
            raise ValueError(f"{one.named}: the version {one.version} cannot be compared with those that NVD's records state: "
                             "it is written with its number first and points in it, as 9.4.0 or 2.0-rc1")
    return list(dict.fromkeys(named))


def _form(version: str) -> str:
    """How a version is written, whatever its numbers are: "release_2004-07-07" as "release_9-9-9"."""
    return re.sub(r"\d+", "9", version.lower().replace("\\", ""))


def _forms(store, named: Product) -> set[str]:
    """The forms of the versions that NVD's records state of a product: some are not numbered as most are."""
    matches = [match for ident in store.nvd_ids_of(named.vendor, named.product)
               for match in map(nvd.match_of, store.nvd_record(ident)["matches"])
               if (match.vendor, match.product) == (named.vendor, named.product)]
    return {_form(version) for match in matches for version in (
        match.version, match.start_including, match.start_excluding, match.end_including, match.end_excluding) if version}


def look_up(store, named: Iterable[Product], kev_dates: dict, vulnerabilities: dict, candidates: dict) -> list[dict]:
    """What NVD has of each product at its version, by NVD's own version ranges. ``vulnerabilities`` and ``candidates``: those
    of the components, for a record that is there already."""
    known: dict[str, dict[str, set[str]]] = {}
    for kind, table in (("candidate", candidates), ("finding", vulnerabilities)):
        for key, entry in table.items():
            for ident in {key, *entry.get("aliases", ())}:
                if ident.startswith("CVE-"):
                    known.setdefault(ident, {}).setdefault(kind, set()).update(entry["affects"])
    out = []
    for one in named:
        records, entries, without_version = store.nvd_ids_of(one.vendor, one.product), [], []
        ranges: dict[str, tuple[str, list[nvd.Match]]] = {}
        for ident in records:
            record = store.nvd_record(ident)
            of_it = [match for match in map(nvd.match_of, record["matches"]) if (match.vendor, match.product) == (one.vendor, one.product)]
            covering = [match for match in of_it if match.covers("", one.version)]
            ranges[ident] = (nvd.severity_of(record), of_it)
            if not covering:
                if of_it and all(match.version == "-" for match in of_it):
                    without_version.append(ident)
                continue
            entry = nvd.as_candidate(record, kev_dates)
            del entry["affects"]
            flags = [flag for flag, on in (("no_first_version", not any(match.start for match in covering)),
                                           ("only_together_with_another_product", all(match.conditional for match in covering)),
                                           ("disputed", entry["disputed"])) if on]
            entry.update(versions=list(dict.fromkeys(match.describe() for match in covering)), flags=flags,
                         also_of={kind: sorted(refs) for kind, refs in known.get(ident, {}).items()})
            entries.append(entry)
        entries.sort(key=lambda entry: (SEVERITIES.index(entry["severity"]), entry["id"]))
        out.append({"product": one.named, "version": one.version, "basis": "NVD's version ranges", "nvd_records": len(records),
                    "data_as_of": store.data_as_of("nvd"), "vulnerabilities": entries, "records_without_version": without_version,
                    "upgrade": _upgrade(one.version, ranges) if entries else None})
    return out


AFTER = "> "


def _upgrade(version: str, ranges: dict[str, tuple[str, list[nvd.Match]]]) -> dict:
    """The version to go to, of those that NVD's ranges end before, or else the one that they end with, of which any later one is
    outside of them. Which versions were published NVD does not know. ``ranges``: by CVE, its severity and what of the product it
    covers."""
    severity_of = {ident: severity for ident, (severity, _) in ranges.items()}
    everything = [match for _, matches in ranges.values() for match in matches]
    order = functools.cmp_to_key(functools.partial(compare, ""))

    def final(end: str) -> bool:
        return prerelease("", version) or not prerelease("", end)

    def covers(match: nvd.Match, candidate: str) -> bool:
        if not candidate.startswith(AFTER):
            return match.covers("", candidate)
        last = candidate[len(AFTER):]
        # The first release after a range's last version is in what goes on past that, and in no other.
        ends = match.end_including or match.end_excluding
        goes_on = match.version in ("*", "") and not (ends and compare("", ends, last) <= 0)
        return goes_on and (match.covers("", last) or bool(match.start_excluding) and compare("", match.start_excluding, last) == 0)

    # Most records of a product with thousands of them, as of a browser, state the same few hundred ranges.
    alike: dict[tuple[nvd.Match, ...], list[str]] = {}
    for ident, (_, matches) in ranges.items():
        alike.setdefault(tuple(matches), []).append(ident)

    @functools.cache
    def hits(candidate: str) -> frozenset[str]:
        return frozenset(ident for matches, idents in alike.items() if any(covers(match, candidate) for match in matches)
                         or (candidate != version and _passed_over(version, candidate.removeprefix(AFTER), matches))
                         or _begins_again(version, candidate, matches) for ident in idents)

    def ordered(idents: Iterable[str]) -> list[str]:
        return sorted(idents, key=lambda ident: (SEVERITIES.index(severity_of[ident]), ident))

    def outcome(candidate: str) -> dict:
        now, then = hits(version), hits(candidate)
        named = {"target": None, "later_than": candidate[len(AFTER):]} if candidate.startswith(AFTER) else {"target": candidate}
        return {**named, "clears": ordered(now - then), "remaining": ordered(now & then), "introduced": ordered(then - now)}

    named = sorted({end for match in everything if (end := match.end_excluding) and compare("", end, version) > 0 and final(end)}, key=order)
    after = {AFTER + end for match in everything if (end := match.end_including) and compare("", end, version) >= 0 and final(end)}
    pools = [named, sorted([*named, *after], key=lambda v: (order(v.removeprefix(AFTER)), v.startswith(AFTER)))]
    # A version that is named is taken before one that is not, where that is not better.
    verdict, target, same_line = min((upgrades.choose("", version, pool, hits, severity_of) for pool in pools), key=lambda found: (
        upgrades.VERDICTS.index(found[0]), upgrades.weigh(hits(found[1] or version), severity_of)))
    block = {"verdict": verdict, **outcome(target or version)}
    if by_itself := sum(any(match.version not in ("*", "") and match.covers("", version) for match in ranges[ident][1]) for ident in hits(version)):
        block["named_by_itself"] = by_itself
    if not target:
        block.update(verdict="not-known", target=None)
    elif verdict == "upgrade-across-major" and same_line and (nearer := outcome(same_line[0]))["clears"]:
        block["same_line"] = nearer
    why: dict[str, list[str]] = {}
    for ident in block["remaining"]:
        covering = [match for match in ranges[ident][1] if covers(match, target or version)]
        if fixed := list(dict.fromkeys(match.end_excluding for match in covering if match.end_excluding)):
            reason = coded("range-ends-before", "NVD's range ends before {versions}, and no version that it names is in fewer of them in all",
                           versions=beside(fixed, ", "))
        elif last := list(dict.fromkeys(match.end_including for match in covering if match.end_including)):
            reason = coded("range-ends-with", "NVD's range ends with {versions}, and which version has the fix is not said", versions=beside(last, ", "))
        elif target and _begins_again(version, target, ranges[ident][1]):
            reason = coded("range-begins-again", "another of NVD's ranges begins later on the same release line, and which version has the fix is not said")
        elif not covering:
            reason = coded("nothing-on-the-line", "NVD's ranges name nothing on the release line of the target, and do before and after it")
        else:
            reason = coded("no-version-with-the-fix", "NVD names no version that has the fix")
        why.setdefault(reason, []).append(ident)
    if why:
        block["why_remaining"] = [{"reason": reason, "ids": idents} for reason, idents in why.items()]
    return block


def _begins_again(version: str, candidate: str, matches: Sequence[nvd.Match]) -> bool:
    """Whether a record of ``version`` has more after the last version that the candidate is to be later than, on its line: the first
    release after that may be in it already."""
    if not candidate.startswith(AFTER) or not any(match.covers("", version) for match in matches):
        return False
    last = candidate[len(AFTER):]
    return any(match.start and compare("", match.start, last) > 0 and upgrades.major("", match.start) == upgrades.major("", last)
               for match in matches)


def _passed_over(version: str, candidate: str, matches: Sequence[nvd.Match]) -> bool:
    """Whether ranges that cover ``version`` name releases before and after the candidate's line and none on it: a line that had
    ended, which nobody examined (as in the advice for a package)."""
    line = upgrades.major("", candidate)
    if line == upgrades.major("", version) or not any(match.covers("", version) for match in matches):
        return False
    bounds = [bound for match in matches for bound in (match.start, match.end_including, match.end_excluding) if bound]
    return any(compare("", bound, candidate) > 0 for bound in bounds) and not any(
        compare("", bound, candidate) <= 0 and upgrades.major("", bound) == line for bound in bounds)


FLAGS = {"no_first_version": "NVD's range states no first version, so whether the flaw was in this version already is not said",
         "only_together_with_another_product": "vulnerable only when it runs together with another product, or on a platform, "
                                               "that the record names",
         "disputed": "the CVE is disputed"}


def summarize(checked: list[dict]) -> list[dict]:
    out = []
    for one in checked:
        entries = one["vulnerabilities"]
        out.append({"product": one["product"], "version": one["version"], "total": len(entries),
                    "by_severity": {s: n for s in SEVERITIES if (n := sum(entry["severity"] == s for entry in entries))},
                    "known_exploited": sum(1 for entry in entries if entry["kev_date_added"]),
                    "flagged": {flag: n for flag in FLAGS if (n := sum(flag in entry["flags"] for entry in entries))},
                    "also_on_components": sum(1 for entry in entries if entry["also_of"]),
                    "nvd_records": one["nvd_records"], "records_without_version": len(one["records_without_version"])})
    return out


def of_a_vulnerability(one: dict, entry: dict) -> str:
    """For a table: whose it is, by what range, and what is to be known of that."""
    notes = [NAMED_BY_THE_USER, f"NVD: {'; '.join(entry['versions'])}", *(FLAGS[flag] for flag in entry["flags"])]
    notes += [f"also a {kind} of {', '.join(refs)}" for kind, refs in sorted(entry["also_of"].items(), reverse=True)]
    return f"{one['product']} {one['version']} ({'; '.join(notes)})"
