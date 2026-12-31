"""Upgrade advice: for a vulnerable component, the nearest published version that its package's own
advisories no longer name.

Every advisory of the package is weighed, not only those that name the version in use: a later release can
sit inside an advisory that the current one predates. Candidates come from the registry's list of published
versions, never from the advisories' "fixed" values alone, which name versions that were never published
(jetty-security 9.4.63, the 9.4 line ended at 9.4.58) or that belong to another coordinate (log4j:log4j
"2.0" lives at org.apache.logging.log4j). The advice states what the advisories say about a version; it
does not judge API compatibility, and a finding's reachability (see reachability) weighs nothing in it: every
finding the version carries counts, whatever its annotation says.
"""
from __future__ import annotations

import functools
import posixpath
import re
import urllib.parse
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field, replace

from binwitness import maven, outgoing, progress, pypi, vulns
from binwitness.licenses import FAMILIES, UNKNOWN, family_word
from binwitness.localdb import OSV_DATASET
from binwitness.maven import CENTRAL
from binwitness.net import Net, NetError, NotPublic, OfflineMiss, map_parallel, told
from binwitness.uncovered import first_few
from binwitness.versions import (compare, java_build, npm_accepts, prerelease, pypi_accepts, pypi_key, variant,
                                 without_variant)
from binwitness.wording import and_more, beside, coded, said, stored

NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_SIMPLE = "https://pypi.org/simple"
# The abbreviated document lists versions and deprecations without readmes: kilobytes instead of megabytes.
NPM_ABBREVIATED = "application/vnd.npm.install-v1+json"
VERDICTS = ("remove-malicious", "upgrade", "upgrade-across-major", "relocated", "partial", "no-published-fix",
            "unverified")
VERDICT_NAMES = {verdict: verdict for verdict in VERDICTS}
VERDICT_TEXT = {
    "remove-malicious": "malicious package: remove it; no version of it is an upgrade",
    "upgrade": "a later release on the same line is outside every advisory of this package",
    "upgrade-across-major": "only a later major line leaves out more advisories; compatibility is not assessed",
    "relocated": "the package moved to new coordinates, and a release there leaves out more advisories than any "
                 "release of the old ones",
    "partial": "the best release on this line still falls inside some advisories, and no other line does better",
    "no-published-fix": "no published version of this coordinate leaves out more advisories: replace or remove it",
    "unverified": "no upgrade could be verified, for the reason given: a version list or an advisory that could not be read, for one",
}
CAVEATS = {
    "embedded-in-host": "bundled inside {hosts}: the change has to come from a release of the host, and the "
                        "host's newer releases may bundle a different version; check what they bundle. An upgrade of the host does "
                        "not by itself fix what is inside: scan the release that you take",
    "merged-into-a-build": "merged into {hosts}, of which no published release is known. Where that is your own application, change the "
                           "version in its build; no release of anybody else has to be waited for. Where it is not, it takes "
                           "whoever builds it",
    "modified-jar": "the delivered jar differs from the published one and may carry local changes that the "
                    "published version lacks",
    "coordinates-unverified": "the coordinates come from the jar's own metadata, not from a registry match; "
                              "confirm them before relying on this advice",
    "known-by-a-trace": "known only by a version number that the library left in what it was merged or packed into, which does "
                        "not say how much of it is there; look there before relying on this advice",
    "via-alias": "some advisories name another coordinate this file is published under ({via}); their fixed "
                 "versions are listed separately and are not used as the target",
    "prerelease-only": "a pre-release ({version}) leaves out more advisories than any final release",
    "held-by-range": "{target} is outside the range declared by {requirers}: change the range where it is the project's "
                     "own, else upgrade what requires it, or pin {target} with overrides (npm, pnpm) or resolutions "
                     "(yarn)",
    "within-ranges": "{target} is within the range of everything that requires it: updating the lock file is enough "
                     "(npm update {package}, yarn up -R {package})",
    "dev-dependency": "marked as a development dependency in the lockfile; it may not ship with the product",
    "flavor-choice": "the target is a variant build ({variants}) and the version in use is not; variants differ in "
                     "platform or features, so check which one fits",
    "flavor-dropped": "the target is not a {variant} build like the version in use",
    "compatibility-not-assessed": "the target is on a later major line: API changes, renamed packages (javax to "
                                  "jakarta) and a newer minimum runtime are not assessed",
    "line-not-named": "nothing says that {target} has the fix for {ids}: releases before and after the {line} line are "
                      "named as affected and none on it, as of a line that is no longer maintained; counted as remaining",
    "range-unreadable": "OSV reports {ids} for this version, but binwitness cannot evaluate their version ranges; "
                        "they are counted as remaining in every candidate",
    "local-version-list": "versions as of the local hash index ({as_of}); later releases are not in it",
    "relocated": "{moved_by} relocates the artifact to {package}: later releases are published there",
    "relocation-unchecked": "could not verify upgrade options at new coordinates: {reason}",
    "advisories-unread": "{reason}; the advice rests on the scan's own findings",
    "license-changes": "the target is licensed differently: {changes}; read the new terms before upgrading",
    "fixed-elsewhere": "the advisories of what remains name a fixed version of other coordinates: {packages}. Their interface may be a "
                       "different one. They are not the target: neither that these versions are published nor that they can take "
                       "the place of this one was checked",
    "left-behind": "the other artifacts of {family} go to {target}, and this one is not published there: its last release is "
                   "{last}. See whether what it does went into another of them, and whether it can stay beside them",
    "without-some-members": "{members} cannot go there: no release of it is as late as {target}. {together}",
    "family-ends": "some members are not published at later versions ({members}; the latest of the others is "
                   "{latest}), so a version they all share is no later than their last release",
}

# What differs where Python's tools are told what npm's are.
PYTHON_CAVEATS = {
    "held-by-range": "{target} is outside the range declared by {requirers}: change the range where it is the project's "
                     "own, else upgrade what requires it; uv and pdm can also be told to install {target} all the same "
                     "(override-dependencies, resolution.overrides)",
    "within-ranges": "{target} is within the range of everything that requires it, so it can be updated alone: {how}",
}
# Where both versions are below 1.0: a reader takes "a later major line" there for a mistake.
BELOW_ONE = ("only a later 0.y line leaves out more advisories, and below 1.0 a new minor release may change the API; compatibility "
             "is not assessed")
BELOW_ONE_CAVEATS = {
    "compatibility-not-assessed": "the target is on a later 0.y line, and below 1.0 a new minor release may change the API: such changes, "
                                  "renamed packages and a newer minimum runtime are not assessed"}
# By what a caveat's own code has at its end where it is said in another way than the most are.
CAVEAT_TEXTS = {"": CAVEATS, "/python": PYTHON_CAVEATS, "/below-one": BELOW_ONE_CAVEATS}
# What is a sentence itself in a caveat, or has words in it.
_SENTENCES_IN_CAVEATS = frozenset(("requirers", "how", "together", "reason", "changes", "moved_by"))
_THE_PROJECT, _RESOLUTIONS, _OVERRIDES = (
    coded("the-project-itself", "the project itself"), coded("resolutions-of-the-project", "the project's resolutions"),
    coded("overrides-of-the-project", "the project's overrides"))
_OF_THE_PROJECT = {str(one): one for one in (_THE_PROJECT, _RESOLUTIONS, _OVERRIDES)}
PYTHON_UPDATES = {"uv.lock": "uv lock --upgrade-package {package}", "poetry.lock": "poetry update {package}",
                  "pdm.lock": "pdm update {package}", "pipfile.lock": "pipenv update {package}"}


@dataclass
class Listing:
    """Published versions of a package, or why there are none."""
    versions: list[str] | None
    deprecated: frozenset = frozenset()
    source: dict = field(default_factory=dict)
    error: str | None = None


def caveat(code: str, kind: str = "", /, **values) -> dict:
    return {"code": code, "text": coded(code + kind, CAVEAT_TEXTS[kind][code], **values), **values}


def caveat_text(entry: dict, together: dict | None = None) -> str:
    """What a caveat of a result says, which the results of versions before 1.20.0 have in English alone, beside its code. ``together``:
    of a family, the best version that all of its artifacts share."""
    values = {name: stored(entry, name) if name in _SENTENCES_IN_CAVEATS and isinstance(value, str) else value for name, value in entry.items()}
    for name, whole in (("requirers", _requirers_told), ("together", lambda _: _best_of_all(together))):
        if name in values and str(known := whole(str(values[name]))) == str(values[name]):
            values[name] = stored(entry, name, [known])
    if isinstance(entry.get("changes"), list):
        values["changes"] = _changes_text(entry["changes"])
    likely = []
    for kind, texts in CAVEAT_TEXTS.items():
        try:
            likely.append(coded(entry["code"] + kind, texts[entry["code"]], **values))
        except KeyError:        # none of this kind, or one of a version that wrote less, or other things, beside it
            continue
    if entry["text"] not in likely and sum(entry["code"] in texts for texts in CAVEAT_TEXTS.values()) > 1:
        likely = []         # which kind it is, npm's or Python's, its text alone could say
    return stored(entry, "text", likely)


def _requirers_told(text: str) -> str:
    """Those of a caveat that has them in English alone: names, but for what the project itself wants, and for how many more there are."""
    more = re.search(r"(?<=\)) and (\d+) more$", text)
    held = []
    for one in (text[:more.start()] if more else text).removesuffix(")").split("), "):
        by, _, wanted = one.partition(" (")
        wanted, _, when = wanted.partition(" when ")
        held.append(_requirer(_OF_THE_PROJECT.get(by, by), wanted, when or None))
    return and_more(held, int(more[1])) if more else beside(held, ", ")


def _best_of_all(together: dict | None) -> str:
    if not together or not together["target"]:
        return coded("none-for-all-members", "No version that all of them share is better than the one in use")
    return coded("best-of-all-members", ("The best version that all of them share is {target}, with {n} finding left",
                                         "The best version that all of them share is {target}, with {n} findings left"),
                 target=together["target"], n=len(together["remaining"]) + len(together["introduced"]))


def line_of(ecosystem: str, version: str):
    """Release line: the major version. Calendar versions (20231013) form one line, and an npm or Python 0.y line
    makes no compatibility promise beyond itself."""
    if ecosystem == "pypi" and "!" in version:
        # An epoch starts the numbering anew.
        epoch, version = version.split("!", 1)
        if epoch.strip("v0"):
            return (f"{epoch}!", line_of(ecosystem, version))
    numbers = [int(n) for n in re.findall(r"\d+", version)[:2]] or [0]
    if numbers[0] >= 1000:
        return "calendar"
    if ecosystem in ("npm", "pypi") and numbers[0] == 0:
        return (0, numbers[1] if len(numbers) > 1 else 0)
    return (numbers[0],)


def major(ecosystem: str, version: str):
    """The first number of the version, whatever :func:`line_of` makes of a 0.y."""
    line = line_of(ecosystem, version)
    return line[0] if isinstance(line, tuple) else line


def _stays_below_one(ecosystem: str, version: str, target: str) -> bool:
    return major(ecosystem, version) == major(ecosystem, target) == 0


def meaning_of(verdict: str, ecosystem: str, version: str, target: str | None) -> str:
    return said(BELOW_ONE if verdict == "upgrade-across-major" and _stays_below_one(ecosystem, version, target) else VERDICT_TEXT[verdict])


def _not_assessed(ecosystem: str, version: str, target: str | None) -> dict:
    return caveat("compatibility-not-assessed", "/below-one" if _stays_below_one(ecosystem, version, target) else "")


def is_published(ecosystem: str, fixed: str, versions: list[str]) -> bool:
    """Advisories name a release by its number alone: "9.4.56" is published as 9.4.56.v20240826, "33.7.2" as
    33.7.2-jre and 33.7.2-android, "4.1.44" as 4.1.44.Final."""
    return any(compare(ecosystem, fixed, v) == 0
               or (v.startswith(fixed) and re.match(r"[.-][A-Za-z]", v[len(fixed):])
                   and not prerelease(ecosystem, v)) for v in versions)


def weigh(keys, severity_of: dict) -> tuple:
    """Fewer critical first, then fewer high, and so on; an unrated advisory counts as medium."""
    levels = [severity_of.get(k, "UNKNOWN") for k in keys]
    return (levels.count("CRITICAL"), levels.count("HIGH"), levels.count("MEDIUM") + levels.count("UNKNOWN"),
            levels.count("LOW"))


class _Advisories:
    """Every advisory of one package, read against any version of it."""

    def __init__(self, ecosystem: str, name: str, version: str, records: list[dict],
                 reported: dict[str, dict] | None = None, archive: bool = False):
        self.ecosystem, self.name, self.version = ecosystem, name, version
        self.archive = version if archive else None
        reported = reported or {}
        self.by_key: dict[str, list[dict]] = {}
        for record in records:
            if not record.get("withdrawn"):
                self.by_key.setdefault(vulns.key_of(record), []).append(record)
        self.severity_of = {k: min((vulns.severity(r)[0] for r in rs), key=vulns.SEVERITIES.index)
                            for k, rs in self.by_key.items()}
        self.severity_of.update({k: v["severity"] for k, v in reported.items() if k not in self.severity_of})
        self.matched = functools.cache(self._matched)
        self.passed_over = functools.cache(self._passed_over)
        # OSV's own matching named these for the version in use, but their ranges do not read that way here.
        # Counting them in every candidate keeps the advice from claiming a fix it cannot show.
        self.unread = frozenset(k for k in reported if k not in self.matched(version))

    def _matched(self, candidate: str) -> frozenset:
        return frozenset(k for k, rs in self.by_key.items()
                         if any(vulns.affects(r, self.ecosystem, self.name, candidate, candidate == self.archive)
                                for r in rs))

    def _passed_over(self, candidate: str) -> frozenset:
        """What affects the version in use, and names releases before and after the candidate's major line but none on it.

        Tomcat's advisories of 2025 name 9.0, 10.1 and 11.0. By its ranges 10.0.27 is not affected; it is the last of a
        line that had ended years before, which nobody examined."""
        line = major(self.ecosystem, candidate)
        if line == major(self.ecosystem, self.version):
            return frozenset()
        found = set()
        for key in self.matched(self.version) - self.matched(candidate):
            bounds = [b for r in self.by_key[key] for b in vulns.bounds(r, self.ecosystem, self.name)]
            order = [compare(self.ecosystem, bound, candidate) for bound in bounds]
            if any(o > 0 for o in order) and not any(o <= 0 and major(self.ecosystem, bound) == line
                                                     for bound, o in zip(bounds, order)):
                found.add(key)
        return frozenset(found)

    def hits(self, candidate: str) -> frozenset:
        return self.matched(candidate) | self.unread | self.passed_over(candidate)

    def fixed(self, keys, version: str) -> dict[str, list[str]]:
        """The versions after ``version`` that the advisories ``keys`` name as fixed; one that names none is left out."""
        named = {k: [f for r in self.by_key.get(k, []) for f in vulns.fixed_versions(r, self.ecosystem, self.name)
                     if compare(self.ecosystem, f, version) > 0] for k in keys}
        return {k: list(dict.fromkeys(v)) for k, v in named.items() if v}

    def fixed_elsewhere(self, keys) -> list[dict]:
        """The other packages that the advisories ``keys`` name with a fixed version. What went on under another name (dom4j:dom4j as
        org.dom4j:dom4j) is often said nowhere else: the last POM of the old one does not know of it."""
        found: dict[str, dict[str, list[str]]] = {}
        for key in keys:
            for record in self.by_key.get(key, []):
                for name in vulns.packages_of(record, self.ecosystem):
                    fixed = vulns.fixed_versions(record, self.ecosystem, name)
                    if fixed and name != self.name:
                        known = found.setdefault(name, {}).setdefault(key, [])
                        known += [version for version in fixed if version not in known]
        return [{"package": name, "fixed": fixed} for name, fixed in sorted(found.items(), key=lambda pair: (-len(pair[1]), pair[0]))]


def elsewhere_text(elsewhere: list[dict], most: int | None = None) -> str:
    """org.dom4j:dom4j (CVE-2020-10683: 2.0.3, 2.1.3); those of which the advisories say the same, together."""
    alike: dict[str, list[str]] = {}
    for one in elsewhere:
        versions = beside(coded("of-each", "{name}: {what}", name=key, what=beside(fixed, ", ")) for key, fixed in one["fixed"].items())
        alike.setdefault(versions, []).append(one["package"])
    shown = list(alike.items())[:most]
    more = len(elsewhere) - sum(len(packages) for _, packages in shown)
    return beside([*(coded("in-brackets", "{names} ({what})", names=beside(packages, ", "), what=versions) for versions, packages in shown),
                   *([coded("and-more", "and {n} more", n=more)] if more else [])])


def _best(choices, hits, severity_of) -> tuple[str, tuple] | None:
    found = None
    for candidate in choices:
        weight = weigh(hits(candidate), severity_of)
        if found is None or weight < found[1]:
            found = (candidate, weight)
            # Candidates come in ascending order: the first one outside every advisory is the nearest.
            if not any(weight):
                break
    return found


def choose(ecosystem: str, version: str, pool: list[str], hits, severity_of) -> tuple:
    """Verdict, target and the best candidate on the line in use, from ``pool`` in ascending order."""
    home = line_of(ecosystem, version)
    same_line = _best([v for v in pool if line_of(ecosystem, v) == home], hits, severity_of)
    anywhere = _best(pool, hits, severity_of)
    now = weigh(hits(version), severity_of)
    if same_line and not any(same_line[1]):
        return "upgrade", same_line[0], same_line
    if anywhere and anywhere[1] < (min(same_line[1], now) if same_line else now):
        return "upgrade-across-major", anywhere[0], same_line
    if same_line and same_line[1] < now:
        return "partial", same_line[0], same_line
    return "no-published-fix", None, same_line


def _not_in_index(missing: list[str], as_of: str) -> str:
    """Why a local list without ``missing`` does not make them unpublished: the index stops at its build date and holds
    jars only, and from it alone "never published" and "published since" look the same."""
    return coded("not-in-the-index", (
        "the fixed version named by the advisories ({versions}) is not in the local hash index (as of {as_of}); an online lookup can tell whether "
        "it is published",
        "the fixed versions named by the advisories ({versions}) are not in the local hash index (as of {as_of}); an online lookup can tell whether "
        "they are published"), n=len(missing), versions=beside(missing, ", "), as_of=as_of)


def _same_flavor(ecosystem: str, own_variant: str | None, candidate: str) -> bool:
    return own_variant is None or variant(ecosystem, candidate) in (None, own_variant)


def _that_run(ecosystem: str, version: str, candidates: list[str], hits, severity_of) -> list[str]:
    """Those of ``candidates``, in their ascending order, that can take the place of ``version``: its own build, and what
    is none of several in a release without that (HBase 2.6.6 is for Hadoop 2, beside 2.6.6-hadoop3). Where these leave more advisories in, the builds for an older Java too, of each release the
    latest: mssql-jdbc ended its .jre17 with 11.2.3, and the .jre11 that has the fix runs there."""
    own_variant, java = variant(ecosystem, version), java_build(version)
    same = [v for v in candidates if _same_flavor(ecosystem, own_variant, v)]
    if own_variant is not None:
        in_its_build = {without_variant(v) for v in same if variant(ecosystem, v) is not None}
        same = [v for v in same if v not in in_its_build]
    if own_variant is None or java is None:
        return same
    older: dict[str, str] = {}
    for candidate in candidates:
        built = java_build(candidate)
        if built is not None and built < java and built > (java_build(older.get(without_variant(candidate), "")) or 0):
            older[without_variant(candidate)] = candidate
    chosen = {**older, **{without_variant(v): v for v in same}}
    wider = [v for v in candidates if v in same or chosen.get(without_variant(v)) == v]
    best, among_all = _best(same, hits, severity_of), _best(wider, hits, severity_of)
    return wider if among_all and (not best or among_all[1] < best[1]) else same


def _ascending(ecosystem: str) -> Callable[[str], tuple]:
    """The key that puts versions in order, two ways of writing one of them (5.2.3 and 5.2.3.RELEASE) as well."""
    number = functools.cmp_to_key(functools.partial(compare, ecosystem))
    return lambda version: (number(version), version)


def _in_order(ecosystem: str, versions: Iterable[str]) -> list[str]:
    """In ascending order. Maven's goes round in a circle for some (1.1, 1.1-sp1 and 1.1-0-rc), and what comes out then depends on
    the order they came in, which of a set is another one in every run."""
    return sorted(sorted(versions), key=_ascending(ecosystem))


def _choices(ecosystem: str, version: str, versions: Iterable[str], hits, severity_of) -> list[str]:
    """What an upgrade is chosen from, in ascending order."""
    on_prerelease = prerelease(ecosystem, version)
    later = (v for v in versions if compare(ecosystem, v, version) > 0 and (on_prerelease or not prerelease(ecosystem, v)))
    return _that_run(ecosystem, version, _in_order(ecosystem, later), hits, severity_of)


def severity_left(severities: Iterable[str]) -> dict:
    """Of what a version leaves: how severe the worst is, and how many have no rating and may be worse than that."""
    levels = list(severities)
    return {"worst_severity_left": min(levels, key=vulns.SEVERITIES.index, default=None), "unrated_left": levels.count("UNKNOWN")}


def _left(keys: Iterable[str], severity_of: dict[str, str]) -> dict:
    return severity_left(severity_of.get(key, "UNKNOWN") for key in keys)


def by_the_index(block: dict) -> bool:
    """Whether it is only the local hash index that does not have the versions of ``fix_versions_not_published``."""
    # The list that relocated advice names is that of the new coordinates.
    return any(c["code"] == "local-version-list" for c in block["caveats"]) or block["verdict"] != "relocated" and bool(
        (block.get("versions_source") or {}).get("as_of"))


def _note_line(block: dict, passed_over: frozenset) -> None:
    left = [key for key in block["remaining"] if key in passed_over]
    if left:
        block["caveats"].append(caveat("line-not-named", ids=beside(left, ", "),
                                       line=".".join(re.findall(r"\d+", block["target"])[:2]), target=block["target"]))


def _note_flavor(block: dict, ecosystem: str, own_variant: str | None, pool: list[str], hits) -> None:
    target = block["target"]
    if not target or variant(ecosystem, target) == own_variant:
        return
    if own_variant is None:
        alternatives = [v for v in pool if v != target and without_variant(v) == without_variant(target)
                        and variant(ecosystem, v) and hits(v) == hits(target)]
        block["alternatives"] = alternatives
        block["caveats"].append(caveat("flavor-choice", variants=beside([target, *alternatives], ", ")))
    else:
        block["caveats"].append(caveat("flavor-dropped", variant=own_variant))


def advise(ecosystem: str, name: str, version: str, records: list[dict], listing: Listing,
           reported: dict[str, dict] | None = None, purl: str | None = None, archive: bool = False) -> dict:
    """The upgrade block for one component. ``records``: every OSV record of the package. ``reported``: the
    scan's findings for this version from the package's own advisories, id -> table entry. ``archive``: the version in
    use is not from the registry (see :func:`vulns.affects`)."""
    reported = reported or {}
    package = _Advisories(ecosystem, name, version, records, reported, archive)
    by_key, severity_of, hits, unread = package.by_key, package.severity_of, package.hits, package.unread
    current = hits(version)
    ordered = functools.partial(sorted, key=lambda k: (vulns.SEVERITIES.index(severity_of.get(k, "UNKNOWN")), k))
    fixed = package.fixed(ordered(current), version)
    block = {"verdict": None, "target": None, "clears": [], "remaining": ordered(current), "introduced": [],
             "caveats": [caveat("range-unreadable", ids=beside(ordered(unread), ", "))] if unread else []}

    if any(k.startswith("MAL-") or _is_malicious(reported.get(k, {}), purl)
           or any(r["id"].startswith("MAL-") for r in by_key.get(k, [])) for k in current):
        return block | {"verdict": "remove-malicious"}
    if listing.versions is None:
        return block | {"verdict": "unverified", "reason": listing.error, "osv_fixed": fixed}
    if current and current == unread:
        return block | {"verdict": "unverified", "caveats": [],
                        "reason": coded("ranges-not-read", "none of the package's OSV records reads as covering this version, although OSV reports {ids} for it",
                                        ids=beside(ordered(unread), ", "))}
    block["versions_source"] = listing.source

    newer = _in_order(ecosystem, {v for v in listing.versions if compare(ecosystem, v, version) > 0} - listing.deprecated)
    own_variant = variant(ecosystem, version)

    on_prerelease = prerelease(ecosystem, version)
    pool = _choices(ecosystem, version, newer, hits, severity_of)
    verdict, target, same_line = choose(ecosystem, version, pool, hits, severity_of)
    now = weigh(current, severity_of)

    def outcome(candidate):
        found = hits(candidate)
        return {"clears": ordered(current - found), "remaining": ordered(current & found),
                "introduced": ordered(found - current)}

    block.update(verdict=verdict, target=target)
    if target:
        block.update(outcome(target))
        _note_line(block, package.passed_over(target))
        block["lower_fixed_versions"] = lower_fixed_versions(ecosystem, version, target, [(purl or name, package, listing)], pool, hits(target), ordered)
        block |= _left(hits(target), severity_of)
    if verdict == "upgrade-across-major":
        block["caveats"].append(_not_assessed(ecosystem, version, target))
        if same_line and same_line[1] < now:
            block["same_line"] = {"target": same_line[0], **outcome(same_line[0]), **_left(hits(same_line[0]), severity_of)}
    _note_flavor(block, ecosystem, own_variant, pool, hits)
    if verdict != "upgrade" and not on_prerelease:
        leftover = weigh(hits(target), severity_of) if target else now
        early = _best([v for v in newer if prerelease(ecosystem, v) and _same_flavor(ecosystem, own_variant, v)], hits, severity_of)
        if early and early[1] < leftover:
            block["caveats"].append(caveat("prerelease-only", version=early[0]))
    if verdict == "no-published-fix":
        block["osv_fixed"] = fixed
    block["fix_versions_not_published"] = [{"id": k, "fixed": f} for k, values in fixed.items() for f in values
                                           if not is_published(ecosystem, f, listing.versions)]
    as_of = listing.source.get("as_of")
    # What the index does not have may be published since.
    without_fix = [k for k in block["remaining"] if k not in fixed or not as_of and not any(
        is_published(ecosystem, f, listing.versions) for f in fixed[k])]
    if elsewhere := package.fixed_elsewhere(without_fix):
        block["fixed_elsewhere"] = elsewhere
        block["caveats"].append(caveat("fixed-elsewhere", packages=elsewhere_text(elsewhere, 3)))
    if as_of:
        missing = list(dict.fromkeys(x["fixed"] for x in block["fix_versions_not_published"]))
        if verdict == "no-published-fix" and missing:
            return block | {"verdict": "unverified", "target": None, "reason": _not_in_index(missing, as_of)}
        block["caveats"].append(caveat("local-version-list", as_of=as_of))
    return block


def relocated(ecosystem: str, version: str, block: dict, old: _Advisories, new_name: str, records: list[dict],
              listing: Listing, moved_by: str, old_listing: Listing | None = None) -> dict | None:
    """Advice at the coordinates a POM relocates the package to (mysql:mysql-connector-java ->
    com.mysql:mysql-connector-j), when a release there leaves out more advisories than any release of the old
    coordinates. A finding the new coordinates have no advisory for is read from the old one's ranges."""
    if not listing.versions:
        return None
    new = _Advisories(ecosystem, new_name, version, records)
    current = old.hits(version)
    severity_of = old.severity_of.copy()
    for key, severity in new.severity_of.items():
        severity_of[key] = min(severity, severity_of.get(key, "UNKNOWN"), key=vulns.SEVERITIES.index)

    def hits(candidate):
        carried = {k for k in current if (k in new.matched(candidate) if k in new.by_key else k in old.hits(candidate))}
        return frozenset(carried) | (new.matched(candidate) - current)

    own_variant = variant(ecosystem, version)
    pool = _that_run(ecosystem, version, _in_order(ecosystem, (v for v in set(listing.versions) - listing.deprecated if compare(
        ecosystem, v, version) > 0 and not prerelease(ecosystem, v))), hits, severity_of)
    found = _best(pool, hits, severity_of)
    staying = weigh(block["remaining"] + block["introduced"] if block.get("target") else current, severity_of)
    if not found or not found[1] < staying:
        return None
    target = found[0]
    ordered = functools.partial(sorted, key=lambda k: (vulns.SEVERITIES.index(severity_of.get(k, "UNKNOWN")), k))
    at = hits(target)
    caveats = [c for c in block["caveats"] if c["code"] not in ("compatibility-not-assessed", "flavor-choice",
                                                                 "flavor-dropped", "prerelease-only", "fixed-elsewhere")]
    caveats.append(caveat("relocated", package=new_name, moved_by=moved_by))
    if line_of(ecosystem, target) != line_of(ecosystem, version):
        caveats.append(caveat("compatibility-not-assessed"))
    moved = {k: v for k, v in block.items() if k not in ("same_line", "alternatives", "osv_fixed", "fixed_elsewhere")}
    moved.update(verdict="relocated", target=target, target_package=new_name, clears=ordered(current - at),
                 remaining=ordered(current & at), introduced=ordered(at - current),
                 caveats=caveats, versions_source=listing.source)
    moved |= _left(at, severity_of)
    if old_listing and old_listing.versions:
        here = _choices(ecosystem, version, set(old_listing.versions) - old_listing.deprecated, old.hits, old.severity_of)
        moved["lower_fixed_versions"] = lower_fixed_versions(ecosystem, version, target, [(old.name, old, old_listing)], here, at, ordered)
    moved["same_coordinates"] = {k: block.get(k) for k in ("verdict", "target", "clears", "remaining", "introduced")}
    _note_flavor(moved, ecosystem, own_variant, pool, hits)
    return moved


Member = tuple[str, _Advisories, Listing]
# Why the target is a later version than one that an advisory names as fixed.
LOWER = {
    "not-published": "not published",
    "not-in-the-local-index": "not in the local hash index, which does not tell whether it was published",
    "deprecated": "deprecated by who publishes it",
    "withdrawn": "withdrawn by who published it",
    "pre-release": "published as a pre-release only",
    "other-build": "not published in the build that is in use",
    "no-version-in-common": "the artifacts share no version of that number",
    "still-has": "still has",
    "brings-in": "brings in",
    "line-not-named": "nothing says that its line has the fix of",
    "not-known": "why it is not the target is not known",
}
LOWER_SHOWN = 5


def lower_reason(why: dict, listed: Callable[[list[str]], str]) -> str:
    """still has CVE-2026-1, CVE-2026-2 and 5 more"""
    if why.get("ids"):
        return said("{reason} {ids}", reason=said(LOWER[why["code"]]), ids=listed(why["ids"]))
    reason = said(LOWER[why["code"]])
    return said("{reason} (of {names})", reason=reason, names=listed(why["components"])) if why.get("components") else reason


def lower_texts(found: Sequence[dict], listed: Callable[[list[str]], str], of: str | None = None) -> list[str]:
    """Those nearest to the target, which have the fewest findings; binwitness.json has the others. ``of``: the component, where a step has several."""
    more = len(found) - LOWER_SHOWN
    texts = []
    for one in found[-LOWER_SHOWN:]:
        why = beside(lower_reason(why, listed) for why in one["why"])
        texts.append(said("{component} to {version}: {outcome}", component=of, version=one["version"], outcome=why) if of else
                     said("{what}: {outcome}", what=one["version"], outcome=why))
    if more > 0:
        texts.append(said("and {n} more for {component}, lower than these (lower_fixed_versions in binwitness.json)", n=more, component=of) if of else
                     said("and {n} more, lower than these (lower_fixed_versions in binwitness.json)", n=more))
    return texts


def _lower(code: str, **values) -> dict:
    return {"code": code, **values}


def _meant_by(fixed: str, ecosystem: str, versions: Collection[str]) -> set[str]:
    """Those of ``versions`` that are the release which an advisory names by its number."""
    found = {v for v in versions if is_published(ecosystem, fixed, [v])}
    # Of PyPI 1.1.post1 is a release after 1.1, and is meant by that only where there is no 1.1.
    return (ecosystem == "pypi" and {v for v in found if compare(ecosystem, fixed, v) == 0}) or found


def lower_fixed_versions(ecosystem: str, version: str, target: str, members: Sequence[Member], pool: Collection[str], at_target: frozenset,
                         ordered: Callable[[Iterable[str]], list[str]]) -> list[dict]:
    """Of each version that an advisory names as fixed and that is lower than ``target``: for which findings, and all that kept it from being
    the target. ``pool``: the versions that were weighed; ``at_target``: the advisories that ``target`` has itself, which speak for no other."""
    current = frozenset().union(*(package.hits(version) for _, package, _ in members))
    lists = {purl: set(listing.versions) for purl, _, listing in members}
    everywhere, withdrawn = {target}.union(*lists.values()), frozenset().union(*(listing.deprecated for _, _, listing in members))
    named: dict[str, set[str]] = {}
    for _, package, _ in members:
        for key, versions in package.fixed(package.hits(version), version).items():
            for fixed in versions:
                if compare(ecosystem, fixed, target) < 0 and target not in _meant_by(fixed, ecosystem, everywhere):
                    named.setdefault(fixed, set()).add(key)
    out = []
    for fixed in _in_order(ecosystem, named):
        of_that_number = _meant_by(fixed, ecosystem, everywhere)
        why, there = [], {purl: of_that_number & versions for purl, versions in lists.items()}
        absent: dict[str, list[str]] = {}
        for purl, _, listing in members:
            if not there[purl]:
                absent.setdefault("not-in-the-local-index" if listing.source.get("as_of") else "not-published", []).append(purl)
        # Of one component, or of all alike, there is nobody to name.
        why += [_lower(code, **({"components": purls} if len(purls) < len(members) else {})) for code, purls in absent.items()]
        if published := [versions for versions in there.values() if versions]:
            shared = set.intersection(*published)
            if not shared:
                why.append(_lower("no-version-in-common"))
            usable = of_that_number - withdrawn
            released = {v for v in usable if prerelease(ecosystem, version) or not prerelease(ecosystem, v)}
            if shared and not shared & usable:
                why.append(_lower("withdrawn" if ecosystem == "pypi" else "deprecated"))
            elif shared and not shared & released:
                why.append(_lower("pre-release"))
            elif shared and not absent and (shared & released).isdisjoint(pool):
                why.append(_lower("other-build"))
            # Each is read at a version that it was published at: none at the number alone, where only builds of it are.
            nearest = {purl: _in_order(ecosystem, found & released & set(pool) or found & released or found & usable or found)[0]
                       for purl, versions in there.items() if (found := versions and (shared or versions))}
            having = [(package, nearest[purl]) for purl, package, _ in members if purl in nearest]
            matched = frozenset().union(*(package.matched(at) for package, at in having)) - at_target
            passed_over = frozenset().union(*(package.passed_over(at) for package, at in having)) - at_target - matched
            why += [_lower(code, ids=ordered(ids)) for code, ids in (
                ("still-has", matched & current), ("brings-in", matched - current), ("line-not-named", passed_over)) if ids]
        out.append({"version": fixed, "named_for": ordered(named[fixed]), "why": why or [_lower("not-known")]})
    return out


def _severities(members: Iterable[Member]) -> dict[str, str]:
    severity_of: dict[str, str] = {}
    for _, package, _ in members:
        for key, severity in package.severity_of.items():
            severity_of[key] = min(severity_of.get(key, severity), severity, key=vulns.SEVERITIES.index)
    return severity_of


def _last_releases(ecosystem: str, members: Sequence[Member]) -> dict[str, str]:
    """By member, the last version it was published at, those that ended first before the rest."""
    order = _ascending(ecosystem)
    # Beside the registry's own answers, a list of the index says only what was published when it was made.
    known = [m for m in members if not m[2].source.get("as_of")] or members
    last = {purl: max([v for v in listing.versions if not prerelease(ecosystem, v)] or listing.versions, key=order)
            for purl, _, listing in known}
    return dict(sorted(last.items(), key=lambda pair: order(pair[1])))


def family_advice(ecosystem: str, group: str, version: str, members: list[Member],
                  own_targets: dict[str, str | None]) -> dict:
    """One target for a release family: the artifacts of one group at one version (spring-core, spring-web
    and spring-beans 5.3.4) are released together and move together. The target is a version every member
    is published at; it is weighed by the advisories of all of them, members without findings included."""
    block = {"family": f"{group}@{version}", "group": group, "version": version,
             "members": [purl for purl, _, _ in members], "verdict": None, "target": None,
             "clears": [], "remaining": [], "introduced": [], "caveats": []}
    severity_of = _severities(members)
    ordered = functools.partial(sorted, key=lambda k: (vulns.SEVERITIES.index(severity_of.get(k, "UNKNOWN")), k))

    def hits(candidate):
        return frozenset().union(*(package.hits(candidate) for _, package, _ in members))

    current = hits(version)
    block["remaining"] = ordered(current)
    missing = [purl for purl, _, listing in members if not listing.versions]
    if missing:
        return block | {"verdict": "unverified",
                        "reason": coded("no-version-list", "no version list for {packages}", packages=beside(missing, ", "))}
    unread = frozenset().union(*(package.unread for _, package, _ in members))
    if unread and current == unread:
        return block | {"verdict": "unverified", "reason": coded(
            "ranges-of-a-family-not-read", "none of the members' OSV records reads as covering this version, although OSV reports {ids} for it",
            ids=beside(ordered(unread), ", "))}
    if unread:
        block["caveats"].append(caveat("range-unreadable", ids=beside(ordered(unread), ", ")))
    order = _ascending(ecosystem)
    lists = [set(listing.versions) - listing.deprecated for _, _, listing in members]
    common = set.intersection(*lists)
    own_variant = variant(ecosystem, version)
    pool = _choices(ecosystem, version, common, hits, severity_of)
    verdict, target, same_line = choose(ecosystem, version, pool, hits, severity_of)
    block.update(verdict=verdict, target=target)
    if target:
        at = hits(target)
        block.update(clears=ordered(current - at), remaining=ordered(current & at), introduced=ordered(at - current))
        _note_line(block, frozenset().union(*(package.passed_over(target) - package.matched(target) for _, package, _ in members)))
        block["lower_fixed_versions"] = lower_fixed_versions(ecosystem, version, target, members, pool, at, ordered)
        block |= _left(at, severity_of)
    block["per_member"] = [
        {"component": purl, "own_target": own_targets.get(purl),
         "remaining": ordered(package.hits(version) & package.hits(target)) if target else ordered(package.hits(version)),
         "introduced": ordered(package.hits(target) - package.hits(version)) if target else []}
        for purl, package, _ in members]
    if verdict == "upgrade-across-major":
        block["caveats"].append(_not_assessed(ecosystem, version, target))
        if same_line and same_line[1] < weigh(current, severity_of):
            at = hits(same_line[0])
            block["same_line"] = {"target": same_line[0], "clears": ordered(current - at),
                                  "remaining": ordered(current & at), "introduced": ordered(at - current),
                                  **_left(at, severity_of)}
    _note_flavor(block, ecosystem, own_variant, pool, hits)
    if verdict != "upgrade":
        last = _last_releases(ecosystem, members)
        latest = max(last.values(), key=order)
        ended = sorted(purl for purl, v in last.items() if compare(ecosystem, v, latest) < 0)
        if ended:
            block["caveats"].append(caveat("family-ends", members=beside(ended, ", "), latest=latest))
    as_of = next((listing.source.get("as_of") for _, _, listing in members if listing.source.get("as_of")), None)
    if as_of:
        missing = list(dict.fromkeys(
            f for _, package, listing in members if listing.source.get("as_of")
            for named in package.fixed(ordered(package.hits(version)), version).values() for f in named
            if not is_published(ecosystem, f, listing.versions)))
        if verdict == "no-published-fix" and missing:
            return block | {"verdict": "unverified", "reason": _not_in_index(missing, as_of)}
        block["caveats"].append(caveat("local-version-list", as_of=as_of))
    return block


def apart(ecosystem: str, together: dict, members: list[Member], own: dict[str, dict | None], advice: Callable[[list[Member]], dict]) -> dict:
    """The advice for a family some of whose members are no longer published, where ``together``, for all of them, leaves findings
    that the others have a release without: those go on by themselves (Solr's without solr-commons-csv, which ended at 3.6.2).
    As few are left behind as that takes. ``own``: what each member would be advised by itself, when it has findings."""
    if together["verdict"] == "upgrade" or "per_member" not in together:
        return together
    version, severity_of = together["version"], _severities(members)

    def staying(purl: str, package: _Advisories) -> list[str]:
        alone = own.get(purl)
        return alone["remaining"] + alone["introduced"] if alone and alone["target"] else list(package.hits(version))

    def left_with(block: dict, behind: Iterable[str] = ()) -> tuple:
        found = [key for one in block["per_member"] for key in (*one["remaining"], *one["introduced"])] + [
            key for purl, package, _ in members if purl in behind for key in staying(purl, package)]
        # Of as many findings, those that fewer of the artifacts have: what one never had a fix for, another may have.
        return weigh(set(found), severity_of), weigh(found, severity_of)

    last = _last_releases(ecosystem, members)
    best, weight, left = together, left_with(together), []
    for ended in list(dict.fromkeys(last.values()))[:-1]:
        behind = {purl for purl, v in last.items() if compare(ecosystem, v, ended) <= 0}
        kept = [member for member in members if member[0] not in behind]
        if not any(package.hits(version) for _, package, _ in kept):
            break
        block = advice(kept)
        # At a version that they were all published at, it is an advisory that keeps them back, and not that one has ended.
        if not block["target"] or compare(ecosystem, block["target"], ended) <= 0:
            continue
        found = left_with(block, behind)
        if found < weight:
            best, weight, left = block, found, sorted(behind)
    if not left:
        return together
    best["left_behind"] = [{"component": purl, "last_version": last[purl]} for purl in left]
    if together["target"]:
        best["with_all_members"] = {k: together[k] for k in ("target", "clears", "remaining", "introduced", "worst_severity_left", "unrated_left")}
    best["caveats"].append(caveat("without-some-members", members=beside(left, ", "), target=best["target"], together=_best_of_all(together)))
    return best


def only_in_hosts(item: dict) -> bool:
    """Whether a component is there only as a part of others, and changes with them."""
    # Not in the results of versions before 1.10.0.
    return item.get("only_in_hosts", bool(item["contained_in"]) and not item["files"])


def hosts_of(item: dict, named: dict[str, dict]) -> tuple[list[str], list[str]]:
    """What a component that is there only as a part of others is in: the published artifacts, whose next release has to bring the
    change, and the jars that nobody is known to publish. One of these is most often the application itself, with its
    libraries merged into it, and what it is built from is its own to change. ``named``: the components by purl."""
    if not only_in_hosts(item):
        return [], []
    builds = [host for host in item["contained_in"] if not host.startswith("pkg:") or (files := (named.get(host) or {}).get("files"))
              and all(file["published"] in ("not-on-central", "snapshot") for file in files)]
    return [host for host in item["contained_in"] if host not in builds], builds


def context_caveats(item: dict, table: dict, named: dict[str, dict] | None = None) -> list[dict]:
    """Caveats that come from where and how the component was found rather than from its advisories."""
    out = []
    embedded = only_in_hosts(item)
    for code, hosts in zip(("embedded-in-host", "merged-into-a-build"), hosts_of(item, named or {})):
        if hosts:
            out.append(caveat(code, hosts=beside(hosts, ", ")))
    if any(f["published"] == "differs" for f in item["files"]):
        out.append(caveat("modified-jar"))
    # What a lock file or an installed package names is what was fetched from the registry under that name.
    if item["confidence"] == "declared" and not embedded and item["ecosystem"] == "maven":
        out.append(caveat("coordinates-unverified"))
    if item["confidence"] == "trace":
        out.append(caveat("known-by-a-trace"))
    if item.get("scope") == "dev":
        out.append(caveat("dev-dependency"))
    vias = sorted({table[k]["affects"][item["purl"]]["via"] for k in item["vulnerabilities"]
                   if table[k]["affects"].get(item["purl"], {}).get("via")})
    if vias:
        out.append(caveat("via-alias", via=beside(vias, ", ")))
    return out


def note_ranges(item: dict, from_locks: bool):
    """Says of a target whether what requires the package takes it, as far as the lock files tell. ``from_locks``:
    whether every copy of the package is one that ``introduced_by`` covers."""
    python = item["ecosystem"] == "pypi"
    required_by = [r for entry in item["introduced_by"] for r in entry["required_by"]]
    hosts = sorted({r["bundled_in"] for r in required_by if "bundled_in" in r})
    if hosts and item.get("upgrade"):
        item["upgrade"]["caveats"].append(caveat("embedded-in-host", hosts=beside(hosts, ", ")))
    target = (item.get("upgrade") or {}).get("target")
    # No range decides about a copy that came in another package's archive.
    requirers = {(r["package"], r["range"], r.get("when")) for r in required_by if "bundled_in" not in r}
    # What the project sets a package to counts in the place of what the others declare.
    overrides = {(_RESOLUTIONS if entry["lockfile"].lower().endswith("yarn.lock") else _OVERRIDES, value, None) for entry in item["introduced_by"] for value in entry.get("overrides", ())}
    if not target or not requirers | overrides:
        return
    accepts, kind = (pypi_accepts, "/python") if python else (npm_accepts, "")
    accepted = {need: accepts(need[1], target) for need in requirers | overrides}
    refused = {need for need, taken in accepted.items() if taken is False}
    held = sorted(_requirer(by or _THE_PROJECT, wanted, when) for by, wanted, when in refused & overrides or refused)
    if held:
        shown = first_few(held)
        item["upgrade"]["caveats"].append(caveat("held-by-range", kind, target=target, requirers=shown))
    elif from_locks and not hosts and all(accepted.values()) \
            and all(entry["required_by"] for entry in item["introduced_by"]):
        if not python:
            item["upgrade"]["caveats"].append(caveat("within-ranges", target=target, package=item["name"]))
        elif how := _python_updates(item):
            item["upgrade"]["caveats"].append(caveat("within-ranges", kind, target=target, package=item["name"], how=how))


def _requirer(by: str, wanted: str, when: str | None) -> str:
    if when:
        return coded("requires-when", "{by} ({range} when {when})", by=by, range=wanted, when=when)
    return coded("requires", "{by} ({range})", by=by, range=wanted)


def _python_updates(item: dict) -> str | None:
    """How to update a Python package alone; None when something that requires it may not be known."""
    ways = []
    for entry in item["introduced_by"]:
        file = posixpath.basename(entry.get("lockfile", ""))
        pinned = file and not pypi.is_lock(file.lower())
        # A list of versions or an environment has no range of the project's own; a lock file without its project's file
        # does not tell it.
        if entry.get("requirements_unknown") or (entry["direct"] is None and file and not pinned):
            return None
        command = PYTHON_UPDATES.get(file.lower(), "pip install --upgrade {package}")
        ways.append(coded("change-it-in", "change the version in {file}", file=file) if pinned else command.format(package=item["name"]))
    return beside(dict.fromkeys(ways), ", ")


def alias_findings(item: dict, table: dict) -> list[dict]:
    out = []
    for key in item["vulnerabilities"]:
        affected = table[key]["affects"].get(item["purl"], {})
        if affected.get("via"):
            out.append({"id": key, "via": affected["via"], "fixed": affected["fixed"]})
    return out


def package_records(net: Net, db, ecosystem: str, name: str) -> list:
    """Every OSV record that names the package, whichever versions it covers; for an answer that is not a record, or
    lists them in no list, a None (see vulns.unread_records)."""
    if db is not None and db.has(OSV_DATASET[ecosystem]):
        return [r for r in db.osv_records(ecosystem, name) if not (isinstance(r, dict) and r.get("withdrawn"))]
    return vulns.records_of(net, ecosystem, name)


def _releases(versions: list[str]) -> list[str]:
    """Without the builds of the 2000s that Maven Central keeps under the day they were made (dom4j 20040902.021138): by
    number they come after 1.6.1, which is the later one."""
    old = {v for v in versions if re.match(r"200\d[01]\d[0-3]\d(?!\d)", v)}
    return [v for v in versions if v not in old] if any(line_of("maven", v) != "calendar" for v in versions) else versions


def _maven_metadata(net: Net, group: str, artifact: str, repositories: tuple[str, ...]) -> tuple[list[str], list[str]]:
    versions, answered = [], []
    for repository in (CENTRAL, *repositories):
        try:
            found = maven.released(net, group, artifact, repository=repository)
        except NotPublic:
            continue
        if found is not None:
            answered.append(repository)
            versions += found
    return _releases(list(dict.fromkeys(versions))), answered


def _pypi_versions(net: Net, name: str) -> Listing:
    """The registry's simple index (PEP 691, 700). A version whose every file was yanked (PEP 592) counts as
    withdrawn by its publisher; one without a file cannot be installed."""
    try:
        document = net.get_json(f"{PYPI_SIMPLE}/{urllib.parse.quote(name, safe='')}/",
                                headers={"Accept": "application/vnd.pypi.simple.v1+json"})
    except OfflineMiss:
        return Listing(None, error=coded("pypi-list-not-in-the-cache", "PyPI's version list is not in the cache (offline)"))
    except NetError as error:
        return Listing(None, error=coded("pypi-failed", "PyPI: {error}", error=told(error)))
    if document is None:
        return Listing(None, error=coded("not-on-pypi", "not on PyPI"))
    versions, files = (document.get(k) if isinstance(document, dict) else None for k in ("versions", "files"))
    if not isinstance(versions, list) or not isinstance(files, list):
        return Listing(None, error=coded("pypi-no-list", "PyPI: the answer is not a version list"))
    kept: dict[tuple | str, bool] = {}
    for file in files:
        filename = file.get("filename") if isinstance(file, dict) else None
        stated = pypi.file_version(name, filename) if isinstance(filename, str) else None
        if stated:
            key = pypi_key(stated) or stated
            kept[key] = kept.get(key, False) or not file.get("yanked")
    held = {v: pypi_key(v) or v for v in versions if isinstance(v, str)}
    return Listing([v for v, key in held.items() if key in kept],
                   frozenset(v for v, key in held.items() if kept.get(key) is False), {"source": "PyPI"})


def published_versions(net: Net, db, ecosystem: str, name: str, repositories: tuple[str, ...] = (),
                       expected: tuple[str, ...] = (), suffice: Callable[[list[str]], bool] | None = None) -> Listing:
    """``expected``: versions the advisories call fixed. The local hash index answers when it has them all and its
    versions ``suffice``, as the advisories may name none; otherwise the registry is asked, because the index trails it
    by up to a few weeks."""
    if ecosystem == "npm":
        try:
            document = net.get_json(f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@')}",
                                    headers={"Accept": NPM_ABBREVIATED})
        except OfflineMiss:
            return Listing(None, error=coded("npm-list-not-in-the-cache", "the npm registry's version list is not in the cache (offline)"))
        except NetError as error:
            return Listing(None, error=coded("npm-failed", "npm registry: {error}", error=told(error)))
        if document is None:
            return Listing(None, error=coded("not-in-npm", "not in the npm registry"))
        entries = document.get("versions") if isinstance(document, dict) else None
        if not isinstance(entries, dict) or not all(isinstance(meta, dict) for meta in entries.values()):
            return Listing(None, error=coded("npm-no-list", "npm registry: the answer is not a version list"))
        return Listing(list(entries), frozenset(v for v, meta in entries.items() if meta.get("deprecated")),
                       {"source": "npm registry"})
    if ecosystem == "pypi":
        return _pypi_versions(net, name)
    group, artifact = name.split(":", 1)
    local = None
    if db is not None and db.has("maven-hashes"):
        local = Listing(_releases(db.maven_versions(group, artifact)),
                        source={"source": "local Maven Central hash index", "as_of": db.data_as_of("maven-hashes")})
        if local.versions and all(is_published("maven", f, local.versions) for f in expected) \
                and (suffice is None or suffice(local.versions)):
            return local
    try:
        versions, answered = _maven_metadata(net, group, artifact, repositories)
    except NetError as error:
        if local and local.versions:
            return local
        return Listing(None, error=coded("maven-metadata-failed", "maven-metadata.xml: {reason}", reason=told(error)))
    if not versions:
        if local and local.versions:
            return local
        return Listing(None, error=coded("no-maven-metadata", "no repository publishes a version list (maven-metadata.xml) for it"))
    merged = list(dict.fromkeys(versions + (local.versions if local and local.versions else [])))
    return Listing(merged, source={"source": "maven-metadata.xml", "repositories": answered})


RELOCATION = re.compile(rb"<relocation>(.*?)</relocation>", re.S)


def relocation(net: Net, name: str, version: str, repositories: tuple[str, ...] = ()) -> tuple[str, str] | None:
    """Where the POM of ``version`` relocates a Maven artifact (``<distributionManagement><relocation>``):
    the new name and which POM says so. Raises NetError when no repository has the POM and one could not be
    read: an unread POM is not one that keeps the artifact where it is."""
    group, artifact = name.split(":", 1)
    failure = None
    for repository in (CENTRAL, *repositories):
        try:
            if repository == CENTRAL and maven.withheld(net, (group, artifact, version)):
                continue
            body = net.get(f"{repository}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom",
                           stable=True, kind=maven.POM)
        except NotPublic:
            continue
        except NetError as error:
            failure = failure or error
            continue
        if body is None:
            continue
        block = RELOCATION.search(re.sub(rb"<!--.*?-->", b"", body, flags=re.S))
        if not block:
            return None

        def value(tag: bytes) -> str | None:
            match = re.search(rb"<" + tag + rb">\s*([^<\s$]+)\s*</" + tag + rb">", block.group(1))
            return match.group(1).decode("utf-8", "replace") if match else None

        moved = f"{value(b'groupId') or group}:{value(b'artifactId') or artifact}"
        if repository == CENTRAL:
            outgoing.is_told_by_a_registry("maven", moved)
            net.is_told(CENTRAL, moved, *filter(None, [value(b"version")]))
        return (moved, coded("the-pom-of", "the POM of {name} {version}", name=name, version=version)) if moved != name else None
    if failure:
        raise failure
    return None


def packaging(net: Net, name: str, version: str, repositories: tuple[str, ...] = ()) -> str | None:
    """The ``<packaging>`` the POM of ``version`` declares, ``jar`` when it declares none; None when no repository
    has the POM. Raises NetError when none has it and one could not be read or was not asked. The hash index cannot
    tell: it files each file under one coordinate, so a version republished elsewhere has no file under its own."""
    group, artifact = name.split(":", 1)
    failure = None
    for repository in (CENTRAL, *repositories):
        try:
            if repository == CENTRAL and maven.withheld(net, (group, artifact, version)):
                raise NotPublic(coded("not-known-to-be-public", "{name} is not known to be public, so it was not asked for", name=f"{name} {version}"))
            body = net.get(f"{repository}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom",
                           stable=True, kind=maven.POM)
        except NetError as error:
            failure = failure or error
            continue
        if body is not None:
            body = re.sub(rb"<!--.*?-->", b"", body, flags=re.S)
            # The project's own, not one inside <parent>, <dependencies> or a plugin's configuration.
            body = re.sub(rb"<(parent|dependencies|dependencyManagement|build|profiles|reporting)\b.*?</\1\s*>", b"",
                          body, flags=re.S)
            match = re.search(rb"<packaging>\s*([^<\s]+)\s*</packaging>", body)
            return match.group(1).decode("utf-8", "replace") if match else "jar"
    if failure:
        raise failure
    return None


def relocated_to(net: Net, name: str, repositories: tuple[str, ...] = ()) -> tuple[str, str] | None:
    """Where the latest POM of a Maven artifact relocates it, as :func:`relocation`. The versions are the
    repositories' own list: the hash index has none without a jar, and a POM that relocates comes without one
    (mysql:mysql-connector-java has jars up to 8.0.30; 8.0.31 on are POMs that point to com.mysql)."""
    group, artifact = name.split(":", 1)
    versions, _ = _maven_metadata(net, group, artifact, repositories)
    if not versions:
        return None
    return relocation(net, name, max(versions, key=functools.cmp_to_key(lambda a, b: compare("maven", a, b))),
                      repositories)


def note_license_changes(items: list[dict], families: list[dict], license_of, workers: int = 16) -> None:
    """A caveat on advice whose target declares a more restrictive license than the version in use, or one
    binwitness does not classify (org.elasticsearch:elasticsearch 7.9.3, Apache-2.0, to 7.17, Elastic-2.0 or
    SSPL-1.0). Both sides are read the same way, ``license_of(ecosystem, name, version)``, from the registry:
    a license found inside the jar can come from a bundled library and would compare unlike with unlike.
    Where either side cannot be read or classified, nothing is said."""
    by_purl = {item["purl"]: item for item in items}
    pairs: list[tuple[dict, dict, str, str]] = []
    for item in items:
        block = item.get("upgrade") or {}
        if block.get("target"):
            pairs.append((block, item, block.get("target_package") or item["name"], block["target"]))
    for block in families:
        for purl in block["members"] if block.get("target") else ():
            pairs.append((block, by_purl[purl], by_purl[purl]["name"], block["target"]))
    keys = list(dict.fromkeys(key for _, item, name, target in pairs
                              for key in ((item["ecosystem"], item["name"], item["version"]),
                                          (item["ecosystem"], name, target))))
    declared = dict(zip(keys, map_parallel(lambda key: license_of(*key), keys, max(workers, 4))))
    changed: dict[int, tuple[dict, list[dict]]] = {}
    for block, item, name, target in pairs:
        before = declared[(item["ecosystem"], item["name"], item["version"])]
        after = declared[(item["ecosystem"], name, target)]
        if not before or not after or before["family"] in (UNKNOWN, after["family"]) or (
                after["family"] != UNKNOWN and FAMILIES.index(after["family"]) > FAMILIES.index(before["family"])):
            continue
        changed.setdefault(id(block), (block, []))[1].append(
            {"package": name, "target": target, "declared": _declared_text(after), "family": after["family"],
             "in_use": f"{item['name']} {item['version']}" if name != item["name"] else item["version"],
             "in_use_declared": _declared_text(before), "in_use_family": before["family"]})
    for block, changes in changed.values():
        block["caveats"].append({**caveat("license-changes", changes=_changes_text(changes)), "changes": changes})


_OF_A_LICENSE_CHANGE = ("target", "declared", "family", "in_use", "in_use_declared", "in_use_family")


def _changes_text(changes: list[dict]) -> str:
    alike: dict[tuple, list[str]] = {}
    for change in changes:
        alike.setdefault(tuple(change[name] for name in _OF_A_LICENSE_CHANGE), []).append(change["package"])
    return beside(coded("license-of-each", "{packages} {target} {declared} ({family}) against {in_use} {in_use_declared} ({in_use_family})",
                        packages=beside(packages, ", "), target=target, declared=declared, family=family_word(family), in_use=in_use,
                        in_use_declared=in_use_declared, in_use_family=family_word(in_use_family))
                  for (target, declared, family, in_use, in_use_declared, in_use_family), packages in alike.items())


def _declared_text(found: dict) -> str:
    """Several declarations are alternatives, as the family is read."""
    return beside(found.get("expressions") or found.get("names") or [], " or ")


def _own(item: dict, table: dict) -> dict:
    """Findings from the component's own advisories, not from another coordinate of the same file."""
    return {k: table[k] for k in item["vulnerabilities"] if not table[k]["affects"].get(item["purl"], {}).get("via")}


def _is_malicious(entry: dict, purl: str | None = None) -> bool:
    """Whether ``entry`` marks ``purl`` as malicious, falling back to the entry flag for results from before 1.3.1."""
    affected = (entry.get("affects") or {}).get(purl, {}) if purl else {}
    return bool(affected.get("malicious", entry.get("malicious")))


def _malicious(own: dict, purl: str | None = None) -> bool:
    return any(key.startswith("MAL-") or _is_malicious(entry, purl) for key, entry in own.items())


def _families(items: list[dict], table: dict) -> dict[tuple[str, str], list[dict]]:
    """Maven artifacts of one group at one version, when one of them has findings. A library shaded into a
    published host changes with the host, so it is left out."""
    named = {item["purl"]: item for item in items}
    groups: dict[tuple[str, str], list[dict]] = {}
    for item in items:
        if item["ecosystem"] != "maven" or only_in_hosts(item) and not hosts_of(item, named)[1]:
            continue
        groups.setdefault((item["name"].split(":", 1)[0], item["version"]), []).append(item)
    return {key: members for key, members in groups.items()
            if len(members) > 1 and any(_own(m, table) for m in members)}


def _named(block: dict) -> set[str]:
    """The versions that a block sends anybody to."""
    return {v for v in (block["target"], (block.get("same_line") or {}).get("target"), *(block.get("alternatives") or ()),
                        *(c["version"] for c in block["caveats"] if c["code"] == "prerelease-only")) if v}


class _Repositories:
    """Whether the versions of a list were put in the repository. One in some thousands was not: mssql-jdbc 12.7.0 has a
    directory with nothing in it but jars of its previews (mssql-jdbc-12.7.0.jre11-preview.jar)."""

    def __init__(self, net: Net, db, repositories: tuple[str, ...]):
        self.net, self.db, self.repositories = net, db, repositories
        self.has_pom = functools.cache(self._has_pom)

    def _has_pom(self, name: str, version: str) -> bool | None:
        """None where it cannot be told."""
        try:
            return maven.published_pom(self.net, (*name.split(":", 1), version), self.repositories) is not None
        except NetError:
            return None

    def lacks(self, name: str, version: str, listing: Listing) -> bool:
        """Not of a repository that has no POM for its last version either: it gives out none."""
        if ":" not in name or version not in listing.versions:      # npm and PyPI list what they have
            return False
        if self.db is not None and self.db.has("maven-hashes") and version in self.db.maven_versions(*name.split(":", 1)) and not any(
                other.startswith((f"{version}.", f"{version}-")) for other in listing.versions):
            return False        # the index has a jar of it, and there is nothing else that this could be a jar of
        others = [v for v in listing.versions if v != version]
        if (has_pom := self.has_pom(name, version)) is None:
            # Where each release is one build for each Java, one that says none is the directory of its previews.
            return java_build(version) is None and any(re.match(rf"{re.escape(version)}[.-](?:jre|jdk|java)\d+[.-]", v, re.I) for v in others) and all(
                java_build(v) is not None for v in others if not prerelease("maven", v))
        return not has_pom and bool(others) and self.has_pom(
            name, max(others, key=functools.cmp_to_key(functools.partial(compare, "maven")))) is not False

    def settle(self, advice: Callable[[list[Listing]], dict | None], names: list[str], listings: list[Listing]
               ) -> tuple[dict | None, list[Listing]]:
        """What ``advice`` says when it is given the ``listings`` of the ``names`` without what is not there."""
        while True:
            block = advice(listings)
            gone = [{v for v in _named(block) if self.lacks(name, v, listing)} if block and listing.versions else set()
                    for name, listing in zip(names, listings)]
            if not any(gone):
                return block, listings
            listings = [replace(listing, versions=[v for v in listing.versions if v not in without]) if without else listing
                        for listing, without in zip(listings, gone)]


def attach(net: Net, db, items: list[dict], table: dict, repositories: tuple[str, ...] = (), workers: int = 16,
           warnings: list[str] | None = None, log=None, families: list[dict] | None = None,
           archives: frozenset[str] = frozenset(), unopened: str = "") -> int:
    """Sets ``upgrade`` on every component with findings and ``upgrade_family`` on the members of a release
    family, whose advice is appended to ``families``; returns how many components could not be checked.
    ``unopened``: what may hold more components, as the log is to say it."""
    warnings = warnings if warnings is not None else []
    families = families if families is not None else []
    log = log or (lambda _: None)
    wanted = [item for item in items if item["vulnerabilities"]]
    if wanted and not net.offline:
        log(f"upgrade advice: looking for versions to move {len(wanted)} component(s) with findings to")
    grouped, named = _families(items, table), {item["purl"]: item for item in items}
    involved = wanted + [m for members in grouped.values() for m in members if not m["vulnerabilities"]]
    packages = sorted({(i["ecosystem"], i["name"]) for i in involved})
    in_use: dict[tuple[str, str], set[str]] = {}
    for item in involved:
        in_use.setdefault((item["ecosystem"], item["name"]), set()).add(item["version"])

    def gather(package, used=None):
        ecosystem, name = package
        try:
            records = package_records(net, db, ecosystem, name)
        except NetError as error:
            return None, Listing(None, error=coded("advisories-not-read", "OSV advisories of the package: {reason}", reason=told(error)))
        # Advice that left one out could name a version the advisory affects as clear of it.
        unread = vulns.unread_records(records, ecosystem, name)
        if unread:
            return None, Listing(None, error=coded("advisories-not-read", "OSV advisories of the package: {reason}", reason=unread))
        records = [vulns.cleaned(r) for r in records]
        used = {used} if used else in_use[package]
        floor = min(used, key=functools.cmp_to_key(functools.partial(compare, ecosystem)))
        expected = tuple(dict.fromkeys(
            f for r in records for f in vulns.fixed_versions(r, ecosystem, name) if compare(ecosystem, f, floor) > 0))

        def suffice(versions: list[str]) -> bool:
            """Whether every version in use has one to stay at or move to that no later one would be better than: on
            its line, for its platform and clear of every advisory."""
            affected = functools.cache(lambda v: any(vulns.affects(r, ecosystem, name, v) for r in records))
            return all(any(line_of(ecosystem, v) == line_of(ecosystem, version) and compare(ecosystem, v, version) >= 0
                           and _same_flavor(ecosystem, variant(ecosystem, version), v) and not prerelease(ecosystem, v)
                           and not affected(v) for v in versions) for version in used)
        return records, published_versions(net, db, ecosystem, name, repositories, expected, suffice)

    looking = progress.Step(log, lambda done: f"upgrade advice: the versions of {done} of {len(packages)} packages looked up")
    gathered = dict(zip(packages, map_parallel(looking.counting(gather), packages, max(workers, 4))))
    there = _Repositories(net, db, repositories)

    def advised(item):
        records, listing = gathered[(item["ecosystem"], item["name"])]
        own = _own(item, table)
        if records is None or not own:
            return None, listing
        block, [listing] = there.settle(lambda listings: advise(
            item["ecosystem"], item["name"], item["version"], records, *listings, own, item["purl"],
            item["purl"] in archives), [item["name"]], [listing])
        return block, listing

    advising = progress.Step(log, lambda done: f"upgrade advice: {done} of {len(wanted)} components done")
    settled = map_parallel(advising.counting(advised), wanted, max(workers, 4))
    really_there = {item["purl"]: listing for item, (_, listing) in zip(wanted, settled)}
    not_checked = 0
    for item, (block, listing) in zip(wanted, settled):
        records, _ = gathered[(item["ecosystem"], item["name"])]
        own = _own(item, table)
        aliases = alias_findings(item, table)
        if records is None and _malicious(own, item["purl"]):
            # Advisories not read keep a version from being called clear of them, not a malicious package from
            # removal.
            block = {"verdict": "remove-malicious", "target": None, "clears": [], "remaining": list(own),
                     "introduced": [], "caveats": [caveat("advisories-unread", reason=listing.error)]}
            warnings.append(coded("no-upgrade-advice", "upgrade advice for {purl}: {reason}", purl=item["purl"], reason=listing.error))
        elif records is None:
            block = {"verdict": "unverified", "target": None, "clears": [], "remaining": list(own), "introduced": [],
                     "caveats": [], "reason": listing.error}
        elif not own:
            block = {"verdict": "unverified", "target": None, "clears": [], "remaining": [], "introduced": [],
                     "caveats": [], "reason": coded("only-of-another-coordinate", "every finding comes from another coordinate of the same file")}
        if block["verdict"] == "unverified" and own:
            not_checked += 1
            warnings.append(coded("no-upgrade-advice", "upgrade advice for {purl}: {reason}", purl=item["purl"], reason=block["reason"]))
        if aliases:
            block["via_alias"] = aliases
        block["caveats"] = context_caveats(item, table, named) + block["caveats"]
        item["upgrade"] = block

    # A coordinate that stopped being published may live on under another name: its last POM says where.
    # Offline it is asked of the cache like every other lookup; one that cannot be answered is said on the item,
    # or "no published fix" would read as checked when the new coordinates were never looked at.
    stuck = [item for item in wanted if item["ecosystem"] == "maven"
             and item["upgrade"]["verdict"] in ("partial", "no-published-fix", "upgrade-across-major")]

    def moved(item):
        try:
            found = relocated_to(net, item["name"], repositories)
        except NetError as error:
            return told(error)
        return (found, gather(("maven", found[0]), item["version"])) if found else None

    for item, found in zip(stuck, map_parallel(moved, stuck, max(workers, 4))):
        if isinstance(found, str):
            item["upgrade"]["caveats"].append(
                caveat("relocation-unchecked", reason=coded("whether-it-moved", "could not determine whether the artifact moved: {reason}", reason=found)))
            continue
        if not found:
            continue
        (new_name, moved_by), (records, listing) = found
        if records is None or listing.versions is None:
            item["upgrade"]["caveats"].append(
                caveat("relocation-unchecked", reason=coded("where-it-moved", "{name}, where it moved: {reason}", name=new_name, reason=listing.error)))
            continue
        old = _Advisories("maven", item["name"], item["version"], gathered[("maven", item["name"])][0],
                          _own(item, table))
        block, _ = there.settle(lambda listings: relocated(
            "maven", item["version"], item["upgrade"], old, new_name, records, *listings, moved_by, really_there[item["purl"]]), [new_name], [listing])
        if block:
            item["upgrade"] = block

    @functools.cache
    def latest(name):
        return published_versions(net, db, "maven", name, repositories, suffice=lambda versions: False)

    for (group, version), members in sorted(grouped.items()):
        if any((m.get("upgrade") or {}).get("verdict") == "remove-malicious" for m in members):
            continue
        own_targets = {m["purl"]: (m.get("upgrade") or {}).get("target") for m in members}
        entries, names = [], {m["purl"]: m["name"] for m in members}
        for member in sorted(members, key=lambda m: m["purl"]):
            records, listing = gathered[(member["ecosystem"], member["name"])]
            package = _Advisories(member["ecosystem"], member["name"], version, records or [], _own(member, table))
            entries.append((member["purl"], package, listing))
        def together(entries):
            purls, packages, listings = zip(*entries)
            return there.settle(lambda now: family_advice("maven", group, version, list(zip(purls, packages, now)), own_targets),
                                [names[purl] for purl in purls], list(listings))[0]

        block = together(entries)
        # The index was enough for each by itself. A version they share may be a later one than it has.
        if block["verdict"] != "upgrade" and any(listing.source.get("as_of") for _, _, listing in entries):
            entries = list(zip(*list(zip(*entries))[:2], map_parallel(
                lambda entry: latest(names[entry[0]]) if entry[2].source.get("as_of") else entry[2], entries, max(workers, 4))))
            block = together(entries)
        block = apart("maven", block, entries, {m["purl"]: m.get("upgrade") for m in members}, together)
        families.append(block)
        behind = {entry["component"]: entry["last_version"] for entry in block.get("left_behind", ())}
        for member in members:
            if member["purl"] not in behind:
                member["upgrade_family"] = block["family"]
            elif member.get("upgrade"):
                member["upgrade"]["caveats"].append(caveat("left-behind", family=block["family"], target=block["target"], last=behind[member["purl"]]))
        elsewhere = {m["purl"]: (m.get("upgrade") or {}).get("fixed_elsewhere", ()) for m in members}
        for one in block.get("per_member", ()):
            if hints := [x for x in elsewhere[one["component"]] if not x["fixed"].keys().isdisjoint(one["remaining"])]:
                one["fixed_elsewhere"] = hints
    if wanted:
        counts = {v: sum(1 for i in wanted if i["upgrade"]["verdict"] == v) for v in VERDICTS}
        log("upgrade advice: " + ", ".join(f"{v} {n}" for v, n in counts.items() if n)
            + (f"; {len(families)} release famil{'y' if len(families) == 1 else 'ies'} to move together"
               if families else "")
            + (f"; not known for {n} of {len(items)} components" if (n := sum(
                1 for i in items if vulns.is_not_checked(i) or (i.get("upgrade") or {}).get("verdict") == "unverified")) else "")
            + unopened)
    return not_checked
