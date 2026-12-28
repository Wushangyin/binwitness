"""Advisories about a delivered library's own project that nothing places on one of its modules.

OSV attributes a CVE to a coordinate. That is at times the project's parent POM, a module since renamed or split, or one
that was published on its own only later: the delivery holds other modules of the project at an affected version, and
neither the vendor, the record nor the classes the fix changed say whether one of them has the flaw. They are no
candidates, which name a component; what is told of them is which coordinate the advisory is about, whether that has a
jar, and what the delivery holds of the project.

One groupId holds the modules of many projects, and their advisories cover each other's versions by chance. So most of
what is found is only counted, each with the reason (``NOT_LISTED``): what is listed and what is counted are together all
advisories of a delivered groupId that cover a version of it and are neither a finding nor a candidate.
"""
from __future__ import annotations

import functools
from collections import Counter
from collections.abc import Callable, Iterable
from typing import NamedTuple

from binwitness import vulns

# What is known of the jar a coordinate has at the version delivered, by the word that stands for it in a result.
JAR_STATES = {"jar": "it has a jar, which the delivery does not hold",
              "other_versions_only": "it has jars of other versions, and none of this one",
              "pom": "it publishes a POM and no jar",
              "none_known": "the hash index of Maven Central has no jar of it in any version",
              "split_off_later": "it has jars, but of no version in the range that the advisory gives: that is about what it was "
                                 "split off or renamed from",
              "not_told": "whether it has a jar was not found out"}

JAR_SHORT = {"jar": "not delivered", "other_versions_only": "no jar of this version", "pom": "no jar", "none_known": "no jar known",
             "split_off_later": "split off later", "not_told": "not known whether it has a jar"}

# Why an advisory is counted and not listed. Of several reasons the first one here that applies is given.
NOT_LISTED = {
    "told_already": "the CVE is a finding or a candidate in this result",
    "version_not_affected": "its record or the vendor's advisory says that the version is not affected, or it covers the version only "
                            "under a name given up long before, where the range of another module ends by then",
    "module_delivered": "the module it is about was delivered, in a version that it does not cover",
    "names_another_module": "its record or the vendor's advisory names another module",
    "fixed_classes_not_delivered": "the classes that its fix changed, or that its record names, are not in the jars delivered",
    "range_from_the_first_version": "it covers the version only by a range that names no line of versions",
    "jar_not_delivered": "the module it is about has a jar of this version, which was not delivered",
    "no_jar_of_this_version": "the module it is about has jars, and none of this version",
    "another_project": "by their parent POMs, by the versions published of each, or by another module delivered, it is about another "
                       "project of the groupId",
}


# How many versions are compared to tell whether two modules are released together. Two that are not have one or two in common
# by chance.
FIRST_VERSIONS = 5


class Release(NamedTuple):
    """A CVE that OSV attributes to modules of one groupId, and the other modules of their project delivered in one version
    those advisories cover."""
    ident: str
    group: str
    version: str
    items: list[dict]
    names: list[str]        # the coordinates whose advisories cover the version
    linked: frozenset[str]  # the purls of the items that a CPE learned for them leads to the CVE: that vouches for the project


def _covering(told, version: str) -> list[tuple[str, str | None, bool]]:
    return [one for one in told.intervals if vulns.covers_version("maven", [one], version)]


def is_about_line(told, version: str, same_line: Callable) -> bool:
    """Whether an advisory is about the version: it lists it, or the range that covers it begins on its own major line.
    Half of all ranges begin with the first version there is, and cover every version of a project's other modules below
    their end."""
    return version in told.listed or any(start != "0" and same_line(start, version) for start, _, _ in _covering(told, version))


def is_split_off(told, version: str, versions: Iterable[str]) -> bool:
    """Whether the range that covers the version is about a time before the coordinate had jars, of which there are
    ``versions``: reactor-netty-http, from 1.0 on, was a part of reactor-netty before."""
    covering = _covering(told, version)
    return bool(covering) and not any(vulns.covers_version("maven", covering, one) for one in versions)


def is_released_with(theirs: Iterable[str], own: Iterable[str], version: str) -> bool:
    """Whether the first versions that a coordinate had after the one delivered are versions of the item's module as well.
    What is split off a project goes on being released with it. A groupId that only collects packages (org.webjars.npm) has
    versions of the one that fall into a range of the other by chance."""
    key = functools.cmp_to_key(functools.partial(vulns.compare, "maven"))
    after = sorted((one for one in theirs if key(one) > key(version)), key=key)[:FIRST_VERSIONS]
    return bool(after) and set(own).issuperset(after)


class Project(NamedTuple):
    """Whether an item is of the project a coordinate stands for, by their parent POMs."""
    is_same: bool | None
    parents: list[str] | None       # the item's, as far as they are at hand; None without a POM of its own


def compared(item: tuple[str, str], name: str, parent_of: Callable, is_read: bool, same_line: Callable) -> Project:
    """``item``: its name and version. ``parent_of(name, version)``: the (name, version) of the parent, None where the POM
    states none, and False where no POM is at hand. ``is_read``: whether the POM of ``name`` at that version was read.

    The parents of the item lead to the coordinate, or both have the same one directly above them, released with them: all of
    Spring Cloud's projects have spring-cloud-build further up, and those of a groupId that collects unrelated packages a parent
    with a version of its own (bundles-pom:6), which may be the very coordinate that an advisory is about. A build that states no
    parents (Gradle's) tells nothing."""
    above, at = [], parent_of(*item)
    if at is False:
        return Project(None, None)
    while at and at not in above:
        above.append(at)
        at = parent_of(*at)
    stated = [":".join(one) for one in above]
    if any(parent == name and same_line(at_version, item[1]) for parent, at_version in above):
        return Project(True, stated)
    theirs = parent_of(name, item[1]) if is_read else False
    if above and theirs == above[0] and above[0][1] == item[1]:
        return Project(True, stated)
    return Project(False if above and at is None and theirs is not False else None, stated)


def sorted_out(releases: Iterable[Release], reason_for: Callable[[Release], str | None],
               reason_for_item: Callable[[Release, dict], str | None],
               versions_of: Callable[[str], set[str] | None], jar_states: Callable[[set[tuple[str, str]]], dict],
               compare: Callable[[dict, str], Project], released_with: Callable[[dict, str], bool], advised: Callable,
               same_line: Callable, versions_text: Callable,
               kev_dates: dict) -> tuple[list[dict], list[dict]]:
    """(the rows listed, the advisories that are only counted). ``reason_for`` and ``reason_for_item``: a word of ``NOT_LISTED``
    for the advisory as a whole, or for one item; ``versions_of(coordinate)``: the versions there is a jar of, as far as is known
    here, None when nothing tells; ``jar_states(pairs)``: a word of ``JAR_STATES`` for each (coordinate,
    version); ``compare(item, coordinate)``: see :func:`compared`; ``released_with(item, coordinate)``: see :func:`is_released_with`."""
    counted: list[dict] = []

    def count(release: Release, reason: str):
        counted.append({"id": release.ident, "packages": release.names, "version": release.version, "reason": reason,
                        "components": sorted(item["purl"] for item in release.items)})

    waiting = []
    for release in releases:
        if reason := reason_for(release):
            count(release, reason)
            continue
        reasons = {item["purl"]: reason_for_item(release, item) for item in release.items}
        items = [item for item in release.items if not reasons[item["purl"]]]
        if not items:
            count(release, min(reasons.values(), key=list(NOT_LISTED).index))
            continue
        split = {n for n in release.names if (versions := versions_of(n)) and release.version not in versions
                 and is_split_off(advised(n, release.ident), release.version, versions)}
        names = [n for n in release.names if n in split or is_about_line(advised(n, release.ident), release.version, same_line)]
        if not names:
            count(release, "range_from_the_first_version")
            continue
        waiting.append((release, items, names, split))
    states = jar_states({(name, release.version) for release, _, names, _ in waiting for name in names})
    rows: list[_Row] = []
    for release, items, names, split in waiting:
        known = {name: "split_off_later" if name in split else states[(name, release.version)] for name in names}
        if not release.linked:
            # A module with a jar of its own at the version is where the flaw is, whatever else the advisory names.
            if "jar" in known.values():
                count(release, "jar_not_delivered")
                continue
            names = [n for n in names if known[n] != "other_versions_only"]
            if not names:
                count(release, "no_jar_of_this_version")
                continue
        found = {item["purl"]: [compare(item, name) for name in names] for item in items}
        for item in items:
            found[item["purl"]] = [one._replace(is_same=False) if one.is_same is None and name in split and not released_with(item, name) else one
                                   for one, name in zip(found[item["purl"]], names)]
        same = [item for item in items if any(p.is_same for p in found[item["purl"]])]
        kept = same or [item for item in items if item["purl"] in release.linked or any(p.is_same is None for p in found[item["purl"]])]
        if not kept:
            count(release, "another_project")
            continue
        row = _Row({name: {release.version: known[name]} for name in names},
                   {item["purl"]: (item, found[item["purl"]][0].parents, bool(same)) for item in kept},
                   {release.ident: [(release.version, names)]})
        for other in [other for other in rows if other.names.keys() & row.names.keys()]:
            row.add(other)
            rows.remove(other)
        rows.append(row)
    counted.sort(key=lambda one: (list(NOT_LISTED).index(one["reason"]), one["packages"], one["id"], one["version"]))
    told = [row.told(advised, versions_text, kev_dates) for row in rows]
    return sorted(told, key=lambda row: (not any(c["same_project"] for c in row["components"]),
                                         not any(a["kev_date_added"] for a in row["advisories"]),
                                         min(vulns.SEVERITIES.index(a["severity"]) for a in row["advisories"]),
                                         row["packages"][0]["name"])), counted


class _Row(NamedTuple):
    """The advisories of coordinates that share one, of what is delivered of their project."""
    names: dict[str, dict[str, str]]        # coordinate -> version delivered -> a word of JAR_STATES
    items: dict[str, tuple[dict, list[str] | None, bool]]   # with the parents, and whether it is known to be of the project
    advisories: dict[str, list[tuple[str, list[str]]]]      # CVE -> versions delivered, with the coordinates that cover each

    def add(self, other: _Row):
        for name, states in other.names.items():
            self.names[name] = self.names.get(name, {}) | states
        for purl, (item, parents, is_same) in other.items.items():
            self.items[purl] = (item, parents, is_same or self.items.get(purl, (item, parents, False))[2])
        for ident, found in other.advisories.items():
            self.advisories.setdefault(ident, []).extend(found)

    def told(self, advised: Callable, versions_text: Callable, kev_dates: dict) -> dict:
        advisories = []
        for ident, found in self.advisories.items():
            names = sorted({name for _, names in found for name in names})
            records = [advised(name, ident) for name in names]
            advisories.append({"id": ident, "advisories": sorted({i for told in records for i in told.ids}),
                               "title": next((told.title for told in records if told.title), ""),
                               "severity": min((told.severity for told in records), key=vulns.SEVERITIES.index),
                               "kev_date_added": kev_dates.get(ident), "packages": names, "versions": versions_text(names, ident),
                               "delivered_versions": sorted({version for version, _ in found})})
        advisories.sort(key=lambda a: (a["kev_date_added"] is None, vulns.SEVERITIES.index(a["severity"]), a["id"]))
        packages = []
        for name, states in sorted(self.names.items()):
            state = next(word for word in JAR_STATES if word in states.values())
            packages.append({"name": name, "jar": state, "why": JAR_STATES[state]})
        return {"packages": packages, "advisories": advisories,
                "components": [{"purl": purl, "name": item["name"], "version": item["version"], "same_project": is_same or None,
                                "parents": parents} for purl, (item, parents, is_same) in sorted(self.items.items())]}


def counts(listed: list[dict], counted: list[dict]) -> dict:
    """What a summary says of them. A CVE is counted once for each groupId it is attributed to and each version delivered."""
    of_rows = [a for row in listed for a in row["advisories"]]
    return {"rows": len(listed), "listed": sum(len(a["delivered_versions"]) for a in of_rows),
            "known_exploited": len({a["id"] for a in of_rows if a["kev_date_added"]}),
            "not_listed": len(counted), "not_listed_because": dict(sorted(Counter(one["reason"] for one in counted).items()))}
