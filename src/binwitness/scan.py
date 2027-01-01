"""Scan orchestration: walk inputs, identify components, attach licenses and vulnerabilities."""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import posixpath
import re
import secrets
import sys
import urllib.parse
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator
from contextlib import closing, suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cache
from pathlib import Path
from types import MappingProxyType
from typing import NamedTuple

from binwitness import (__version__, codestore, dependencies, maven, maven_names, npmtree, nvd, origins, outgoing, products, progress, pypi,
                        pypitree, reachability, registries, scanned_files, source_only, staticjs, traces, uncovered, unplaced, upgrades, vulns)
from binwitness.archive import APPLICATIONS_OWN, NO_BUILD_SCRIPTS, UNREADABLE, Walker, file_digests, printable
from binwitness.dependencies import OWN_POM, Stated, containers, every_name, names as names_needed, stated as stated_in
from binwitness.jar import (JarFacts, coordinates, entries, filename_match, jar_facts, name_hints, packages_in,
                           representative_class, split_name, version_hints)
from binwitness.licenses import FAMILIES, UNKNOWN, expression_family, family
from binwitness.localdb import CANDIDATE_DATASETS, DATASETS, OSV_DATASET, LocalDb
from binwitness.net import Net, NetError, OfflineMiss, cited, map_parallel
from binwitness.npm import NpmPackage, names_in, pnpm_projects
from binwitness.npm import parse as parse_npm
from binwitness.outgoing import in_groups
from binwitness.products import STATED_OF_ITSELF
from binwitness.versions import identity
from binwitness.wording import add_codes, coded, first_few
# The local index lacks some public jars (it keeps one coordinate per file, and Google's repository is not
# Central), so absence from it does not mean that no registry has the file.
OFFLINE_UNKNOWN = coded("not-in-the-datasets", "not in the local datasets or the cache; an online scan can tell whether a registry has it")
HASH_INDEX_MISSING = coded("hash-index-missing", "the Maven Central hash index is not installed; `binwitness db sync maven-hashes` installs it, "
                           "and an offline scan then identifies the published ones")
HASH_INDEX_ENDS = ("the local maven-hashes dataset does not have the SHA-1 of every jar published after {date}; an online scan, or "
                   "`binwitness db sync maven-hashes --full` before this one, can tell whether it is one of those",
                   "the local maven-hashes dataset does not have the SHA-1 of every jar published after {date}; an online scan, or "
                   "`binwitness db sync maven-hashes --full` before this one, can tell whether they are among those")

# From a file's hash, from what is in it, from what a file says, and from a version number that a library left in what it was
# merged into (see traces).
CONFIDENCE = ("exact", "content", "declared", "trace")
# Each candidate costs a checksum and a directory lookup, and the search stops at the first full match.
# bcprov 1.64 needs nine: its debug, ext and JDK-range variants share every class name.
CONTENT_CANDIDATES = 10
# Share of the missing and of the extra entries one package rename must explain before a jar counts as a
# relocated copy of the artifact it declares, rather than a host that shades it.
RELOCATED_SHARE = 0.8
DEPS_DEV = "https://api.deps.dev/v3"


@dataclass
class Options:
    first_party_groups: tuple[str, ...] = ()
    first_party_jars: tuple[str, ...] = ()
    first_party_npm: tuple[str, ...] = ()
    first_party_pypi: tuple[str, ...] = ()
    # Hosts that pass on a public registry and nothing else, so that what comes from them may be asked about.
    public_mirrors: tuple[str, ...] = ()
    # Packages that are public though no list has them, wherever a file has them from.
    public_npm: tuple[str, ...] = ()
    public_pypi: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    scan_js: bool = True
    licenses: bool = True
    vulnerabilities: bool = True
    # Round-trips dominate a cold scan, and a stalled request holds its worker until the timeout; more
    # workers keep the rest moving (a 190-jar war: 834 s at 8 workers / 120 s timeout, 198 s at 16 / 30 s).
    workers: int = 16
    unpacker: str | None = None
    # Sends one class name per unidentified jar to Maven Central search, so it is opt-in.
    class_search: bool = False
    # Repositories besides Maven Central that publish releases (milestones, vendors' own); checked after it.
    maven_repos: tuple[str, ...] = ()
    # Advice on which published version leaves the findings behind: two lookups per vulnerable package.
    upgrades: bool = True
    # The lookup mode asked for, as recorded in the result. Not inferable from what was available: asking for
    # local datasets that are not installed leaves no datasets, which is not an online scan.
    lookup: str | None = None
    # Whether the application's code can call the classes each finding is about (see reachability): reads every
    # class, and online, the GitHub commits the findings' advisories cite.
    reachability: bool = True
    # Keep analysed application classes, resources and finding-referenced library classes beside binwitness.json.
    keep_code: bool = False
    # What the user says the delivery is, as vendor:product:version of NVD.
    products: tuple[str, ...] = ()


@dataclass
class _Jar:
    facts: JarFacts
    locations: list[str] = field(default_factory=list)
    code: reachability.Unit | None = None
    filenames: set[str] = field(default_factory=set)


def purl(ecosystem: str, name: str, version: str) -> str:
    quote = urllib.parse.quote
    if ecosystem == "maven":
        group, artifact = name.split(":", 1)
        return f"pkg:maven/{quote(group)}/{quote(artifact)}@{quote(version)}"
    if ecosystem == "pypi":
        return f"pkg:pypi/{quote(name)}@{quote(version)}"
    if name.startswith("@") and "/" in name:
        scope, bare = name.split("/", 1)
        return f"pkg:npm/{quote(scope)}/{quote(bare)}@{quote(version)}"
    return f"pkg:npm/{quote(name)}@{quote(version)}"


def _where(repository: str | None) -> str:
    return "Maven Central" if repository in (None, maven.CENTRAL) else repository


def _is_one_release(version: str, other: str) -> bool:
    """Whether one says no more than the other of the same release: "1.2.83" and "1.2.83_noneautotype"."""
    short, long = sorted((version, other), key=len)
    return long.startswith(short) and not long[len(short):][:1].isdigit() and not re.match(r"\.\d", long[len(short):])


def _plain(package: str) -> str:
    """What a front-end library is called, without what npm, WebJars and others write differently: "highlight.js" and
    "highlightjs"."""
    return re.sub(r"[^a-z0-9]|js$", "", re.split("[/:]", package.lower())[-1])


def _package_around(location: str, installed: dict[str, NpmPackage]) -> NpmPackage | None:
    """The npm package that a file came in. ``installed``: by folder."""
    folder = posixpath.dirname(location)
    while folder and folder not in installed and not folder.endswith("!") and posixpath.basename(folder) != "node_modules":
        folder = posixpath.dirname(folder)
    return installed.get(folder)


class _Components:
    """Components keyed by purl; repeated sightings merge their evidence and locations."""

    def __init__(self):
        self.items: dict[str, dict] = {}
        # A label in contained_in can name unrelated jars in different applications.
        self.hosts: dict[str, set[str]] = {}
        # purl -> the folders of the files that state its scope, and where it was seen without one.
        self.stated_in: dict[str, set[str]] = {}        # key -> the lock files that state its scope
        self.unstated: dict[str, list[str]] = {}

    def add(self, ecosystem, name, version, *, method, confidence, location, scope="unknown", file=None,
            contained_in=None, license_=None, host_sha1=None):
        key = purl(ecosystem, name, version)
        item = self.items.setdefault(key, {
            "purl": key, "ecosystem": ecosystem, "name": name, "version": version, "scope": None,
            "confidence": confidence, "evidence": [], "locations": [], "files": [], "contained_in": [],
            "only_in_hosts": True, "declared_license": None, "license": None, "vulnerabilities": []})
        if CONFIDENCE.index(confidence) < CONFIDENCE.index(item["confidence"]):
            item["confidence"] = confidence
        evidence = {"method": method, "confidence": confidence}
        if evidence not in item["evidence"]:
            item["evidence"].append(evidence)
        if location not in item["locations"]:
            item["locations"].append(location)
        if file and not any(f["sha1"] == file["sha1"] for f in item["files"]):
            item["files"].append(file)
        if host_sha1:
            self.hosts.setdefault(key, set()).add(host_sha1)
        if file or not contained_in:
            item["only_in_hosts"] = False
        elif contained_in not in item["contained_in"]:
            item["contained_in"].append(contained_in)
        # Shipped if any sighting says so; dev only when every sighting agrees. A sighting without a scope (an
        # installed package.json) does not vote: see settle_scopes.
        if scope is None:
            self.unstated.setdefault(key, []).append(location)
        else:
            self.stated_in.setdefault(key, set()).add(location)
            if scope == "runtime" or item["scope"] is None:
                item["scope"] = scope
            elif item["scope"] != scope and item["scope"] != "runtime":
                item["scope"] = "unknown"
        if license_ and not item["declared_license"]:
            item["declared_license"] = license_
        return item

    def settle_scopes(self, is_for: Callable[[str, str, str], bool]):
        """An installed copy is for development only when the lock file of its project says so: another project's says
        nothing of whether this copy ships. ``is_for``: whether a lock file (the second) is that of a copy (the third)."""
        for key, item in self.items.items():
            item["scope"] = item["scope"] or "unknown"
            if item["scope"] == "dev" and not all(any(is_for(item["ecosystem"], lock, copy) for lock in self.stated_in[key])
                                                  for copy in self.unstated.get(key, ())):
                item["scope"] = "unknown"


# The folder that npm has everything of a package in when it packs it, in an archive of any name. A few are packed by other
# means, in one by the package's own name.
_PACKED = re.compile(r"(?<!\.zip)!/([^/]+)$", re.I)


class _NpmProjects:
    """The lock files and package.json files of the inputs' npm projects, kept until the findings are known."""

    def __init__(self):
        self.locks: dict[str, bytes] = {}
        self.manifests: dict[str, bytes] = {}       # by folder
        self.workspaces: dict[str, list[dict]] = {}         # by folder, what other files than these say of its projects
        self.packed: dict[str, NpmPackage] = {}     # by folder, those of the manifests that are in a package's own archive
        self.packed_here: set[str] = set()          # by folder, those of a project that is there too, and asks for the same
        self.not_read: set[str] = set()             # lock files that are there and could not be read
        self._read: dict[str, object] = {}          # the manifests, as far as they were needed
        self._projects_of: dict[str, set[str]] = {}         # see _named_in

    def settle_packed(self) -> list[tuple[NpmPackage, str]]:
        """The packages in the archives that npm publishes them in, and where each is. One that the repository has the
        project of is packed from that, and none that is not to be published is the registry's."""
        found = {}
        for folder, data in self.manifests.items():
            if (inside := _PACKED.search(folder)) and self._manifest(folder) and self._manifest(folder).get("private") is not True:
                for package in parse_npm("package.json", data).packages:
                    if inside[1] in ("package", package.name.removeprefix("@types/")) and (inside[1] == "package" or package.name[:1] == "@"):
                        package.source = "package.json in the package's archive"
                        found[folder] = package
        # A registry keeps a list of a package's versions beside their archives, under the same file name.
        projects = [each for folder in self.manifests if folder not in found and isinstance(each := self._manifest(folder), dict)
                    and not isinstance(each.get("versions"), dict)]
        own = uncovered.names_of(projects)
        self.packed = {folder: package for folder, package in found.items() if package.name not in own}
        self.packed_here = {folder for folder, package in found.items() if package.name in own and any(
            uncovered.asks_for_no_more(self._manifest(folder), project) for project in projects if project.get("name") == package.name)}
        return [(package, posixpath.join(folder, "package.json")) for folder, package in self.packed.items()]

    def linked(self) -> list[tuple[str, str]]:
        return [(name, posixpath.join(folder, "package.json")) for folder in self.manifests.keys() - self.packed.keys()
                for name in npmtree.linked_by(self._manifest(folder))]

    def _own_to(self) -> Callable[[str], dict[str, set[str] | None]]:
        """What is among the inputs themselves of what the project of a folder asks for, and in which versions where that
        matters: the projects, and the packages whose archives lie in its folder and not in that of another one."""
        projects = self.manifests.keys() - self.packed.keys()
        own = uncovered.names_of(map(self._manifest, projects))
        every: dict[str, set[str] | None] = {}
        by_project: dict[str, dict[str, set[str] | None]] = {}
        for folder, package in self.packed.items():
            above = next((at for at in uncovered.folders_above(folder) if at in projects), None)
            for names in [every] if above is None else [every, by_project.setdefault(above, {})]:
                names.setdefault(package.name, set()).add(package.version)
        every |= own

        def own_to(asking: str) -> dict[str, set[str] | None]:
            # Side by side they are what the others ask for. A registry has each in a folder of its own.
            if asking in self.packed:
                return every
            found: dict[str, set[str] | None] = {}
            for project, names in by_project.items():
                inside = "" if asking == project else asking.removeprefix(f"{project}/") if project else asking
                if (asking == project or inside != asking or not project) and npmtree.in_project(self._manifest(project), inside):
                    for name, versions in names.items():
                        found[name] = found.get(name, set()) | versions
            return found | own if found else own
        return own_to

    def is_for(self, lock: str, copy: str) -> bool:
        """Whether a copy in a node_modules was installed for the project whose lock file it is: the folder is beside
        the lock file or in one of the workspaces. A folder further below is a project of its own."""
        folder = posixpath.dirname(lock)
        if posixpath.basename(folder) == "node_modules":
            if copy.startswith(folder + "/"):
                return True
            folder = posixpath.dirname(folder)
        at = uncovered.folder_installed_for(copy)
        # A lock file that is an input by itself is in no folder, and beside nothing.
        return bool(folder) and (at == folder or at.startswith(folder + "/") and (
            npmtree.in_project(self._manifest(folder), at[len(folder) + 1:]) or at in self._named_in(lock)))

    def _named_in(self, lock: str) -> set[str]:
        """The folders of the projects that a lock file says it is for."""
        if lock not in self._projects_of:
            folder, name = posixpath.split(lock)
            of_it = pnpm_projects if name.lower() == "pnpm-lock.yaml" else npmtree.folders_linked_in if name.lower().endswith(".json") else None
            self._projects_of[lock] = {posixpath.normpath(posixpath.join(folder.removesuffix("/node_modules"), project))
                                       for project in of_it(self.locks[lock])} if of_it and lock in self.locks else set()
        return self._projects_of[lock]

    def is_own(self, copy: str, folder: str, is_project: bool) -> bool:
        """Whether a folder that a link puts among the installed packages (``copy``: the package.json there) is one of the
        repository's own: a workspace, one that is not to be published, or a project that nothing asks for by its place."""
        stated = self._manifest(folder)
        if isinstance(stated, dict) and stated.get("private") is True:
            return True
        parts = folder.split("/")
        for depth in range(len(parts) - 1, 0, -1):
            above, inner = "/".join(parts[:depth]), "/".join(parts[depth:])
            if any(npmtree.in_project(root, inner) for root in (self._manifest(above), *self.workspaces.get(above, ()))):
                return True
            if above.endswith("!"):
                break
        project, _, name = posixpath.dirname(copy).rpartition("/node_modules/")
        asked = self._manifest(project)
        return is_project and not (isinstance(asked, dict) and npmtree.is_asked_for_by_place(asked, name))

    def attach(self, items: list[dict]):
        """What brings each npm package with findings into the project, and whether its fix is within the ranges of
        what requires it."""
        found = [item for item in items if item["ecosystem"] == "npm" and item["vulnerabilities"]]
        for item in found:
            item["introduced_by"] = []
        for location, data in sorted(self.locks.items()):
            there = [item for item in found if location in item["locations"]]
            folder, name = posixpath.split(location)
            if name.lower() == ".package-lock.json":
                # What npm installed from the lock file above, which says the same and what the project requires.
                folder = posixpath.dirname(folder)
                if {posixpath.join(folder, n) for n in ("package-lock.json", "npm-shrinkwrap.json")} & self.locks.keys():
                    continue
            if there:
                tree = npmtree.read(name, data, self._manifests(folder))
                for item in there:
                    item["introduced_by"].append(
                        {"lockfile": location, **npmtree.introduced(tree, item["name"], item["version"])})
        for item in found:
            locks = [entry["lockfile"] for entry in item["introduced_by"]]
            upgrades.note_ranges(item, all(any(self.is_for(lock, copy) for lock in locks)
                                           for copy in item["locations"] if copy not in self.locks))

    def settle_yarn(self, sightings: list[tuple[NpmPackage, str]]):
        """What of a yarn.lock is for development, which only the package.json files tell."""
        scopes = {location: npmtree.yarn_scopes(data, self._manifests(posixpath.dirname(location)))
                  for location, data in self.locks.items() if posixpath.basename(location).lower() == "yarn.lock"}
        for package, location in sightings:
            if location in scopes:
                package.scope = scopes[location].get(f"{package.name}@{package.version}", "unknown")

    def not_covered(self, sightings: list[tuple[str, str | None, str]]
                    ) -> tuple[list[str], list[str], list[str], dict[str, dict[str, str]], dict[str, dict[str, str]]]:
        """The package.json files whose dependencies are not among the ``sightings`` (package name, version, location),
        those whose are there only for another folder's lock file or node_modules, those of them for which it is only
        taken to be, and what the others cannot do without and is not among them either: as it is nowhere, or as their lock
        file could not be read."""
        locks: dict[str, dict[str, set] | None] = {posixpath.dirname(at): None for at in self.not_read}
        installed: dict[str, dict[str, set]] = {}
        folders_of: dict[str, set[str]] = {}        # the names of the folders in a node_modules, which an alias gives
        for name, version, at in sightings:
            _, inside, within = uncovered.as_a_folder(at).partition("/node_modules/")
            above = uncovered.folder_installed_for(at)
            stated = installed.setdefault(above, {}) if inside else locks.setdefault(posixpath.dirname(at), {})
            # Another package's own is for that one. pnpm has them all in .pnpm, with links to what each may use.
            if "node_modules/" in within and not within.startswith("."):
                continue
            if inside:
                folders_of.setdefault(above, set()).add(posixpath.dirname(within).rpartition("node_modules/")[2])
            if stated is not None:
                stated.setdefault(name, set()).add(version)
        named: dict[str, set[str]] = defaultdict(set)
        for at in self.locks:
            named[posixpath.dirname(at).removesuffix("/node_modules")] |= self._named_in(at)

        @cache
        def also_in(folder: str) -> set[str]:
            return folders_of.get(folder, set()).union(*(
                names_in(posixpath.basename(at), data) for at, data in self.locks.items()
                if folder in (posixpath.dirname(at), posixpath.dirname(at).removesuffix("/node_modules"))))

        @cache
        def set_in(folder: str, asking: str) -> set[str]:
            asks = self._manifest(asking)
            return npmtree.set_by(self._manifest(folder), next((
                data for at, data in self.locks.items() if posixpath.split(at)[0] == folder and at.lower().endswith("pnpm-lock.yaml")), None),
                asks.get("name") if isinstance(asks, dict) else None)

        def file_in(folder):
            return posixpath.join(folder, "package.json")

        left, elsewhere, taken, *asked = uncovered.npm(
            {folder: self._manifest(folder) for folder in self.manifests if folder not in self.packed_here}, locks, installed, named, also_in,
            set_in, self._own_to(),
            self.packed.keys())
        return (*(list(map(file_in, folders)) for folders in (left, elsewhere, taken)),
                *({file_in(folder): asks for folder, asks in of.items()} for of in asked))

    def asked(self, project_files: list[str]) -> dict[str, dict[str, str | None]]:
        """What each of the package.json files asks for; "*" for one that cannot be read."""
        own_to = self._own_to()
        stated = {at: self._manifest(posixpath.dirname(at)) for at in project_files}
        return {at: uncovered.asked_by_npm(manifest, own_to(posixpath.dirname(at))) if isinstance(manifest, dict) else {"*": None} for at, manifest in stated.items()}

    def folder_around(self, location: str) -> str:
        """That of the nearest package.json above a file, or what it is packed in."""
        folder = posixpath.dirname(location)
        while folder.strip("/") and folder not in self.manifests and not folder.endswith("!"):
            folder = posixpath.dirname(folder)
        return folder

    def around(self, location: str) -> tuple[str, str] | None:
        """The name and version that the nearest package.json above a file states."""
        stated = self._manifest(self.folder_around(location))
        named = (stated.get("name"), stated.get("version")) if isinstance(stated, dict) else ()
        return named if named and all(isinstance(x, str) for x in named) else None

    def _manifest(self, folder: str):
        """What a folder's package.json holds; None without one that can be read."""
        if folder not in self._read:
            try:
                self._read[folder] = json.loads(self.manifests.get(folder, b"null"))
            except (ValueError, RecursionError):
                self._read[folder] = None
        return self._read[folder]

    def _manifests(self, folder: str) -> dict[str, dict | None]:
        above = f"{folder}/" if folder else ""
        return {at[len(above):]: self._manifest(at) for at in self.manifests if at == folder or at.startswith(above)}


# app/.venv/lib/python3.12/site-packages/, app/venv/Lib/site-packages/
_ENVIRONMENT = re.compile(r"(.*?)/(?:lib(?:64)?/)?(?:python[^/]*/)?(?:site|dist)-packages/", re.I)


def _environment_is_for(lock: str, copy: str) -> bool:
    """Whether a Python package is in an environment that is beside a lock file, or that the lock file is in."""
    folder, environment = posixpath.dirname(lock), _ENVIRONMENT.match(copy)
    return bool(folder and environment) and folder in (environment[1], posixpath.dirname(environment[1]))


def _identify_scripts(releases: staticjs.Releases, entries: list[dict], projects: _NpmProjects, sightings: list[tuple[NpmPackage, str]],
                      workers: int, log: Callable[[str], None]) -> list[list[tuple[dict | NetError | None, list[str]]]]:
    """For each script what it is found to be, with those of its places where it is that; the error for those where that could
    not be looked up. What is said of one goes by what else is around it, so all are asked for at first."""
    by_folder: dict[str, dict[str, set[str]]] = {}
    everywhere: dict[str, set[str]] = {}
    for package, at in sightings:
        folder = uncovered.folder_installed_for(at)
        by_folder.setdefault(posixpath.dirname(at) if folder == at else folder, {}).setdefault(package.name, set()).add(package.version)
        everywhere.setdefault(package.name, set()).add(package.version)
    stated: dict[str, dict[str, set[str]]] = {}

    def stated_above(folder: str) -> dict[str, set[str]]:
        if folder not in stated:
            told: dict[str, set[str]] = {}
            for above in uncovered.folders_above(folder):
                for name, versions in by_folder.get(above, {}).items():
                    told.setdefault(name, set()).update(versions)
                if above.endswith("!"):
                    break
            # Only once it is whole: the scripts are gone through side by side.
            stated[folder] = told
        return stated[folder]

    def ask(entry):
        try:
            with outgoing.about(entry["locations"][0]):
                return staticjs.ask_the_index(releases, entry["script"])
        except NetError as error:
            return error
    asking = progress.Step(log, lambda done: f"looking scripts up by their hashes: {done} of {len(entries)}")
    hits = map_parallel(asking.counting(ask), entries, workers)
    beside: dict[str, set[str]] = {}
    for entry, found in zip(entries, hits):
        for hit in found if isinstance(found, list) else ():
            if hit.get("type") != "npm" or staticjs.is_foreign(hit.get("file", "")):
                continue
            for at in entry["locations"]:
                if staticjs.is_a_sign_of(entry["script"], at, hit):
                    beside.setdefault(hit["name"], set()).update((posixpath.dirname(at), staticjs.root_of(at, hit.get("file", ""))))

    def identify(pair):
        entry, found = pair
        if isinstance(found, NetError):
            return [(found, entry["locations"])]
        verdicts: dict[str, tuple[dict | NetError | None, list[str]]] = {}
        for at in entry["locations"]:
            around = {hit["name"]: ({posixpath.dirname(at), staticjs.root_of(at, hit.get("file", ""))}) for hit in found}

            def has_others(name: str) -> bool:
                return not beside.get(name, set()).isdisjoint(around.get(name, ()))
            place = staticjs.Place(at, projects.around(at), stated_above(posixpath.dirname(at)), everywhere)
            try:
                with outgoing.about(at):
                    verdict = staticjs.identify(releases, entry["script"], place, has_others)
                    if verdict and verdict["name"] and staticjs.is_project_s_own(
                            releases, verdict, place.project, posixpath.basename(at), entry["script"].head):
                        verdict["is_own"] = True
            except NetError as error:
                verdict = error
            key = str(verdict) if isinstance(verdict, NetError) else json.dumps(verdict, sort_keys=True)
            verdicts.setdefault(key, (verdict, []))[1].append(at)
        return list(verdicts.values())
    matching = progress.Step(log, lambda done: f"matching scripts to npm releases: {done} of {len(entries)}")
    return map_parallel(matching.counting(identify), list(zip(entries, hits)), workers)


class _PythonProjects:
    """The lock files, project files and environments of the inputs' Python projects, kept until the findings are
    known."""

    def __init__(self):
        self.locks: dict[str, bytes] = {}
        self.projects: dict[str, bytes] = {}        # by path, its last part in lower case
        self.taken_in: dict[tuple[str, str], str] = {}      # (requirements file, what it names) -> that file
        # By folder: (package, where, whether it was asked for by name, whether it is the project itself)
        self.environments: dict[str, list[tuple[pypi.PythonPackage, str, bool | None, bool]]] = {}

    def add_installed(self, package: pypi.PythonPackage, location: str, asked: bool | None, own: bool):
        folder = posixpath.dirname(location)
        if posixpath.basename(folder).lower() == pypi.EGG_INFO:
            folder = posixpath.dirname(folder)      # the egg, of which each is a folder or a zip of its own
        if folder.lower().endswith((".dist-info", ".egg-info", ".egg", ".egg!")):
            folder = posixpath.dirname(folder)
        if folder.lower().endswith(".whl!") or pypi.is_of_sources(location):
            # Packages side by side are installed together.
            folder = uncovered.project_folder(location)
        self.environments.setdefault(folder, []).append((package, location, asked, own))

    def attach(self, items: list[dict], ask: Callable[[list[tuple[str, str]]], dict]):
        """What brings each Python package with findings into the project, and whether its fix is within the ranges of
        what requires it. ``ask``: see :func:`pypitree.published_requirements`, of several, as far as it can be told."""
        found = [item for item in items if item["ecosystem"] == "pypi" and item["vulnerabilities"]]
        for item in found:
            item["introduced_by"] = []
        projects = []
        for location in sorted(self.locks):
            if there := [item for item in found if location in item["locations"]]:
                lock, beside = self.installed_together(location)
                projects.append(({"lockfile": location, **({"installed_with": beside} if beside else {})}, there, lock))
        for folder, packages, lock in self._installed():
            copies = {location for _, location, _, _ in packages}
            there = [item for item in found if any(copy in copies and not any(
                _environment_is_for(at, copy) for at in item["locations"] if at in self.locks) for copy in item["locations"])]
            if there:
                projects.append(({"environment": folder}, there, lock))
        known = {_python_key(package.name, package.version): package.requires for packages in self.environments.values()
                 for package, *_ in packages if package.requires is not None}
        listed = {_python_key(item["name"], item["version"]) for item in items if item["ecosystem"] == "pypi"}
        questions = {_python_key(*package): package for _, there, lock in projects
                     for package in lock.questions({item["name"] for item in there})}
        # Only of what the advisories were asked about: another package's name may be nobody's business.
        answers = ask([package for key, package in sorted(questions.items(), key=lambda q: q[1])
                       if key in listed and key not in known])
        known |= {key: stated for key, (stated, _) in answers.items() if stated is not None}
        for place, there, lock in projects:
            pythons = {answers.get(_python_key(p.name, p.version), (None, None))[1] for p in lock.packages if p.version}
            tree = pypitree.with_requirements(lock, lambda name, version: known.get(_python_key(name, version)), pythons - {None})
            for item in there:
                item["introduced_by"].append({**place, **pypitree.introduced(tree, item["name"], item["version"])})
        for item in found:
            upgrades.note_ranges(item, True)

    def read(self, location: str) -> pypitree.Lock:
        folder, name = posixpath.split(location)
        project = pypitree.PROJECT_OF.get(name.lower())
        return pypitree.read(name, self.locks[location], self.projects.get(posixpath.join(folder, project)) if project else None)

    def _lock(self, location: str, seen: set[str]) -> pypitree.Lock:
        """A lock file, or a requirements file with those it takes in."""
        seen.add(location)
        lock, missing = self.read(location), []
        for wanted in lock.takes_in:
            at = self.taken_in.get((location, wanted))
            if at not in self.locks:
                missing.append(wanted)
            elif at not in seen:
                other = self._lock(at, seen)
                lock.add(other)
                missing += other.takes_in
        lock.takes_in = missing
        return lock

    def installed_together(self, location: str) -> tuple[pypitree.Lock, list[str]]:
        """A lock file, or a requirements file with those it takes in and those that take it in, and which these are."""
        lock, above = self._lock(location, seen := set()), [location]
        for file in above:
            above += [by for (by, _), at in self.taken_in.items() if at == file and by not in above]
            if file not in seen and file in self.locks:
                other = self._lock(file, seen)
                lock.add(other)
                lock.takes_in += other.takes_in
        return lock, sorted(seen - {location})

    def _installed(self):
        """The environments, each with the copies that packages in it ship of others."""
        inner: dict[str, list[tuple[str, list]]] = {}
        for folder, packages in self.environments.items():
            above = [at for at in self.environments if at and folder.startswith(at + "/")]
            site = re.match(r"(.*?/(?:site|dist)-packages)/.", folder)
            if above or site:
                outer = min(above, key=len) if above else site[1]
                inner.setdefault(outer, []).append((folder[len(outer) + 1:], packages))
            else:
                inner.setdefault(folder, [])
        for folder, shipped in sorted(inner.items()):
            packages = self.environments.get(folder, [])
            lock = pypitree.installed([(package, asked, own) for package, _, asked, own in packages], folder)
            for below, copies in shipped:
                within = re.sub(r"^[^/]*\.whl!/", "", below, flags=re.I).partition("/")[0]
                lock.packages += [pypitree.Package(package.name, package.version, within=within) for package, *_ in copies]
            yield folder, packages + [copy for _, copies in shipped for copy in copies], lock


def _in_lower_case(location: str) -> str:
    folder, name = posixpath.split(location)
    return posixpath.join(folder, name.lower())


def _python_key(name: str, version: str) -> tuple:
    return name, identity("pypi", version)


def _is_named_for(folder: str, package: pypi.PythonPackage) -> bool:
    """Whether a folder is that of a source package, and not that of a project which happens to have a number."""
    version = pypi.file_version(package.name, folder + ".tar.gz")
    return version is not None and identity("pypi", version) == identity("pypi", package.version)


# Of the files that requirements files take in by other names than a list has: how many, how much, and how many steps from one
# to the next.
LISTS_MAX_COUNT, LISTS_MAX_SIZE, LISTS_MAX_STEPS = 1000, 64 << 20, 20


class _PythonFiles:
    """The Python packages of the inputs' files. What :meth:`take` is given in passing is put together by
    :meth:`settle`: who installed a package is in a file beside its metadata, which may come before or after it."""

    def __init__(self):
        self.packages: list[tuple[pypi.PythonPackage, str]] = []
        self.left_out: list[tuple[str, str | None, str]] = []       # (name, version if stated, where)
        self.folders: list[tuple[str, str]] = []        # (name, where) of what is from a folder of the project
        # (name, origin, hosts, where) of what a file says is from somewhere, and makes no component
        self.elsewhere: list[tuple[str, str, tuple[str, ...], str]] = []
        self.unpinned: list[dict] = []
        self.distribution: list[dict] = []      # installed by the Linux distribution, which patches them itself
        self.read: set[str] = set()         # every Python file seen, one not readable included
        self._installed: dict[str, list[tuple[pypi.PythonPackage, str]]] = {}
        self._notes: dict[str, dict[str, bytes]] = {}
        self._owned: dict[str, set[str]] = {}       # by the folder of its metadata, those that a package says are its
        self._includes: list[tuple[str, str]] = []
        self._problems: list[str] = []
        self.locks_not_read: set[str] = set()
        self.installed_not_read: set[str] = set()
        self.projects = _PythonProjects()
        self.covered_from_elsewhere: list[str] = []
        self.taken_for_covered: list[str] = []
        self.asked: dict[str, dict[str, str | None]] = {}       # by the project files that are not covered, or whose lock file was not read
        self.missing: dict[str, dict[str, str | None]] = {}     # what the lock file of the others does not have of it
        self._named: dict[str, dict[str, set[str]]] = {}        # by file, with those it takes in: the packages and their versions
        self._environments: dict[str, list[uncovered.Environment]] = {}
        self._own: set[str] = set()     # the names of the projects
        self._limits: set[tuple[str, str]] = set()      # (requirements file, one that only says for it in which versions)
        self._indexes: dict[str, list[tuple[str, str]]] = {}        # by requirements file, its options that say where to look
        self.lists_by_other_names: set[str] = set()

    def take(self, kind: str, location: str, data: bytes) -> bool:
        """Whether it says anything of packages."""
        folder, name = posixpath.split(location)
        if kind == "python-note":
            if (owned := pypi.owned(location, data)) is not None:
                self._owned.setdefault(folder, set()).update(owned)
            # The list of its files can be long, and is not needed again.
            self._notes.setdefault(folder, {})[name] = data if name != "RECORD" else b""
            return False
        if kind == "python-project":
            self.projects.projects[_in_lower_case(location)] = data
            return True
        if kind == "python-lock" and pypi.is_prose(location, data):
            return False
        return self._read(kind, location, data)

    def _read(self, kind: str, location: str, data: bytes) -> bool:
        folder, name = posixpath.split(location)
        self.read.add(location)
        found = pypi.parse(name, data)
        if found.problem:
            self._problems.append(coded("at", "{where}: {what}", where=location, what=found.problem))
            (self.locks_not_read if kind == "python-lock" else self.installed_not_read).add(location)
        if kind == "python-package":
            self._installed.setdefault(folder, []).extend((package, location) for package in found.packages if not (
                pypi.is_of_sources(location) and not _is_named_for(posixpath.basename(folder), package)))
            return True
        if not found.problem:
            self.projects.locks[location] = data
        self.packages += [(package, location) for package in found.packages]
        self.left_out += [(*stated, location) for stated in found.left_out]
        self.folders += [(name, location) for name in found.folders]
        self.elsewhere += [(*stated, location) for stated in found.elsewhere]
        if found.unpinned:
            self.unpinned.append({"file": location, "requirements": found.unpinned})
        self._take_options(location, found)
        return True

    def _take_options(self, location: str, found: pypi.Found) -> None:
        """Where a requirements file says to look, and which others it takes in."""
        folder = posixpath.dirname(location)
        archive = re.match(r"(?:.*[!>](?=/))?", location).group()
        self._indexes[location] = found.indexes
        for named in found.includes:
            path = re.sub(r"^file:/{0,2}(?=/)", "", named, flags=re.I).replace("\\", "/")
            if "://" in path:
                self._includes.append((location, origins.without_credentials(named)))
                continue
            if path.startswith("/"):
                # From the top of the image or the archive that the file is in.
                path = re.match(r".*(?:!|>)(?=/)|[^/]*", location).group() + path
            else:
                path = posixpath.join(folder, path)
            at = posixpath.normpath(path)
            if archive and not at.startswith(f"{archive}/"):
                at = named      # beside the archive, which is not what whoever packed it meant
            self._includes.append((location, at))
            self.projects.taken_in[location, named] = at
            if named in found.limits:
                self._limits.add((location, at))

    def settle(self, not_covered: dict[str, list[str]], folders: Iterable[str] = (),
               read_at: Callable[[Collection[str]], Iterator[tuple[str, bytes]]] = lambda places: iter(())) -> list[str]:
        """Adds the installed packages, drops from ``not_covered`` the project files a lock beside them speaks for,
        adds to it the packages of the ``folders`` that came without their metadata, and returns the warnings.
        ``read_at``: gives the files of the inputs that are at some places, with these."""
        self._read_what_is_taken_in(read_at)
        told = [(package.name, at) for packages in self._installed.values() for package, at in packages] + [
            (None, at) for at in self.installed_not_read]
        for folder, packages in self._installed.items():
            notes = self._notes.get(folder, {})
            installer = notes.get("INSTALLER", b"").decode("utf-8", "replace").strip().lower()
            for package, location in packages:
                by_installer = installer in pypi.INSTALLERS or "installed-files.txt" in notes
                if pypi.is_distributions(location) and not by_installer:
                    self.distribution.append({"package": package.name, "version": package.version, "location": location})
                    continue
                origin = pypi.installed_from(notes)
                # uv leaves the same note at every package.
                self.projects.add_installed(package, location, "REQUESTED" in notes if installer == "pip" else None,
                                            origin == origins.FOLDER)
                if origin == origins.REPOSITORY:
                    self.left_out.append((package.name, package.version, location))
                    self.elsewhere.append((package.name, origin, pypi.hosts_installed_from(notes), location))
                elif origin == origins.FOLDER:
                    self.folders.append((package.name, location))
                else:
                    package.archive = True if origin == origins.ARCHIVE else None
                    package.hosts = pypi.hosts_installed_from(notes)
                    self.packages.append((package, location))
        self._settle_hosts()
        # That a version would not do is no requirement. What has the name of a list is taken at its name.
        only_limits = self._only_limits() & self.lists_by_other_names
        self.unpinned = [entry for entry in self.unpinned if entry["file"] not in only_limits]
        self._settle_spellings()
        not_covered["Python"], self.covered_from_elsewhere, self.taken_for_covered = self._not_covered(not_covered.pop("Python", []))
        # A folder that a link makes an environment has the metadata under its own name, and the notes under both.
        known = {posixpath.dirname(at) for _, at in told}
        by_name = {posixpath.basename(info) for info in known}
        told += [(None, f"{info}/") for info in self._owned.keys() - known if posixpath.basename(info) in by_name]
        not_covered["Python"] += pypi.without_metadata(folders, (
            (info, name, self._owned.get(info)) for name, at in told
            for info in [at if at.lower().endswith(".egg-info") else posixpath.dirname(at)]))
        warnings = self._problems
        if self.unpinned:
            warnings.append(coded("no-exact-version", (
                "{n} requirement states no exact version ({files}): which one is installed is not known from it, so it is looked up only if "
                "another file of the project states the version",
                "{n} requirements state no exact version ({files}): which one is installed is not known from them, so they are looked up only if "
                "another file of the project states the versions"),
                n=sum(len(entry["requirements"]) for entry in self.unpinned), files=first_few([entry["file"] for entry in self.unpinned])))
        missing = sorted({coded("takes-in", "{at} takes in {wanted}", at=at, wanted=wanted) for at, wanted in self._includes if wanted not in self.read})
        if missing:
            self.locks_not_read |= {at for at, wanted in self._includes if wanted not in self.read}
            warnings.append(coded("requirements-files-not-read", "requirements files not read, because they are not in the inputs, are no lists of "
                                  "requirements, or are too many or too large: {files}", files=first_few(missing)))
        if self.distribution:
            self.distribution.sort(key=lambda entry: entry["location"])
            warnings.append(coded("of-the-distribution", (
                "{n} Python package of the Linux distribution not reported ({places}): it patches them without changing the version advisories go by, "
                "so its own security tracker is what covers them",
                "{n} Python packages of the Linux distribution not reported ({places}): it patches them without changing the version advisories go by, "
                "so its own security tracker is what covers them"),
                n=len(self.distribution), places=first_few([entry["location"] for entry in self.distribution])))
        return warnings

    def _read_what_is_taken_in(self, read_at: Callable[[Collection[str]], Iterator[tuple[str, bytes]]]) -> None:
        """Whatever a requirements file is called that another one takes in, pip reads it. The inputs are gone through once more
        for each step from one to the next, and no further than the limits: what is beyond them is told of as not read."""
        asked: set[str] = set()
        room = LISTS_MAX_SIZE
        for _ in range(LISTS_MAX_STEPS):
            wanted = sorted({at for _, at in self._includes if "://" not in at} - self.read - asked)[:LISTS_MAX_COUNT - len(asked)]
            if not wanted:
                return
            asked.update(wanted)
            with closing(read_at(wanted)) as found:
                for at, data in found:
                    room -= len(data)
                    if room < 0:
                        return
                    if pypi.is_mostly_required(data):
                        self.lists_by_other_names.add(at)
                        self._read("python-lock", at, data)
                    else:
                        # An index that it names all the same is believed: it keeps names of one's own from being sent.
                        self._take_options(at, pypi.parse(posixpath.basename(at), data))

    def _not_covered(self, project_files: list[str]) -> tuple[list[str], list[str], list[str]]:
        """Those whose dependencies are not in the result, and those whose are there only for another folder's lock file
        or environment."""
        stated = {at: pypitree.asked(at, self.projects.projects.get(_in_lower_case(at), b"\0")) for at in project_files}
        copies = {at for packages in self._installed.values() for _, at in packages}
        # That the archive of a project's sources is there says nothing of what the project asks for.
        sources = {posixpath.dirname(at) for at in copies if pypi.is_of_sources(at)}
        own = {pypi.normalized(one.name) for at, one in stated.items() if one.name and posixpath.dirname(at) not in sources}
        ranges = {at: pypitree.may_ask_for(at, self.projects.projects.get(_in_lower_case(at), b"\0")) for at in project_files}
        built = self._asked_of_sources(sources)
        for at, one in stated.items():
            if one.packages is None and (known := built.get(posixpath.dirname(at))):
                stated[at], ranges[at] = pypitree.Asked(one.name, known[0]), known[1]
        asks = {at: (pypi.normalized(one.name) if one.name and posixpath.dirname(at) not in sources else None, None if one.packages is None else {
            each: wanted for each, wanted in one.packages.items() if each not in own})
                for at, one in stated.items()}
        # With the versions, where they are stated.
        named: dict[str, dict[str, set[str]]] = {at: {} for at in self.read}
        for at, name, version in [(at, package.name, package.version) for package, at in self.packages] + [
                (at, name, version) for name, version, at in self.left_out]:
            named.setdefault(at, {}).setdefault(name, set()).update([version] if version else ())
        for entry in self.unpinned:
            for text in entry["requirements"]:
                if name := pypi.requirement_name(text):
                    named[entry["file"]].setdefault(name, set())
        grown = True
        while grown:
            grown = False
            for (at, _), taken_in in self.projects.taken_in.items():
                for name, versions in named.get(taken_in, {}).items():
                    if name not in named[at] or versions - named[at][name]:
                        named[at][name] = named[at].get(name, set()) | versions
                        grown = True
        installed = uncovered.environments(
            ((package.name, package.version, at) for packages in self._installed.values() for package, at in packages),
            {posixpath.dirname(at) for at in project_files} - sources | {uncovered.listed_for(at) for at in named if at not in copies})
        locks = {at: None if at in self.locks_not_read else names for at, names in named.items()
                 if pypi.is_lock(posixpath.basename(at).lower())}
        locked_for: dict[str, set[str]] = {}
        for at in locks.keys() & self.projects.locks.keys():
            for folder in pypi.folders_in_lock(self.projects.locks[at]):
                locked_for.setdefault(posixpath.normpath(posixpath.join(posixpath.dirname(at), folder)), set()).add(at)
        lists = {at: names for at, names in named.items() if at not in locks and at not in copies}
        self._named, self._environments, self._own = lists | locks, installed, own
        left, elsewhere, taken, self.missing, self.asked = uncovered.python(asks, locks, lists, installed, locked_for, cache(
            lambda lock: pypi.names_in(self.projects.locks.get(lock, b""))), cache(lambda lock: set(self.projects.read(lock).overrides)),
            {at for at, one in stated.items() if one.of_some})
        self.missing |= uncovered.wheels({at: pypitree.needed(package.requires) for packages in self._installed.values()
                                          for package, at in packages if package.requires}, named, installed, own)
        for at in left:
            self.asked[at] = {name: wanted for name, wanted in ranges[at].items() if name not in own}
        return left, elsewhere, taken

    def note_what_lists_leave_out(self, looked_up: set[tuple], ask: Callable[[list[tuple[str, str]]], dict]) -> int:
        """Adds to what is missing what the packages of the requirements files bring in, as far as the registry tells, and
        none of the files names. Returns of how many packages it did not tell. ``looked_up``: the packages that may be asked
        about, and ``ask``, as for :meth:`_PythonProjects.attach`."""
        only_limits = self._only_limits()
        texts = {}
        for at in sorted(self._named.keys() & self.projects.locks.keys() - only_limits):
            if not pypi.is_lock(posixpath.basename(at).lower()) and uncovered.lists_what_is_used(at):
                text = pypi.text_of(self.projects.locks[at])
                if not pypitree.is_complete(text):
                    texts[at] = text
        together = {at: self.projects.installed_together(at)[1] for at in texts}
        # What a file asks for without a version is there in the one that a file of constraints states.
        without_version = {(at, name) for one in self.unpinned if (at := one["file"]) in texts
                           for name in map(pypi.requirement_name, one["requirements"]) if name}
        limited_by = defaultdict(set)
        for at, others in together.items():
            for by, limits in self._limits:
                if by == at or by in others:
                    limited_by[limits].add(at)
        packages: dict[str, list[tuple[str, str]]] = {at: [] for at in texts}
        for package, stated_at in self.packages:
            if package.version and _python_key(package.name, package.version) in looked_up:
                for at in ({stated_at} & texts.keys()) | {at for at in limited_by.get(stated_at, ()) if (at, package.name) in without_version}:
                    packages[at].append((package.name, package.version))
        answers = ask(sorted({package for of_file in packages.values() for package in of_file}))
        brought = {at: pypitree.brought_by(texts[at], of_file, lambda *package: answers.get(_python_key(*package), (None, None))[0])
                   for at, of_file in packages.items() if of_file}
        self.missing |= uncovered.lists(brought, together, self._named, self._environments, self._own)
        return len({_python_key(*package) for of_file in packages.values() for package in of_file} - answers.keys())

    def _only_limits(self) -> set[str]:
        return {at for _, at in self._limits} - {at for (by, _), at in self.projects.taken_in.items() if (by, at) not in self._limits}

    def _asked_of_sources(self, sources: set[str]) -> dict[str, tuple[dict[str, str | None], dict[str, str | None]]]:
        """What the metadata in each source package says that it cannot do without, and all that it names."""
        of_package = {posixpath.dirname(at): package.name for packages in self._installed.values() for package, at in packages}
        found = {}
        for folder, notes in self._notes.items():
            above, name = posixpath.split(folder)
            source = next((up for up in uncovered.folders_above(above) if up in sources), None)
            if source and pypi.normalized(re.sub(r"\.egg-info$", "", name, flags=re.I)) == of_package[source]:
                found[source] = pypitree.asked_in_metadata(pypi.text_of(notes.get(pypi.ASKED_FOR, b"")))
        return found

    def _settle_hosts(self) -> None:
        """Pip looks for everything in a run where any of the files says that it reads for it."""
        named_by: dict[str, set[str]] = {}
        for (at, _), taken_in in self.projects.taken_in.items():
            named_by.setdefault(at, set()).add(taken_in)

        def read_for(at: str) -> set[str]:
            found, left = {at}, [at]
            while left:
                more = named_by.get(left.pop(), set()) & self._indexes.keys() - found
                found |= more
                left += more
            return found
        runs = {at: read_for(at) for at in self._indexes}
        hosts: dict[str, dict[str, None]] = {}
        for at, files in runs.items():
            # One that another takes in is not given to pip itself, unless each takes in the other.
            if not any(at in others and by not in files for by, others in runs.items()):
                found = registries.hosts_of_indexes(option for file in sorted(files) for option in self._indexes[file])
                for file in files:
                    hosts.setdefault(file, {}).update(dict.fromkeys(found))
        for package, at in self.packages:
            # No index was asked for what lies in a file beside the project.
            package.hosts = package.hosts or (() if package.archive else tuple(hosts.get(at, ())))
        self.elsewhere += [(name, origins.REGISTRY, tuple(hosts.get(one["file"], ())), one["file"])
                           for one in self.unpinned for name in map(pypi.requirement_name, one["requirements"]) if name]

    def _settle_spellings(self) -> None:
        """One version in two spellings (0.14 and 0.14.0) is one component, written as the installed package has it,
        else a lock file, else whoever wrote the requirement."""
        def rank(package):
            return 0 if package.scope is None else 2 if package.source.startswith("pinned in ") else 1, package.version

        first = {}
        for package, _ in self.packages:
            key = package.name, identity("pypi", package.version)
            first[key] = min(first.get(key, rank(package)), rank(package))
        for package, _ in self.packages:
            package.version = first[package.name, identity("pypi", package.version)][1]


def lookup_failed(unidentified: dict) -> bool:
    """Whether nobody could be asked about a jar without a name, rather than nobody knowing it."""
    reason = unidentified.get("reason") or ""
    return reason == OFFLINE_UNKNOWN or reason.startswith("registry lookup failed")


def _left_out(ecosystem: str, left_out: list[tuple[str, str | None, str]],
              packages: list[tuple]) -> tuple[list[dict], list[dict], list[str]]:
    """The packages that were seen but cannot be looked up, unless the result holds them after all, those of which it
    does, and the warning about the former. ``packages``: with where each was seen. Of another project's copy nothing
    follows for this one's."""
    names = {name for name, *_ in left_out}
    seen: dict[str, list[tuple]] = {}
    for package, at in packages:
        if package.name in names:
            seen.setdefault(package.name, []).append((package, uncovered.project_folder(at) + "/"))

    def held(name: str, version: str | None, at: str) -> bool:
        """An installed copy, or another file about the same archive, states the version this file does not."""
        project = uncovered.project_folder(at) + "/"
        return any((package.version == version if version else package.scope is None or package.archive)
                   and (project.startswith(other) or other.startswith(project)) for package, other in seen.get(name, ()))

    left = [stated for stated in dict.fromkeys(left_out) if not held(*stated)]
    places: dict[tuple[str, str | None], set[str]] = {}
    with_version: dict[str, set[str]] = {}
    for name, version, at in left:
        if version:
            with_version.setdefault(name, set()).add(uncovered.project_folder(at) + "/")
    for name, version, at in left:
        project = uncovered.project_folder(at) + "/"
        if version or not any(project.startswith(other) or other.startswith(project) for other in with_version.get(name, ())):
            places.setdefault((name, version), set()).add(at)
    found = [{"ecosystem": ecosystem, "package": name, "version": version, "locations": sorted(places[name, version])}
             for name, version in sorted(places, key=lambda key: (key[0], key[1] or ""))]
    elsewhere: dict[str, set[str]] = {}
    for name, version, at in left_out:
        if not version and at not in places.get((name, None), ()):
            elsewhere.setdefault(name, set()).add(at)
    stated = [{"ecosystem": ecosystem, "package": name, "locations": sorted(elsewhere[name])} for name in sorted(elsewhere)]
    if not found:
        return [], stated, []
    names = [f"{entry['package']} {entry['version'] or ''}".strip() for entry in found]
    return found, stated, [coded("not-from-the-registry", (
        "{n} {kind} package does not come from the registry but from a repository, or from an archive whose version is not stated ({names}; in {files}): "
        "advisories cannot be matched to it, so it is not in this result",
        "{n} {kind} packages do not come from the registry but from a repository, or from an archive whose version is not stated ({names}; in {files}): "
        "advisories cannot be matched to them, so they are not in this result"),
        n=len(names), kind={"npm": "npm", "pypi": "Python"}[ecosystem], names=first_few(names, 20), files=first_few(sorted({at for *_, at in left})))]


_NOTHING = coded("nothing-it-reads", "no jar, npm or Python lockfile, installed npm or Python package or JavaScript file that binwitness reads")


def _input_labels(inputs: list[Path]) -> list[str]:
    """Shortest distinguishing suffixes, without the drive or root, even for '.'."""
    paths = [Path(os.path.abspath(path)).parts[1:] or ("root",) for path in inputs]
    counts = Counter(paths)
    suffixes = Counter(parts[index:] for parts in counts for index in range(len(parts)))
    labels = []
    for number, parts in enumerate(paths, 1):
        if counts[parts] > 1:
            # A repeated input or identical tails on two different drives have no distinguishing parent.
            prefix = f"input-{number}"
            while (prefix, parts[-1]) in suffixes:
                prefix += "-"
            labels.append(f"{prefix}/{parts[-1]}")
            continue
        suffix = next((parts[-size:] for size in range(1, len(parts) + 1) if suffixes[parts[-size:]] == 1), parts)
        labels.append("/".join(suffix))
    return labels


_OF_A_HOST = {
    "reached": "connected to {host} when it was tried again",
    "waited for": "{host} has stopped answering: waiting for it, for two minutes at most",
    "given up": "{host} does not answer: what is still to be asked there is left out and counted as not checked, but for a "
                "request now and then that finds out whether it answers again",
    "back": "{host} answers again"}


def scan(inputs: list[Path], net: Net, options: Options, log=None, db=None, candidates_db=None,
         code_dir: Path | None = None, files_dir: Path | None = None) -> dict:
    """``db``: a :class:`binwitness.localdb.LocalDb`; installed datasets answer before the network.
    ``candidates_db``: the store NVD candidates come from when it is not ``db`` (an online scan, whose
    findings come from the online services, can still have its candidates from local datasets).
    ``code_dir``: when set with ``options.keep_code``, writes the code store atomically there after scanning.
    ``files_dir``: where the result will lie; what tells the scanned directories from others is written there, and
    what the scan asked of services."""
    log = log or progress.printed(sys.stderr)
    installed = db or candidates_db
    record = outgoing.Record(outgoing.Own(options.first_party_groups, options.first_party_npm, options.first_party_pypi),
                             options.maven_repos, maven_names.Public(LocalDb(installed.directory) if installed is not None else None))
    try:
        with outgoing.recorded(record):
            result = _scan(inputs, net, options, record, log, db, candidates_db, code_dir, files_dir)
    except BaseException:
        record.close()
        if files_dir is not None and (record.questions() or record.held()):
            unfinished = files_dir / outgoing.UNFINISHED_FILE_NAME
            try:
                record.write(unfinished)
            except OSError as error:
                log(f"what this scan asked of services could not be written to {unfinished}: {error}")
            else:
                log(f"what this scan asked of services before it ended is in {unfinished}")
        raise
    finally:
        record.public.close()
    if files_dir is not None:
        record.write(files_dir / outgoing.FILE_NAME)
        (files_dir / outgoing.UNFINISHED_FILE_NAME).unlink(missing_ok=True)
    return result


def _scan(inputs: list[Path], net: Net, options: Options, record: outgoing.Record, log, db, candidates_db,
          code_dir: Path | None, files_dir: Path | None) -> dict:
    if options.keep_code and not options.reachability:
        raise ValueError("--keep-code needs reachability analysis")
    if options.products and not options.vulnerabilities:
        raise ValueError("--product needs the vulnerability lookup")
    named_products = products.of_the_store(candidates_db or db, options.products)
    net.on_unreachable = lambda host, why: log(
        f"cannot connect to {host} ({why}), trying again")
    net.on_no_answer = lambda at_the_end: log(
        ("none of the hosts asked has answered; without a network, scan with --offline" if at_the_end
         else "none of the hosts asked so far answers; without a network, stop this and add --offline")
        + ": it uses what earlier scans looked up and the local datasets")
    net.on_change = lambda host, what: log(_OF_A_HOST[what].format(host=host))
    started = datetime.now(timezone.utc)
    reach = options.reachability and options.vulnerabilities
    read_code = reach or options.keep_code
    sources = source_only.Sources()
    walker = Walker(scan_js=options.scan_js, exclude=options.exclude, unpacker=options.unpacker, code=read_code, takes_source=sources.take)
    jars: dict[str, _Jar] = {}
    runtime: dict[str, _Jar] = {}       # the jars in a JDK or JRE that are not known to be its own
    # The class files outside any jar, and the files beside them that may name classes, by the application
    # (war, Spring Boot folder) they are part of: see reachability.scope_of.
    loose: dict[str | None, reachability.Unit] = {}
    in_classes: dict = {}       # what the classes read have in common: see classfile.read

    def loose_unit(location: str) -> reachability.Unit:
        scope = reachability.scope_of(location)[0]
        if scope not in loose:
            loose[scope] = reachability.Unit(scope or "files outside any jar", in_classes)
        return loose[scope]
    npm_sightings = []
    npm_left_out, npm_folders, npm_elsewhere = [], [], []
    npm_requires: dict[str, list[str]] = {}
    npm_projects = _NpmProjects()
    java_builds: dict[str, bytes] = {}
    # By the archive or folder, what it states and where: a war is no jar, nor is a jar that was unpacked.
    java_applications: dict[str, dict[tuple[str, str, str] | None, list[str]]] = {}
    python = _PythonFiles()
    scripts: dict[str, dict] = {}
    # Those of installed packages, which their package.json tells of: only what others left in them is asked.
    in_packages: dict[bytes, dict] = {}
    damaged = []
    not_read = []       # where what was opened could not be read whole, a jar's entry or an installed package's notes
    lockfiles_not_read = 0
    lockfiles_without_packages = []     # those of npm that list none of the registry
    labels = _input_labels(inputs)
    recorder = scanned_files.Recorder(inputs, labels) if files_dir is not None else None
    nothing_in = []

    def seen() -> str:
        return (f"{len(jars)} distinct jars, {len(npm_sightings)} npm package entries, {len(python.packages)} Python package entries, "
                f"{len(scripts)} distinct scripts")
    reading = progress.Step(log, lambda _: f"reading what is in the input: {seen()} so far")
    for path, label in zip(inputs, labels):
        told_before, is_read = walker.told(), False
        with closing(walker.walk(path, label)) as items:
            for item in items:
                reading.one_more()
                is_read |= item.kind not in ("python-lock", "python-note", "npm-workspaces", "java-coordinates", "resource")
                if item.kind in ("jar", "runtime-jar"):
                    digests = file_digests(item.source)
                    sha1 = digests[0]
                    filename = posixpath.basename(item.location)
                    known = runtime if item.kind == "runtime-jar" else jars
                    if sha1 not in known:
                        code = reachability.Unit(filename, in_classes) if read_code else None
                        facts = jar_facts(filename, item.source, digests, code)
                        known[sha1] = _Jar(facts, code=code)
                        if facts.damaged:
                            damaged.append(coded("unreadable-entries", "{where}: unreadable entries: {entries}", where=item.location,
                                                 entries="; ".join(facts.damaged[:3])))
                            not_read.append(item.location)
                    jar = known[sha1]
                    if jar.filenames and filename not in jar.filenames:
                        facts = jar.facts
                        candidates = facts.embedded + ([facts.coordinate] if facts.coordinate else [])
                        score = filename_match(facts.filename, facts.coordinate) if facts.coordinate else ()
                        if any(filename_match(filename, candidate) > score for candidate in candidates):
                            # The matching pom.xml also determines the jar's own license and dependencies.
                            jar.facts = jar_facts(filename, item.source, digests)
                            if jar.code:
                                jar.code.label = filename
                    jar.filenames.add(filename)
                    jar.locations.append(item.location)
                elif item.kind in ("lockfile", "npm-package"):
                    data = item.read()
                    stated = parse_npm(posixpath.basename(item.location), data)
                    packages = stated.packages
                    npm_left_out += [(*named, item.location) for named in stated.left_out]
                    npm_folders += [(name, item.location) for name in stated.folders]
                    npm_elsewhere += [(*named, item.location) for named in stated.elsewhere]
                    problem = stated.problem
                    # A lockfile of a project without dependencies is a few hundred bytes.
                    if item.kind == "lockfile" and not packages and not stated.left_out and len(data) > 2048:
                        problem = problem or coded("no-packages-read", "no packages could be read from this lockfile")
                    if problem:
                        damaged.append(coded("at", "{where}: {what}", where=item.location, what=problem))
                    if problem and item.kind == "lockfile":
                        lockfiles_not_read += 1
                        npm_projects.not_read.add(item.location)
                    elif problem:
                        not_read.append(item.location)
                    npm_sightings += [(package, item.location) for package in packages]
                    if options.keep_code and item.kind == "npm-package":
                        npm_requires[printable(posixpath.dirname(item.location))] = npmtree.required_by(data)
                    if item.kind == "lockfile" and packages and not problem:
                        npm_projects.locks[item.location] = data
                    elif item.kind == "lockfile" and not problem:
                        lockfiles_without_packages.append(item.location)
                elif item.kind == "npm-project":
                    npm_projects.manifests[posixpath.dirname(item.location)] = item.read()
                elif item.kind == "npm-workspaces":
                    folder, name = posixpath.split(item.location)
                    npm_projects.workspaces.setdefault(folder, []).append(npmtree.workspaces_of(name, item.read()))
                elif item.kind == "java-build":
                    java_builds[item.location] = item.read()
                elif item.kind == "java-coordinates":
                    top = item.location[:APPLICATIONS_OWN.search(item.location).start()]
                    java_applications.setdefault(top, {}).setdefault(stated := coordinates(item.read()), []).append(item.location)
                    if stated is None:
                        damaged.append(coded("no-coordinates", "{where}: states no groupId, artifactId and version", where=item.location))
                        not_read.append(item.location)
                elif item.kind.startswith("python-"):
                    is_read |= python.take(item.kind, item.location, item.read())
                elif item.kind == "js":
                    data = item.read()
                    digest = hashlib.sha256(data).digest()
                    entry = scripts.get(digest.hex())
                    if entry is None:
                        entry = scripts[digest.hex()] = {"script": staticjs.read(data), "locations": []}
                    entry["locations"].append(item.location)
                elif item.kind == "npm-script":
                    data = item.read()
                    if (digest := hashlib.sha256(data).digest()) not in in_packages:
                        in_packages[digest] = {"traces": traces.of_script(data), "locations": []}
                    if in_packages[digest]["traces"]:
                        in_packages[digest]["locations"].append(item.location)
                elif item.kind in ("class", "resource"):
                    loose_unit(item.location).take(item.location, item.read())
        if not is_read and walker.told() == told_before:
            nothing_in.append(label)
    for location, why in walker.skipped_classes:
        loose_unit(location).unreadable[location] = why
    for location, why in walker.skipped_resources:
        loose_unit(location).unreadable_resources[location] = why
    in_classes.clear()

    def read_at(places: Collection[str]) -> Iterator[tuple[str, bytes]]:
        again = Walker(exclude=options.exclude, unpacker=options.unpacker, lists=places, images=walker.images)
        for path, label in zip(inputs, labels):
            if again.leads_nowhere(label):
                continue
            # What was there a moment ago may be gone, or be something else.
            with suppress(*UNREADABLE), closing(again.walk(path, label)) as items:
                yield from ((item.location, item.read()) for item in items if item.kind == "python-list")
    python_warnings = python.settle(walker.not_covered, walker.python_folders, read_at)
    # An input that is nothing but the file that a list in another one takes in.
    nothing_in = [label for label in nothing_in if not any(f"{at}/".startswith((f"{label}/", f"{label}!/")) for at in python.lists_by_other_names)]
    npm_projects.settle_yarn(npm_sightings)
    packed = npm_projects.settle_packed()
    npm_not_covered, npm_from_elsewhere, npm_taken, npm_missing, npm_unread_for = npm_projects.not_covered(
        [(package.name, package.version, at) for package, at in npm_sightings] + npm_left_out)
    # What the repository links to of its own is there, and no package of the registry's.
    own = {at for at, (folder, is_project) in walker.linked.items() if npm_projects.is_own(at, folder, is_project)}
    npm_folders += [(package.name, at) for package, at in npm_sightings if at in own] + npm_projects.linked()
    npm_sightings = [(package, at) for package, at in npm_sightings if at not in own] + packed
    npm_left_out = [named for named in npm_left_out if named[-1] not in own]
    java_not_covered, java_taken = uncovered.java(java_builds, (
        (jar.locations, jar.facts.coordinate, jar.facts.embedded) for jar in jars.values()),
        {top: stated for top, (stated, *more) in java_applications.items() if stated and not more})
    # compare needs to know: one of them may have what is replaced elsewhere.
    not_covered_asks = {"Java": {at: dict.fromkeys(names) for at, names in {**java_taken, **java_not_covered}.items() if names}, "Python": python.asked,
                        "npm": npm_projects.asked(npm_not_covered) | npm_unread_for}
    not_covered = {**walker.not_covered, "PHP": uncovered.php(walker.not_covered.get("PHP", ())), "npm": npm_not_covered,
                   "Java": list(java_not_covered)}
    not_covered = {ecosystem: uncovered.nearest_first(found_at) for ecosystem, found_at in sorted(not_covered.items())
                   if found_at}
    # A settings.gradle or a lerna.json by itself does not tell what is asked for.
    found_in_source = sources.found(
        {posixpath.dirname(at) for at in (*java_builds, *walker.not_covered.get("Bazel", ()), *walker.not_covered.get("Clojure", ()))
         if posixpath.basename(at).lower() not in NO_BUILD_SCRIPTS},
        {*npm_projects.manifests, *map(posixpath.dirname, (
            *npm_projects.locks, *npm_projects.not_read, *lockfiles_without_packages, *walker.not_covered.get("Deno", ()))),
         *(at.partition("/node_modules/")[0] for _, at in npm_sightings if "/node_modules/" in at)},
        lambda: itertools.chain(packages_in(jar.facts for jar in (*jars.values(), *runtime.values())), walker.class_packages))
    log(f"walked {len(inputs)} input(s): {seen()}")

    kept_back = registries.KeptBack(
        [registries.Sighting(ecosystem, package.name, package.version, package.hosts, at, None if package.scope is None
                             else origins.ARCHIVE if package.archive else origins.REGISTRY)
         for ecosystem, packages in (("npm", npm_sightings), ("pypi", python.packages)) for package, at in packages
         if not record.own.has(ecosystem, package.name)], options.public_mirrors,
        [registries.Sighting(ecosystem, name, "", hosts, at, origin)
         for ecosystem, elsewhere, project_folders in (("npm", npm_elsewhere, npm_folders), ("pypi", python.elsewhere, python.folders))
         for name, origin, hosts, at in [*elsewhere, *((name, origins.FOLDER, (), at) for name, at in project_folders)]],
        registries.Named(options.public_npm, options.public_pypi))
    record.withheld |= kept_back.names

    def is_checked_locally(ecosystem: str) -> bool:
        return options.vulnerabilities and db is not None and db.has(OSV_DATASET[ecosystem])

    def is_left_out(ecosystem: str, name: str) -> bool:
        """Whether a package is the deliverer's own, and so none of the result."""
        return record.own.has(ecosystem, name) or (ecosystem, name) in kept_back.own and not is_checked_locally(ecosystem)

    warnings = walker.warnings + damaged + python_warnings + [coded("at", "{where}: {what}", where=location, what=coded(
        "names-read-as-gbk", ("the zip does not say in which encoding {n} file name is: it was read as GBK, which Chinese Windows packs in",
                              "the zip does not say in which encoding {n} file names are: they were read as GBK, which Chinese Windows packs in"), n=number))
        for location, number in walker.read_as_gbk.items()]
    components = _Components()
    first_party, unidentified = [], []

    def first_party_group(group: str) -> bool:
        return in_groups(group, options.first_party_groups)

    def is_first_party_jar(facts: JarFacts, coordinate=None) -> bool:
        group = (coordinate or facts.coordinate or ("",))[0]
        return first_party_group(group) or any(name.startswith(options.first_party_jars)
                                               for name in (jars.get(facts.sha1) or runtime[facts.sha1]).filenames)

    # What was asked about a jar's contents and got no answer, by the jar's digest: "none has it" is not known then.
    unanswered: dict[str, dict] = {}

    def answered(facts: JarFacts, question, error: NetError | None = None) -> None:
        if error and not isinstance(error, OfflineMiss):
            unanswered.setdefault(facts.sha1, {})[question] = cited(error)
        else:
            unanswered.get(facts.sha1, {}).pop(question, None)

    def recognise(jar: _Jar) -> tuple[dict | None, str | None]:
        """What is known of a jar without telling anybody a name: the verdict, or why its digest was not looked up."""
        with outgoing.about(jar.locations[0]):
            return recognised_as(jar)

    def recognised_as(jar: _Jar) -> tuple[dict | None, str | None]:
        facts = jar.facts
        if is_first_party_jar(facts):
            if facts.coordinate and not facts.named_by_file and not first_party_group(facts.coordinate[0]):
                return {"first_party": True, "demoted": facts.coordinate}, None
            return {"first_party": True}, None
        if not facts.size or facts.size < 1000 and entries(facts) == {}:
            # Some project published a file with nothing in it, which has the digest of every other such file.
            return {"coordinate": None, "lookup_failure": None, "demoted": None}, None
        try:
            hit = maven.lookup_hash(net, facts.sha1, facts.filename, db, facts.coordinate,
                                    lambda: _package(facts))
        except OfflineMiss:
            return None, OFFLINE_UNKNOWN
        except NetError as error:
            return None, cited(error)
        if hit:
            if hit.get("named_by") == "packages":
                method = coded("sha1-of-a-republication-by-packages", "file SHA-1 matches {other} in the Maven Central index (local copy), a one-off "
                               "republication; the groupId is the one the jar's packages are in, which published earlier versions and has no file under "
                               "this one", other=":".join(hit["alternatives"][0]))
            elif hit.get("named_by"):
                method = coded("sha1-of-a-republication", "file SHA-1 matches {other} in the Maven Central index (local copy), which republishes it; the "
                               "index records one coordinate per file, so the coordinates come from the jar's {named_by}",
                               other=":".join(hit["alternatives"][0]), named_by=hit["named_by"])
            else:
                method = origins.same_sha1(hit["source"])
            # A registry knows the file as another project's than its pom.properties say: they came with a library
            # shaded into it (guice carries cglib's), or it is that library, built again by somebody else.
            names = [hit["coordinate"], *hit["alternatives"]]
            shaded = facts.coordinate and not any(
                facts.coordinate[:2] == c[:2] or facts.coordinate[::2] == c[::2] for c in names)
            return {"coordinate": hit["coordinate"], "method": method, "confidence": "exact",
                    "published": "identical", "licenses": hit["licenses"], "alternatives": hit["alternatives"],
                    "namesakes": hit["namesakes"],
                    "demoted": facts.coordinate if shaded else None}, None
        return None, None

    def identify(jar: _Jar, failure: str | None):
        with outgoing.about(jar.locations[0]):
            return identified(jar.facts, jar.filenames, failure)

    def identified(facts: JarFacts, filenames: set[str], failure: str | None):
        demoted = None
        if facts.coordinate:
            filename = maven.named_for_all(net, facts.coordinate, facts.filename, filenames - {facts.filename})
            published, comparison, repository = check_published(facts, facts.coordinate, filename)
            if published == "identical":
                # Neither hash index lists every release (javassist 3.18.1-GA is missing from both), but the
                # checksum a repository publishes for the declared coordinates proves the file just as well.
                return {"coordinate": facts.coordinate, "confidence": "exact", "published": "identical",
                        "repository": repository, "licenses": None,
                        "method": coded("checksum-of-its-coordinates", "file SHA-1 equals the checksum {where} publishes for the jar's own declared "
                                        "coordinates", where=_where(repository))}
            if published == "repackaged":
                return {"coordinate": facts.coordinate, "confidence": "content", "published": "repackaged",
                        "comparison": comparison, "repository": repository, "licenses": None,
                        "method": coded("entries-of-its-coordinates", "the jar's own pom.properties; every entry but the manifest, index, signatures "
                                        "and Maven build metadata has the CRC-32 and size of the artifact {where} publishes", where=_where(repository))}
            counts = (comparison or {}).get("counts", {})
            foreign = comparison and comparison["unchanged"] < counts["changed"] + counts["removed"]
            # The declared artifact is all there, but the jar holds more of its own: a host that bundles the
            # library whole (a JDBC driver carrying a compression library), not that library.
            hosting = comparison and counts["added"] > comparison["unchanged"] + counts["changed"]
            moved = ((comparison or {}).get("relocated") or {}).get("entries", 0)
            # Renamed packages and nothing else: a relocated build of the declared library (a vendor's fork
            # of a JDBC driver), so the coordinate still names the jar.
            relocated = (foreign or hosting) and moved >= RELOCATED_SHARE * max(counts["removed"], counts["added"])
            if facts.named_by_file or not (foreign or hosting) or relocated:
                why = maven.not_asked(net, facts.coordinate, filename) if published in ("not-on-central", "unchecked") else None
                return {"coordinate": facts.coordinate, "method": coded("its-own-properties", "the jar's own META-INF/maven pom.properties"),
                        "confidence": "declared", "published": published, "comparison": comparison,
                        "repository": repository, "licenses": None, "lookup_failure": failure,
                        "not_asked": why if published == "not-on-central" else None,
                        "is_unknown_file": published == "unchecked" and why == maven_names.CLASSIFIER}
            # Most of the published artifact is missing: the properties came with a library shaded into this
            # jar (guice carries only cglib's), so they name a component it contains, not the jar itself.
            demoted = facts.coordinate
        elif facts.embedded and facts.listing is not None:
            found = find_declared(facts)
            if found:
                return {**found, "licenses": None}
        return {"coordinate": None, "lookup_failure": failure, "demoted": demoted}

    def published_name(facts: JarFacts, coordinate) -> str:
        return f"{coordinate[1]}-{coordinate[2]}{split_name(facts.filename)[1]}"

    def match(facts: JarFacts, coordinate, found_by: str):
        published, comparison, repository = check_published(facts, coordinate, published_name(facts, coordinate))
        if published not in ("identical", "repackaged"):
            return None
        where = _where(repository)
        return {"coordinate": coordinate, "confidence": "exact" if published == "identical" else "content",
                "published": published, "comparison": comparison, "repository": repository,
                "method": coded("checksum-of-an-artifact", "file SHA-1 equals the checksum {where} publishes for the artifact {found_by}",
                                where=where, found_by=found_by) if published == "identical" else
                coded("entries-of-an-artifact", "every entry but the manifest, index, signatures and Maven build metadata has the CRC-32 and size of "
                      "what {where} publishes for the artifact {found_by}", where=where, found_by=found_by)}

    def first_match(facts: JarFacts, candidates, found_by: str):
        """The candidate coordinate whose published artifact this jar is, or holds the entries of.

        Projects republish libraries under their own groupId with the classes unchanged (org.lucee has
        commons-collections 3.2.1), and a class search may list such a copy first. Once one candidate matches,
        the others of the same artifact and version are checked too: the closest names the jar, and the rest
        become ``alternatives``, so that advisories filed against the original still count."""
        candidates = list(candidates)
        for index, coordinate in enumerate(candidates):
            found = match(facts, coordinate, found_by)
            if not found:
                continue
            same = [match(facts, other, found_by) for other in candidates[index + 1:] if other[1:] == coordinate[1:]]
            matches = [found, *(m for m in same if m)]
            best = min(matches, key=lambda m: (m["published"] != "identical",
                                               len((m["comparison"] or {}).get("packaging_only", []))))
            if len(matches) > 1:
                best["alternatives"] = [m["coordinate"] for m in matches if m is not best]
            return best
        return None

    def find_declared(facts: JarFacts):
        """Of several pom.properties, none named after the file, the one whose published artifact has this
        jar's entries. A renamed woodstox carries its own and those of the schema libraries it shades."""
        hint = " ".join(facts.manifest.values())
        # The manifest only orders the checks; a candidate counts only if its published entries match.
        candidates = sorted((c for c in facts.embedded if not first_party_group(c[0])), key=lambda c: c[1] not in hint)[:CONTENT_CANDIDATES]
        return first_match(facts, candidates, coded("named-by-a-properties-file", "named by one of the jar's pom.properties"))

    def check_published(facts: JarFacts, coordinate, filename):
        """(status, entry comparison, repository that publishes the artifact)."""
        try:
            published, repository = maven.published_status(net, coordinate, filename, facts.sha1,
                                                            options.maven_repos)
            comparison = None
            if published == "differs" and facts.listing is not None:
                comparison = maven.compare_with_published(net, coordinate, filename, entries(facts), repository)
        except NetError as error:
            answered(facts, (coordinate, filename), error)
            return "unchecked", None, None
        answered(facts, (coordinate, filename))
        if comparison and not any(comparison["counts"].values()):
            # Every class and resource has the published CRC and size; only packaging (manifest, index,
            # signatures, Maven metadata) was rewritten. A build that re-zips its dependencies does this.
            published = "repackaged"
        return published, comparison, repository

    def find_by_content(jar: _Jar):
        with outgoing.about(jar.locations[0]):
            return found_by_content(jar.facts)

    def found_by_content(facts: JarFacts):
        local = entries(facts)
        class_name = representative_class(local or {})
        versions = version_hints(facts)
        if not class_name or not versions or first_party_group(class_name):
            return None
        tried = []

        def attempt(candidates, found_by):
            fresh = [c for c in dict.fromkeys(candidates) if c not in tried][:CONTENT_CANDIDATES]
            guessed.update((f"{group}:{artifact}", version) for group, artifact, version in fresh)
            tried.extend(fresh)
            return first_match(facts, fresh, found_by) if fresh else None

        stages = [
            (lambda: maven.find_by_class(net, class_name, versions, name_hints(facts)),
             coded("listed-for-a-class", "Maven Central lists for class {class_name}", class_name=class_name)),
            # Central's class index misses releases (spring-context 6.2.0-RC1 lists only a Camel wrapper), and
            # its search service throttles. The jar's own name and its siblings' groupIds need neither.
            (lambda: guessed_coordinates(facts, class_name, versions), coded("named-by-the-jar", "named by the jar's file name or manifest")),
        ]
        if options.maven_repos:
            # A release published only on another repository (a milestone): Central's index knows the
            # artifact from its other releases, and the jar's version hints name the release to fetch.
            stages.append((lambda: [(g, a, v) for g, a in maven.find_artifacts_by_class(net, class_name)[:3]
                                    for v in versions[:3]],
                           coded("listed-for-a-class-in-other-releases", "Maven Central lists for class {class_name} in other releases",
                                 class_name=class_name)))
        for candidates, found_by in stages:
            try:
                named = candidates()
            except NetError as error:
                answered(facts, found_by, error)
                continue
            answered(facts, found_by)
            found = attempt(named, found_by)
            if found:
                return found
        return None

    def guessed_coordinates(facts: JarFacts, class_name: str, versions: list[str]):
        """groupIds from the class's package and from identified jars of the same family (spring-jcl's classes
        are org.apache.commons.logging, but spring-core beside it is org.springframework)."""
        package = class_name.split(".")[:-1]
        from_package = [".".join(package[:n]) for n in (3, 2) if len(package) >= n]
        guesses = []
        for artifact in name_hints(facts):
            siblings = [g for g, _ in families.get(artifact.split("-")[0], Counter()).most_common(3)]
            groups = sorted((g for g in dict.fromkeys(from_package + siblings) if not first_party_group(g)),
                            key=lambda g: (not (g in siblings and g in from_package), g not in from_package))
            guesses += [(g, artifact, v) for g in groups for v in versions[:2]]
        return guesses

    guessed: set[tuple[str, str]] = set()

    def note_public_files():
        """Whoever has a file that is published can read the names that its POMs state, and those of what lies in it."""
        # Where they lie in the delivery, and who can have them.
        published = dict.fromkeys(published_applications, maven_names.EVERYBODY)
        for sha1, verdict in verdicts.items():
            if verdict and verdict.get("published") == "identical" and verdict.get("repository") in (None, maven.CENTRAL):
                audience = maven_names.EVERYBODY if not verdict.get("repository") else net.audience(maven.CENTRAL)
                published |= dict.fromkeys(asked[sha1].locations, audience)

        def audiences(locations):
            return {published[place] for location in locations for place in (location, *containers(location)) if place in published}

        def tell(audience, coordinates):
            record.public.tell(fact for coordinate in coordinates if maven.COORDINATE.fullmatch(":".join(coordinate)) for fact in (
                (audience, ":".join(coordinate[:2])), (audience, ":".join(coordinate[:2]), coordinate[2])))

        for jar in asked.values():
            for audience in audiences(jar.locations):
                tell(audience, _names_stated(jar.facts))
                record.public.tell((audience, name) for own in _poms_in(jar.facts) for name in every_name(own))
        for stated in java_applications.values():
            for coordinate, found_at in stated.items():
                for audience in audiences(found_at) if coordinate else ():
                    tell(audience, [coordinate])
        record.public.settle()

    def is_published(application: str) -> bool | NetError:
        """Whether a public service knows a war by its SHA-1. That is asked only where nothing else tells that its name is public:
        most say it themselves, and are not looked up as a jar is."""
        stated = [coordinate for coordinate in java_applications[application] if coordinate]
        if any(first_party_group(group) for group, _, _ in stated) or not any(
                net.withholds(maven.DEPS_DEV, f"{group}:{artifact}", version, is_noted=False) == maven_names.NAME
                for group, artifact, version in stated):
            return False
        with outgoing.about(application):
            try:
                return maven.lookup_hash(net, walker.applications[application], posixpath.basename(application), db) is not None
            except OfflineMiss:
                return False
            except NetError as error:
                return error

    def match_copies() -> int:
        """Give a jar that nothing identified the coordinate of an identified jar with the same entries.

        A vendor that renames its dependencies and re-zips them without their pom.properties leaves every class
        as it was, and the delivery often carries an untouched copy that a registry did recognise."""
        verified: dict[str, dict] = {}
        for sha1, verdict in verdicts.items():
            if verdict.get("confidence") in ("exact", "content") and not verdict.get("copy_of") \
                    and not is_first_party_jar(jars[sha1].facts, verdict["coordinate"]):
                fingerprint = _content_print(jars[sha1].facts)
                if fingerprint:
                    verified.setdefault(fingerprint, {}).setdefault(verdict["coordinate"], sha1)
        matched = 0
        for sha1, verdict in verdicts.items():
            if verdict.get("first_party"):
                continue
            # A pom.properties that the file name does not bear out and nothing could check (guice's copy carries
            # only cglib's; the published listing that tells is not in the cache) gives way to an identified jar
            # with the same entries, as it does once the listing has shown it to belong to a shaded library.
            unchecked = verdict.get("confidence") == "declared" and not jars[sha1].facts.named_by_file
            if verdict.get("coordinate") and not unchecked:
                continue
            same = verified.get(_content_print(jars[sha1].facts)) or {}
            if unchecked:
                # Another release of the declared artifact with the same entries (rome-utils 1.12.1 and 1.15.0)
                # bears the declaration out rather than contradicting it.
                if len(same) != 1 or any(c[:2] == verdict["coordinate"][:2] for c in same):
                    continue
            if len(same) > 1:
                # Releases that changed nothing but the version (an annotations jar) cannot be told apart.
                verdict["same_content_as"] = sorted(":".join(c) for c in same)
            elif same:
                ((coordinate, original),) = same.items()
                source = verdicts[original]
                verdicts[sha1] = {
                    "coordinate": coordinate, "confidence": "content", "published": "repackaged",
                    "licenses": source.get("licenses"), "alternatives": source.get("alternatives"),
                    "namesakes": source.get("namesakes"),
                    "demoted": verdict["coordinate"] if unchecked else verdict.get("demoted"), "copy_of": original,
                    "repository": source.get("repository"),
                    "method": coded("entries-of-a-copy", "every entry but the manifest, index, signatures and Maven build metadata has the CRC-32 and "
                                    "size of {file} in the same delivery, identified as the published artifact", file=jars[original].facts.filename)}
                matched += 1
        return matched

    asked = {**runtime, **jars}
    # Every digest first: which names may be told is then the same in whatever order the jars come.
    looking_up = progress.Step(log, lambda done: f"identifying jars: {done} of {len(asked)} looked up by their hashes")
    recognised = dict(zip(asked, map_parallel(looking_up.counting(recognise), asked.values(), options.workers)))
    verdicts = {sha1: verdict for sha1, (verdict, _) in recognised.items()}
    published_applications: list[str] = []
    note_public_files()
    for application, answer in zip(walker.applications, map_parallel(is_published, list(walker.applications), options.workers)):
        if isinstance(answer, NetError):
            warnings.append(coded("application-not-looked-up", "{where}: could not be looked up by its SHA-1, which would tell whether it is published: "
                                  "{why}", where=application, why=cited(answer)))
        elif answer:
            published_applications.append(application)
    note_public_files()
    left = [sha1 for sha1, verdict in verdicts.items() if verdict is None]
    looking_up = progress.Step(log, lambda done: f"identifying jars: {done} of the {len(left)} not known by their hashes looked up")
    verdicts.update(zip(left, map_parallel(looking_up.counting(lambda sha1: identify(asked[sha1], recognised[sha1][1])), left, options.workers)))
    note_public_files()
    for sha1, jar in runtime.items():
        if sha1 in jars:
            jars[sha1].locations += jar.locations
            jars[sha1].filenames |= jar.filenames
        elif jar.facts.embedded or jar.facts.hidden or not _comes_with_java(jar.facts, jar.locations) or any(
                verdicts[sha1].get(k) for k in ("coordinate", "first_party", "lookup_failure")):
            jars[sha1] = jar
        else:
            walker.skipped_runtime_jars += len(jar.locations)
            del verdicts[sha1]
    copies = match_copies()
    # A second round when the first identified anything: spring-core found on a milestone repository names the
    # groupId spring-jcl's guesses need. The lookups of the first round are answered from the cache.
    for _ in range(2 if options.class_search else 0):
        families: dict[str, Counter] = {}
        for verdict in verdicts.values():
            if verdict.get("coordinate"):
                group, artifact, _ = verdict["coordinate"]
                families.setdefault(artifact.split("-")[0], Counter())[group] += 1
        # After the copies, so that a class name leaves the machine only for a jar nothing else identifies.
        pending = [sha1 for sha1, v in verdicts.items() if not v.get("coordinate") and not v.get("first_party")]
        found = map_parallel(lambda sha1: find_by_content(jars[sha1]), pending, options.workers)
        for sha1, hit in zip(pending, found):
            if hit:
                verdicts[sha1] = {**hit, "demoted": verdicts[sha1].get("demoted"), "licenses": None}
        if not any(found):
            break
        note_public_files()
        copies += match_copies()
    for sha1, failures in unanswered.items():
        if failures and sha1 in verdicts and not any(
                verdicts[sha1].get(k) for k in ("coordinate", "first_party", "lookup_failure", "same_content_as")):
            verdicts[sha1]["lookup_failure"] = next(iter(failures.values()))
    log(f"identified jars: {sum(1 for v in verdicts.values() if v.get('coordinate'))} of {len(jars)}"
        + (f" ({copies} as copies of others in the delivery)" if copies else "")
        + (f"; not looked up: {n}" if (n := sum(1 for sha1, v in verdicts.items() if v.get("lookup_failure") and not (
            v.get("coordinate") or v.get("first_party")) and jars[sha1].facts.readable)) else ""))

    def is_third_party(sha1):
        """A library some repository publishes, whose unrecognised contents are its own business. A jar
        known only by the coordinates it declares, which no repository has (or none could be asked), may
        as well be the supplier's own application: what it holds is reported."""
        verdict = verdicts[sha1]
        return (bool(verdict.get("coordinate"))
                and verdict.get("published") not in ("not-on-central", "snapshot", "unchecked")
                and not is_first_party_jar(jars[sha1].facts, verdict["coordinate"]))

    def is_unpublished(verdict, facts):
        """Whether no release repository has the coordinates a jar declares: they were asked, or, where none could
        be, the hash index lists no such version. That has the files called .jar alone, not NiFi's .nar. One released
        after the index was made is then taken for the application's own: too many entry points show a path too many,
        too few hide one. So is one that is called like none of the files known to be published of its version, where the
        page that lists them could not be read, as with a mirror that has none."""
        published, (group, artifact, version) = verdict.get("published"), verdict["coordinate"]
        return published in ("not-on-central", "snapshot") or verdict.get("is_unknown_file") or (
            published == "unchecked" and facts.filename.lower().endswith(".jar") and db is not None and db.has("maven-hashes")
            and version not in db.maven_versions(group, artifact))

    def is_own_module(item):
        """Whether what is merged into a jar is no library: nobody published any version of it."""
        return (item["ecosystem"] == "maven" and not item["vulnerabilities"] and db is not None
                and db.has("maven-hashes") and not db.maven_versions(*item["name"].split(":", 1)))

    # As published: what somebody changed may hold what its publisher never put there.
    third_party_jar_locations = {loc: sha1 for sha1, jar in jars.items() if is_third_party(sha1)
                                 and verdicts[sha1].get("published") in ("identical", "repackaged")
                                 for loc in jar.locations}

    def inside_third_party(locations):
        return all(any(loc.startswith(parent + "!/") for parent in third_party_jar_locations) for loc in locations)

    def of_its_host(facts: JarFacts, locations) -> bool:
        """Whether an unrecognised jar in recognised ones is the hosts' own part (ehcache's sizeof-agent.jar), told by
        its packages. One of another project (owasp-html-sanitizer-r88.jar in a Jenkins plugin) is named."""
        package = _project_of(_package(facts))
        return package == [""] or all(any(
            package in (_project_of(verdicts[sha1]["coordinate"][0]), _project_of(_package(jars[sha1].facts)))
            for parent, sha1 in third_party_jar_locations.items() if loc.startswith(parent + "!/")) for loc in locations)

    published_jar_locations = {loc for sha1, jar in jars.items() if verdicts[sha1].get("published") == "identical"
                               for loc in jar.locations}

    def published_status(verdict, locations):
        # kryo 2.21 as released carries its own builds of minlog and reflectasm. They differ from the files
        # published under those names, but whoever shipped kryo did not change them.
        if verdict["published"] != "identical" and all(
                any(parent in published_jar_locations for parent in containers(loc)) for loc in locations):
            return "inside-published"
        return verdict["published"]

    jar_hints = {}
    merged_licenses: dict[str, set[tuple[str, ...]]] = {}
    merged_twice: dict[tuple[str, str, str], dict] = {}
    also_published, namesakes = {}, {}
    resources_of_third_party = 0
    poms_in_jars: dict[tuple[str, tuple[str, str, str]], Stated | None] = {}
    own_jars = set()        # those of the deliverer's own that say what they are shipped with
    packed_as_one = {reachability.scope_of(at)[0] for at in itertools.chain(
        *(jar.locations for jar in jars.values()), *(entry["locations"] for entry in scripts.values()))}
    delivered: dict[tuple[str, str, str], list[str]] = {}       # name and version of what was delivered itself, and why it is no component
    # By purl, what may turn out to be no component once everything was looked up: where it is, and the file if it is a jar.
    maybe_delivered: dict[str, list[tuple[list[str], dict | None]]] = {}

    def is_the_delivery(jar: _Jar) -> bool:
        """Whether a jar is an application packed as one, or all there was to scan, and no part of another application."""
        return not any(map(products.is_in_an_application, jar.locations)) and (
            jar.locations == labels or not packed_as_one.isdisjoint(jar.locations)
            or any(map(reachability.in_classes_dir, entries(jar.facts) or ())))

    def is_private(coordinate) -> bool:
        """The name of what was delivered is no component of it. One that is public stays a component all the same: there are
        advisories of applications that are published as packages."""
        return record.public.why_not(":".join(coordinate[:2])) == maven_names.NAME

    for stated in java_applications.values():
        # Of several nothing tells which is its own: the others are of what was merged into it.
        is_alone = sum(coordinate is not None for coordinate in stated) == 1
        for coordinate, found_at in stated.items():
            if coordinate is None:
                continue
            name, version = ":".join(coordinate[:2]), coordinate[2]
            is_its_own = is_alone and not any(map(products.is_in_an_application, found_at))
            if first_party_group(coordinate[0]):
                if is_its_own:
                    delivered.setdefault((name, version, products.FIRST_PARTY), []).extend(found_at)
                continue
            for location in found_at:
                components.add("maven", name, version, location=location, scope="runtime", method=STATED_OF_ITSELF, confidence="declared")
            if is_its_own and is_private(coordinate):
                maybe_delivered.setdefault(purl("maven", name, version), []).append(([*found_at], None))
    for sha1, jar in jars.items():
        facts, verdict = jar.facts, verdicts[sha1]
        coordinate = verdict.get("coordinate")
        demoted = verdict.get("demoted")
        embedded = [x for x in facts.embedded + facts.hidden if x != coordinate] + (
            [demoted] if demoted and demoted != coordinate else [])
        # A license read from the embedded pom.xml is the shaded library's, not this jar's.
        own_licenses = facts.licenses if not (demoted and facts.license_source == OWN_POM) else []
        # So are the dependencies it declares.
        needed = None if demoted else facts.dependencies
        if needed is None and coordinate:
            # Its own is one of many, and its file is not called after it.
            needed = facts.pom_dependencies.get(tuple(coordinate))
        own_dependencies = {"source": OWN_POM, "declared": names_needed(needed)} if needed is not None else None
        parent_label = None
        if not (coordinate or verdict.get("first_party") or verdict.get("lookup_failure")) \
                and inside_third_party(jar.locations) and of_its_host(facts, jar.locations):
            # Nothing to look for; what is shaded into it is listed like any other.
            resources_of_third_party += 1
            parent_label = facts.filename
        elif verdict.get("first_party") or (coordinate and is_first_party_jar(facts, coordinate)):
            own_coordinate = coordinate or (None if demoted else facts.coordinate)
            if own_coordinate and is_the_delivery(jar):
                delivered.setdefault((":".join(own_coordinate[:2]), own_coordinate[2], products.FIRST_PARTY), []).extend(jar.locations)
            first_party.append({"filename": facts.filename, "sha1": sha1, "sha256": facts.sha256,
                                "coordinate": ":".join(own_coordinate) if own_coordinate else None,
                                "locations": jar.locations})
            if own_dependencies:
                first_party[-1]["dependencies"] = own_dependencies
                own_jars.add(sha1)
            parent_label = facts.filename
        elif coordinate:
            file = {"filename": facts.filename, "sha1": sha1, "sha256": facts.sha256,
                    "confidence": verdict["confidence"], "published": published_status(verdict, jar.locations),
                    "locations": jar.locations}
            if verdict.get("repository") not in (None, maven.CENTRAL):
                file["repository"] = verdict["repository"]
            if verdict.get("not_asked") and file["published"] == "not-on-central":
                file["not_asked"] = verdict["not_asked"]
            if verdict.get("comparison"):
                file["comparison"] = verdict["comparison"]
            if verdict.get("copy_of"):
                file["same_entries_as"] = verdict["copy_of"]
            if own_dependencies:
                file["dependencies"] = own_dependencies
                poms_in_jars[sha1, tuple(coordinate)] = needed
                # Offline the index tells whether anybody publishes it. A snapshot is never there, but its releases can be.
                if file["published"] == "not-on-central" or file["published"] in ("unchecked", "snapshot") and (
                        not db.maven_versions(*coordinate[:2]) if db is not None and db.has("maven-hashes") else file["published"] == "snapshot"):
                    own_jars.add(sha1)
            others = [("maven", f"{g}:{a}", v) for g, a, v in verdict.get("alternatives") or []]
            if others:
                file["also_published_as"] = [purl(*other) for other in others]
            for location in jar.locations:
                item = components.add("maven", f"{coordinate[0]}:{coordinate[1]}", coordinate[2],
                                      method=verdict["method"], confidence=verdict["confidence"],
                                      location=location, scope="runtime", file=file)
            if own_licenses:
                item["declared_license"] = {"names": own_licenses, "source": facts.license_source}
            # Of two files of one version a service may know the one alone.
            jar_hints[item["purl"]] = jar_hints.get(item["purl"]) or verdict.get("licenses")
            # Another release of the same artifact, unchanged: where the file says which it came with, an advisory
            # that leaves that one out is not about it.
            told = facts.coordinate == coordinate or maven.names_version(facts.filename, coordinate)
            known = also_published.setdefault(item["purl"], [])
            known += [other for other in others if other not in known and not (told and other[1] == item["name"])]
            namesakes.setdefault(item["purl"], set()).update(
                ("maven", f"{g}:{a}", v) for g, a, v in verdict.get("namesakes") or [])
            parent_label = item["purl"]
            # Where a registry has this very file, one of --maven-repo for example, it is a published one of somebody's.
            if verdict["confidence"] == "declared" and is_the_delivery(jar) and is_private(coordinate):
                maybe_delivered.setdefault(parent_label, []).append((jar.locations, file))
        else:
            reason = (coded("not-a-zip", "not a readable zip archive (truncated, damaged or not a jar at all)") if not facts.readable
                      else verdict["lookup_failure"] if verdict.get("lookup_failure") == OFFLINE_UNKNOWN
                      else coded("registry-lookup-failed", "registry lookup failed: {why}", why=verdict["lookup_failure"]) if verdict.get("lookup_failure")
                      else coded("unknown-file-like-several", "no registry has this file; its entries are those of jars identified as different "
                                 "components, listed in same_content_as") if verdict.get("same_content_as")
                      else coded("unknown-file-with-a-library", "no registry has this file; its only pom.properties belongs to a library shaded "
                                 "into it") if demoted
                      else coded("unknown-file-without-code", "no registry has this file, and it holds no code, only a manifest and license or "
                                 "notice files (an empty starter)") if facts.listing is not None
                                                                       and _own_entries(facts) is None
                      else coded("unknown-file", "no registry has this file and the jar declares no Maven coordinates"))
            unidentified.append({"kind": "jar", "filename": facts.filename, "sha1": sha1, "sha256": facts.sha256,
                                 "size": facts.size, "manifest": facts.manifest, "reason": reason,
                                 "hint": _manifest_hint(facts),
                                 "embedded_coordinates": [":".join(g) for g in embedded],
                                 "same_content_as": verdict.get("same_content_as", []),
                                 "license": ({"names": own_licenses, "source": facts.license_source,
                                              "family": family(own_licenses)} if own_licenses else None),
                                 "locations": jar.locations})
            if own_dependencies:
                unidentified[-1]["dependencies"] = own_dependencies
            parent_label = facts.filename
        for group, artifact, version in embedded:
            if first_party_group(group):
                continue
            if said := facts.pom_licenses.get((group, artifact, version)):
                merged_licenses.setdefault(purl("maven", f"{group}:{artifact}", version), set()).update(said)
            for location in jar.locations:
                components.add("maven", f"{group}:{artifact}", version, location=location, scope="runtime",
                               method=coded("properties-of-a-shaded-library", "pom.properties of a library shaded into another jar"),
                               confidence="declared", contained_in=parent_label, host_sha1=sha1)
        for group, artifact, version in facts.merged:
            if first_party_group(group):
                continue
            for location in jar.locations:
                components.add("maven", f"{group}:{artifact}", version, location=location, scope="runtime",
                               method=coded("module-list", "module list of an all-in-one artifact (io.netty.versions.properties)"),
                               confidence="declared", contained_in=parent_label, host_sha1=sha1)
        for group, artifact, version, other in facts.twice:
            # Of what is the delivery's own nothing is told: it is not in the result.
            if purl("maven", f"{group}:{artifact}", version) in components.items:
                entry = merged_twice.setdefault((group, artifact, version), {"ecosystem": "maven", "package": f"{group}:{artifact}", "version": version,
                                                                             "other_versions": [], "locations": []})
                for key, values in (("other_versions", [other]), ("locations", jar.locations)):
                    entry[key] += [value for value in values if value not in entry[key]]
        stated = {}
        for group, artifact, version in [*embedded, *facts.merged, *([facts.coordinate] if facts.coordinate else [])]:
            stated.setdefault((group, artifact), []).append(version)
        for group, artifact, version, entry in facts.traces:
            # The jar's own is known by better means, and so is one that says its version in a pom.properties as well.
            own = coordinate or facts.coordinate
            # Jackson 1 was published under two licenses, with the same text in both.
            if own and (group, artifact) == (own[0], own[1].replace("-lgpl", "-asl")) or first_party_group(group) or any(
                    _is_one_release(version, other) for other in stated.get((group, artifact), ())):
                continue
            for location in jar.locations:
                components.add("maven", f"{group}:{artifact}", version, location=location, scope="runtime",
                               method=coded("trace-in-a-jar", "version number that the library left in {entry}, merged into another jar", entry=entry),
                               confidence="trace", contained_in=parent_label, host_sha1=sha1)
    if merged_twice:
        listed = [coded("beside-another-version", "{package} beside {others}", package=f"{entry['package']} {entry['version']}",
                        others=entry["other_versions"]) for entry in merged_twice.values()]
        holders = list(dict.fromkeys(at for entry in merged_twice.values() for at in entry["locations"]))
        warnings.append(coded("merged-twice", (
            "{n} library was merged into a jar in more than one version ({names}; in {places}): the one whose files are last in the jar, which "
            "Java loads, is in this result, and the other is not looked up, though classes that only it has are still there",
            "{n} libraries were merged into a jar in more than one version ({names}; in {places}): the one whose files are last in the jar, which "
            "Java loads, is in this result, and the other is not looked up, though classes that only it has are still there"),
            n=len(listed), names=first_few(listed), places=first_few(holders)))
    alone = uncovered.thin_jars(((jar.locations, jar.facts.coordinate, jar.facts.embedded + jar.facts.hidden + jar.facts.merged,
                                  jar.facts.asks if sha1 in own_jars else None) for sha1, jar in jars.items()), java_builds, first_party_group)
    if alone:
        not_covered = dict(sorted({**not_covered, "Java": uncovered.nearest_first([*not_covered.get("Java", ()), *alone])}.items()))
        not_covered_asks["Java"].update({at: dict.fromkeys(names) for at, names in alone.items()})

    for package, location in npm_sightings:
        if is_left_out("npm", package.name):
            continue
        components.add("npm", package.name, package.version, method=origins.listed_in(package.source),
                       confidence="declared", location=location, scope=package.scope,
                       license_={"expressions": [package.license], "source": package.source}
                       if package.license else None)

    for package, location in python.packages:
        if is_left_out("pypi", package.name):
            continue
        components.add("pypi", package.name, package.version, method=package.source, confidence="declared",
                       location=location, scope=package.scope, license_=package.license)
    listed = [("npm", package) for package, _ in npm_sightings] + [("pypi", package) for package, _ in python.packages]
    outside_registry, version_from_elsewhere = [], []
    for ecosystem, left_out, packages in (
            ("npm", npm_left_out, npm_sightings), ("pypi", python.left_out, python.packages)):
        found, stated, told = _left_out(ecosystem, [named for named in left_out if not record.own.has(ecosystem, named[0])], packages)
        outside_registry += found
        version_from_elsewhere += stated
        warnings += told
    from_a_folder: dict[tuple[str, str], set[str]] = {}
    for ecosystem, name, at in [("npm", *named) for named in npm_folders] + [("pypi", *named) for named in python.folders]:
        if not record.own.has(ecosystem, name):
            from_a_folder.setdefault((ecosystem, name), set()).add(at)
    archives = frozenset({purl(e, p.name, p.version) for e, p in listed if p.archive}
                         - {purl(e, p.name, p.version) for e, p in listed if p.archive is False})

    def library_around(location: str) -> str | None:
        """The published library (a web jar, swagger-ui) that a script came in. A jar packed as an application, with
        BOOT-INF or WEB-INF, is what was delivered: its scripts are the application's, published or not."""
        around = next((at for at in reversed(list(containers(location))) if at in third_party_jar_locations), None)
        if around is None or around in packed_as_one:
            return None
        group, artifact, version = verdicts[third_party_jar_locations[around]]["coordinate"]
        return purl("maven", f"{group}:{artifact}", version)

    in_libraries = {at: library for entry in scripts.values() for at in entry["locations"] if (library := library_around(at))}
    script_list, project_scripts = [], []
    for entry in scripts.values():
        # A published library holds what was built: no source of the project's is in it.
        is_looked_up = any(at in in_libraries for at in entry["locations"]) or staticjs.worth_looking_up(entry["locations"], entry["script"].head)
        (script_list if is_looked_up else project_scripts).append(entry)
    unmatched_scripts, bundled_scripts, unpinned_scripts, own_scripts, unmatched_in_libraries = [], [], [], [], []
    released_as: dict[tuple[str, str], dict] = {}       # digest and location -> the npm release that a script was found to be of
    script_hints: dict[str, dict] = {}
    packed_scripts: dict[str, str] = {}
    scripts_not_looked_up: list[list[str]] = []         # for each of them, where it is
    matched_scripts = matched_in_libraries = 0
    if script_list:
        releases = staticjs.Releases(net)
        found = _identify_scripts(releases, script_list, npm_projects, npm_sightings, options.workers, log)
        for entry, verdicts_of in zip(script_list, found):
            digest = entry["script"].digests[0].hex()
            if unanswered := [at for hit, locations in verdicts_of if isinstance(hit, NetError) for at in locations]:
                scripts_not_looked_up.append(unanswered)
            for hit, locations in verdicts_of:
                if isinstance(hit, NetError):
                    unmatched_in_libraries += [at for at in locations if at in in_libraries]
                    locations = [at for at in locations if at not in in_libraries]
                    unmatched_scripts += locations
                    if locations and staticjs.may_hold_others(locations, entry["script"].looks, None):
                        packed_scripts |= dict.fromkeys(locations, digest)
                    # A lookup an offline scan did not make is counted in the offline warning, as a jar's is.
                    if not isinstance(hit, OfflineMiss):
                        warnings.append(coded("script-lookup-failed", "script lookup failed: {why}", why=cited(hit)))
                    continue
                known = hit if hit and hit["name"] else None
                if known:
                    released_as |= dict.fromkeys(((digest, at) for at in locations), known)
                # What nothing tells of in a published library is its own.
                of_libraries = [at for at in locations if at in in_libraries]
                locations = [at for at in locations if at not in in_libraries]
                if locations and staticjs.may_hold_others(locations, entry["script"].looks, known):
                    packed_scripts |= dict.fromkeys(locations, digest)
                if hit and hit.get("not_checked"):
                    warnings.append(coded("script-name-not-sure", "script lookup failed, so {name} may be another package's name for {files}: {why}",
                                          name=hit["name"], files=first_few(locations + of_libraries), why=hit["not_checked"]))
                if not known:
                    unmatched_in_libraries += of_libraries
                    (bundled_scripts if staticjs.is_bundle(locations, entry["script"].looks) else unmatched_scripts).extend(locations)
                    if hit:
                        script_hints |= dict.fromkeys(locations, {key: hit[key] for key in ("says", "same_as") if hit[key]})
                    continue
                if known.get("is_own") or record.own.has("npm", known["name"]):
                    own_scripts += locations
                    locations = []
                if not (locations := of_libraries + locations):
                    continue
                if known.get("version") is None and not known.get("versions"):
                    unpinned_scripts.append({"package": known["name"], "file": known["file"], "same_file_in": known["same_file_in"],
                                             "reason": known["reason"], "locations": sorted(locations)})
                    continue
                matched_scripts += len(locations)
                matched_in_libraries += len(of_libraries)
                for version in known.get("versions") or [known["version"]]:
                    for location in locations:
                        # In a web jar (org.webjars:select2) as well: the advisories of what is in it are those of the npm package.
                        components.add("npm", known["name"], version, method=known["method"], confidence=known["confidence"],
                                       location=location, scope="runtime", contained_in=in_libraries.get(location))
        with_a_release = sum(any(isinstance(hit, dict) and hit["name"] and (hit.get("version") or hit.get("versions")) for hit, _ in one)
                             for one in found)
        looked_up = sum(any(not isinstance(hit, NetError) for hit, _ in one) for one in found)
        log(f"scripts matched to npm releases: {with_a_release} of {looked_up} looked up; "
            + (f"{len(scripts_not_looked_up)} could not be looked up; " if scripts_not_looked_up else "")
            + f"{len(project_scripts)} project files not looked up")
    if walker.skipped_caches:
        log(f"skipped {len(walker.skipped_caches)} build cache director"
            f"{'y' if len(walker.skipped_caches) == 1 else 'ies'}: {', '.join(walker.skipped_caches[:3])}"
            + (f" and {len(walker.skipped_caches) - 3} more" if len(walker.skipped_caches) > 3 else ""))
    components.settle_scopes(lambda ecosystem, lock, copy: npm_projects.is_for(lock, copy) if ecosystem == "npm"
                             else _environment_is_for(lock, copy))
    installed = {posixpath.dirname(at): package for package, at in npm_sightings if posixpath.basename(at) == "package.json"}
    libraries = {at: verdicts[sha1]["coordinate"] for sha1, jar in jars.items() if is_third_party(sha1) for at in jar.locations}
    for digest, left, locations in [*((digest, entry["script"].traces, entry["locations"]) for digest, entry in scripts.items()),
                                    *(("", entry["traces"], entry["locations"]) for entry in in_packages.values())]:
        for name, version in sorted(left):
            if record.own.has("npm", name):
                continue
            for location in locations:
                hit = released_as.get((digest, location)) or {}
                if name == hit.get("name"):
                    continue
                scope, holder, named = "runtime", None, ""
                if of_jars := [libraries[parent] for parent in containers(location) if parent in libraries]:
                    # Of a web jar too (org.webjars:jquery): the advisories of what is in it are those of the npm package.
                    group, artifact, release = of_jars[-1]
                    holder = purl("maven", f"{group}:{artifact}", release)
                elif package := _package_around(location, installed):
                    named, holder = package.name, purl("npm", package.name, package.version)
                    scope = components.items[holder]["scope"] if holder in components.items else "unknown"
                elif hit.get("confidence") == "exact" and hit.get("version"):
                    named, holder = hit["name"], purl("npm", hit["name"], hit["version"])
                else:
                    named = (npm_projects.around(location) or ("",))[0]
                # The library itself, which is known by better means.
                if _plain(named) != _plain(name):
                    components.add("npm", name, version, location=location, scope=scope, contained_in=holder,
                                   method=coded("trace-in-a-script", "version number that the library left in a script that holds it"), confidence="trace")
    items = list(components.items.values())
    # What is asked next names a version, most of it of many packages at once.
    def find_out_version(coordinate):
        try:
            maven.find_out_version(net, coordinate)
        except OfflineMiss:
            return None
        except NetError as error:
            return error

    if failures := [error for error in map_parallel(find_out_version, sorted(
            (*name.split(":", 1), version) for ecosystem, name, version in _packages(items, also_published, namesakes)
            if ecosystem == "maven" and not record.keeps(ecosystem, name)), options.workers) if error]:
        warnings.append(coded("version-lists-not-read", "the public lists of the versions of {n} package(s) could not be read: public services are not told "
                              "which version is in use, and OSV was asked by the name alone ({why})", n=len(failures), why=cited(failures[0])))
    licenses_not_looked_up = 0

    def attach_licenses(of_items: list[dict]) -> int:
        return _attach_licenses(net, of_items, jar_hints, options.workers, warnings, log, options.maven_repos, merged_licenses)
    if options.licenses:
        licenses_not_looked_up = attach_licenses([item for item in items if item["purl"] not in maybe_delivered])
    for item in items:
        if merged := [{"jar": sha1, **({"dependencies": {"source": OWN_POM, "declared": names_needed(needed)}} if needed is not None else {})}
                      for sha1 in sorted(components.hosts.get(item["purl"], ()))
                      for coordinate in [(*item["name"].split(":", 1), item["version"])]
                      for needed in [poms_in_jars.setdefault((sha1, coordinate), jars[sha1].facts.pom_dependencies.get(coordinate))]]:
            item["merged_copies"] = merged
    poms_read: dict[tuple[str, str, str], tuple[str, str, str] | None] = {}
    dependencies_not_read = _attach_published_dependencies(net, items, poms_in_jars, options.workers, warnings,
                                                           options.maven_repos, poms_read)
    parents = poms_read | {coordinate: own.parent for (_, coordinate), own in poms_in_jars.items() if own}
    kev_dates = {}
    vulnerabilities = {}
    kev_available = True
    advisories: dict[str, dict] = {}
    unread = {*walker.not_read, *not_read, *python.installed_not_read}
    unopened = {"jars_not_looked_up": sum(1 for u in unidentified if lookup_failed(u)), "scripts_not_looked_up": len(scripts_not_looked_up),
                "files_not_read": len(unread), "lockfiles_not_read": lockfiles_not_read + len(python.locks_not_read)}
    if options.vulnerabilities:
        vulnerabilities, kev_dates, kev_available = _attach_vulnerabilities(net, db, items, also_published,
                                                                            options.workers, warnings, log,
                                                                            advisories if reach else None, archives,
                                                                            namesakes, unopened)
    # Not before: a POM that was read on the way may show that the name is public, and what an older scan left in the cache may
    # have an advisory of it.
    no_components = _delivered_itself(items, maybe_delivered, is_private)
    items = [item for item in items if item["purl"] not in no_components]
    for ref, item in no_components.items():
        delivered.setdefault((item["name"], item["version"], maven_names.NAME), []).extend(item["locations"])
        files = [file for _, file in maybe_delivered[ref] if file]
        first_party += [{"filename": file["filename"], "sha1": file["sha1"], "sha256": file["sha256"],
                         "coordinate": f"{item['name']}:{item['version']}", "locations": file["locations"],
                         **({"dependencies": file["dependencies"]} if "dependencies" in file else {})} for file in files]
        for other in items:
            if ref in other["contained_in"]:
                holders = {file["filename"] for file in files if file["sha1"] in components.hosts[other["purl"]]}
                other["contained_in"] = [*(holder for holder in other["contained_in"] if holder != ref), *holders]
    if options.licenses and (kept := [item for item in items if item["purl"] in maybe_delivered]):
        licenses_not_looked_up += attach_licenses(kept)
    listings = _Listings(jars, components.hosts, items)
    delivery, every_copy = None, listings
    if reach and vulnerabilities:
        # A library may be both a jar of its own and shaded into another: both copies are its.
        every_copy = _Listings(jars, components.hosts, items, every_shaded=True, is_own=is_own_module)
        delivery = _delivery(jars, loose, verdicts, every_copy, is_first_party_jar, inside_third_party,
                             is_unpublished)
    fix_reader = reachability.FixReader(net, db, log) if reach else None
    reach_summary = reachability.annotate(
        delivery, vulnerabilities, items, lambda item: _classes_of(item, jars, every_copy), advisories,
        fix_reader, log) if options.vulnerabilities else None
    reach_account = _reach_account(delivery, options, bool(vulnerabilities), reach_summary)
    for program in delivery.programs if delivery else ():
        program.forget_classes()
    if fix_reader and fix_reader.outdated:
        warnings.append(reachability.outdated_warning(len(fix_reader.outdated)))
    store = candidates_db or db
    unavailable = _candidates_unavailable(options, store)
    # This and the upgrade advice read a file at a time from the registries, which can take minutes: a line before each says what goes on.
    if not net.offline and not unavailable and (
            number := sum(1 for item in items if not nvd.not_looked_for(store, item["ecosystem"], CANDIDATE_DATASETS))):
        log(f"candidates: looking for NVD records not attributed to a package, for {number} component(s)")
    # Without a finding the catalog was not read.
    exploited = kev_dates or (store.kev() if store and not unavailable and store.has("kev") else {})
    unplaced_advisories: dict[str, list[dict]] = {"listed": [], "not_listed": []}

    def parent_of(name: str, version: str) -> tuple[str, str] | None | bool:
        coordinate = (*name.split(":", 1), version)
        if coordinate not in parents:
            return False
        above = parents[coordinate]
        return above and (":".join(above[:2]), above[2])

    def packaging(name: str, version: str) -> str | None:
        found = upgrades.packaging(net, name, version, options.maven_repos)
        coordinate = (*name.split(":", 1), version)
        if found and coordinate not in parents and (published := maven.published_pom(net, coordinate, options.maven_repos)):
            # The answer that was just read, from the cache.
            if said := stated_in(published[0]):
                parents[coordinate] = said.parent
        return found

    candidates, candidate_links, candidate_summary = nvd.attach(
        store, items, vulnerabilities, exploited, CANDIDATE_DATASETS, unavailable,
        listings, lambda name: upgrades.relocated_to(net, name, options.maven_repos),
        lambda name, version: maven.published_entries(net, name, version, options.maven_repos),
        packaging, parent_of, unplaced_advisories)
    if candidate_summary["checked"]:
        log(f"candidates: {candidate_summary['total']} NVD records not attributed to a package, for "
            f"{candidate_summary['components']['with_link']} components with a learned CPE"
            + (f"; not looked up for {number} components" if (number := candidate_summary["components"]["not_checked"]) else ""))
    if warning := nvd.siblings_left_out(candidate_summary, net.offline):
        warnings.append(warning)
    upgrades_not_checked = 0
    families: list[dict] = []
    if options.vulnerabilities and options.upgrades:
        upgrades_not_checked = upgrades.attach(net, db, items, vulnerabilities, options.maven_repos, options.workers,
                                               warnings, log, families, archives, uncovered.not_opened(unopened))
        if options.licenses:
            def target_license(ecosystem, name, version):
                try:
                    return _declared_license(net, ecosystem, name, version, repositories=options.maven_repos)
                except NetError:
                    return None
            upgrades.note_license_changes(items, families, target_license, options.workers)
    npm_projects.attach(items)

    required: dict[tuple[str, str], tuple | NetError] = {}

    def python_requirements(packages: list[tuple[str, str]]) -> dict:
        def ask(package):
            try:
                return pypitree.published_requirements(net, *package)
            except NetError as error:
                return error
        new = [package for package in packages if package not in required and not outgoing.keeps("pypi", package[0])]
        required.update(zip(new, map_parallel(ask, new, options.workers)))
        return {_python_key(*package): required[package] for package in packages if isinstance(required.get(package), tuple)}
    python.projects.attach(items, python_requirements if options.vulnerabilities and options.upgrades else lambda packages: {})
    requirements_not_looked_up = python.note_what_lists_leave_out(
        {_python_key(item["name"], item["version"]) for item in items
         if item["ecosystem"] == "pypi" and not record.keeps("pypi", item["name"])}, python_requirements) if options.vulnerabilities else 0
    if failed := [error for error in required.values() if isinstance(error, NetError) and not isinstance(error, OfflineMiss)]:
        warnings.append(coded("python-requirements-not-read", (
            "what {n} Python package requires could not be read from PyPI, so what brings in the vulnerable ones, and what the requirements files leave "
            "out, may be incomplete: {why}",
            "what {n} Python packages require could not be read from PyPI, so what brings in the vulnerable ones, and what the requirements files leave "
            "out, may be incomplete: {why}"), n=len(failed), why=cited(failed[0])))
    missing_dependencies = {ecosystem: {at: dict(sorted(files[at].items())) for at in uncovered.nearest_first(files)}
                            for ecosystem, files in (("Python", python.missing), ("npm", npm_missing)) if files}
    # First, for what is missing altogether says more of the result than what one file had wrong with it.
    warnings[:0] = uncovered.warnings(not_covered) + source_only.warnings(found_in_source) + [
        uncovered.missing_warning(ecosystem, files) for ecosystem, files in missing_dependencies.items()]
    if not (jars or npm_sightings or npm_left_out or scripts or python.read):
        warnings.append(coded("nothing-but-what-a-war-states", "nothing to identify but what a war, or one that was unpacked, states of itself: the inputs "
                              "hold {nothing}", nothing=_NOTHING) if java_applications else
                        coded("nothing-to-identify", "nothing to identify: the inputs hold {nothing}", nothing=_NOTHING))
    elif nothing_in:
        warnings.append(coded("nothing-in-some-inputs", (
            "nothing to identify in one of the inputs ({names}): it holds {nothing}", "nothing to identify in {n} of the inputs ({names}): they hold {nothing}"),
            n=len(nothing_in), names=first_few(nothing_in), nothing=_NOTHING))

    lookup = options.lookup or ("online" if db is None else "local" if net.offline else "auto")
    unknown_offline = sum(1 for u in unidentified if u["reason"] == OFFLINE_UNKNOWN)
    if unknown_offline and lookup != "online":
        ends = db.hashes_end() if db else None
        why = HASH_INDEX_MISSING if not (db and db.has("maven-hashes")) else coded(
            "hash-index-ends", HASH_INDEX_ENDS, n=unknown_offline, date=ends) if ends else None
        if why:
            warnings.append(coded("jars-not-identified-offline", ("{n} jar not identified offline: {why}", "{n} jars not identified offline: {why}"),
                                  n=unknown_offline, why=why))
    of_scripts = {at for item in items if item["ecosystem"] == "npm" for at in item["locations"]}
    items.sort(key=lambda c: (c["ecosystem"], c["name"], c["version"]))
    for item in items:
        item["locations"].sort()
        item["contained_in"].sort()
        item.pop("declared_license", None)
    result = {
        "tool": {"name": "binwitness", "version": __version__},
        "identity": secrets.token_hex(16),
        "started": started.isoformat(timespec="seconds"),
        "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "inputs": [_describe_input(Path(path), label) for path, label in zip(inputs, labels)],
        "options": {"first_party_groups": list(options.first_party_groups),
                    "first_party_jars": list(options.first_party_jars),
                    "first_party_npm": list(options.first_party_npm), "first_party_pypi": list(options.first_party_pypi),
                    "public_mirrors": list(options.public_mirrors), "public_npm": list(options.public_npm),
                    "public_pypi": list(options.public_pypi), "exclude": list(options.exclude),
                    "scan_js": options.scan_js, "licenses": options.licenses,
                    "vulnerabilities": options.vulnerabilities,
                    "upgrades": options.vulnerabilities and options.upgrades, "class_search": options.class_search,
                    "maven_repos": list(options.maven_repos), "offline": net.offline,
                    "reachability": options.reachability,
                    "lookup": lookup,
                    "mirrors": dict(net.mirrors)},
        # The local copies an online scan's candidates were read from are recorded as well: their dates are what
        # the candidates are as of.
        "data_sources": {"online": net.provenance(),
                         "local": dict(sorted({**(db.provenance() if db else {}),
                                               **(store.provenance() if store is not None else {})}.items()))},
        "summary": {},
        "components": items,
        "first_party": sorted(first_party, key=lambda x: x["filename"]),
        "applications": [{"purl": purl("maven", name, version), "name": name, "version": version, "why_no_component": why, "locations": sorted(found_at)}
                         for (name, version, why), found_at in sorted(delivered.items())],
        "unidentified": sorted(unidentified, key=lambda x: x["filename"]),
        "unmatched_scripts": sorted(set(unmatched_scripts)),
        "scripts_not_looked_up": sorted({at for locations in scripts_not_looked_up for at in locations}),
        "bundled_scripts": sorted(set(bundled_scripts)),
        # What nothing matches in a published library is the library's own: listed for compare only.
        "unmatched_library_scripts": sorted(set(unmatched_in_libraries)),
        # Of those of the first two that say something of themselves, or that a package has among its examples.
        "script_hints": dict(sorted(script_hints.items())),
        # For compare: what was a script of its own, or in a lock file, may be in one of these now, unseen.
        "packed_scripts": dict(sorted(packed_scripts.items())),
        "script_files": {at: held for at, held in sorted((at, held) for held, entry in [
            *scripts.items(), *((digest.hex(), entry) for digest, entry in in_packages.items())] for at in entry["locations"])
            if at in of_scripts},
        "scripts_without_version": sorted(unpinned_scripts, key=lambda x: (x["package"], x["locations"])),
        "project_scripts": sorted([location for entry in project_scripts for location in entry["locations"]] + own_scripts),
        "lockfiles_without_packages": sorted(lockfiles_without_packages),
        "not_read": sorted({*unread, *npm_projects.not_read, *python.locks_not_read}),
        "not_covered": not_covered,
        "source_only": found_in_source,
        "merged_in_two_versions": list(merged_twice.values()),
        "missing_dependencies": missing_dependencies,
        "not_covered_asks": {ecosystem: {at: dict(sorted(asks.items())) for at, asks in sorted(files.items())}
                             for ecosystem, files in not_covered_asks.items() if files},
        # compare needs to know: when it is not so any more, the project may have kept what that one had.
        "covered_from_elsewhere": {ecosystem: sorted(found_at) for ecosystem, found_at in (
            ("Java", java_taken), ("Python", python.covered_from_elsewhere), ("npm", npm_from_elsewhere)) if found_at},
        "taken_for_covered": {ecosystem: sorted(found_at) for ecosystem, found_at in (
            ("Java", java_taken), ("Python", python.taken_for_covered), ("npm", npm_taken)) if found_at},
        "unpinned_requirements": python.unpinned,
        "outside_registry": outside_registry,
        "kept_back": kept_back.listed(is_checked_locally),
        # For compare as well: the copy that states the version may not be the one that this file gets.
        "version_from_elsewhere": version_from_elsewhere,
        "from_a_folder": [{"ecosystem": ecosystem, "package": name, "locations": sorted(found_at)}
                          for (ecosystem, name), found_at in sorted(from_a_folder.items())],
        "distribution_packages": python.distribution,
        "images": walker.read_images,
        "skipped_build_caches": walker.skipped_caches,
        "vulnerabilities": dict(sorted(vulnerabilities.items())),
        "reachability": reach_account,
        "candidates": candidates,
        "candidate_links": candidate_links,
        "unplaced_advisories": unplaced_advisories["listed"],
        "unplaced_advisories_not_listed": unplaced_advisories["not_listed"],
        "upgrade_families": families,
        "warnings": warnings + ([coded("lookups-not-in-the-cache", "offline: {n} lookups were not in the cache ({hosts})", n=net.offline_misses,
                                       hosts=[f"{host} {n}" for host, n in net.offline_missed_hosts.most_common()])]
                                if net.offline_misses else []) + (db.stale() if db else [])
                    + (store.stale() if store is not None and store is not db else []),
    }
    if options.keep_code:
        result["options"]["keep_code"] = True
    if named_products:
        result["options"]["products"] = list(options.products)
        result["products"] = products.look_up(store, named_products, exploited, vulnerabilities, candidates)
    scopes, by_a_trace = scopes_of(result), known_by_a_trace(result)
    for entry in vulnerabilities.values():
        entry["dev_only"], entry["trace_only"] = dev_only(entry, scopes), trace_only(entry, by_a_trace)
    dependency_summary = dependencies.attach(result)
    result["summary"] = summarize(result, len(jars), walker.skipped_runtime_jars, kev_dates,
                                  resources_of_third_party)
    result["summary"]["dependencies"] = dependency_summary
    result["summary"]["scripts"] = {
        "matched": matched_scripts,
        "version_not_determined": sum(len(x["locations"]) for x in unpinned_scripts),
        "bundles": len(result["bundled_scripts"]),
        "unmatched": len(result["unmatched_scripts"]),
        "project_files_not_looked_up": len(result["project_scripts"]) - len(own_scripts),
    }
    if options.scan_js:
        without_version = sum(at in in_libraries for x in unpinned_scripts for at in x["locations"])
        result["summary"]["scripts_in_published_jars"] = {
            "matched": matched_in_libraries, "version_not_determined": without_version,
            "unmatched": len(result["unmatched_library_scripts"])}
    unchecked = [c for c in items if vulns.is_not_checked(c)]
    names_not_sent = sum(record.keeps(c["ecosystem"], c["name"]) and not is_checked_locally(c["ecosystem"]) for c in unchecked)
    incomplete = {
        **unopened,
        "jar_files_not_compared": sum(1 for c in items for f in c["files"] if f["published"] == "unchecked"),
        "vulnerabilities_not_checked": len(unchecked) - names_not_sent,
        "names_not_sent": names_not_sent,
        "licenses_not_looked_up": licenses_not_looked_up,
        "kev_catalog_unavailable": options.vulnerabilities and not kev_available,
        "upgrade_versions_not_checked": upgrades_not_checked,
        # Removal still stands when a malicious package's advisories could not be read.
        "upgrade_advisories_not_read": sum(
            any(caveat["code"] == "advisories-unread" for caveat in (item.get("upgrade") or {}).get("caveats", []))
            for item in items),
        "dependencies_not_read": dependencies_not_read,
        "requirements_not_looked_up": requirements_not_looked_up,
    }
    result["summary"]["incomplete"] = {k: v for k, v in incomplete.items() if v}
    if lookup != "online":
        would_answer = {OSV_DATASET[c["ecosystem"]] for c in unchecked if net.offline or record.keeps(c["ecosystem"], c["name"])} \
            if options.vulnerabilities else set()
        if net.offline and incomplete["kev_catalog_unavailable"]:
            would_answer.add("kev")
        if net.offline and (unknown_offline or incomplete["jar_files_not_compared"] or any(
                c["ecosystem"] == "maven" and (c.get("upgrade") or {}).get("verdict") == "unverified" for c in items)):
            would_answer.add("maven-hashes")
        if lacking := [name for name in DATASETS if name in would_answer and not (db and db.has(name))]:
            result["summary"]["datasets_to_install"] = lacking
    result["summary"]["candidates"] = candidate_summary | (
        {"unplaced_advisories": unplaced.counts(*unplaced_advisories.values())} if candidate_summary["checked"] else {})
    # A registry named these itself: as what the file is, or in a file of its own.
    published = {c["purl"] for c in items if c["files"] and all(f["confidence"] == "exact" for f in c["files"])}
    told = record.told_by_registries | {(c["ecosystem"], c["name"]) for c in items if not published.isdisjoint(c["contained_in"]) or any(
        f["confidence"] in ("exact", "content") for f in c["files"])}
    not_published = record.not_published() - {(c["ecosystem"], c["name"]) for c in items if c["vulnerabilities"]}
    # That a registry named one says nothing of the others in its group, which only the delivery may have named.
    result["names_not_published"] = registries.own_looking(
        not_published - told, {(c["ecosystem"], c["name"]) for c in items} - not_published)
    stated = {(":".join(coordinate[:2]), coordinate[2]) for jar in jars.values() for coordinate in _names_stated(jar.facts)}
    # Nobody would be asked about the application's own name. The one that a jar states was also to tell whether that is published.
    stated_alone = {item["name"] for ref, item in no_components.items() if not any(file for _, file in maybe_delivered[ref])}
    if names_not_asked := [entry for entry in record.not_asked(guessed - stated) if entry["name"] not in stated_alone]:
        result["names_not_asked"] = names_not_asked
        result["summary"]["names_not_asked"] = {
            "public_as_of": record.public.as_of(), "names": sum(entry["why"] == maven_names.NAME for entry in names_not_asked),
            "vulnerabilities_not_asked": sum(map(vulns.is_not_asked, items)),
            "jars_not_asked": sum("not_asked" in file for item in items for file in item["files"])}
    result["warnings"] += [coded("request-not-sent", "a request was not sent, for binwitness cannot tell which names are in it, and what it was for is "
                                 "missing here: {address}", address=question.url) for question in record.held() if question.not_sent == outgoing.UNREADABLE]
    result["summary"]["requests"] = record.summary()
    if named_products:
        result["summary"]["products"] = products.summarize(result["products"])
    if application := products.told(result):
        result["summary"]["application"] = {"not_checked": application, "hint": products.HINT}
    if reach_summary is not None:
        result["summary"]["reachability"] = reach_summary
    net.tell_if_nobody_answered()
    add_codes(result)
    final = printable(result)
    if options.keep_code and code_dir is not None:
        store_delivery = delivery
        if store_delivery is None:
            store_copy = _Listings(jars, components.hosts, items, every_shaded=True, is_own=is_own_module)
            store_delivery = _delivery(jars, loose, verdicts, store_copy, is_first_party_jar, inside_third_party,
                                       is_unpublished)
        codestore.write_store(
            code_dir, list(inputs), labels, options, store_delivery, jars, loose, items, final, npm_requires,
            {printable(at): printable(name) for at, name in walker.stored.items()}, log=log
        )
    if recorder is not None and files_dir is not None:
        recorder.add_packages(final)
        recorder.write(files_dir, final)
    return final


def _delivered_itself(items: list[dict], maybe_delivered: dict[str, list[tuple[list[str], dict | None]]],
                      is_private: Callable[[list[str]], bool]) -> dict[str, dict]:
    """By purl, those of the components that are the application that was delivered, under a name of which nothing can be found.
    Not one that lies elsewhere as well, that has a finding, or that could not be looked up, which has to be told."""
    return {item["purl"]: item for item in items if (seen := maybe_delivered.get(item["purl"]))
            and not item["vulnerabilities"] and (item.get("vulnerabilities_checked", True) or vulns.is_not_asked(item))
            and {at for places, _ in seen for at in places}.issuperset(item["locations"]) and is_private(item["name"].split(":"))}


def _candidates_unavailable(options: Options, store) -> str | None:
    if not options.vulnerabilities:
        return coded("no-vulnerabilities-asked-for", "the vulnerability lookup was turned off (--no-vulns)")
    if store is None or not store.has("nvd"):
        return coded("candidates-need-nvd", "candidates come from the local nvd dataset and the OSV dataset of each ecosystem, and the nvd "
                     "dataset is not installed (binwitness db sync nvd vulns)")
    return None


class _Listings:
    """The class entries of the jars at hand, for the classes an NVD record names."""

    def __init__(self, jars: dict, hosts: dict[str, set[str]] | None = None, items: list[dict] | None = None,
                 every_shaded: bool = False, is_own=lambda item: False):
        """``every_shaded``: a library found in a host jar is given its share of the host's classes even when it
        has a jar of its own as well. ``is_own``: whether an item is no library but a module of the application."""
        self.jars = jars
        self.hosts = hosts or {}
        self.every_shaded = every_shaded
        self._simple: set[str] | None = None
        self._shaded: dict[str, list[dict]] = {}
        for item in items or []:
            if every_shaded or not item["files"]:
                for sha1 in self.hosts.get(item["purl"], ()):
                    self._shaded.setdefault(sha1, []).append(item)
        self._shares: dict[str, dict | None] = {}
        self._own = {item["purl"] for held in self._shaded.values() for item in held if is_own(item)}

    def _classes(self, sha1: str) -> list[str] | None:
        listing = entries(self.jars[sha1].facts) if sha1 in self.jars else None
        return None if listing is None else [name for name in listing if name.endswith(".class")]

    def of(self, item: dict) -> set[str] | None:
        """The class entries of an item's own jar files; of a library shaded into another jar, those of its host
        found to be its own (see _share). None when unknown."""
        if not item["files"]:
            shares = [self._share(host) for host in self.hosts.get(item["purl"], ())]
            if not shares or None in shares:
                return None
            return set().union(*(share["owned"].get(item["purl"], ()) for share in shares))
        found = None
        for sha1 in dict.fromkeys(f["sha1"] for f in item["files"]):
            classes = self._classes(sha1)
            if classes is not None:
                found = (found or set()) | set(classes)
        return found

    def unsure(self, item: dict) -> set[str]:
        """The class entries an item's jar may or may not hold: those of the host of a library shaded into it
        that no one library it holds is found for."""
        if item["files"]:
            return set()
        shares = map(self._share, self.hosts.get(item["purl"], ()))
        return set().union(*(share["unowned"] for share in shares if share))

    def _share(self, host: str) -> dict | None:
        """The deepest package matching a library's artifactId also owns its subpackages. A tie at
        that depth leaves the library unknown, but the class still belongs to a shaded library."""
        if host not in self._shares:
            classes = self._classes(host)
            if classes is None and self.every_shaded and host in self.jars and self.jars[host].code:
                # Damage elsewhere invalidates the listing for comparison, not a class we read successfully.
                classes = list(self.jars[host].code.by_path)
            if classes is None:
                self._shares[host] = None
                return None
            by_word: dict[str, list[tuple[str, set[str]]]] = {}
            for item in self._shaded.get(host, []):
                words = set(re.findall(r"[a-z0-9]+", item["name"].split(":", 1)[-1].lower()))
                for word in words:
                    by_word.setdefault(word, []).append((item["purl"], words))
            owned: dict[str, set[str]] = {}
            unowned: set[str] = set()
            shaded: set[str] = set()
            for entry in classes:
                seen = set()
                owners = set()
                for folder in entry.lower().split("/")[:-1]:
                    seen.add(folder)
                    matches = {ref for ref, words in by_word.get(folder, ()) if words <= seen}
                    if matches:
                        owners = matches
                if owners - self._own:
                    shaded.add(entry)
                if len(owners) == 1:
                    owned.setdefault(owners.pop(), set()).add(entry)
                else:
                    unowned.add(entry)
            self._shares[host] = {"owned": owned, "unowned": unowned, "shaded": shaded}
        return self._shares[host]

    def share_of(self, item: dict, host: str) -> set[str]:
        """The class entries of a host jar found to be a library's shaded into it."""
        if item["files"] and not self.every_shaded:
            return set()
        share = self._share(host)
        return share["owned"].get(item["purl"], set()) if share else set()

    def shaded_into(self, host: str) -> set[str]:
        """The class entries of a host jar found to be those of a library shaded into it."""
        share = self._share(host) if host in self._shaded else None
        return share["shaded"] if share else set()

    def has_class(self, name: str) -> bool:
        if self._simple is None:
            self._simple = {part for sha1 in self.jars for entry in self._classes(sha1) or []
                            for part in entry.rsplit("/", 1)[-1][:-len(".class")].split("$")}
        return name in self._simple


def _delivery(jars: dict[str, _Jar], loose: dict[str | None, reachability.Unit], verdicts: dict,
              listings: _Listings, is_first_party_jar, inside_third_party,
              is_unpublished) -> reachability.Delivery:
    """The delivery's classes by application (see reachability.Delivery), with the application's own told apart:
    the classes outside any jar, a packed application's classes directory (BOOT-INF/classes, WEB-INF/classes;
    never the archive's root classes), and the non-packed jars that are no published library's (first-party,
    unidentified, or declaring coordinates no release repository has, including SNAPSHOT versions). A jar whose
    publication could be checked neither with a repository nor with the hash index is taken for a library."""
    units: dict[str, reachability.Unit] = {}
    applications: dict[str, set[str] | None] = {}
    scopes: dict[str, set[str | None]] = {}
    packed: dict[str | None, str | None] = {None: None}
    for scope, unit in loose.items():
        if unit.classes or unit.resources or unit.unreadable or unit.unreadable_resources:
            key = f"{reachability.LOOSE}:{scope}"
            units[key], applications[key], scopes[key] = unit, None, {scope}
    for location in (loc for unit in loose.values()
                     for loc in [*unit.by_path, *unit.unreadable, *unit.unreadable_resources]):
        scope, kind = reachability.scope_of(location)
        packed.setdefault(scope, kind)
    for sha1, jar in jars.items():
        if jar.code is None:
            continue
        units[sha1] = jar.code
        # A Spring Boot jar is an application of its own; any other jar is part of the one it is in, if any.
        if jar.code.packed:
            scopes[sha1] = set(jar.locations)
            packed.update({location: jar.code.packed for location in jar.locations})
        else:
            found = [reachability.scope_of(location) for location in jar.locations]
            scopes[sha1] = {scope for scope, _ in found}
            for scope, kind in found:
                packed.setdefault(scope, kind)
        if jar.code.packed:
            # The root of a packed archive holds its launcher, a library, not the application.
            shaded = listings.shaded_into(sha1)
            applications[sha1] = {name for path, name in jar.code.by_path.items()
                                  if reachability.in_classes_dir(path) and path not in shaded}
        else:
            verdict = verdicts[sha1]
            coordinate = verdict.get("coordinate")
            whole = (verdict.get("first_party") or is_first_party_jar(jar.facts, coordinate)
                     # What a published jar brings along is its publisher's (jopenssl.jar in jruby-complete).
                     or ((not coordinate or is_unpublished(verdict, jar.facts))
                         and not inside_third_party(jar.locations)))
            if whole:
                # Not the libraries shaded into it: they are found, and judged, as components of their own.
                shaded = listings.shaded_into(sha1)
                applications[sha1] = {name for path, name in jar.code.by_path.items() if path not in shaded} \
                    if shaded else None
    programs: list[reachability.Program] = []
    parts: dict = {}
    for scope in sorted({s for held in scopes.values() for s in held}, key=lambda s: (s is not None, s or "")):
        web = packed.get(scope) == "WEB-INF"
        # A war also sees the jars that are in no application (an EAR's lib/); a Spring Boot jar only its own. Not
        # the class files in none: no class loader of a war loads them.
        parent = {key for key in units
                  if web and None in scopes[key] and not key.startswith(reachability.LOOSE)}
        visible = {key: unit for key, unit in units.items() if scope in scopes[key] or key in parent}
        # A jar the war holds in its own lib/ as well is still the parent's: one file (one SHA-1) in both places.
        programs.append(reachability.Program(visible, {k: v for k, v in applications.items() if k in visible},
                                             scope=scope, web=web,
                                             shared={k for k in visible if scope not in scopes[k] or k in parent},
                                             parts=parts))
    return reachability.Delivery(programs, scopes)


def _classes_of(item: dict, jars: dict[str, _Jar], listings: _Listings) -> dict[str, set[str]]:
    """The classes (internal names) of a component by the unit they are read in: those of its own jars, and the
    share of a host jar found to be its own when it is shaded into one or bundled in an all-in-one artifact."""
    found: dict[str, set[str]] = {}
    for sha1 in dict.fromkeys(f["sha1"] for f in item["files"]):
        code = jars[sha1].code if sha1 in jars else None
        if code is not None and code.classes:
            found[sha1] = set(code.classes)
    for sha1 in listings.hosts.get(item["purl"], ()):
        owned = listings.share_of(item, sha1)
        code = jars[sha1].code if sha1 in jars else None
        names = {code.by_path[path] for path in owned if path in code.by_path} if code is not None else set()
        if names:
            found.setdefault(sha1, set()).update(names)
    return found


_IDLE = {"no_application_code": "no application code: every class in the delivery belongs to an identified library",
         "application_unreadable": "the delivery holds application code, but none of its class files could be read"}


def _reach_account(delivery: reachability.Delivery | None, options: Options, findings: bool,
                   pairs: dict | None = None) -> dict:
    """What the reachability annotations of the findings rest on, stated once for all of them. ``pairs``: the
    summary of the findings' annotations (see reachability.annotate)."""
    out = {"analysed": False, "statement": reachability.STATEMENT,
           "findings": reachability.FINDINGS, "evidence": reachability.EVIDENCE_TEXT,
           "not_covered": list(reachability.NOT_COVERED)}
    if not options.reachability:
        out["not_analysed"] = "turned off for this scan (--no-reachability)"
        return out
    if not options.vulnerabilities:
        out["not_analysed"] = "vulnerabilities were not looked up"
        return out
    if delivery is None:
        out["not_analysed"] = "no finding to analyse" if not findings else "turned off for this scan"
        return out
    kinds: dict[str, int] = {}
    for program in delivery.programs:
        for entry in program.entries.values():
            kinds[entry.kind] = kinds.get(entry.kind, 0) + 1
    unreadable = delivery.unreadable()
    unread_resources = delivery.unreadable(resources=True)
    reasons: dict[str, int] = {}
    for _, why in unreadable:
        # Malformed's messages name a constant or an offset: grouped by their first words.
        reason = re.sub(r"\s*(?:\d+|'.*'|\".*\"|0x[0-9a-f]+).*$", "", why) or why
        reasons[reason] = reasons.get(reason, 0) + 1
    searched = [p for p in delivery.programs if p.searched]
    out.update({
        "analysed": bool(searched),
        "applications": [{"application": p.label, "classes": p.classes_count(), "entry_classes": len(p.entries),
                          **({"classes_reached": p.reached} if p.searched else {}),
                          "application_units": sorted(p.units[k].label for k in p.applications)}
                         for p in delivery.programs],
        "classes": sum(p.classes_count() for p in delivery.programs),
        "unreadable_classes": len(unreadable),
        "unreadable_by_reason": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:10]),
        "unreadable_examples": sorted(where for where, _ in unreadable)[:10],
        # A web.xml or a service file not read: the entry points and classes it names are not among those searched.
        "unreadable_resources": len(unread_resources),
        "unreadable_resource_examples": [{"file": where, "why": why} for where, why in sorted(unread_resources)[:10]],
        "entry_classes": sum(len(p.entries) for p in delivery.programs), "entries_by_kind": dict(sorted(kinds.items())),
    })
    if not searched:
        # The reason each finding gives when no application has an entry point to search from.
        if not delivery.has_entries():
            out["not_analysed"] = _IDLE[reachability.idle_reason(delivery.programs)]
        else:
            # Each finding says why: its classes in no application with an entry point, its targets unknown or
            # shadowed by the application's own classes.
            reasons = (pairs or {}).get("not_analysed_by_reason") or {}
            out["not_analysed"] = "no finding was searched" + (": " + ", ".join(
                f"{n} {reachability.NOT_ANALYSED_SHORT.get(k, k)}"
                for k, n in sorted(reasons.items(), key=lambda kv: -kv[1]))
                if reasons else "")
        return out
    dynamic = sorted({name for p in searched for name in p.reflective})
    out["classes_reached"] = sum(p.reached for p in searched)
    out["insufficient_evidence"] = {"meaning": reachability.INSUFFICIENT, "reached_classes": len(dynamic),
                                    "examples": [reachability.dotted(n) for n in dynamic[:10]]}
    return out


# The packages a JDK or JRE has: Oracle's and OpenJDK's, IBM's, and what its other builds and the Linux distributions
# add. Others under javax and com.sun are of libraries (javax.mail, com.sun.jna).
_JAVAS_OWN = re.compile(r"""(?:java|jdk|sun|javafx|netscape/javascript|org/ietf/jgss|org/openjsse|com/azul|com/apple|apple
    |javax/(?:accessibility|annotation/processing|crypto|imageio|jnlp|lang|management|naming|net|print|rmi|script
        |security/(?:auth|cert|sasl)|smartcardio|sound|sql|swing|tools)
    |com/sun/(?:accessibility|awt|beans|corba|crypto|deploy|glass|image|imageio|java|javadoc|javafx|javaws|jdi|jmx|jndi
        |management|media/(?:jfxmedia|sound)|naming|net|nio|openpisces|org|prism|rmi|rowset|scenario|script|security|swing
        |tools/(?!xjc/|jxc/|ws/)|tracing|webkit)
    |oracle/jrockit|com/oracle/(?:deploy|javafx|jmc|jrockit|security|tools/packager)
    |com/ibm/(?:CORBA|crypto|dtfj|gsk|j9ddr|java|jit|jsse2|jvm|math|misc|oti|rmi|security|xml/crypto)
    |org/GNOME/Accessibility|org/classpath/icedtea)/""", re.VERBOSE)
_JAVAS_OWN_APPLICATION = re.compile(r"/lib/(missioncontrol|visualvm)/")


def _comes_with_java(facts: JarFacts, locations: list[str]) -> bool:
    """Whether a jar in a Java installation that nothing knows is the installation's own, told by its classes. A folder
    named jvm may be the application's, and somebody's agent may have been put in jre/lib/ext."""
    if all(_JAVAS_OWN_APPLICATION.search(location) for location in locations):
        return True
    classes = [name for name in entries(facts) or () if name.endswith(".class") and not name.endswith("module-info.class")]
    return bool(classes) and all(_JAVAS_OWN.match(re.sub(r"^META-INF/versions/\d+/", "", name)) for name in classes)


# A namespace that projects share: whose a package under it is takes one more name to tell.
_SHARED = {"com.github", "com.gitlab", "com.google", "com.googlecode", "com.sun", "io.github", "io.gitlab", "net.java", "net.sf",
           "net.sourceforge", "org.apache", "org.codehaus", "org.eclipse", "org.glassfish", "org.jboss", "org.ow2"}


def _project_of(name: str | None) -> list[str]:
    """What of a package's or a group's name tells whose it is."""
    parts = (name or "").split(".")
    return parts[:3 if ".".join(parts[:2]) in _SHARED else 2]


def _package(facts: JarFacts) -> str | None:
    found = representative_class(entries(facts) or {})
    return found.rsplit(".", 1)[0] if found else None


def _own_entries(facts: JarFacts) -> list[tuple[str, int, int]] | None:
    """(name, CRC-32, size) of a jar's entries other than packaging; None when the jar holds nothing that tells
    one artifact from another, or could not be read."""
    listing = entries(facts)
    if not listing:
        return None
    kept = sorted((name, *value) for name, value in listing.items() if not maven.PACKAGING.match(name))
    # Every Spring Boot starter holds the same license and notice and nothing else.
    if not any(name.endswith(".class") or not name.startswith("META-INF/") or name.startswith("META-INF/resources/")
               for name, *_ in kept):
        return None
    return kept


def _content_print(facts: JarFacts) -> str | None:
    kept = _own_entries(facts)
    return hashlib.sha1(repr(kept).encode()).hexdigest() if kept else None


def _manifest_hint(facts: JarFacts) -> str | None:
    """What the manifest says the jar is. Anyone can write a manifest, so it only points where to look."""
    name = facts.manifest.get("Implementation-Title") or facts.manifest.get("Bundle-SymbolicName") \
        or facts.manifest.get("Automatic-Module-Name")
    version = facts.manifest.get("Implementation-Version") or facts.manifest.get("Bundle-Version")
    return " ".join(x for x in (name, version) if x) or None


_CARRIED = coded("cache-wanted", "binwitness cache wanted lists the public Maven artifacts among them, to look up on a machine that does")


def _attach_licenses(net, items, jar_hints, workers, warnings, log, repositories=(), merged_licenses=MappingProxyType({})) -> int:
    """Sets each item's ``license``; returns how many could not be looked up. ``merged_licenses``: purl -> what the
    pom.xml files say that came with a library into the jars it is merged into. It is taken where no registry answers."""
    def stated(item):
        said = merged_licenses.get(item["purl"], ())
        # Copies that say different things: one of them, or its pom.xml, was changed. An empty one cannot be told.
        names = next(iter(said)) if len(said) == 1 else ()
        return _classified({"names": list(names), "source": "pom.xml in the jar it is merged into"}) if names else None

    def resolve(item):
        declared = item["declared_license"]
        try:
            if declared and (declared.get("names") or declared.get("expressions")):
                return declared
            if outgoing.keeps(item["ecosystem"], item["name"]):
                not_asked.append(item["purl"])
                return None
            if found := _declared_license(net, item["ecosystem"], item["name"], item["version"], jar_hints.get(item["purl"]), repositories):
                return found
            if item["ecosystem"] == "maven" and (why := net.withholds(maven.CENTRAL, item["name"], item["version"], is_noted=False)):
                not_public[item["purl"]] = why
            return stated(item)
        except OfflineMiss:
            if found := stated(item):
                # A POM in the cache, for the dependencies it states, goes before that one here as it does online,
                # whether or not the rest of what a registry has to say on the license is there.
                return _license_of_published_pom(net, item) or found
            unresolved.append(item["purl"])
            return None
        except NetError as error:
            if found := stated(item):
                return found
            warnings.append(coded("license-lookup-failed", "license lookup failed for {purl}: {why}", purl=item["purl"], why=cited(error)))
            failed.append(item["purl"])
            return None

    unresolved, failed, not_asked, not_public = [], [], [], {}
    looking_up = progress.Step(log, lambda done: f"licenses: {done} of {len(items)} components looked up")
    found_all = map_parallel(looking_up.counting(resolve), items, workers)
    # One line for all of them: one per component would bury the other warnings.
    if unresolved:
        warnings.append(coded("licenses-unknown-carried", (
            "license unknown for {n} component: the registry's answer is not in the cache, and this scan does not go online ({carried})",
            "license unknown for {n} components: the registry's answer is not in the cache, and this scan does not go online ({carried})"),
            n=len(unresolved), carried=_CARRIED) if any(gone.startswith("pkg:maven/") for gone in unresolved) else coded("licenses-unknown", (
                "license unknown for {n} component: the registry's answer is not in the cache, and this scan does not go online",
                "license unknown for {n} components: the registry's answer is not in the cache, and this scan does not go online"), n=len(unresolved)))
    without_an_answer = {*unresolved, *failed, *not_asked, *not_public}
    for item, found in zip(items, found_all):
        item["license"] = _classified(found) if found else {
            "family": UNKNOWN, "source": None, "looked_up": item["purl"] not in without_an_answer,
            **({"not_asked": not_public[item["purl"]]} if item["purl"] in not_public else {})}
    return len(unresolved) + len(failed)


def _license_of_published_pom(net, item) -> dict | None:
    try:
        names = maven.published_licenses(net, (*item["name"].split(":", 1), item["version"]))
    except NetError:
        return None
    return {"names": names, "source": "Maven Central POM"} if names else None


def _awaits_published_pom(file: dict) -> bool:
    """Whether what a component's file depends on is only told by the POM published with it."""
    return "dependencies" not in file and file["confidence"] in ("exact", "content")


def lacks_published_pom(component: dict) -> bool:
    """Whether a POM that is published for a component of a result, or one of its parents, was not there to tell what the
    component depends on."""
    return any(map(_awaits_published_pom, component["files"])) or any(
        (copy.get("dependencies") or {}).get("parent_not_read") for copy in (*component["files"], *component.get("merged_copies", ())))


class _Needy(NamedTuple):
    """A jar, or a copy of a library in one, of whose dependencies published POMs tell something."""
    coordinate: tuple[str, str, str]
    entry: dict             # of the result
    own: Stated | None      # what the pom.xml in the jar states
    asked: tuple[str, str, str]
    repository: str = maven.CENTRAL     # where that is looked for first


def _attach_published_dependencies(net, items, poms_in_jars, workers, warnings, repositories=(), poms_read=None) -> int:
    """What a jar without a pom.xml of its own depends on, from the POM published for it (Gradle builds carry none: Spring's
    jars; only for files the registry has: a POM is published with them), and what the parents declare that a POM names.
    ``poms_in_jars``: what a pom.xml states, by the SHA-1 of the jar that it is in and its coordinate. Returns how many such
    files could not be read. ``poms_read``: is given the parent that each POM read here states, by the POM's coordinate."""
    needy = []
    for item in items:
        if item["ecosystem"] != "maven":
            continue
        coordinate = (*item["name"].split(":", 1), item["version"])
        for file in item["files"]:
            own, repository = poms_in_jars.get((file["sha1"], coordinate)), file.get("repository", maven.CENTRAL)
            if _awaits_published_pom(file):
                needy.append(_Needy(coordinate, file, None, coordinate, repository))
            elif own and own.parent:
                # Of the file that is published the parent is published too. Any other pom.xml may have been changed, and
                # its parent be one that nobody else is to hear of.
                published = file["confidence"] == "exact" and "${" not in "".join(own.parent)
                needy.append(_Needy(coordinate, file, own, own.parent if published else coordinate, repository))
        needy += [_Needy(coordinate, copy, own, coordinate) for copy in item.get("merged_copies") or ()
                  if (own := poms_in_jars.get((copy["jar"], coordinate))) and own.parent]

    def read(asked):
        coordinate, first = asked
        if not maven.COORDINATE.fullmatch(":".join(coordinate)) or outgoing.keeps("maven", ":".join(coordinate[:2])):
            return None
        try:
            found = maven.published_pom(net, coordinate, repositories, first)
        except NetError as error:       # an OfflineMiss among them
            return error
        if not found:
            return None
        return stated_in(found[0]), found[1]

    # A parent is looked for first where the POM that names it was, and two repositories may have different ones of one name.
    answers, waiting = {}, [(one.asked, one.repository) for one in needy]
    for _ in range(maven.MOST_PARENTS):
        if not (waiting := sorted(set(waiting).difference(answers))):
            break
        answers.update(zip(waiting, map_parallel(read, waiting, workers)))
        waiting = [(answer[0].parent, answer[1]) for asked in waiting
                   if isinstance(answer := answers[asked], tuple) and answer[0] and answer[0].parent]

    if poms_read is not None:
        poms_read |= {asked[0]: answer[0].parent for asked, answer in sorted(answers.items(), key=lambda one: one[0])
                      if isinstance(answer, tuple) and answer[0]}

    def above(coordinate, first) -> tuple[dict, NetError | None, bool]:
        """What is stated by the POMs from this one up, the error that ended it, and whether it is all."""
        found = {}
        while coordinate and coordinate not in found:
            answer = answers.get((coordinate, first))
            if not isinstance(answer, tuple) or not answer[0]:
                return found, answer if isinstance(answer, NetError) else None, False
            found[coordinate], first = answer
            coordinate = answer[0].parent
        return found, None, True

    unread = {"file": [], "parent": []}
    for one in needy:
        parents, error, whole = above(one.asked, one.repository)
        published = parents.pop(one.asked, None) if one.asked == one.coordinate else None
        if one.own is None:
            if published is None:
                if error:
                    unread["file"].append((one, error))
                continue
            repository = answers[one.asked, one.repository][1]
            one.entry["dependencies"] = {"source": "Maven Central POM" if repository == maven.CENTRAL else f"POM from {repository}"}
        elif published:
            # It is what a build goes by, and says more than the one in the jar where the parent's part was written into it.
            parents = {one.coordinate: published, **parents}
            whole = whole and _same_parent(one.own.parent, published.parent or one.own.parent)
        one.entry["dependencies"] |= {
            "declared": names_needed(one.own or published, [*parents.values()]),
            **({"also_from": [":".join(coordinate) for coordinate in parents]} if parents else {}),
            **({} if whole else {"parent_not_read": True})}
        if error:
            unread["parent"].append((one, error))
    return _told_of_unread(unread, warnings)


def _same_parent(stated: tuple[str, str, str], published: tuple[str, str, str]) -> bool:
    return all("${" in part or part == other for part, other in zip(stated, published))


def _told_of_unread(unread: dict[str, list[tuple[_Needy, NetError]]], warnings: list[str]) -> int:
    count = 0
    for kind in ("file", "parent"):
        failed = [(one, error) for one, error in unread[kind] if not isinstance(error, OfflineMiss)]
        offline = len(unread[kind]) - len(failed)
        if failed:
            one, error = failed[0]
            values = {"n": len(failed), "coordinate": ":".join(one.coordinate), "why": cited(error)}
            warnings.append(coded("dependencies-not-read", (
                "dependencies not known for {n} jar: the published POM could not be read ({coordinate}: {why})",
                "dependencies not known for {n} jars: the published POM could not be read ({coordinate}: {why})"), **values) if kind == "file" else
                coded("parents-not-read", (
                    "the dependencies that only a parent POM declares are not known for {n} jar or merged library: a published POM could not be read "
                    "({coordinate}: {why})",
                    "the dependencies that only a parent POM declares are not known for {n} jars or merged libraries: a published POM could not be read "
                    "({coordinate}: {why})"), **values))
        if offline:
            warnings.append(coded("dependencies-not-in-the-cache", (
                "dependencies not known for {n} jar without a pom.xml of their own: the published POM is not in the cache, and this scan does not go "
                "online ({carried})",
                "dependencies not known for {n} jars without a pom.xml of their own: the published POM is not in the cache, and this scan does not go "
                "online ({carried})"), n=offline, carried=_CARRIED) if kind == "file" else
                coded("parents-not-in-the-cache", (
                    "the dependencies that only a parent POM declares are not known for {n} jar or merged library: a published POM is not in the cache, "
                    "and this scan does not go online ({carried})",
                    "the dependencies that only a parent POM declares are not known for {n} jars or merged libraries: a published POM is not in the "
                    "cache, and this scan does not go online ({carried})"), n=offline, carried=_CARRIED))
        # Offline there is no more to be had, and what the library's own POM declares is known.
        count += len(failed) + (offline if kind == "file" else 0)
    return count


def _declared_license(net, ecosystem, name, version, hint=None, repositories=()) -> dict | None:
    """The registry's license declaration of a published version, with its family."""
    if ecosystem == "maven":
        group, artifact = name.split(":", 1)
        found = maven.licenses_for(net, (group, artifact, version), hint, repositories)
    else:
        quote = urllib.parse.quote
        answer = net.get_json(f"{DEPS_DEV}/systems/{ecosystem}/packages/{quote(name, safe='')}/versions/"
                              f"{quote(vulns.public(ecosystem, version), safe='')}", stable=True,
                              kind=maven.DEPS_DEV_VERSION) or {}
        expressions = [e for e in answer.get("licenses", []) if e and e.lower() != "non-standard"]
        found = {"expressions": expressions, "source": "deps.dev"} if expressions else None
    return _classified(found) if found else None


def _classified(found: dict) -> dict:
    if found.get("expressions"):
        known = [FAMILIES.index(f) for f in map(expression_family, found["expressions"]) if f != UNKNOWN]
        found["family"] = FAMILIES[max(known)] if known else UNKNOWN
    else:
        found["family"] = family(found["names"])
    return found


def _packages(items, also_published, namesakes) -> set[tuple[str, str, str]]:
    """(ecosystem, name, version) of the components, and of what else their files are, or may be, published as."""
    return {(c["ecosystem"], c["name"], c["version"]) for c in items} | {
        other for others in (*also_published.values(), *namesakes.values()) for other in others}


def _names_stated(facts: JarFacts) -> set[tuple[str, str, str]]:
    """The coordinates that the POMs in a jar state, those of their parents among them."""
    said = {*facts.embedded, *facts.hidden, *([facts.coordinate] if facts.coordinate else []), *facts.pom_dependencies}
    return said | {pom.parent for pom in _poms_in(facts) if pom.parent}


def _poms_in(facts: JarFacts) -> list[Stated]:
    return [pom for pom in (facts.dependencies, *facts.pom_dependencies.values()) if pom]


def _attach_vulnerabilities(net, db, items, also_published, workers, warnings, log, advisories=None,
                            archives=frozenset(), namesakes=MappingProxyType({}), unopened=MappingProxyType({})):
    """``also_published``: purl -> other (ecosystem, name, version) the same file is published under. Their
    advisories apply to the file just as well, and an advisory usually names only one of them. ``advisories``,
    when given, gets for each finding the CVEs, references and text of its records (for reachability). ``archives``:
    the purls of what is not from its registry (see :func:`vulns.affects`). ``namesakes``: as ``also_published``, of
    what the file may be published under; an advisory applies that lists the version there. ``unopened``: how much
    there is that may hold more components, by its names in the summary."""
    packages = sorted(_packages(items, also_published, namesakes))
    local = [p for p in packages if db is not None and db.has(OSV_DATASET[p[0]])]
    kept = {p for p in packages if p not in local and outgoing.keeps(*p[:2])}
    remote = [p for p in packages if p not in local and p not in kept]
    not_asked = {p: why for p in remote if p[0] == "maven" and (why := net.withholds(vulns.OSV, p[1], p[2], method="POST"))}
    by_name = [p for p, why in not_asked.items() if why != maven_names.NAME]
    found, failures, incomplete = vulns.query(net, [p for p in remote if p not in not_asked], workers=max(workers, 8), log=log)
    of_names, not_found_out, no_answer, unread = vulns.query_by_name(net, by_name, workers=max(workers, 8))
    failures, incomplete = failures + not_found_out, incomplete | kept | no_answer
    found_locally, unread_locally = vulns.query_local(db, local) if local else ({}, set())
    found, unread = {**found, **of_names, **found_locally}, unread | unread_locally
    without_a_name = {p: why for p, why in not_asked.items() if why == maven_names.NAME}
    warnings += failures
    if unread:
        # Its versions not read, a record cannot be read as not affecting the version in use.
        warnings.append(coded("osv-versions-not-read", "OSV: records whose affected versions cannot be read for {n} package(s), whose vulnerabilities are "
                              "not all checked", n=len(unread)))
        incomplete = incomplete | unread
    unnamed = {package for package, records in found.items()
               if any(not isinstance(r, dict) or not isinstance(r.get("id"), str) for r in records)}
    if unnamed:
        # Only the local copy of OSV can hold one (a fetched record is given the id it was fetched by): what it says
        # cannot be put as a finding, so the package was not checked, rather than found clean.
        warnings.append(coded("osv-records-without-an-id", "OSV: records without an id for {n} package(s), whose vulnerabilities are not all shown",
                              n=len(unnamed)))
        incomplete = incomplete | unnamed
    found = {package: [vulns.cleaned(r) for r in records if isinstance(r, dict) and isinstance(r.get("id"), str)]
             for package, records in found.items()}
    table = {}
    for item in items:
        own = (item["ecosystem"], item["name"], item["version"])
        per_key = {}
        others = also_published.get(item["purl"], [])
        supposed = sorted(namesakes.get(item["purl"], set()) - {own, *others})
        for package, record in [(p, r) for p in [own, *others, *supposed]
                                for r in found.get(p, [])
                                if (p not in supposed or vulns.lists(r, *p)) and not vulns.past_its_end(r, *p, archive=p == own and item["purl"] in archives)]:
            key = vulns.key_of(record)
            label, source, vector, score = vulns.severity(record)
            is_malicious = record["id"].startswith("MAL-")
            entry = table.setdefault(key, {
                "id": key, "aliases": [], "osv_ids": [], "severity": "UNKNOWN", "severity_source": "none",
                "cvss_vector": None, "cvss_score": None, "summary": vulns.summary(record),
                "published": record.get("published"), "modified": record.get("modified"),
                "malicious": False, "kev_date_added": None, "affects": {}})
            entry["malicious"] = entry["malicious"] or is_malicious
            if record["id"] not in entry["osv_ids"]:
                entry["osv_ids"].append(record["id"])
                if advisories is not None:
                    known = advisories.setdefault(key, {"cves": [], "references": [], "fix_references": [],
                                                        "text": ""})
                    known["cves"] = sorted({*known["cves"], *(i for i in [record["id"], *record["aliases"]]
                                                             if i.startswith("CVE-"))})
                    known["references"] += [r["url"] for r in record["references"]]
                    known["fix_references"] += [r["url"] for r in record["references"] if r.get("type") == "FIX"]
                    known["text"] += "\n" + "\n".join(t for t in (record.get("summary"), record.get("details")) if t)
            # What the records list, the entry's own key included when they list it: readers of the table
            # pick the CVE out of this list whichever name the entry is keyed by.
            entry["aliases"] = sorted(set(entry["aliases"]) | set(record.get("aliases", []))
                                      | ({record["id"]} - {key}))
            if vulns.SEVERITIES.index(label) < vulns.SEVERITIES.index(entry["severity"]):
                entry.update(severity=label, severity_source=source, cvss_vector=vector, cvss_score=score)
            elif entry["cvss_vector"] is None and vector:
                entry.update(cvss_vector=vector, cvss_score=score)
            affected = entry["affects"].setdefault(item["purl"], {"fixed": [], "malicious": False})
            affected["malicious"] = affected["malicious"] or is_malicious
            if package != own and key not in per_key:
                # Fixed versions of the other coordinate, and the reader needs to know which one it was.
                affected["via"] = purl(*package)
            affected["fixed"] = list(dict.fromkeys(affected["fixed"]
                                                   + vulns.fixed_versions(record, package[0], package[1])))
            per_key[key] = entry
        item["vulnerabilities"] = sorted(per_key, key=lambda k: (vulns.SEVERITIES.index(table[k]["severity"]), k))
        # An empty list from a failed lookup would read as "no known vulnerabilities".
        item["vulnerabilities_checked"] = incomplete.isdisjoint([own, *others, *supposed])
        if item["vulnerabilities_checked"] and (why := next((without_a_name[p] for p in [own, *others, *supposed] if p in without_a_name), None)):
            item.update(vulnerabilities_checked=False, vulnerabilities_not_asked=why)
    kev_dates, kev_available = {}, True
    # The catalog is a megabyte; without findings there is nothing to look up in it.
    if table:
        try:
            with outgoing.about(*sorted(table)):
                kev_dates = db.kev() if db is not None and db.has("kev") else vulns.kev(net)
            if not kev_dates:
                raise NetError(coded("no-entries", "it has no entries"))
        except NetError as error:
            kev_available = False
            warnings.append(coded("kev-unavailable", "CISA KEV catalog unavailable: {why}", why=cited(error)))
    for key, entry in table.items():
        cves = [key, *entry["aliases"]]
        entry["kev_date_added"] = next((kev_dates[c] for c in cves if c in kev_dates), None)
    not_checked = sum(map(vulns.is_not_checked, items))
    log(f"vulnerabilities: {len(table)} distinct across {sum(1 for c in items if c['vulnerabilities'])} components"
        + (f"; not checked for {not_checked} of {len(items)}" if not_checked else "") + uncovered.not_opened(unopened))
    return table, kev_dates, kev_available


def scopes_of(result: dict) -> dict[str, str | None]:
    return {c["purl"]: c.get("scope") for c in result["components"]}


def dev_only(finding: dict, scopes: dict[str, str | None]) -> bool:
    """Whether every component the finding affects is a development dependency: one of unknown scope may ship."""
    return bool(finding["affects"]) and all(scopes.get(ref) == "dev" for ref in finding["affects"])


def known_by_a_trace(result: dict) -> set[str]:
    """The purls of the components of which nothing is known but a version number that was left somewhere."""
    return {c["purl"] for c in result["components"] if c.get("confidence") == "trace"}


def trace_only(finding: dict, by_a_trace: set[str]) -> bool:
    return bool(finding["affects"]) and finding["affects"].keys() <= by_a_trace


def summarize(result: dict, distinct_jars: int, skipped_runtime: int, kev_dates: dict,
              inside_identified: int = 0) -> dict:
    items, table = result["components"], result["vulnerabilities"]
    return {
        "components": {
            "total": len(items),
            "by_ecosystem": dict(Counter(c["ecosystem"] for c in items)),
            "by_confidence": dict(Counter(c["confidence"] for c in items)),
            "by_scope": dict(Counter(c["scope"] for c in items)),
            "contained_in_other_artifacts": sum(1 for c in items if upgrades.only_in_hosts(c)),
            "with_vulnerabilities": sum(1 for c in items if c["vulnerabilities"]),
        },
        "jars": {
            "distinct_files": distinct_jars,
            "third_party": sum(len(c["files"]) for c in items if c["ecosystem"] == "maven"),
            "first_party": len(result["first_party"]),
            "unidentified": len(result["unidentified"]),
            "differ_from_published": sum(1 for c in items for f in c["files"] if f["published"] == "differs"),
            "repackaged": sum(1 for c in items for f in c["files"] if f["published"] == "repackaged"),
            "copies_of_identified_jars": sum(1 for c in items for f in c["files"] if f.get("same_entries_as")),
            "not_on_central": sum(1 for c in items for f in c["files"] if f["published"] == "not-on-central"),
            "inside_identified_libraries": inside_identified,
            "skipped_java_runtime": skipped_runtime,
        },
        "vulnerabilities": {
            "total": len(table),
            "by_severity": {s: sum(1 for v in table.values() if v["severity"] == s) for s in vulns.SEVERITIES},
            "known_exploited": sum(1 for v in table.values() if v["kev_date_added"]),
            "malicious_packages": sum(1 for v in table.values() if v["malicious"]),
            "known_by_a_trace": sum(1 for v in table.values() if v["trace_only"]),
            "development_only": sum(1 for v in table.values() if v["dev_only"]),
        },
        "licenses": {"by_family": dict(Counter((c.get("license") or {}).get("family", UNKNOWN) for c in items))},
        "upgrades": {
            "by_verdict": {v: n for v in upgrades.VERDICTS
                           if (n := sum(1 for c in items if (c.get("upgrade") or {}).get("verdict") == v))},
            "fix_versions_not_published": sum(len((c.get("upgrade") or {}).get("fix_versions_not_published") or [])
                                              for c in items),
            "families": len(result.get("upgrade_families") or []),
        },
        "kev_catalog_entries": len(kev_dates),
    }


def _describe_input(path: Path, label: str) -> dict:
    if path.is_dir():
        return {"name": label, "type": "directory"}
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return {"name": label, "type": "file", "size": path.stat().st_size, "sha256": digest.hexdigest()}
