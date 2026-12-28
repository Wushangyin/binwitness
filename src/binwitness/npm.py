"""npm packages from lockfiles (npm v1-v3, yarn classic and berry, pnpm) and installed node_modules."""
from __future__ import annotations

import json
import posixpath
import re
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import chain

from binwitness.origins import (ARCHIVE, FOLDER, REGISTRY, REPOSITORY, Found, hosts_of, no_object, not_all_listed, not_json, not_listed_as, of_address,
                                problem_of, text_of)
from binwitness.wording import coded


@dataclass
class NpmPackage:
    name: str
    version: str | None
    scope: str | None   # "runtime" | "dev" | "unknown"; None when the source does not say
    license: str | None
    source: str         # which kind of file stated it
    archive: bool | None = None
    hosts: tuple[str, ...] = ()


def parse(filename: str, data: bytes) -> Found:
    base = posixpath.basename(filename).lower()
    text = text_of(data)
    reader = {"yarn.lock": _yarn, "pnpm-lock.yaml": _pnpm, "package.json": _installed}.get(base, _package_lock)
    try:
        found = reader(text)
    except RecursionError:
        # Nested deeper than any package manager writes: not a file to read packages from.
        return Found(problem=not_json("nested too deep"))
    found.drop_unwritable()
    return found


def names_in(filename: str, data: bytes) -> set[str]:
    """The names a lock file has something under, whatever it is: a package, another one in its place, a folder."""
    text = text_of(data)
    if filename.lower() == "yarn.lock":
        return {spec_name(spec) for entry in yarn_entries(text) for spec in entry.specs}
    if filename.lower() == "pnpm-lock.yaml":
        text = text.replace("\r\n", "\n")
        # A list of what the projects ask for, then what each got (until 5), or both at each package.
        stated = [name for block in re.findall(r"(?m)^ *specifiers:\n((?: +\S.*\n)+)", text) for name in re.findall(r"(?m)^ +(\S+): ", block)]
        return {_pnpm_unquoted(name) for name in stated + re.findall(r"(?m)^ +(\S+):\n +specifier: ", text)}
    try:
        waiting = [json.loads(text)]
    except (ValueError, RecursionError):
        return set()
    names = set()
    while waiting:
        lock = waiting.pop()
        for kind in ("packages", "dependencies"):
            held = lock.get(kind) if isinstance(lock, dict) else None
            if isinstance(held, dict):
                names |= {at.rpartition("node_modules/")[2] for at in held}
                waiting += held.values() if kind == "dependencies" else ()
    return names


def _license(value) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return value.get("type")
    if isinstance(value, list):
        names = [_license(v) for v in value]
        return " OR ".join(n for n in names if n) or None
    return None


def _version(stated) -> str | None:
    # Links, git URLs and tarball paths have no registry version to look up.
    return stated if isinstance(stated, str) and re.match(r"^\d+\.\d+", stated) else None


def _origin(resolved) -> str:
    return of_address(resolved) if isinstance(resolved, str) and resolved else REGISTRY


def _package_lock(text: str) -> Found:
    found = Found()
    try:
        lock = json.loads(text)
    except ValueError as error:
        return Found(problem=not_json(error))
    if not isinstance(lock, dict):
        return Found(problem=no_object())
    packages = lock.get("packages")
    if lock and not lock.keys() & {"name", "version", "lockfileVersion", "packages", "dependencies"}:
        return Found(problem=not_listed_as("npm"))     # an error that was saved in its place
    # The first version leaves out the dependencies of a project without any; later ones always list the project itself.
    if not isinstance(packages if packages is not None else lock.get("dependencies", {}), dict) or (
            packages is None and "dependencies" not in lock and lock.get("lockfileVersion", 1) != 1):
        return Found(problem=not_listed_as("npm"))
    if isinstance(packages, dict) and packages:
        for path, entry in packages.items():
            if not path or not isinstance(entry, dict) or "node_modules/" not in path:
                continue
            name = entry.get("name") or path.rsplit("node_modules/", 1)[1]
            if entry.get("link"):
                found.folders += [name] if isinstance(name, str) else []
            elif isinstance(name, str):
                found.take(_origin(entry.get("resolved")), NpmPackage(
                    name, _version(entry.get("version")), "dev" if entry.get("dev") else "runtime",
                    _license(entry.get("license")), f"package-lock v{lock.get('lockfileVersion')}",
                    hosts=hosts_of(entry.get("resolved"))))
        return found

    def walk(dependencies):
        for name, entry in (dependencies.items() if isinstance(dependencies, dict) else ()):
            if not isinstance(entry, dict):
                continue
            version = entry.get("version")
            # An alias ("npm:real@1.2.3") installs the package after "npm:"; the key is only a directory name.
            alias = re.match(r"^npm:(@?[^@]+)@(.+)$", version) if isinstance(version, str) else None
            if alias:
                name, version = alias.groups()
            origin, hosts = _origin(entry.get("resolved")), hosts_of(entry.get("resolved"))
            if isinstance(version, str) and not _version(version):
                # Until npm 7 what was not asked of the registry has its address in the place of the version.
                origin = of_address(version)
                origin, hosts = ARCHIVE if origin == REGISTRY else origin, hosts_of(version)
            found.take(origin, NpmPackage(name, _version(version), "dev" if entry.get("dev") else "runtime", None,
                                          "package-lock v1", hosts=hosts))
            walk(entry.get("dependencies"))

    walk(lock.get("dependencies"))
    return found


def spec_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)
    # npm takes a name as it is in an address too: "npm:%40scope%2Fname@^1.0".
    return urllib.parse.unquote(spec[:at] if at > 0 else spec)


@dataclass
class YarnEntry:
    specs: list[str]                # "name@range", as the packages requiring it declare it
    fields: dict[str, str] = field(default_factory=dict)
    needs: list[tuple[str, str]] = field(default_factory=list)      # (name, range)

    def origin(self) -> str:
        """Where it comes from. Berry's workspaces are folders, and so are its patches: the package one is put on
        has an entry of its own."""
        if resolution := self.fields.get("resolution"):
            address = re.sub(r"^@?[^@]+@", "", resolution)
            return REGISTRY if address.startswith("npm:") else of_address(address)
        if resolved := self.fields.get("resolved"):
            if not re.search(r"[/:]", resolved.split("#", 1)[0]):
                # In an offline mirror: the file's name alone, which for a repository ends in the commit.
                return REGISTRY if ".tgz" in resolved else REPOSITORY
            return of_address(resolved)
        local = next((spec[at + 1:] for spec in self.specs if (at := spec.find("@", 1)) > 0
                      and re.match(r"(workspace|link|portal|file|patch):", spec[at + 1:])), None)
        return of_address(local) if local else REGISTRY

    def hosts(self) -> tuple[str, ...]:
        """Berry states an address only where it is not the one that its registry has every package's archive at."""
        resolution = self.fields.get("resolution", "")
        archive = re.search(r"::(?:[^&]*&)*__archiveUrl=([^&]+)", resolution)
        return hosts_of(urllib.parse.unquote(archive[1])) if archive else hosts_of(
            self.fields.get("resolved"), re.sub(r"^@?[^@]+@", "", resolution))

    def is_patch(self) -> bool:
        return re.match(r"@?[^@]+@patch:", self.fields.get("resolution", "")) is not None

    def stated(self) -> tuple[str, str | None]:
        return _yarn_name(self.specs, self.fields.get("resolution")), _version(self.fields.get("version"))

    def package(self) -> tuple[str, str] | None:
        """The package it installs, if that is one to look up."""
        name, version = self.stated()
        listed = self.origin() in (REGISTRY, ARCHIVE) and self.specs != ["__metadata"] and version
        return (name, version) if listed else None


def yarn_entries(text: str) -> list[YarnEntry]:
    """yarn classic (v1) and berry (v2+): a line of specs, then the entry's indented fields."""
    entries: list[YarnEntry] = []
    group = None
    for line in _yaml_lines(text):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" ") and line.endswith(":"):
            entries.append(YarnEntry([s.strip().strip('"') for s in line[:-1].strip('"').split(",")]))
            group = None
        elif not entries:
            continue
        # Two spaces exactly: deeper lines belong to the entry's dependency lists. npm 7 and 8, which keep the yarn.lock
        # they find, put the names of the fields in quotation marks.
        elif stated := re.match(r'^ {2}"?(\w+)"?:?\s+"?([^"\s]+)"?\s*$', line):
            entries[-1].fields.setdefault(*stated.groups())
        elif re.match(r"^ {2}\S", line):
            group = line.strip()
        elif group in _NEEDS and (needed := re.match(r'^ {4}"?([^\s":]+)"?:?\s+"?([^"]+?)"?\s*$', line)):
            entries[-1].needs.append(needed.groups())
    return entries


_NEEDS = ("dependencies:", "optionalDependencies:")


def _yarn(text: str) -> Found:
    # yarn starts a line at its beginning for nothing but what an entry is for, however long that is.
    odd = next((line for line in _yaml_lines(text) if re.match(r"[^\s#]", line) and not line.endswith(":")), None)
    found = Found(problem=problem_of(text) or (odd and coded("not-as-yarn-writes", "is not written as yarn writes it")))
    entries = yarn_entries(text)
    for entry in entries:
        if entry.specs != ["__metadata"] and not entry.is_patch():
            found.take(entry.origin(), NpmPackage(*entry.stated(), "unknown", None, "yarn.lock", hosts=entry.hosts()))
    # By name alone: a "resolutions" in package.json gives an entry another range than those that need it ask for. The
    # entries are in order: yarn 1 left out what comes before the last one, a package of the repository's own.
    last = entries[-1].specs[0] if entries else ""
    found.problem = found.problem or not_all_listed((name for entry in entries for name, _ in entry.needs if f"{name}@" > last),
                                                    (spec_name(spec) for entry in entries for spec in entry.specs))
    return found


def _yarn_name(specs: list[str], resolution: str | None) -> str:
    """The registry name an entry installs. An alias (``"eslint-v7@npm:eslint@^7.7.0"``) installs the package
    after ``npm:``; its own name is only a directory name, and squatters have published under such names."""
    if resolution:
        return spec_name(resolution)
    for spec in specs:
        target = spec.split("@npm:", 1)[1] if "@npm:" in spec else ""
        # "name@npm:^1.0" is berry's plain form; only "alias@npm:real@^1.0" names another package.
        if target.find("@", 1) > 0:
            return spec_name(target)
    return spec_name(specs[0])


# What a project installs for its developers, or to run pnpm itself. Any other group of an importer's
# dependencies is taken to ship, one a later pnpm may add included.
_PNPM_DEV_GROUPS = {"devDependencies", "configDependencies", "packageManagerDependencies"}
_PNPM_GROUPS = {"dependencies", "optionalDependencies", *_PNPM_DEV_GROUPS}


@dataclass
class PnpmLock:
    listed: list[tuple[str, NpmPackage]] = field(default_factory=list)      # by their keys under "packages:", in order
    left_out: list[tuple[str, str | None]] = field(default_factory=list)
    folders: list[str] = field(default_factory=list)
    elsewhere: list[tuple[str, str, tuple[str, ...]]] = field(default_factory=list)
    flagged: dict[str, str] = field(default_factory=dict)       # key -> what "dev:" states (until 6)
    roots: list[tuple[str, str | None, bool]] = field(default_factory=list)     # (key, declared range, is for development)
    snapshots: dict[str, list[str]] = field(default_factory=dict)   # key with its peers -> keys it leads to (from 9)
    needs: dict[str, list[str]] = field(default_factory=dict)       # the same, stated under "packages:" (until 6)
    unread: set[tuple] = field(default_factory=set)     # what ships, or leads to more, not written as pnpm writes it
    problem: str | None = None


def _pnpm(text: str) -> Found:
    locks = pnpm_documents(text)
    problem = problem_of(text) or next((lock.problem for lock in locks if lock.problem), None)
    if text.strip() and not re.search(r"(?m)^['\"]?lockfileVersion['\"]?:", text):
        problem = problem or coded("no-lockfile-version", "states no lockfileVersion, as pnpm's do")
    return Found([package for lock in locks for package in _pnpm_scoped(lock)],
                 [stated for lock in locks for stated in lock.left_out], [name for lock in locks for name in lock.folders], problem,
                 elsewhere=[stated for lock in locks for stated in lock.elsewhere])


def pnpm_documents(text: str) -> list[PnpmLock]:
    # pnpm 11 and later write what they install to run themselves as a document before the project's.
    return [_pnpm_document(document) for document in re.split(r"(?m)^---[ \t]*\r?$", text)]


def pnpm_projects(data: bytes) -> set[str]:
    """The folders of the projects a pnpm-lock.yaml is for, from its own; none where it is for the one beside it alone."""
    section = re.search(r"(?ms)^importers:[ \t]*$(.*?)(?=^\S|\Z)", text_of(data).replace("\r\n", "\n"))
    return {_pnpm_unquoted(key) for key in re.findall(r"(?m)^  (\S.*?):(?: \{\})?[ \t]*$", section[1])} if section else set()


def pnpm_overrides(data: bytes) -> list[str]:
    """What the project of a pnpm-lock.yaml sets the version of, as it is written there: "qs", "qs@^6", "express>qs"."""
    section = re.search(r"(?ms)^overrides:[ \t]*$(.*?)(?=^\S|\Z)", text_of(data).replace("\r\n", "\n"))
    return [_pnpm_unquoted(key) for key in re.findall(r"(?m)^  (\S.*?):[ \t]", section[1])] if section else []


_PNPM_HELD = re.compile(r"""^ +('[^']+'|"[^"]+"|[^\s:]+):\s+(\S.*)$""")


def _yaml_lines(text: str) -> Iterator[str]:
    """The lines of a lock file, with each key on a line of its own: pnpm and yarn put one of more than 1024 characters
    (a package with many peers, or asked for in many ranges) after "? ", and what it holds after ": "."""
    for line in map(str.rstrip, text.splitlines()):
        if explicit := re.match(r"^( *)\? +(\S.*)$", line):
            yield f"{explicit.group(1)}{explicit.group(2)}:"
        elif held := re.match(r"^( *):(?: (.*))?$", line):
            yield f"{held.group(1)}  {held.group(2) or ''}"
        else:
            yield line


def _pnpm_document(text: str) -> PnpmLock:
    lock = PnpmLock()
    stated = re.search(r"(?m)^lockfileVersion:\s*['\"]?(\d+)", text)
    major = int(stated.group(1)) if stated else 9
    specifiers: dict[str, str] = {}
    packages: dict[str, dict[str, str]] = {}
    asked_for: set[tuple[str | None, str]] = set()
    section = group = name = entry = wanted = importer = None
    for line in _yaml_lines(text):
        # pnpm separates entries with blank lines; only a top-level key ends the section.
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            section = line.rstrip()
            group = name = entry = wanted = None
            if section.rstrip(":") in {*_PNPM_GROUPS, "specifiers"}:
                # Until version 6 a project alone in its lock file has these at the top level.
                section, group = "project", section.rstrip(":")
        elif section == "packages:":
            if indent == 2:
                key = re.match(r"^  (\S.*?):(?:\s+\{\})?\s*$", line)
                name, group = _pnpm_unquoted(key.group(1)).lstrip("/") if key else None, None
                if name:
                    packages[name] = {}
                else:
                    lock.problem = coded("not-as-pnpm-lists", "lists packages in a way pnpm does not")
            elif name and indent == 4:
                group = line.strip()
                if held := _PNPM_HELD.match(line):
                    packages[name][held.group(1)] = held.group(2)
            # On one line as pnpm writes it. What formats a repository's files puts the braces and what is in them on others.
            elif name and indent >= 6 and group and group.startswith("resolution:"):
                packages[name]["resolution"] = f"{packages[name].get('resolution', '')} {line.strip()}"
            elif name and indent == 6 and group in _NEEDS and (held := _PNPM_HELD.match(line)):
                lock.needs.setdefault(name, []).extend(_pnpm_reference(*held.groups(), major))
        elif section == "importers:" and indent <= 4:
            group = line.strip().rstrip(":") if indent == 4 else None
            name = None
            if indent == 2:
                importer, specifiers = line, {}
        elif section in ("importers:", "project"):
            depth = indent - 4 if section == "importers:" else indent
            held = _PNPM_HELD.match(line)
            stated = _pnpm_unquoted(held.group(1)) if held else None
            if depth == 2:
                name, wanted = _pnpm_unquoted(line.strip().rstrip(":")), None
                if not held and f"{group}:" in _NEEDS:
                    lock.unread.add((importer, group, name))
                if held and group == "specifiers":
                    specifiers[stated] = _pnpm_unquoted(held.group(2))
                    asked_for.add((importer, stated))
                elif held and group in _PNPM_GROUPS:
                    asked_for.discard((importer, stated))
                    lock.folders += [stated] if _pnpm_unquoted(held.group(2)).startswith("link:") else []
                    lock.roots += [(key, specifiers.get(stated), group in _PNPM_DEV_GROUPS)
                                   for key in _pnpm_reference(*held.groups(), major)]
            elif depth == 4 and group and name and stated == "specifier":
                wanted = _pnpm_unquoted(held.group(2))
            elif depth == 4 and group and name and stated == "version":
                lock.unread.discard((importer, group, name))
                lock.folders += [name] if _pnpm_unquoted(held.group(2)).startswith("link:") else []
                lock.roots += [(key, wanted, group in _PNPM_DEV_GROUPS)
                               for key in _pnpm_reference(name, held.group(2), major)]
        elif section == "snapshots:":
            if key := re.match(r"^  (\S.*?):(?:\s+\{\})?\s*$", line):
                entry, group = lock.snapshots.setdefault(_pnpm_unquoted(key.group(1)), []), None
            elif indent == 4:
                group = line.strip()
            elif entry is not None and indent == 6 and group in _NEEDS:
                if held := _PNPM_HELD.match(line):
                    entry += _pnpm_reference(*held.groups(), major)
                else:
                    lock.unread.add((section, line))
    for key, fields in packages.items():
        found = Found()
        found.take(*_pnpm_package(key, fields))
        lock.listed += [(key, package) for package in found.packages]
        lock.left_out += found.left_out
        lock.folders += found.folders
        lock.elsewhere += found.elsewhere
        lock.problem = lock.problem or found.problem
        if fields.get("dev") in ("true", "false"):
            lock.flagged[key] = "dev" if fields["dev"] == "true" else "runtime"
    if (lock.roots or asked_for) and not packages:
        lock.problem = coded("lists-no-packages", "names dependencies and lists no packages")
    elif major >= 9 and not packages.keys() <= {re.sub(r"\(.*$", "", key) for key in lock.snapshots}:
        lock.problem = lock.problem or coded("ends-too-early", "ends before what its packages need: it may have been cut short")
    else:
        lock.problem = lock.problem or not_all_listed(
            (key if key in packages else re.sub(r"\(.*$", "", key) for key in (
                *(key for key, *_ in lock.roots), *chain(*lock.needs.values(), *lock.snapshots.values()))), packages)
    return lock


def _pnpm_package(key: str, fields: dict[str, str]) -> tuple[str, NpmPackage]:
    """Where an entry under "packages:" comes from, and its package. The key of what is not the registry's is an
    address: pnpm states the version beside it, and until 9 the name."""
    resolution = fields.get("resolution", "")
    name, version = (_pnpm_unquoted(fields[k]) if k in fields else None for k in ("name", "version"))
    of_key = pnpm_key(key) if not name and not version else None
    tarball, registry, repository = (re.search(rf"\b{kind}: *['\"]?([^\s,}}'\"]+)", resolution) for kind in ("tarball", "registry", "repo"))
    package = NpmPackage(*(of_key or (name or spec_name(key), _version(version))), "unknown", None, "pnpm-lock.yaml")
    host = _PNPM_HOST.match(_pnpm_plain(key))
    package.hosts = hosts_of(*(stated[1] for stated in (tarball, registry, repository) if stated)) or hosts_of(
        f"//{host[0]}" if host else key.removeprefix(f"{package.name}@"))
    if re.search(r"\b(type: git\b|gitHosted: true)", resolution):
        return REPOSITORY, package
    if re.search(r"\bdirectory: ", resolution):
        return FOLDER, package
    if of_key:
        return REGISTRY, package
    if tarball:
        return of_address(tarball[1]), package
    if registry or pnpm_key(key):
        return REGISTRY, package        # another registry's than the one pnpm asks by default
    return of_address(key.removeprefix(f"{package.name}@")), package


def _pnpm_scoped(lock: PnpmLock) -> list[NpmPackage]:
    if lock.snapshots:
        shipped, followed = _pnpm_reached([key for key, _, dev in lock.roots if not dev], lock.snapshots)
        development, _ = _pnpm_reached([key for key, _, dev in lock.roots if dev], lock.snapshots)
        for key, package in lock.listed:
            if key in shipped:
                package.scope = "runtime"
            # Past an entry that is not there or not read, a shipped dependency may lead to this one too.
            elif key in development and followed and not lock.unread:
                package.scope = "dev"
    elif lock.flagged:
        for key, package in lock.listed:
            # pnpm leaves the line out of a package that both kinds of dependency lead to.
            package.scope = lock.flagged.get(key, "runtime")
    return [package for _, package in lock.listed]


def _pnpm_unquoted(text: str) -> str:
    return text.strip().strip("'\"")


def _pnpm_reference(name: str, version: str, major: int) -> list[str]:
    """The snapshot a dependency is installed from, as pnpm's own refToRelative finds it: ``version`` names the
    whole key for an alias (``other@2.0.0(vue@3.5.0)``), else goes after the name. Empty for a workspace link: the
    package it points to is an importer itself."""
    name, version = _pnpm_unquoted(name), _pnpm_unquoted(version)
    if version.startswith("link:"):
        return []
    if major < 9 and version.startswith("file:"):
        return [version]        # a local folder's key, without a name until version 9
    # An "@" past the first ":" or "(" belongs to a URL or a peer, not to a package name. Until version 9 a whole key is
    # told by its "/", which a peer has only in parentheses: 2.0.0_@babel+core@7.0.0, 2.0.0(@babel/core@7.0.0).
    whole = "/" in version.partition("(")[0] if major < 9 else \
        version.startswith("@") or "@" in re.split(r"[:(]", version, maxsplit=1)[0]
    return [version.lstrip("/") if whole else f"{name}{'/' if major < 6 else '@'}{version}"]


def _pnpm_reached(roots: list[str], snapshots: dict[str, list[str]]) -> tuple[set[str], bool]:
    """The packages (keys without their peers) that ``roots`` lead to, and whether every step had its entry."""
    seen, waiting, followed = set(), list(roots), True
    while waiting:
        key = waiting.pop()
        if key in seen:
            continue
        seen.add(key)
        followed = followed and key in snapshots
        waiting += snapshots.get(key, ())
    return {re.sub(r"\(.*$", "", key) for key in seen}, followed


# The host of a registry other than the one pnpm asks by default goes before the name.
_PNPM_HOST = re.compile(r"[^/@]+[.:][^/@]+/(?=(?:@[^/@]+/)?[^/@]+[/@]\d)")


def _pnpm_plain(key: str) -> str:
    # v6/v9 peer suffix: name@1.0.0(react@18.0.0)
    return re.sub(r"\(.*$", "", key.strip().strip("'\"").lstrip("/"))


def pnpm_key(key: str) -> tuple[str, str] | None:
    key = _pnpm_plain(key)
    # v5: name/1.0.0_peer. Told first: its peer suffix (_react@18.2.0, _@babel+core@7.0.0) holds the "@"
    # the later form is told by.
    old = re.match(r"^((?:@[^/@]+/)?[^/@]+)/(\d[^_/]*)(?:_.*)?$", key)
    if not old and (host := _PNPM_HOST.match(key)):
        return pnpm_key(key[host.end():])
    if old:
        name, version = old.groups()
    elif "@" in key[1:]:
        name, version = key.rsplit("@", 1)  # v6/v9: name@1.0.0
    else:
        return None
    return (name, version) if _version(version) else None


def _installed(text: str) -> Found:
    try:
        manifest = json.loads(text)
    except ValueError as error:
        return Found(problem=not_json(error))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("name"), str) or not manifest["name"] \
            or not _version(manifest.get("version")):
        return Found()
    found = _license(manifest.get("license")) or _license(manifest.get("licenses"))
    # An installed copy says nothing about whether the package ships; a lockfile beside it does.
    return Found([NpmPackage(manifest["name"], manifest["version"], None, found, "node_modules package.json",
                             hosts=hosts_of(manifest.get("_resolved")))])
