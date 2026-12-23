"""npm packages from lockfiles (npm v1-v3, yarn classic and berry, pnpm) and installed node_modules."""
from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field


@dataclass
class NpmPackage:
    name: str
    version: str
    scope: str | None   # "runtime" | "dev" | "unknown"; None when the source does not say
    license: str | None
    source: str         # which kind of file stated it


def parse(filename: str, data: bytes) -> list[NpmPackage]:
    base = posixpath.basename(filename).lower()
    text = data.decode("utf-8", "replace")
    reader = {"yarn.lock": _yarn, "pnpm-lock.yaml": _pnpm, "package.json": _installed}.get(base, _package_lock)
    try:
        # A name or version with blanks, control characters or half a surrogate pair is no package's.
        return [p for p in reader(text) if _WRITABLE.fullmatch(p.name) and _WRITABLE.fullmatch(p.version)]
    except RecursionError:
        # Nested deeper than any package manager writes: not a file to read packages from.
        return []


_WRITABLE = re.compile(r"[^\s\x00-\x1f\ud800-\udfff]+")


def _license(value) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return value.get("type")
    if isinstance(value, list):
        names = [_license(v) for v in value]
        return " OR ".join(n for n in names if n) or None
    return None


def _usable(version) -> bool:
    # Links, git URLs and tarball paths have no registry version to look up.
    return isinstance(version, str) and re.match(r"^\d+\.\d+", version) is not None


def _from_git(resolved) -> bool:
    """Fetched from a repository, not the registry: the name and version are the repository's own saying, and
    the registry's package of that name is another thing, with other advisories."""
    return isinstance(resolved, str) and re.match(
        r"^(git[+:]|github:|https?://(codeload\.)?github\.com/|https?://gitlab\.com/|https?://bitbucket\.org/)",
        resolved) is not None


def _package_lock(text: str) -> list[NpmPackage]:
    try:
        lock = json.loads(text)
    except ValueError:
        return []
    if not isinstance(lock, dict):
        return []
    out = []
    packages = lock.get("packages")
    if isinstance(packages, dict) and packages:
        for path, entry in packages.items():
            if not path or not isinstance(entry, dict) or entry.get("link") or "node_modules/" not in path:
                continue
            name = entry.get("name") or path.rsplit("node_modules/", 1)[1]
            if isinstance(name, str) and _usable(entry.get("version")) and not _from_git(entry.get("resolved")):
                out.append(NpmPackage(name, entry["version"], "dev" if entry.get("dev") else "runtime",
                                      _license(entry.get("license")), f"package-lock v{lock.get('lockfileVersion')}"))
        return out

    def walk(dependencies):
        for name, entry in (dependencies.items() if isinstance(dependencies, dict) else ()):
            if not isinstance(entry, dict):
                continue
            version = entry.get("version")
            # An alias ("npm:real@1.2.3") installs the package after "npm:"; the key is only a directory name.
            alias = re.match(r"^npm:(@?[^@]+)@(.+)$", version) if isinstance(version, str) else None
            if alias:
                name, version = alias.groups()
            if _usable(version) and not _from_git(entry.get("resolved")):
                out.append(NpmPackage(name, version, "dev" if entry.get("dev") else "runtime", None,
                                      "package-lock v1"))
            walk(entry.get("dependencies"))

    walk(lock.get("dependencies"))
    return out


def spec_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)
    return spec[:at] if at > 0 else spec


@dataclass
class YarnEntry:
    specs: list[str]                # "name@range", as the packages requiring it declare it
    fields: dict[str, str] = field(default_factory=dict)
    needs: list[tuple[str, str]] = field(default_factory=list)      # (name, range)

    def package(self) -> tuple[str, str] | None:
        """The registry package it installs; None for berry's entries of a protocol other than npm (workspaces,
        patches: the patched package has an entry of its own)."""
        if self.specs == ["__metadata"] or any(re.search(r"@(workspace|link|portal|file|patch):", s) for s in self.specs):
            return None
        name = _yarn_name(self.specs, self.fields.get("resolution"))
        usable = name and _usable(self.fields.get("version")) and not _from_git(self.fields.get("resolved"))
        return (name, self.fields["version"]) if usable else None


def yarn_entries(text: str) -> list[YarnEntry]:
    """yarn classic (v1) and berry (v2+): a line of specs, then the entry's indented fields."""
    entries: list[YarnEntry] = []
    group = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            entries.append(YarnEntry([s.strip().strip('"') for s in line.rstrip()[:-1].split(",")]))
            group = None
        elif not entries:
            continue
        # Two spaces exactly: deeper lines belong to the entry's dependency lists.
        elif stated := re.match(r'^ {2}(\w+):?\s+"?([^"\s]+)"?\s*$', line):
            entries[-1].fields.setdefault(*stated.groups())
        elif re.match(r"^ {2}\S", line):
            group = line.strip()
        elif group in _NEEDS and (needed := re.match(r'^ {4}"?([^\s":]+)"?:?\s+"?([^"]+?)"?\s*$', line)):
            entries[-1].needs.append(needed.groups())
    return entries


_NEEDS = ("dependencies:", "optionalDependencies:")


def _yarn(text: str) -> list[NpmPackage]:
    return [NpmPackage(*package, "unknown", None, "yarn.lock")
            for entry in yarn_entries(text) if (package := entry.package())]


def _yarn_name(specs: list[str], resolution: str | None) -> str | None:
    """The registry name an entry installs. An alias (``"eslint-v7@npm:eslint@^7.7.0"``) installs the package
    after ``npm:``; its own name is only a directory name, and squatters have published under such names."""
    if resolution:
        match = re.match(r"^(@?[^@]+)@npm:", resolution)
        return match.group(1) if match else None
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
    flagged: dict[int, str] = field(default_factory=dict)       # position in listed -> what "dev:" states (until 6)
    roots: list[tuple[str, str | None, bool]] = field(default_factory=list)     # (key, declared range, is for development)
    snapshots: dict[str, list[str]] = field(default_factory=dict)   # key with its peers -> keys it leads to (from 9)
    needs: dict[str, list[str]] = field(default_factory=dict)       # the same, stated under "packages:" (until 6)
    unread: set[tuple] = field(default_factory=set)     # what ships, or leads to more, not written as pnpm writes it


def _pnpm(text: str) -> list[NpmPackage]:
    return [package for lock in pnpm_documents(text) for package in _pnpm_scoped(lock)]


def pnpm_documents(text: str) -> list[PnpmLock]:
    # pnpm 11 and later write what they install to run themselves as a document before the project's.
    return [_pnpm_document(document) for document in re.split(r"(?m)^---[ \t]*\r?$", text)]


_PNPM_HELD = re.compile(r"""^ +('[^']+'|"[^"]+"|[^\s:]+):\s+(\S.*?)\s*$""")


def _pnpm_lines(text: str) -> Iterator[str]:
    """The lines of a lock file, with each key on a line of its own: js-yaml, which pnpm writes with, puts one of more
    than 1024 characters (a package with many peers) after "? ", and what it holds after ": "."""
    for line in text.splitlines():
        if explicit := re.match(r"^( *)\? +(\S.*?)\s*$", line):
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
    section = group = name = entry = wanted = importer = None
    for line in _pnpm_lines(text):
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
                entry = name = None
            if key := re.match(r"^  (\S.*?):(?:\s+\{\})?\s*$", line):
                package = pnpm_key(key.group(1))
                entry, group = len(lock.listed) if package else None, None
                name = _pnpm_unquoted(key.group(1)).lstrip("/")
                if package:
                    lock.listed.append((name, NpmPackage(*package, "unknown", None, "pnpm-lock.yaml")))
            elif entry is not None and (flag := re.match(r"^    dev:\s*(true|false)\s*$", line)):
                lock.flagged[entry] = "dev" if flag.group(1) == "true" else "runtime"
            elif indent == 4:
                group = line.strip()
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
                elif held and group in _PNPM_GROUPS:
                    lock.roots += [(key, specifiers.get(stated), group in _PNPM_DEV_GROUPS)
                                   for key in _pnpm_reference(*held.groups(), major)]
            elif depth == 4 and group and name and stated == "specifier":
                wanted = _pnpm_unquoted(held.group(2))
            elif depth == 4 and group and name and stated == "version":
                lock.unread.discard((importer, group, name))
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
    return lock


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
        for position, (_, package) in enumerate(lock.listed):
            # pnpm leaves the line out of a package that both kinds of dependency lead to.
            package.scope = lock.flagged.get(position, "runtime")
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
    # An "@" past the first ":" or "(" belongs to a URL or a peer, not to a package name. Until version 5, where a key is
    # name/version, a whole one is told by its "/": a peer's name has none (2.0.0_@babel+core@7.0.0).
    whole = "/" in version if major < 6 else \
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


def pnpm_key(key: str) -> tuple[str, str] | None:
    key = key.strip().strip("'\"").lstrip("/")
    key = re.sub(r"\(.*$", "", key)          # v6/v9 peer suffix: name@1.0.0(react@18.0.0)
    # v5: name/1.0.0_peer. Told first: its peer suffix (_react@18.2.0, _@babel+core@7.0.0) holds the "@"
    # the later form is told by.
    old = re.match(r"^((?:@[^/@]+/)?[^/@]+)/(\d[^_/]*)(?:_.*)?$", key)
    if old:
        name, version = old.groups()
    elif "@" in key[1:]:
        name, version = key.rsplit("@", 1)  # v6/v9: name@1.0.0
    else:
        return None
    return (name, version) if _usable(version) else None


def _installed(text: str) -> list[NpmPackage]:
    try:
        manifest = json.loads(text)
    except ValueError:
        return []
    if not isinstance(manifest, dict) or not isinstance(manifest.get("name"), str) or not manifest["name"] \
            or not _usable(manifest.get("version")):
        return []
    found = _license(manifest.get("license")) or _license(manifest.get("licenses"))
    # An installed copy says nothing about whether the package ships; a lockfile beside it does.
    return [NpmPackage(manifest["name"], manifest["version"], None, found, "node_modules package.json")]
