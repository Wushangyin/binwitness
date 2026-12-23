"""npm packages from lockfiles (npm v1-v3, yarn classic and berry, pnpm) and installed node_modules."""
from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass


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


def _spec_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)
    return spec[:at] if at > 0 else spec


def _yarn(text: str) -> list[NpmPackage]:
    """yarn classic (v1) and berry (v2+): a line of specs, then the entry's indented fields."""
    entries: list[tuple[str, dict[str, str]]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            entries.append((line.rstrip()[:-1], {}))
            continue
        # Two spaces exactly: deeper lines belong to the entry's dependency lists.
        field = re.match(r'^ {2}(\w+):?\s+"?([^"\s]+)"?\s*$', line)
        if field and entries:
            entries[-1][1].setdefault(field.group(1), field.group(2))
    out = []
    for key, fields in entries:
        # Berry marks workspace and patch entries with a protocol other than npm.
        if key.strip().strip('"') == "__metadata" or re.search(r"@(workspace|link|portal|file|patch):", key):
            continue
        name = _yarn_name([s.strip().strip('"') for s in key.split(",")], fields.get("resolution"))
        if name and _usable(fields.get("version")) and not _from_git(fields.get("resolved")):
            out.append(NpmPackage(name, fields["version"], "unknown", None, "yarn.lock"))
    return out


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
            return _spec_name(target)
    return _spec_name(specs[0])


# What a project installs for its developers, or to run pnpm itself. Any other group of an importer's
# dependencies is taken to ship, one a later pnpm may add included.
_PNPM_DEV_GROUPS = {"devDependencies", "configDependencies", "packageManagerDependencies"}
_NEEDS = {"dependencies", "optionalDependencies"}


def _pnpm(text: str) -> list[NpmPackage]:
    # pnpm 11 and later write what they install to run themselves as a document before the project's.
    return [package for document in re.split(r"(?m)^---[ \t]*\r?$", text) for package in _pnpm_document(document)]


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


def _pnpm_document(text: str) -> list[NpmPackage]:
    listed: list[tuple[str, NpmPackage]] = []
    flagged: dict[int, str] = {}        # position in listed -> the scope its "dev:" line states (until version 6)
    roots: dict[str, list[str]] = {"runtime": [], "dev": []}
    snapshots: dict[str, list[str]] = {}
    unread: set[tuple] = set()      # what ships, or leads to more, on lines not written as pnpm writes them
    section = group = name = entry = importer = None
    for line in _pnpm_lines(text):
        # pnpm separates entries with blank lines; only a top-level key ends the section.
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            section = line.rstrip()
            group = name = entry = None
        elif section == "packages:":
            if indent == 2:
                entry = None
            if key := re.match(r"^  (\S.*?):(?:\s+\{\})?\s*$", line):
                package = _pnpm_key(key.group(1))
                entry = len(listed) if package else None
                if package:
                    listed.append((_pnpm_unquoted(key.group(1)),
                                   NpmPackage(*package, "unknown", None, "pnpm-lock.yaml")))
            elif entry is not None and (flag := re.match(r"^    dev:\s*(true|false)\s*$", line)):
                flagged[entry] = "dev" if flag.group(1) == "true" else "runtime"
        elif section == "importers:":
            if indent == 2:
                importer, group = line, None
            elif indent == 4:
                group = line.strip().rstrip(":")
            elif indent == 6:
                name = _pnpm_unquoted(line.strip().rstrip(":"))
                if group in _NEEDS:
                    unread.add((importer, group, name))
            elif group and name and (version := re.match(r"^ {8}version:\s+(\S.*?)\s*$", line)):
                unread.discard((importer, group, name))
                roots["dev" if group in _PNPM_DEV_GROUPS else "runtime"] += _pnpm_reference(name, version.group(1))
        elif section == "snapshots:":
            if key := re.match(r"^  (\S.*?):(?:\s+\{\})?\s*$", line):
                entry, group = snapshots.setdefault(_pnpm_unquoted(key.group(1)), []), None
            elif indent == 4:
                group = line.strip().rstrip(":")
            elif entry is not None and indent == 6 and group in _NEEDS:
                if held := re.match(r"""^ {6}('[^']+'|"[^"]+"|[^\s:]+):\s+(\S.*?)\s*$""", line):
                    entry += _pnpm_reference(_pnpm_unquoted(held.group(1)), held.group(2))
                else:
                    unread.add((section, line))
    if snapshots:
        shipped, followed = _pnpm_reached(roots["runtime"], snapshots)
        development, _ = _pnpm_reached(roots["dev"], snapshots)
        for key, package in listed:
            if key in shipped:
                package.scope = "runtime"
            # Past an entry that is not there or not read, a shipped dependency may lead to this one too.
            elif key in development and followed and not unread:
                package.scope = "dev"
    elif flagged:
        for position, (_, package) in enumerate(listed):
            # pnpm leaves the line out of a package that both kinds of dependency lead to.
            package.scope = flagged.get(position, "runtime")
    return [package for _, package in listed]


def _pnpm_unquoted(text: str) -> str:
    return text.strip().strip("'\"")


def _pnpm_reference(name: str, version: str) -> list[str]:
    """The snapshot a dependency is installed from, as pnpm's own refToRelative finds it: ``version`` names the
    whole key for an alias (``other@2.0.0(vue@3.5.0)``), else goes after the name. Empty for a workspace link: the
    package it points to is an importer itself."""
    version = _pnpm_unquoted(version)
    if version.startswith("link:"):
        return []
    # An "@" past the first ":" or "(" belongs to a URL or a peer, not to a package name.
    whole = version.startswith("@") or "@" in re.split(r"[:(]", version, maxsplit=1)[0]
    return [version if whole else f"{name}@{version}"]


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


def _pnpm_key(key: str) -> tuple[str, str] | None:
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
