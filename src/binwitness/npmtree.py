"""What brings an npm package into a project: who requires it, in which range, and from which of the project's own
dependencies the way leads to it. Read from the lock file, for the packages a scan has findings for."""
from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from binwitness.npm import pnpm_documents, pnpm_key, spec_name, yarn_entries
from binwitness.origins import without_credentials
from binwitness.versions import npm_accepts

PATHS_KEPT = 10
SCOPE_ORDER = ("runtime", "unknown", "dev")


@dataclass
class Tree:
    labels: dict[str, str] = field(default_factory=dict)        # an installed copy's key -> name@version
    # (key of the package required, who requires it, the range it declares), the project's own requirements apart
    needs: list[tuple[str, str, str | None]] = field(default_factory=list)
    project: list[tuple[str, str | None, str]] = field(default_factory=list)    # (key, range, scope)
    bundled: dict[str, str] = field(default_factory=dict)       # key -> that of the package whose archive it came in
    rooted: bool = False        # whether what the project itself requires is stated anywhere
    overrides: dict[str, list[str]] = field(default_factory=dict)   # name -> what the project sets it to, whoever asks


def read(filename: str, data: bytes, manifests: dict[str, dict]) -> Tree:
    """``manifests``: the project's package.json files by their folder under the lock file's ("" for the one beside
    it). npm until 6 and yarn do not write in the lock file which packages the project itself requires."""
    text = data.decode("utf-8", "replace")
    reader = {"yarn.lock": _yarn, "pnpm-lock.yaml": _pnpm}.get(posixpath.basename(filename).lower(), _npm)
    try:
        tree = reader(text, _of_project(manifests))
    except RecursionError:
        return Tree()
    # A package can be required by the address of its archive or repository.
    tree.labels = {key: without_credentials(label) for key, label in tree.labels.items()}
    tree.needs = [(key, by, stated and without_credentials(stated)) for key, by, stated in tree.needs]
    tree.project = [(key, stated and without_credentials(stated), scope) for key, stated, scope in tree.project]
    tree.overrides = {name: [without_credentials(value) for value in values] for name, values in tree.overrides.items()}
    return tree


def introduced(tree: Tree, name: str, version: str) -> dict:
    wanted = f"{name}@{version}"
    copies = {key for key, label in tree.labels.items() if label == wanted}
    requirers = defaultdict(list)
    for key, by, stated in tree.needs:
        requirers[key].append((by, stated))
    own = defaultdict(set)
    for key, _, scope in tree.project:
        own[key].add(scope)
    # From the package up, breadth first: the way back down from each package met is a shortest one.
    toward: dict[str, str | None] = dict.fromkeys(sorted(copies))
    waiting = list(toward)
    for key in waiting:
        for by, _ in requirers[key]:
            if by not in toward:
                toward[by] = key
                waiting.append(by)
    paths = set()
    for key in toward:
        for scope in own.get(key, ()):
            way, at = [], key
            while at is not None:
                way.append(tree.labels[at])
                at = toward[at]
            paths.add((SCOPE_ORDER.index(scope), len(way), tuple(way)))
    hosts = {key: tree.labels.get(tree.bundled.get(key)) for key in copies}
    required_by = {(tree.labels[by], stated, hosts[key]) for key in copies for by, stated in requirers[key]}
    # A package can ship one that nothing in the lock file asks for.
    required_by |= {(host, None, host) for key, host in hosts.items() if host and not requirers[key]}
    by_project = {(None, stated, None) for key, stated, _ in tree.project if key in copies}
    # An override for another place in the tree leaves this version as it is.
    set_to = sorted({value for value in tree.overrides.get(name, ()) if npm_accepts(value, version) is not False})
    return {"direct": True if by_project else False if tree.rooted else None,
            "required_by": [{"package": by, "range": stated, **({"bundled_in": host} if host else {})}
                            for by, stated, host in
                            sorted(by_project | required_by, key=lambda need: tuple(part or "" for part in need))],
            **({"overrides": set_to} if set_to else {}),
            "paths": [{"scope": SCOPE_ORDER[scope], "path": list(way)} for scope, _, way in sorted(paths)[:PATHS_KEPT]],
            "paths_total": len(paths)}


def _mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


def _declared(manifest: dict, *kinds: str) -> list[tuple[str, str | None, str]]:
    """(name, range, scope) of what a package.json, or an entry like one, requires."""
    return [(name, stated if isinstance(stated, str) else None, "dev" if kind == "devDependencies" else "runtime")
            for kind in kinds for name, stated in _mapping(manifest.get(kind)).items()]


_REQUIRED = ("dependencies", "optionalDependencies", "peerDependencies")


def _of_project(manifests: dict[str, dict]) -> dict[str, dict]:
    """The manifest beside the lock file and those of its workspaces: a package.json elsewhere below is a fixture's
    or an example's."""
    return {folder: _mapping(manifest) for folder, manifest in manifests.items() if in_project(manifests.get(""), folder)}


def in_project(root, folder: str) -> bool:
    """Whether a folder below that of a package.json is one of its workspaces, or the project itself ("")."""
    patterns = _mapping(root).get("workspaces")
    patterns = patterns.get("packages") if isinstance(patterns, dict) else patterns
    inside = folder == ""
    for pattern in patterns if folder and isinstance(patterns, list) else ():
        # The last pattern that speaks of the folder decides: "!packages/old" takes it out again.
        if isinstance(pattern, str) and _under(folder, pattern.removeprefix("!")):
            inside = not pattern.startswith("!")
    return inside


def _under(folder: str, pattern: str) -> bool:
    parts, matched = folder.split("/"), {0}         # how many of the parts the pattern can have used up so far
    for wanted in posixpath.normpath(pattern).split("/"):
        if wanted == "**":
            matched = set(range(min(matched, default=len(parts) + 1), len(parts) + 1))
        else:
            matched = {n + 1 for n in matched if n < len(parts) and fnmatchcase(parts[n], wanted)}
    return len(parts) in matched


def _npm_overrides(root: dict) -> dict[str, list[str]]:
    own = {name: stated for name, stated, _ in _declared(root, *_REQUIRED, "devDependencies")}
    out = defaultdict(list)

    def walk(rules, parent: str):
        for key, value in _mapping(rules).items():
            name = parent if key == "." else spec_name(key)
            if isinstance(value, str):
                # "$name": the range the project itself declares for that package.
                out[name].append(own.get(value[1:]) or value if value.startswith("$") else value)
            else:
                walk(value, name)

    walk(root.get("overrides"), "")
    return out


# "express/qs", "**/qs", "@scope/lib", "qs@npm:^6.5.0": the last package named is the one set.
_RESOLUTION = re.compile(r"(?:^|/)((?:@[^/@]+/)?[^/@]+)(?:@[^/]*)?$")


def _yarn_resolutions(root: dict) -> dict[str, list[str]]:
    out = defaultdict(list)
    for key, value in _mapping(root.get("resolutions")).items():
        if isinstance(value, str) and (named := _RESOLUTION.search(key)):
            out[named.group(1)].append(value)
    return out


def _npm(text: str, manifests: dict[str, dict]) -> Tree:
    try:
        lock = _mapping(json.loads(text))
    except ValueError:
        return Tree()
    packages = _mapping(lock.get("packages")) or _as_packages(lock)
    entries = {path: entry for path, entry in packages.items() if isinstance(entry, dict)}
    tree = Tree(overrides=_npm_overrides(manifests.get("", {})))

    def installed(folder: str, name: str) -> str | None:
        """Where Node.js finds ``name`` from ``folder``: in the node_modules beside it, then in those above."""
        parts = folder.split("/") if folder else []
        for end in range(len(parts), -1, -1):
            if parts[end - 1:end] != ["node_modules"]:
                at = "/".join([*parts[:end], "node_modules", name])
                if at in entries:
                    return at
        return None

    # A path outside node_modules is the project itself or a workspace of its own.
    own = {path: entry for path, entry in entries.items() if "node_modules/" not in path}
    if "" not in own:
        # npm until 6 lists neither, and the copy in node_modules only the workspaces.
        own = {**manifests, **own}
    tree.rooted = "" in own
    for path, entry in entries.items():
        if path not in own and not entry.get("link"):
            name = entry.get("name") or path.rsplit("node_modules/", 1)[1]
            tree.labels[path] = f"{name}@{entry.get('version')}"
            host = path
            while host and entries.get(host, {}).get("inBundle"):
                host = host.rpartition("node_modules/")[0].rstrip("/")
            # The project's own bundle is made from what the lock file says.
            if host != path and host not in own:
                tree.bundled[path] = host
    for path, entry in {**entries, **own}.items():
        for name, stated, scope in _declared(entry, *_REQUIRED, *(["devDependencies"] if path in own else [])):
            at = installed(path, name)
            if at in tree.labels and path in own:
                tree.project.append((at, stated, scope))
            elif at in tree.labels and path in tree.labels:
                tree.needs.append((at, path, stated))
    return tree


def _as_packages(lock: dict) -> dict[str, dict]:
    """The nested "dependencies" of npm until 6 as the paths that later ones list."""
    out = {}

    def walk(dependencies, folder: str):
        for name, entry in _mapping(dependencies).items():
            if isinstance(entry, dict):
                version = entry.get("version")
                alias = re.match(r"^npm:(@?[^@]+)@(.+)$", version) if isinstance(version, str) else None
                path = f"{folder}node_modules/{name}"
                out[path] = {"name": alias.group(1) if alias else name, "version": alias.group(2) if alias else version,
                             "inBundle": entry.get("bundled") or entry.get("resolved") is False,
                             "dependencies": entry.get("requires")}
                walk(entry.get("dependencies"), path + "/")

    walk(lock.get("dependencies"), "")
    return out


def _yarn(text: str, manifests: dict[str, dict]) -> Tree:
    tree = Tree(overrides=_yarn_resolutions(manifests.get("", {})))
    entries = yarn_entries(text)
    by_spec = {spec: key for key, entry in enumerate(entries) for spec in entry.specs}
    for key, entry in enumerate(entries):
        if package := entry.package():
            tree.labels[str(key)] = "@".join(package)
    by_name = defaultdict(set)
    for spec, key in by_spec.items():
        if str(key) in tree.labels:
            by_name[spec_name(spec)].add(key)
    # yarn 1 does not list the workspaces, which can go by the name of a published package.
    workspace_names = {name for manifest in manifests.values() if isinstance(name := manifest.get("name"), str)}

    def listed(name: str, stated: str | None) -> list[int]:
        return [by_spec[spec] for spec in (f"{name}@{stated}", f"{name}@npm:{stated}") if spec in by_spec]

    def installed(name: str, stated: str | None) -> str | None:
        keys = set(listed(name, stated)[:1])
        if not keys and name not in workspace_names:
            # "resolutions" in package.json put another version in the place of the one declared.
            keys = {key for value in tree.overrides.get(name, ()) for key in listed(name, value)} & by_name[name] \
                or by_name[name]
        return str(min(keys)) if len(keys) == 1 and str(min(keys)) in tree.labels else None

    def plain(stated: str | None) -> str | None:
        return stated[4:] if stated and stated.startswith("npm:") and "@" not in stated else stated

    workspaces = [entry for entry in entries if any("@workspace:" in spec for spec in entry.specs)]
    # Berry lists a workspace's development dependencies among the others: its package.json tells them apart.
    required = [r for manifest in manifests.values() for r in _declared(manifest, *_REQUIRED[:2], "devDependencies")] \
        if manifests else [(name, stated, "unknown") for entry in workspaces for name, stated in entry.needs]
    tree.rooted = bool(manifests or workspaces)
    for name, stated, scope in required:
        if at := installed(name, stated):
            tree.project.append((at, plain(stated), scope))
    for key, entry in enumerate(entries):
        if str(key) in tree.labels:
            for name, stated in entry.needs:
                if at := installed(name, stated):
                    tree.needs.append((at, str(key), plain(stated)))
    return tree


def _pnpm(text: str, manifests: dict[str, dict]) -> Tree:
    """pnpm writes the version each package got, not the range it declared."""
    tree = Tree()
    for lock in pnpm_documents(text):
        leads = lock.snapshots or lock.needs
        names = {key: f"{package.name}@{package.version}" for key, package in lock.listed}
        for key in {**dict.fromkeys(key for key, _ in lock.listed), **leads} if not lock.snapshots else leads:
            alone = re.sub(r"\(.*$", "", key)       # without the peers it is installed with
            tree.labels[key] = names.get(key) or names.get(alone) or "@".join(pnpm_key(key) or (alone,))
        tree.project += [(key, stated, "dev" if dev else "runtime") for key, stated, dev in lock.roots
                         if key in tree.labels]
        tree.needs += [(key, by, None) for by, keys in leads.items() for key in keys if key in tree.labels]
        tree.rooted = tree.rooted or bool(lock.roots)
    return tree
