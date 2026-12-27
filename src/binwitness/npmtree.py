"""What brings an npm package into a project: who requires it, in which range, and from which of the project's own
dependencies the way leads to it. Read from the lock file, for the packages a scan has findings for."""
from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from collections.abc import Iterable
from fnmatch import fnmatchcase
from urllib.parse import unquote

from binwitness import tree as tree_of
from binwitness.npm import pnpm_documents, pnpm_key, pnpm_overrides, spec_name, yarn_entries
from binwitness.origins import text_of
from binwitness.origins import without_credentials
from binwitness.tree import Tree
from binwitness.versions import npm_accepts


def read(filename: str, data: bytes, manifests: dict[str, dict]) -> Tree:
    """``manifests``: the project's package.json files by their folder under the lock file's ("" for the one beside
    it). npm until 6 and yarn do not write in the lock file which packages the project itself requires."""
    text = text_of(data)
    reader = {"yarn.lock": _yarn, "pnpm-lock.yaml": _pnpm}.get(posixpath.basename(filename).lower(), _npm)
    try:
        tree = reader(text, _of_project({folder: manifest for folder, manifest in manifests.items() if manifest is not None}))
    except RecursionError:
        return Tree()
    # A package can be required by the address of its archive or repository.
    tree.labels = {key: without_credentials(label) for key, label in tree.labels.items()}
    tree.needs = [(key, by, stated and without_credentials(stated)) for key, by, stated in tree.needs]
    tree.project = [(key, stated and without_credentials(stated), scope) for key, stated, scope in tree.project]
    tree.overrides = {name: [without_credentials(value) for value in values] for name, values in tree.overrides.items()}
    return tree


def introduced(tree: Tree, name: str, version: str) -> dict:
    copies = {key for key, label in tree.labels.items() if label == f"{name}@{version}"}
    return tree_of.introduced(tree, copies, name, version, npm_accepts)


def _mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


def _declared(manifest: dict, *kinds: str) -> list[tuple[str, str | None, str]]:
    """(name, range, scope) of what a package.json, or an entry like one, requires."""
    return [(name, stated if isinstance(stated, str) else None, "dev" if kind == "devDependencies" else "runtime")
            for kind in kinds for name, stated in _mapping(manifest.get(kind)).items()]


_REQUIRED = ("dependencies", "optionalDependencies", "peerDependencies")


def required_by(data: bytes) -> list[str]:
    """The packages that an installed package says in its package.json that it needs."""
    try:
        return [name for name, _, _ in _declared(_mapping(json.loads(text_of(data))), *_REQUIRED)]
    except (ValueError, RecursionError):
        return []


def _of_project(manifests: dict[str, dict]) -> dict[str, dict]:
    """The manifest beside the lock file and those of its workspaces: a package.json elsewhere below is a fixture's
    or an example's."""
    return {folder: _mapping(manifest) for folder, manifest in manifests.items() if in_project(manifests.get(""), folder)}


def in_project(root, folder: str) -> bool:
    """Whether a folder below that of a package.json is one of its workspaces, or the project itself ("")."""
    inside = folder == ""
    for pattern in _workspace_patterns(root) if folder else ():
        # The last pattern that speaks of the folder decides: "!packages/old" takes it out again.
        if _under(folder, pattern.removeprefix("!")):
            inside = not pattern.startswith("!")
    return inside


def is_asked_for_by_place(manifest: dict, name: str) -> bool:
    """Whether a package.json asks for a package by the folder that it is in."""
    return any(asked == name and re.match(r"(?:file|link|portal):|\.{0,2}/|~/", stated or "")
               for asked, stated, _ in _declared(manifest, *_REQUIRED, "devDependencies"))


def linked_by(manifest) -> list[str]:
    """The packages that a package.json links to a folder, which an older yarn has in no lock file."""
    return [name for name, stated, _ in _declared(_mapping(manifest), *_REQUIRED, "devDependencies") if (stated or "").startswith("link:")]


def folders_linked_in(data: bytes) -> set[str]:
    """The folders that a package-lock.json links to and has the packages of, from its own: workspaces, and what is asked
    for by its place (``file:packages/a``). npm does not install what one outside of the project asks for."""
    if not re.search(rb'"link":\s*true|"version":\s*"file:', data):
        return set()
    try:
        lock = _mapping(json.loads(text_of(data)))
    except (ValueError, RecursionError):
        return set()
    if packages := _mapping(lock.get("packages")):
        linked = [entry.get("resolved") for entry in map(_mapping, packages.values()) if entry.get("link") is True]
        return {folder for folder in linked if isinstance(folder, str) and folder in packages and not folder.startswith("..")}
    versions = [entry.get("version") for entry in map(_mapping, _mapping(lock.get("dependencies")).values())]
    return {at.removeprefix("file:") for at in versions if isinstance(at, str) and re.match(r"file:(?!\.\.|/).+(?<!\.tgz)$", at)}


def workspaces_of(name: str, data: bytes) -> dict:
    """What a pnpm-workspace.yaml or a lerna.json says of a repository's projects, as a package.json would."""
    text = text_of(data)
    if name.lower().endswith(".json"):
        try:
            return {"workspaces": _mapping(json.loads(text)).get("packages")}
        except (ValueError, RecursionError):
            return {}
    listed = re.search(r"(?m)^packages:[ \t]*(?:\[([^\]]*)\]|(?:#.*)?$((?:\n[ \t]*(?:#.*|-[ \t].*)?$)*))", text.replace("\r\n", "\n"))
    items = [*(listed[1] or "").split(","), *re.findall(r"(?m)^[ \t]*-[ \t]+(.*)$", listed[2] or "")] if listed else ()
    return {"workspaces": [at[1] or at[2] or at[3] for item in items
                           if (at := re.match(r"""\s*(?:'([^']+)'|"([^"]+)"|([^\s'"#][^#]*?))\s*(?:#.*)?$""", item))]}


def _workspace_patterns(root) -> list[str]:
    patterns = _mapping(root).get("workspaces")
    patterns = patterns.get("packages") if isinstance(patterns, dict) else patterns
    return [pattern for pattern in patterns if isinstance(pattern, str)] if isinstance(patterns, list) else []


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


def set_by(root: object, lock: bytes | None = None, project: object = None) -> set[str]:
    """The packages that a project sets the version of, whatever is asked for, in what the ``project`` of this name asks
    for itself: its own name if None. What is set for what another package requires, {"express": {"qs": …}}, is not
    among them. ``lock``: its pnpm-lock.yaml, which has what pnpm takes from other files."""
    root = _mapping(root)
    of_npm = [(spec_name(key), rules) for key, rules in _mapping(root.get("overrides")).items()]
    found = [(None, name) for name, rules in of_npm if isinstance(rules, str) or "." in _mapping(rules)] + [
        (above, spec_name(key)) for above, rules in of_npm for key in _mapping(rules)]
    for key, value in _mapping(root.get("resolutions")).items():
        if isinstance(value, str) and (named := _RESOLUTION.search(key)):
            above = re.sub(r"^(?:\*\*?/)+", "", key[:named.start(1)]).rstrip("/")
            found.append((spec_name(above) if above else None, named[1]))
    for key in (*_mapping(_mapping(root.get("pnpm")).get("overrides")), *(pnpm_overrides(lock) if lock else ())):
        *above, name = re.split(r">(?=[^=\d\s])", key)
        found.append((spec_name(above[-1]) if above else None, spec_name(name)))
    return {name for above, name in found if above in (None, project or root.get("name"))}


def _set_for_one(root: dict) -> dict[str, list[tuple[str | None, bool, str]]]:
    """Of the resolutions, those for what one package requires: (it, whether nothing narrows that further, value). In
    "express/**/qs" it is any package that express leads to, None."""
    out = defaultdict(list)
    for key, value in _mapping(root.get("resolutions")).items():
        if isinstance(value, str) and (named := _RESOLUTION.search(key)) and named.start(1):
            above = _RESOLUTION.search(key[:named.start(1) - 1])
            if above and key != f"**/{named[1]}":
                out[named[1]].append((None if above[1] == "**" else above[1], key == f"{above[1]}/{named[1]}", value))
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


class _YarnLock:
    """A yarn.lock beside the package.json files of its project: the entry that each requirement got."""

    def __init__(self, text: str, manifests: dict[str, dict]):
        self.entries = yarn_entries(text)
        self.overrides = _yarn_resolutions(_mapping(manifests.get("")))
        self.set_for_one = _set_for_one(_mapping(manifests.get("")))
        # yarn 1 does not list the workspaces, which can go by the name of a published package.
        self.workspace_names = {name for manifest in manifests.values() if isinstance(name := manifest.get("name"), str)}
        self.workspaces: dict[int, str] = {}        # key -> its folder
        self.labels: dict[int, str] = {}
        self.by_spec, self.by_name = defaultdict(list), defaultdict(set)
        for key, entry in enumerate(self.entries):
            if at := re.search(r"@workspace:(.*)$", entry.fields.get("resolution", "")):
                self.workspaces[key] = "" if at[1] == "." else at[1]
            elif entry.specs != ["__metadata"]:
                name, version = entry.stated()
                if version and version != "0.0.0-use.local":
                    self.labels[key] = f"{name}@{version}"
            for spec in entry.specs:
                self.by_spec[_unbound(spec)].append(key)
                if key in self.labels:
                    self.by_name[spec_name(spec)].add(key)

    def listed(self, name: str, stated: str | None) -> list[int]:
        return next((self.by_spec[spec] for spec in _specs(name, stated) if spec in self.by_spec), [])

    def unasked(self, declared: Iterable[tuple]) -> list[int]:
        """The entries with a range that neither the project, which ``declared`` these, nor a listed package asks for."""
        # What a patch is put on has an entry of its own: "lib@patch:lib@npm%3A1.0.0#~/fix.patch".
        bases = [unquote(spec.partition("@patch:")[2].partition("#")[0]) for spec in self.by_spec if "@patch:" in spec]
        asked = {spec for name, stated in (
            *(need[:2] for need in declared), *(need for entry in self.entries for need in entry.needs),
            *((name, stated) for name, values in self.overrides.items() for stated in values),
            *((spec_name(base), base[len(spec_name(base)) + 1:]) for base in bases)) for spec in _specs(name, stated)}
        # yarn puts patches of its own on some, and can write a path as seen from another folder.
        return [key for spec, keys in self.by_spec.items() for key in keys if key in self.labels and spec not in asked
                and not re.search(r"builtin<|@(file|link|portal):", spec)]

    def got(self, name: str, stated: str | None, by: int | None = None) -> tuple[list[int], bool]:
        """The entries that a requirement, of the project or of the entry ``by``, can have been given, and whether they
        are all of one package."""
        keys = set(self.listed(name, stated))
        # "resolutions" in package.json put another version in the place of the one declared: for one package alone,
        # the range stays in the lock file for the others.
        for above, plain, value in self.set_for_one.get(name, ()):
            if above in self.workspace_names if by is None else above in (None, self.entries[by].stated()[0]):
                put = self.listed(name, value)
                if put and plain and by is not None and self.workspaces:    # yarn 1 goes by the way to the package
                    return put, True
                keys.update(put)
        keys = keys or {key for value in self.overrides.get(name, ()) for key in self.listed(name, value)}
        if not keys:
            if name in self.workspace_names:
                return [], True
            keys = self.by_name[name]
        return sorted(keys), len({self.labels.get(key, key) for key in keys}) <= 1


def _specs(name: str, stated: str | None) -> tuple[str, str]:
    return _unbound(f"{name}@{stated}"), f"{name}@npm:{stated}"


def _unbound(spec: str) -> str:
    """Without the workspace that berry says a relative path starts from: "lib@file:./lib::locator=app%40workspace%3A."."""
    return spec.partition("::")[0]


def _yarn(text: str, manifests: dict[str, dict]) -> Tree:
    lock = _YarnLock(text, manifests)
    tree = Tree(labels={str(key): label for key, label in lock.labels.items()}, overrides=lock.overrides)

    def installed(name: str, stated: str | None, by: int | None = None) -> str | None:
        keys, sure = lock.got(name, stated, by)
        return next((str(key) for key in keys if sure and key in lock.labels), None)

    def plain(stated: str | None) -> str | None:
        return stated[4:] if stated and stated.startswith("npm:") and "@" not in stated else stated

    # Berry lists a workspace's development dependencies among the others: its package.json tells them apart.
    required = [r for manifest in manifests.values() for r in _declared(manifest, *_REQUIRED[:2], "devDependencies")] \
        if manifests else [(name, stated, "unknown") for key in lock.workspaces for name, stated in lock.entries[key].needs]
    tree.rooted = bool(manifests or lock.workspaces)
    for name, stated, scope in required:
        if at := installed(name, stated):
            tree.project.append((at, plain(stated), scope))
    for key in lock.labels:
        for name, stated in lock.entries[key].needs:
            if at := installed(name, stated, key):
                tree.needs.append((at, str(key), plain(stated)))
    return tree


def yarn_scopes(data: bytes, manifests: dict[str, dict]) -> dict[str, str]:
    """name@version -> "runtime" or "dev", as far as that is known, for what a yarn.lock lists. It does not say so itself:
    the package.json files of the project tell what it requires, and a package is for development only if all of the
    project was seen and nothing that ships leads to it. ``manifests``: as :func:`read` takes them."""
    try:
        return _yarn_scopes(text_of(data), manifests)
    except RecursionError:
        return {}


def _yarn_scopes(text: str, manifests: dict[str, dict]) -> dict[str, str]:
    root = manifests.get("")
    listed = _YarnLock(text, {}).workspaces.values()
    own = {folder: manifests.get(folder) for folder in listed} if listed else \
        {folder: manifests[folder] for folder in _of_project(manifests)}
    lock = _YarnLock(text, {"": _mapping(root), **{folder: _mapping(manifest) for folder, manifest in own.items()}})
    if not isinstance(root, dict):
        return {}
    # Of yarn 1's workspaces the lock file says nothing, so one that was not seen shows by its pattern alone.
    complete = all(isinstance(manifest, dict) for manifest in own.values()) and (bool(listed) or all(
        any(_under(folder, pattern) for folder in own) for pattern in _workspace_patterns(root) if pattern[:1] != "!"))
    declared = [need for manifest in own.values() for need in _declared(_mapping(manifest), *_REQUIRED[:2], "devDependencies")]
    met, unsure, scopes = set(lock.workspaces), [], {}

    def lead_on(keys: list[int], scope: str):
        for key in keys:
            if key not in met:
                met.add(key)
                waiting.extend((*need, key) for need in lock.entries[key].needs)
                if key in lock.labels:
                    scopes.setdefault(lock.labels[key], scope)

    for scope in ("runtime", "unknown", "dev"):
        waiting = [(name, stated, None) for name, stated, stated_scope in declared if stated_scope == scope]
        if scope == "unknown":
            # What ships got one of the first, and may have got the others: a range that nobody asks for is one that
            # yarn 2 and later added to a package's own (packageExtensions), which the lock file does not say.
            lead_on([*unsure, *(lock.unasked(declared) if listed else ())], scope)
        while waiting:
            name, stated, by = waiting.pop()
            keys, sure = lock.got(name, stated, by)
            if scope == "runtime" and not sure:
                unsure += keys
                continue
            if scope == "runtime" and not keys and name not in lock.workspace_names and not (stated or "").startswith("link:"):
                complete = False
            lead_on(keys, scope)
    if not listed:
        # A range that nobody seen asks for is of a workspace that was not seen.
        complete = complete and not lock.unasked(declared) and scopes.keys() >= set(lock.labels.values())
    return {name: scope for name, scope in scopes.items() if scope == "runtime" or scope == "dev" and complete}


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
