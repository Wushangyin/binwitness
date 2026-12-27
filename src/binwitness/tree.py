"""What brings a package into a project, whichever ecosystem it is of: who requires it, in which range, and from which
of the project's own dependencies the way leads to it."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field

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
    # Where a way begins all the same when not even the lock file tells whether the project requires a package.
    starts: set[str] = field(default_factory=set)
    # (key, key of one that brings it if it was installed in a way that nothing keeps a record of)
    perhaps: list[tuple[str, str]] = field(default_factory=list)


def introduced(tree: Tree, copies: set[str], name: str, version: str,
               accepts: Callable[[str | None, str], bool | None]) -> dict:
    """``copies``: the package's keys in the tree. ``accepts``: whether a range of the ecosystem takes a version."""
    requirers = defaultdict(list)
    for key, by, stated in tree.needs:
        requirers[key].append((by, stated))
    own = defaultdict(set)
    for key, _, scope in tree.project:
        own[key].add(scope)
    for key in tree.starts - copies:
        own[key].add("unknown")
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
    kept = sorted(paths)[:PATHS_KEPT]
    told = {tree.labels[key] for key in copies}.union(*(way for _, _, way in kept), *((by, host) for by, _, host in required_by))
    for key, by in tree.perhaps:
        requirers[key].append((by, None))
    waiting = list(brought_by := set(toward))
    for key in waiting:
        more = {by for by, _ in requirers[key]} - brought_by
        brought_by |= more
        waiting += more
    through = sorted({tree.labels[key] for key in brought_by} - told)
    # An override for another place in the tree leaves this version as it is.
    set_to = sorted({value for value in tree.overrides.get(name, ()) if accepts(value, version) is not False})
    return {"direct": True if by_project else False if tree.rooted else None,
            "required_by": [{"package": by, "range": stated, **({"bundled_in": host} if host else {})}
                            for by, stated, host in
                            sorted(by_project | required_by, key=lambda need: tuple(part or "" for part in need))],
            **({"overrides": set_to} if set_to else {}),
            "paths": [{"scope": SCOPE_ORDER[scope], "path": list(way)} for scope, _, way in kept],
            "paths_total": len(paths),
            # What else brings it, by a longer way or by one that is not listed: `compare` asks for it.
            **({"through": through} if through or len(paths) > len(kept) else {})}


def brought_in(component: dict) -> dict:
    """The ways that lead from the project's own npm or Python dependencies to a package, over all its lock files.
    ``direct`` is None where it is not known whether the project asks for it, and ``silent`` how many of the other
    packages do not tell what they require."""
    entries = component.get("introduced_by") or []
    kept = sorted((p for entry in entries for p in entry["paths"]), key=lambda p: SCOPE_ORDER.index(p["scope"]))
    paths = dict.fromkeys(tuple(p["path"]) for p in kept)
    left_out = sum(entry["paths_total"] - len(entry["paths"]) for entry in entries)
    direct = {entry["direct"] for entry in entries}
    return {"direct": True if True in direct else False if direct == {False} else None,
            "paths": list(paths), "total": len(paths) + left_out,
            "silent": max((entry.get("requirements_unknown", 0) for entry in entries), default=0)}
