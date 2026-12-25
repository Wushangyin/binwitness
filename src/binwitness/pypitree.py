"""What brings a Python package into a project, read from its lock files or from what is installed.

poetry, uv, pdm and pip-compile write in their files which package leads to which; Pipenv, a list of pinned versions and
an environment do not, and there the packages themselves tell what they require. Those tell the ranges too where a file
leaves them out (uv, pip-compile). See :func:`with_requirements`."""
from __future__ import annotations

import ast
import configparser
import posixpath
import re
import urllib.parse
import warnings
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator
from dataclasses import dataclass, field, replace
from typing import NamedTuple

from binwitness import pypi
from binwitness import tree as tree_of
from binwitness.conditions import Environment, applies, requirement
from binwitness.net import Kind, Net
from binwitness.tree import Tree
from binwitness.versions import identity, pypi_accepts
from binwitness.vulns import public

# The file beside a lock file that states what the project itself requires. uv repeats it in the lock file.
PROJECT_OF = {"poetry.lock": "pyproject.toml", "pdm.lock": "pyproject.toml", "pipfile.lock": "pipfile"}
PYPI_JSON, PYPI_FILES = "https://pypi.org/pypi", "https://files.pythonhosted.org/"
PROJECT = Kind("a version of a project", lambda d: isinstance(d, dict) and isinstance(d.get("info"), dict))
METADATA = Kind("a wheel's metadata", lambda body: bool(re.search(rb"^Metadata-Version\s*:", body, re.M | re.I)))
# Folders of a package that has another name.
FOLDER_OF = {"pkg-resources": "setuptools"}


class Need(NamedTuple):
    name: str
    extras: tuple[str, ...] = ()
    range: str | None = None            # "*" for any version, None where it is not stated
    condition: str | None = None
    version: str | None = None          # the one it got, where the file says so


@dataclass
class Package:
    name: str
    version: str | None
    needs: list[Need] | None = None     # None: the file does not say
    scope: str = "unknown"
    asked: bool | None = None           # whether somebody installed it by name, where that is recorded
    within: str | None = None           # the folder of the package that ships this copy


@dataclass
class Lock:
    packages: list[Package] = field(default_factory=list)
    project: list[tuple[Need, str]] | None = None       # what the project itself requires, by scope
    whole: bool = True      # whether that is all it requires
    environment: Environment = Environment()
    overrides: dict[str, list[str]] = field(default_factory=dict)
    others: int = 0         # what else is installed that is not among the packages, and may require some of them
    takes_in: list[str] = field(default_factory=list)   # files that belong to it
    pythons: bool = False   # whether some of the packages are for one Python and some for another

    def questions(self, names: set[str]) -> set[tuple[str, str]]:
        """The packages (name, version) whose own word on what they require is needed to tell what brings in those
        named."""
        return {(p.name, p.version) for p in self.packages
                if p.version and not p.within
                and (p.needs is None or any(n.name in names and n.range is None for n in p.needs))}

    def add(self, other: Lock):
        """Of another file that is installed with it."""
        self.packages += other.packages
        self.others += other.others
        self.pythons |= other.pythons


@dataclass
class PythonTree(Tree):
    conditions: dict[tuple[str, str | None, str | None], str] = field(default_factory=dict)  # (key, by, range) -> when
    silent: int = 0         # how many packages there are of which it is not known what they require
    not_asked: set[str] = field(default_factory=set)    # keys of what was installed for another package's sake


def read(filename: str, data: bytes, project: bytes | None = None) -> Lock:
    """``project``: the file of :data:`PROJECT_OF`, when there is one."""
    base = posixpath.basename(filename).lower()
    text = pypi.text_of(data)
    try:
        if base == "pipfile.lock":
            lock = _listed(base, data)
            lock.environment = _pipenv_python(text)
        elif pypi.is_lock(base):
            document = pypi.toml(text) or {}
            lock = {"poetry.lock": _poetry, "uv.lock": _uv, "pdm.lock": _pdm}.get(base, _pylock)(document)
        else:
            lock = _compiled(text) or _listed(base, data)
        if project is not None and lock.project is None:
            stated = pypi.toml(pypi.text_of(project)) or {}
            needs, overrides = _of_pipfile(stated) if base == "pipfile.lock" else _of_pyproject(stated)
            lock.project, lock.overrides = needs or None, overrides
    except (ValueError, RecursionError):
        return Lock()
    return lock


# The end of the name of a wheel that no Python 3 installs: another may be there, that requires something else.
_FOR_PYTHON_2 = re.compile(r"-(?:py|cp|pp)2\d*(?:\.(?:py|cp|pp)2\d*)*-[^-/]+-[^-/]+$")


def published_requirements(net: Net, name: str, version: str) -> tuple[list[str] | None, str | None]:
    """What a version on PyPI requires, None when PyPI does not have it or does not know, and the Pythons it is for."""
    document = net.get_json(f"{PYPI_JSON}/{urllib.parse.quote(name, safe='')}/"
                            f"{urllib.parse.quote(public('pypi', version), safe='')}/json", stable=True, kind=PROJECT)
    info = _table(_table(document).get("info"))
    stated, python = info.get("requires_dist"), _text(info.get("requires_python"))
    if isinstance(stated, list):
        return [one for one in stated if isinstance(one, str)], python
    # Null is for no requirements, and for those that PyPI did not read: a wheel's own metadata tells which.
    wheels = [file["url"] for file in _entries(_table(document).get("urls"))
              if file.get("packagetype") == "bdist_wheel" and str(file.get("url")).startswith(PYPI_FILES)]
    wheels.sort(key=lambda url: bool(_FOR_PYTHON_2.search(url)))
    metadata = net.get(f"{wheels[0]}.metadata", stable=True, kind=METADATA) if wheels else None
    packages = pypi.parse("METADATA", metadata).packages if metadata else []
    return packages[0].requires if packages else None, python


def installed(packages: Iterable[tuple[pypi.PythonPackage, bool | None, bool]], folder: str) -> Lock:
    """An environment: its packages, each with whether it was asked for by name, and whether it is the project itself,
    installed from its folder. ``folder``: its site-packages."""
    packages = list(packages)
    recorded = {asked for _, asked, _ in packages} - {None}
    python = re.search(r"(?:^|/)lib(?:64)?/python(\d+)\.(\d+)/", folder + "/")
    version = (int(python[1]), int(python[2])) if python else None
    windows = False if python else True if re.search(r"(^|/)Lib/site-packages$", folder) else None
    lock = Lock(environment=Environment(version, version, windows), whole=False)
    for package, asked, own in packages:
        needs = None if package.requires is None else _needs(package.requires)
        if own:
            # Which of its extras it was installed with is not recorded: one that is there was asked for with them.
            lock.project = (lock.project or []) + [
                (need if not _extras_of(need.condition) else need._replace(condition=None),
                 "unknown" if _extras_of(need.condition) else "runtime") for need in needs or ()]
        else:
            # Installed from a list of everything, all were asked for; by a pip that keeps no such record, none.
            lock.packages.append(Package(package.name, package.version, needs, asked=asked if len(recorded) > 1 else None))
    return lock


def with_requirements(lock: Lock, declared: Callable[[str, str], list[str] | None],
                      pythons: Iterable[str] = ()) -> PythonTree:
    """``declared``: what a published version requires, as its metadata has it; None when that is not known.
    ``pythons``: the ranges of Python that the packages are for, which count where the file does not state its own."""
    if lock.environment.first is None and not lock.pythons and (ranges := [Environment.of_range(python) for python in pythons]):
        # What is installed together runs on one Python.
        lock.environment = replace(lock.environment, first=max((r.first for r in ranges if r.first), default=None))
    tree = PythonTree(rooted=lock.project is not None and lock.whole, overrides=lock.overrides)
    by_name: dict[str, list[int]] = defaultdict(list)
    needs: list[list[Need]] = []
    tree.silent = lock.others + len(lock.takes_in)
    for number, package in enumerate(lock.packages):
        tree.labels[str(number)] = f"{package.name}@{package.version}" if package.version else package.name
        if package.within:
            needs.append([])
            continue
        by_name[package.name].append(number)
        own = package.needs
        if own is None:
            stated = declared(package.name, package.version) if package.version else None
            tree.silent += stated is None
            own = _needs(stated or ())
        needs.append(own)
    extras = _extras_asked_for(lock, needs)

    def leads_to(need: Need, environment: Environment) -> tuple[bool | None, list[int]]:
        """Whether the requirement counts, and the packages it got."""
        held = applies(need.condition, environment)
        there = [] if held is False else [n for n in by_name.get(need.name, ())
                                          if need.version in (None, lock.packages[n].version)]
        taken = [n for n in there if pypi_accepts(need.range, lock.packages[n].version or "") is not False]
        # Of one that may not count, a range that leaves out the version in use says that it does not. Of one that
        # does, the version was forced.
        return held, taken or (there if held and len(there) == 1 else [])

    def add(number: int, by: str | None, need: Need, held: bool | None):
        key = str(number), by, need.range
        if by is not None:
            tree.needs.append((str(number), by, need.range))
        if held is None and need.condition:
            tree.conditions.setdefault(key, need.condition)
        else:
            tree.conditions[key] = ""       # it counts under no condition as well

    for number, package in enumerate(lock.packages):
        environment = replace(lock.environment, extras=frozenset(extras[package.name]))
        for need in needs[number]:
            held, targets = leads_to(need, environment)
            for target in targets if need.name != package.name else ():
                known = [need]
                if need.range is None and package.version:
                    known = _as_declared(need, lock.packages[target].version, environment,
                                         declared(package.name, package.version)) or known
                for one in known:
                    add(target, str(number), one, held if one is need else applies(one.condition, environment))
    for need, scope in lock.project or ():
        held, targets = leads_to(need, lock.environment)
        for target in targets:
            tree.project.append((str(target), need.range, scope))
            add(target, None, need, held)
    for number, package in enumerate(lock.packages):
        folder = pypi.normalized(package.within or "")
        for host in by_name.get(folder) or by_name.get(FOLDER_OF.get(folder, ""), ()) if folder else ():
            tree.needs.append((str(number), str(host), None))
            tree.bundled[str(number)] = str(host)
    _find_starts(lock, needs, tree)
    return tree


def _extras_asked_for(lock: Lock, needs: list[list[Need]]) -> dict[str, set[str]]:
    """By package, the extras that the project or other packages ask for: what those need is installed as well."""
    extras: dict[str, set[str]] = defaultdict(set)
    for need, _ in lock.project or ():
        extras[need.name].update(need.extras)
    asking = [(package.name, need) for package, own in zip(lock.packages, needs) for need in own if need.extras]
    grown = True
    while grown:
        grown = False
        for by, need in asking:
            if not extras[need.name].issuperset(need.extras) and \
                    applies(need.condition, replace(lock.environment, extras=frozenset(extras[by]))) is not False:
                extras[need.name].update(need.extras)
                grown = True
    return extras


def _as_declared(need: Need, version: str | None, environment: Environment, declared: list[str] | None) -> list[Need]:
    """The ranges in which a package declares a requirement that the file states without one."""
    found = []
    for stated in _needs(declared or ()):
        named = _extras_of(stated.condition)
        if stated.name == need.name and pypi_accepts(stated.range, version or "") is not False and \
                applies(stated.condition, replace(environment, extras=environment.extras | named)) is not False:
            found.append((bool(named), stated))
    # One that an extra asks for once more says less than the package's own.
    return list(dict.fromkeys(stated for of_extra, stated in found if not of_extra or all(o for o, _ in found)))


def _find_starts(lock: Lock, needs: list[list[Need]], tree: PythonTree):
    """Where the ways to a package begin when nothing says what the project itself requires: at what no other package
    requires. With the requirements of every package known, somebody asked for that by name, unless it came with an
    extra of another one: which extras were asked for is not kept, only what may have brought it that way."""
    of_extras = {need.name for package, own in zip(lock.packages, needs) for need in own
                 if need.name != package.name and _extras_of(need.condition)}
    required = {key for key, _, _ in tree.needs}
    own = {key for key, _, _ in tree.project}
    for number, package in enumerate(lock.packages):
        key = str(number)
        if key in own:
            continue
        if package.within:
            if key in tree.bundled:
                tree.not_asked.add(key)
        elif package.asked:
            tree.project.append((key, None, package.scope))
        elif package.asked is False:
            tree.not_asked.add(key)
            if key not in required:
                # Nobody asked for it and nothing requires it: it is an extra that somebody installed another one with.
                for by, need in _by_extra(lock, needs, number):
                    tree.needs.append((key, str(by), need.range))
                    tree.conditions[key, str(by), need.range] = need.condition or ""
        elif key not in required and not tree.rooted:
            if tree.silent or package.name in of_extras:
                tree.starts.add(key)
                tree.perhaps += [(key, str(by)) for by, need in _by_extra(lock, needs, number)
                                 if not all(map(pypi.FOR_ANOTHER_USE.search, _extras_of(need.condition)))]
            else:
                tree.project.append((key, None, package.scope))


def _by_extra(lock: Lock, needs: list[list[Need]], number: int) -> Iterator[tuple[int, Need]]:
    """The packages that require one with an extra of theirs, and how."""
    package = lock.packages[number]
    for by, own in enumerate(needs):
        for need in own if by != number else ():
            named = _extras_of(need.condition)
            if need.name == package.name and named and pypi_accepts(need.range, package.version or "") is not False \
                    and applies(need.condition, replace(lock.environment, extras=named)) is not False:
                yield by, need


def introduced(tree: PythonTree, name: str, version: str) -> dict:
    # Files spell one version in several ways.
    wanted = name, identity("pypi", version)
    copies = {key for key, label in tree.labels.items()
              if (label.partition("@")[0], identity("pypi", label.partition("@")[2])) == wanted}
    found = tree_of.introduced(tree, copies, name, version, pypi_accepts)
    if found["direct"] is None and copies and copies <= tree.not_asked:
        found["direct"] = False
    when: dict[tuple, set[str]] = defaultdict(set)
    for (key, by, stated), condition in tree.conditions.items():
        if key in copies:
            when[by and tree.labels[by], stated].add(condition)
    for need in found["required_by"]:
        conditions = when.get((need["package"], need["range"]), {""})
        if "" not in conditions:
            need["when"] = " or ".join(sorted(conditions)) if len(conditions) == 1 else \
                " or ".join(f"({c})" for c in sorted(conditions))
    if tree.silent:
        found["requirements_unknown"] = tree.silent
    return found


def _needs(stated: Iterable) -> list[Need]:
    return [Need(*read) for read in map(requirement, stated) if read]


def _extras_of(condition: str | None) -> frozenset[str]:
    return frozenset(pypi.normalized(name) for name in
                     re.findall(r"""\bextra\s*==\s*["']([^"']+)["']""", condition or ""))


def _entries(value) -> list[dict]:
    return [entry for entry in value if isinstance(entry, dict)] if isinstance(value, list) else []


def _table(value) -> dict:
    return value if isinstance(value, dict) else {}


def _text(value) -> str | None:
    return value if isinstance(value, str) else None


def _packages(document: dict, key: str = "package") -> list[dict]:
    return [entry for entry in _entries(document.get(key)) if isinstance(entry.get("name"), str)]


def _of_poetry(name: str, stated) -> list[Need]:
    """What poetry and Pipenv write for one name: a range, a table with one, or several under conditions."""
    if isinstance(stated, list):
        return [need for one in stated if not isinstance(one, list) for need in _of_poetry(name, one)]
    if isinstance(stated, str):
        return [Need(pypi.normalized(name), (), re.sub(r"\s+", " ", stated.strip()))]
    if not isinstance(stated, dict):
        return []
    extras = [e for e in stated.get("extras") or () if isinstance(e, str)] if isinstance(stated.get("extras"), list) else []
    conditions = [c for c in (_text(stated.get("markers")),) if c]
    if isinstance(limits := stated.get("python"), str):
        # Of the forms poetry takes for it, those that are conditions as they stand.
        conditions += [f"python_version {limit}" for limit in _python_limits(limits)]
    joined = " and ".join(f"({c})" for c in conditions) if len(conditions) > 1 else "".join(conditions)
    return [Need(pypi.normalized(name), tuple(pypi.normalized(e) for e in extras), _text(stated.get("version")), joined or None)]


def _python_limits(stated: str) -> list[str]:
    limits = [re.fullmatch(r"\s*([<>]=?|==|!=)\s*(\d+(?:\.\d+)*)\s*", part) for part in stated.split(",")]
    return [f'{limit[1]} "{limit[2]}"' for limit in limits if limit] if all(limits) else []


def _poetry(document: dict) -> Lock:
    packages = []
    for entry in _packages(document):
        needs = [need for name, stated in _table(entry.get("dependencies")).items() for need in _of_poetry(name, stated)]
        packages.append(Package(pypi.normalized(entry["name"]), _text(entry.get("version")), needs, pypi.poetry_scope(entry)))
    return Lock(packages, environment=Environment.of_range(_text(_table(document.get("metadata")).get("python-versions"))))


def _pdm(document: dict) -> Lock:
    packages: dict[tuple, Package] = {}
    for entry in _packages(document):
        # A package that is asked for with extras is listed once more, with what those add.
        key = pypi.normalized(entry["name"]), _text(entry.get("version"))
        package = packages.setdefault(key, Package(*key, needs=[], scope=pypi.pdm_scope(entry)))
        listed = entry.get("dependencies")
        needs = _needs(listed if isinstance(listed, list) else ())
        package.needs = (package.needs or []) + needs
    metadata = _table(document.get("metadata"))
    targets = [_text(target.get("requires_python")) for target in _entries(metadata.get("targets"))]
    python = targets[0] if len(targets) == 1 else _text(metadata.get("requires_python"))
    return Lock(list(packages.values()), environment=Environment.of_range(python))


def _pylock(document: dict) -> Lock:
    packages = []
    for entry in _packages(document, "packages"):
        # What a package leads to is optional there, and most writers leave it out.
        stated = entry.get("dependencies")
        needs = [Need(pypi.normalized(need["name"]), version=_text(need.get("version")))
                 for need in _entries(stated) if isinstance(need.get("name"), str)] if stated is not None else None
        packages.append(Package(pypi.normalized(entry["name"]), _text(entry.get("version")), needs))
    if any(package.needs for package in packages):
        for package in packages:
            package.needs = package.needs or []
    return Lock(packages, environment=Environment.of_range(_text(document.get("requires-python"))))


def _uv(document: dict) -> Lock:
    def needs(listed, extra: str | None = None) -> list[Need]:
        found = []
        for need in _entries(listed):
            if isinstance(need.get("name"), str):
                condition = _text(need.get("marker"))
                if condition and re.search(r"\bextra\b", condition):
                    # Of uv's own making, for groups that exclude each other.
                    condition = None
                if extra is not None:
                    of_extra = f'extra == "{extra}"'
                    condition = f"({condition}) and {of_extra}" if condition else of_extra
                asked = need.get("extra", need.get("extras"))
                found.append(Need(pypi.normalized(need["name"]),
                                  tuple(pypi.normalized(e) for e in asked if isinstance(e, str)) if isinstance(asked, list) else (),
                                  _text(need.get("specifier")), condition, _text(need.get("version"))))
        return found

    lock = Lock(environment=Environment.of_range(_text(document.get("requires-python"))))
    for entry in _packages(document):
        name, metadata = pypi.normalized(entry["name"]), _table(entry.get("metadata"))
        optional, groups = _table(entry.get("optional-dependencies")), _table(entry.get("dev-dependencies"))
        if not pypi.is_uv_project(entry):
            lock.packages.append(Package(name, _text(entry.get("version")), needs(entry.get("dependencies")) + [
                need for extra, listed in optional.items() for need in needs(listed, extra)]))
            continue
        lock.project = lock.project or []
        shipped = needs(entry.get("dependencies")) + [need for listed in optional.values() for need in needs(listed)]
        lock.project += _with_ranges(shipped, needs(metadata.get("requires-dist")), "runtime")
        declared = _table(metadata.get("requires-dev"))
        for group, listed in groups.items():
            lock.project += _with_ranges(needs(listed), needs(declared.get(group)), "dev")
    for need in needs(_table(document.get("manifest")).get("overrides")):
        if need.range:
            lock.overrides.setdefault(need.name, []).append(need.range)
    return lock


def _with_ranges(got: list[Need], declared: list[Need], scope: str) -> list[tuple[Need, str]]:
    """uv lists what a project got apart from what it asked for."""
    out = []
    for need in got:
        asked = [other for other in declared if other.name == need.name and
                 (need.version is None or pypi_accepts(other.range or "*", need.version) is not False)]
        out += [(need._replace(range=other.range or "*"), scope) for other in asked] or [(need, scope)]
    return list(dict.fromkeys(out))


def _of_pyproject(document: dict) -> tuple[list[tuple[Need, str]], dict[str, list[str]]]:
    project, tool = _table(document.get("project")), _table(document.get("tool"))
    poetry, pdm = _table(tool.get("poetry")), _table(tool.get("pdm"))

    def lists(value) -> list[Need]:
        return [need for listed in _table(value).values() if isinstance(listed, list) for need in _needs(listed)]

    def tables(value) -> list[Need]:
        return [need for name, stated in _table(value).items() for need in _of_poetry(name, stated)]

    stated = project.get("dependencies")
    shipped = _needs(stated if isinstance(stated, list) else ()) + lists(project.get("optional-dependencies"))
    named = {need.name for need in shipped}
    groups = {name: tables(_table(group).get("dependencies")) for name, group in _table(poetry.get("group")).items()}
    # Beside [project], poetry's own table, or its group by the name of main, adds where to get a package from.
    shipped += [need for need in tables(poetry.get("dependencies")) + groups.pop("main", [])
                if need.name != "python" and not (need.range is None and need.name in named)]
    development = lists(document.get("dependency-groups")) + lists(pdm.get("dev-dependencies")) \
        + tables(poetry.get("dev-dependencies")) \
        + [need for group in groups.values() for need in group]
    overrides = {pypi.normalized(name): [value] for name, value in
                 _table(_table(pdm.get("resolution")).get("overrides")).items() if isinstance(value, str)}
    return [(need, "runtime") for need in shipped] + [(need, "dev") for need in development], overrides


def _all_of_pyproject(document: dict) -> list[tuple[Need, str]]:
    """With what hatch makes environments of; no lock file has it."""
    hatch = _table(_table(document.get("tool")).get("hatch"))
    needs = _of_pyproject(document)[0] + [
        (need, "dev") for environment in _table(hatch.get("envs")).values() for kind in ("dependencies", "extra-dependencies")
        if isinstance(listed := _table(environment).get(kind), list) for need in _needs(listed)]
    return [(set_to, scope) for need, scope in needs for set_to in _as_set(document, [need])]


def _as_set(document: dict, needs: list[Need]) -> list[Need]:
    """The needs of a project with the ranges and conditions that it sets instead, for uv or pdm, of its own ones as well
    as of those of its packages."""
    tool = _table(document.get("tool"))
    listed = _table(tool.get("uv")).get("override-dependencies")
    stated = _needs(listed if isinstance(listed, list) else ()) + _needs(
        f"{name} {value if re.match('[<>=!~@]', value) else '==' + value}"
        for name, value in _table(_table(_table(tool.get("pdm")).get("resolution")).get("overrides")).items() if isinstance(value, str))
    return [set_to for need in needs for set_to in [
        need._replace(range=other.range, condition=other.condition) for other in stated if other.name == need.name] or [need]]


def _of_pipfile(document: dict) -> tuple[list[tuple[Need, str]], dict[str, list[str]]]:
    scopes = {"packages": "runtime", "dev-packages": "dev"}
    return [(need, scopes.get(section, "unknown")) for section, listed in document.items()
            if section not in ("source", "requires", "scripts", "pipenv", "pipfile")
            for name, stated in _table(listed).items() for need in _of_poetry(name, stated)], {}


class Asked(NamedTuple):
    name: str | None = None         # of the project
    packages: dict[str, str | None] | None = None       # that it cannot do without, and in which range
    of_some: bool = False           # there are only packages that only some systems get, so that some are enough


def asked(filename: str, data: bytes) -> Asked:
    """What a project's file tells of it, None for what it does not. The packages that only some systems get are left out
    if there are others, and those for development as well."""
    base, text = posixpath.basename(filename).lower(), pypi.text_of(data)
    try:
        if base == "setup.py":
            return _asked_by_setup(text)
        if base == "setup.cfg":
            stated = configparser.ConfigParser(strict=False, interpolation=None)
            stated.read_string(text)
            listed = stated.get("options", "install_requires", fallback="")
            name = stated.get("metadata", "name", fallback=None)
            return Asked(name) if listed.strip().startswith("file:") else _in_lines(name, listed)
        if base in ("environment.yml", "environment.yaml"):
            names = _asked_of_conda(text)
            return Asked(None, None if names is None else dict.fromkeys(names))
        if base.endswith(".in"):
            return _in_lines(None, text, guessed=False)
        document = pypi.toml(text)
    except (ValueError, SyntaxError, RecursionError, MemoryError, configparser.Error):
        return Asked()
    if document is None:
        return Asked()
    if base == "pipfile":
        by_scope = _of_pipfile(document)[0]
        return _asked_of(None, [need for need, scope in by_scope if scope == "runtime"] or [need for need, _ in by_scope])
    if base == "pixi.toml":
        return Asked(None, dict.fromkeys(_asked_of_pixi(document) or set().union(
            *map(_asked_of_pixi, _table(document.get("feature")).values()))))
    project, tool = _table(document.get("project")), _table(document.get("tool"))
    poetry = _table(tool.get("poetry"))
    name = _text(project.get("name")) or _text(poetry.get("name"))
    optional = {pypi.normalized(one) for one, stated in _table(poetry.get("dependencies")).items()
                if isinstance(stated, dict) and stated.get("optional") is True}
    extras = {need.name for listed in _table(project.get("optional-dependencies")).values() if isinstance(listed, list)
              for need in _needs(listed)}
    stated = project.get("dependencies")
    always = _as_set(document, _needs(stated if isinstance(stated, list) else ()))
    needs = _all_of_pyproject(document)
    # An extra may name one of these again, without a word of the version.
    others = optional | extras | {need.name for need in always}
    shipped = always + [need for need, scope in needs if scope == "runtime" and need.name not in others]
    if not shipped and ("dependencies" in (project.get("dynamic") or ()) or "pixi" in tool or "metadata" in _table(tool.get("flit"))):
        return Asked(name)
    return _asked_of(name, shipped or [need for need, scope in needs if scope == "dev"])


def may_ask_for(filename: str, data: bytes) -> dict[str, str | None]:
    """All the packages that a project's file names, what is optional or for development with it, and in which range (None
    where that is not told). "*": there may be any others."""
    base, text = posixpath.basename(filename).lower(), pypi.text_of(data)
    names, needs = asked(filename, data).packages, []
    if names is None or base not in ("environment.yml", "environment.yaml", "pixi.toml"):
        try:
            if base == "setup.py":
                needs = _in_setup(text, names or {})
            elif base == "setup.cfg":
                stated = configparser.ConfigParser(strict=False, interpolation=None)
                stated.read_string(text)
                extras = stated["options.extras_require"].values() if stated.has_section("options.extras_require") else ()
                needs = _needs("\n".join([stated.get("options", "install_requires", fallback=""), *extras]).splitlines())
            elif base.endswith(".in"):
                names = _names(text)
                needs = _in_text(text)
            elif document := pypi.toml(text):
                needs = [need for need, _ in (_of_pipfile(document)[0] if base == "pipfile" else _all_of_pyproject(document))]
        except (ValueError, SyntaxError, RecursionError, MemoryError, configparser.Error):
            pass
    return (dict.fromkeys(names or ()) if names is not None else {"*": None}) | _ranges(needs)


def _ranges(needs: list[Need]) -> dict[str, str | None]:
    """Of each package any that is stated: one may be for another system or Python than the next."""
    ranges = defaultdict(list)
    for need in needs:
        ranges[need.name].append(need.range)
    return {name: None if None in found else " || ".join(dict.fromkeys(found)) for name, found in ranges.items()}


def _in_text(requirements: str) -> list[Need]:
    return _needs(map(_without_comment, pypi.joined_lines(requirements)))


def _without_comment(line: str) -> str:
    return re.split(r"(?:^|\s)#", line)[0]


def _in_setup(text: str, names: Collection[str]) -> list[Need]:
    """What the lists of a setup.py say of the packages, and what it names as extras."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        module = ast.parse(text)

    def texts(node: ast.AST) -> list[str]:
        return [each.value for each in ast.walk(node) if isinstance(each, ast.Constant) and isinstance(each.value, str)]

    set_to = {target.id: node.value for node in module.body if isinstance(node, ast.Assign) for target in node.targets
              if isinstance(target, ast.Name)}
    extras = [set_to.get(getattr(argument.value, "id", ""), argument.value) for call in ast.walk(module) if isinstance(call, ast.Call)
              for argument in call.keywords if argument.arg in ("extras_require", "tests_require", "setup_requires")]
    optional = [listed for stated in extras for listed in (stated.values if isinstance(stated, ast.Dict) else [stated])]
    return [need for need in _needs(texts(module)) if need.name in names] + [
        need for listed in optional for need in _needs(texts(listed)) if need.name not in names]


# What uv pip compile writes at the end, above the names of those that it was told to leave out. pip-compile has a line of
# the kind for pip and setuptools, which come with Python.
_LEFT_OUT = re.compile(r"(?m)^# The following packages were excluded from the output\b")


def is_complete(requirements: str) -> bool:
    """Whether a requirements file has all that is installed with it: pip refuses what is not in one with hashes, and
    pip-compile and uv write all that they found, unless they were told not to, with a note at each of what it is for."""
    header = _header(requirements)
    if re.search(r"\s--(?:no-deps|prune|unsafe-package|no-(?:emit|install)-package)\b", header) or _LEFT_OUT.search(requirements):
        return False
    if any(re.search(r"(?:^|\s)--hash[=\s]", _without_comment(line)) for line in requirements.splitlines()):
        return True
    packages, notes = _noted(requirements)
    names, noted = {package.name for package in packages if package.name}, {packages[number].name for number, _ in notes}
    # A file, or the project by its name and file. An older pip-compile has none at what the project itself asks for.
    of_files = [by for _, by in notes if by.startswith("-") or by.endswith(")")]
    # uv export gives the project by its name alone.
    others = [by for _, by in notes if by not in of_files and not ((named := requirement(by)) and named[0] in names)]
    if re.search(r"autogenerated by (?:pip-compile|uv)\b|\bgenerated by rye\b", header):
        return names <= noted or not of_files and not others
    return bool(notes) and names <= noted and not others


def brought_by(requirements: str, packages: Iterable[tuple[str, str]], declared: Callable[[str, str], list[str] | None]) -> dict[str, str | None]:
    """What those of the packages (name, version) that a requirements file installs on every system cannot do without there,
    with the extras that are asked for. ``declared``: see :func:`with_requirements`."""
    asked = _in_text(requirements)
    only_some = {need.name for need in asked if need.condition} - {need.name for need in asked if not need.condition}
    packages = [package for package in dict.fromkeys(packages) if package[0] not in only_some]
    needs = [_needs(declared(*package) or ()) for package in packages]
    extras = _extras_asked_for(Lock([Package(*package) for package in packages], [(need, "") for need in asked if not need.condition]), needs)
    return {need.name: need.range for (name, _), own in zip(packages, needs) for need in own
            if applies(need.condition, Environment(extras=frozenset(extras[name])))}


def needed(requires: list[str]) -> dict[str, str | None]:
    """What an installed package cannot do without on any system, and in which range."""
    return {need.name: need.range for need in _needs(requires) if not need.condition}


def asked_in_metadata(requires_txt: str) -> tuple[dict[str, str | None], dict[str, str | None]]:
    """What a source package cannot do without on any system, by the list that setuptools makes, and all that this names:
    each extra has a section, and so has each condition."""
    lines = requires_txt.splitlines()
    sections = [n for n, line in enumerate(lines) if line.lstrip().startswith("[")]
    return needed(lines[:sections[0]] if sections else lines), {need.name: need.range for need in _needs(
        line for line in lines if not line.lstrip().startswith("["))}


def _asked_of(name: str | None, needs: list[Need], names: Collection[str] = ()) -> Asked:
    """``names``: those of packages in whatever version, with those of the ``needs`` or without."""
    always = {need.name for need in needs if not need.condition} | set(names) - {need.name for need in needs}
    if always:
        needs = [need for need in needs if need.name in always]
    return Asked(name, dict.fromkeys(sorted(always)) | _ranges(needs), bool(needs) and not always)


def _in_lines(name: str | None, requirements: str, guessed: bool = True) -> Asked:
    names = _names(requirements, guessed)
    return Asked(name) if names is None else _asked_of(name, [need for need in _in_text(requirements) if need.name in names], names)


def _names(requirements: str, guessed: bool = True) -> set[str] | None:
    """``guessed``: with those that are only known by the repository they come from, which may be called otherwise; None
    where there are only such ones, without them."""
    found = pypi.parse("requirements.txt", requirements.encode("utf-8", "replace"))
    names = {package.name for package in found.packages} | {name for name, _ in found.left_out} | {
        name for name in map(pypi.requirement_name, found.unpinned) if name}
    return names if guessed or not found.guessed else names - found.guessed or None


def _asked_by_setup(text: str) -> Asked:
    """What a setup.py tells without being run: a list written out in it."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")         # of the project's code
        module = ast.parse(text)
    # What each is set to, and what is added to it whatever the system and the Python in use are.
    lists: dict[str, list[ast.expr]] = {}
    for node in module.body:
        call = node.value if isinstance(node, ast.Expr) else None
        if isinstance(node, ast.Assign):
            lists.update({target.id: [node.value] for target in node.targets if isinstance(target, ast.Name)})
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            lists.setdefault(node.target.id, []).append(node.value)
        elif isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and len(call.args) == 1:
            if call.func.attr in ("append", "extend"):
                added = ast.List(call.args) if call.func.attr == "append" else call.args[0]
                lists.setdefault(call.func.value.id, []).append(added)
    mentioned = Counter(node.id for node in ast.walk(module) if isinstance(node, ast.Name))
    for call in ast.walk(module):
        if isinstance(call, ast.Call) and "setup" in (getattr(call.func, "id", None), getattr(call.func, "attr", None)):
            stated = {argument.arg: argument.value for argument in call.keywords}
            name = getattr(stated.get("name"), "value", None)
            listed = stated.get("install_requires")
            if listed is None:
                # None: from a table, **about. What distutils makes asks for nothing.
                return Asked(_text(name), None if None in stated and re.search(r"setuptools|skbuild|install_requires", text) else {})
            # Named where it is set, here, and where it may be added to.
            grows = isinstance(listed, ast.Name) and mentioned[listed.id] > 2
            first, *more = lists.get(listed.id) or [None] if isinstance(listed, ast.Name) else [listed]
            wanted = _written_out(first)
            added = [one for each in more for one in _written_out(each) if isinstance(one, str)]
            found = _in_lines(_text(name), "\n".join([*wanted, *added])) if all(isinstance(one, str) for one in wanted) else Asked(_text(name))
            return Asked(_text(name)) if grows and not found.packages else found
    # Without a word of what builds packages it is a module of that name.
    return Asked(None, None if re.search(r"setuptools|distutils|skbuild|install_requires", text) else {})


def _written_out(listed: ast.expr | None) -> list:
    """The elements of a list, with None for one that is not a text."""
    return [getattr(one, "value", None) for one in listed.elts] if isinstance(listed, (ast.List, ast.Tuple)) else [None]


def _asked_of_pixi(stated) -> set[str]:
    tables = [_table(stated), *map(_table, _table(_table(stated).get("target")).values())]
    return {pypi.normalized(name) for table in tables for kind in ("dependencies", "pypi-dependencies")
            for name in _table(table.get(kind))} - {"python", "pip"}


def _asked_of_conda(text: str) -> set[str] | None:
    names, inside = set(), False
    for line in text.splitlines():
        if re.match(r"[^\s#-]", line):
            inside = line.startswith("dependencies:")
            if inside and line.partition(":")[2].partition("#")[0].strip():
                return None
        elif inside and (named := re.match(r"\s*-\s*[\"']?(?:[\w./-]+::)?([A-Za-z0-9][\w.-]*)", line)):
            names.add(pypi.normalized(named[1]))
    return names - {"python", "pip"}


def _pipenv_python(text: str) -> Environment:
    stated = re.search(r'"python_(?:full_)?version":\s*"(\d+)\.(\d+)', text.partition('"default"')[0])
    version = (int(stated[1]), int(stated[2])) if stated else None
    return Environment(version, version)


def _listed(base: str, data: bytes) -> Lock:
    """A file that lists versions and nothing of what leads to them."""
    found = pypi.parse(base, data)
    return Lock([Package(package.name, package.version, scope=package.scope or "unknown") for package in found.packages],
                others=len(found.left_out) + len(found.unpinned), takes_in=found.includes,
                pythons=base != "pipfile.lock" and re.search(rb"python_(full_)?version", data) is not None)


_COMMENT = re.compile(r"(?:^|\s)#(.*)$")


def _noted(text: str) -> tuple[list[Package], list[tuple[int, str]]]:
    """The packages of a requirements file, without a name where a line is something else, and what pip-compile and uv
    note of what each is there for ("# via flask"), with its number."""
    packages: list[Package] = []
    notes: list[tuple[int, str]] = []
    inside = False
    for line in text.splitlines():
        comment = _COMMENT.search(line)
        stated = line[:comment.start()] if comment else line
        if stated.strip() and not stated.strip().startswith("--hash"):
            inside = False
            read_ = None if stated.lstrip().startswith("-") else requirement(re.split(r"\s--?[a-z]|\\\s*$", stated, maxsplit=1)[0])
            exact = re.search(r"===?([^,]+)", read_[2] or "") if read_ else None
            packages.append(Package(read_[0], exact[1] if exact else None, []) if read_ else Package("", None, []))
        if not comment:
            continue
        noted = re.match(r"\s*via\b(.*)", comment[1])
        if noted or (inside and line[:1].isspace()):
            inside = True
            notes += [(len(packages) - 1, by.strip()) for by in (noted[1] if noted else comment[1]).split(",") if by.strip()]
        else:
            inside = False
    return packages, [(number, by) for number, by in notes if number >= 0 and packages[number].name]


def _compiled(text: str) -> Lock | None:
    """A requirements file by pip-compile or uv; None for one without their notes."""
    packages, notes = _noted(text)
    if not notes:
        return None
    by_name = defaultdict(list)
    for package in packages:
        by_name[package.name].append(package)
    lock = Lock([package for package in packages if package.name], project=[], environment=_compiled_for(text))
    for number, by in notes:
        need = Need(packages[number].name, version=packages[number].version)
        named = None if by.startswith("-") or by.endswith(")") else requirement(by)
        requirers = by_name.get(named[0]) if named else None
        if requirers:
            for package in requirers:
                package.needs = [*(package.needs or ()), need]
        elif not re.match(r"-c\b|--constraint\b", by):
            # A file of requirements, or the project by its name.
            lock.project = [*(lock.project or ()), (need, "unknown")]
    return lock


def _header(text: str) -> str:
    """The first lines, in which pip-compile and uv say that the file is theirs and repeat the command."""
    return "\n".join(line for line in text.splitlines()[:12] if line.startswith("#"))


def _compiled_for(text: str) -> Environment:
    """The Python that the first lines say the file is for."""
    header = _header(text)
    stated = re.search(r"--python-version[ =](\d+)\.(\d+)", header) or re.search(r"(?i)with python (\d+)\.(\d+)", header)
    version = (int(stated[1]), int(stated[2])) if stated else None
    return Environment(version, version)
