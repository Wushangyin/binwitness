"""Projects among the inputs whose dependencies are not in the result, to be named rather than passed over.

A Java project states what it asks for in its pom.xml or build.gradle and has it in what its build makes; an npm
project states it in its package.json and has the versions in a lock file or in node_modules. binwitness reads the
second of each, so a project that came with the first alone would go unmentioned: a repository whose front end has a
lock file and whose back end was not built gave a result that looked complete.

What a build file asks for is looked for by artifactId among the jars that can be the project's. Where that is not
clear, a project counts as covered only by nearly all it asks for.
"""
from __future__ import annotations

import posixpath
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache

from binwitness.dependencies import Pom, read_pom
from binwitness.jar import split_name
from binwitness.npmtree import in_project

_BUILT = ("target/", "build/")
# Used by the compiler or the developer; the build leaves them out of what it packs though no scope says so.
_BUILD_ONLY = {"lombok", "spring-boot-devtools", "spring-boot-configuration-processor", "mapstruct-processor"}
# Empty jars that bring others in; Spring Boot's plugins leave them out of what they pack.
_STARTER = "spring-boot-starter"
# Copies of packages, and test data.
_NO_PROJECTS_IN = re.compile(
    r"/(vendor|bower_components|site-packages|dist-packages|fixtures|__fixtures__|testdata|src/(test|it))/", re.I)


def nearest_first(locations: Iterable[str]) -> list[str]:
    """Those nearest the top first: a repository's own projects before the samples and test data further down."""
    return sorted(locations, key=lambda at: (at.count("/"), at))


# ---- Java ----

@dataclass
class _Module:
    file: str
    folder: str                                     # with its "/"; "" for a build file that is an input by itself
    name: str                                       # the artifactId; Gradle's default for it, the folder's name
    group: str | None = None
    asks: set[str] = field(default_factory=set)     # artifactIds that the build packs, of no module of the inputs
    others: bool = False                            # asks for more, which cannot be looked for by name
    uses: set[str] = field(default_factory=set)     # modules of the inputs, by name
    gradle: bool = False
    for_all: bool = False                           # a Gradle file that gives dependencies to the modules below it

    def ask_for(self, artifact: str) -> None:
        if artifact.startswith(_STARTER):
            self.others = True
        elif artifact not in _BUILD_ONLY:
            self.asks.add(artifact)


@dataclass
class _Copy:
    """A jar where it was found."""
    at: str
    archive: str                    # the innermost archive it is in; "" for a file of a folder
    project: str | None             # the folder of the nearest build file above
    coordinate: tuple[str, str, str] | None
    shaded: set[str]                # those of the libraries unpacked into it


@dataclass
class _Lot:
    """The jars of one archive, or of none, that are under the same project."""
    archive: str
    project: str | None
    copies: list[_Copy] = field(default_factory=list)
    names: set[str] = field(default_factory=set)


class _Copies:
    """The jars where they were found, by what a module looks for them with: there can be thousands of each."""

    def __init__(self, jars: Iterable[tuple[list[str], tuple | None, list[tuple]]], folders: set[str]):
        self.lots: dict[tuple[str, str | None], _Lot] = {}
        self.of_archive: dict[str, list[_Lot]] = defaultdict(list)
        self.archives_named: dict[str, list[str]] = defaultdict(list)
        self.named: dict[str, list[_Copy]] = defaultdict(list)
        self.built: dict[str, list[_Copy]] = defaultdict(list)          # by project
        self.unpacking: list[_Copy] = []                                # those with libraries unpacked into them
        self.with_coordinates: set[str] = set()                         # where those are that say what they are
        for locations, coordinate, embedded in jars:
            shaded = {artifact for _, artifact, _ in embedded}
            for at in locations:
                self._add(_Copy(at, at.rpartition("!/")[0], _project_of(at, folders), coordinate, shaded))
        for archive in self.of_archive:
            for name in _file_names(archive) if archive else ():
                self.archives_named[name].append(archive)

    def _add(self, copy: _Copy) -> None:
        key = copy.archive, copy.project
        if key not in self.lots:
            self.lots[key] = _Lot(*key)
            self.of_archive[copy.archive].append(self.lots[key])
        own_names = {copy.coordinate[1]} if copy.coordinate else _file_names(copy.at)
        self.lots[key].copies.append(copy)
        self.lots[key].names |= own_names | _file_names(copy.at)
        for name in own_names:
            self.named[name].append(copy)
        if copy.project is not None and copy.at[len(copy.project):].startswith(_BUILT):
            self.built[copy.project].append(copy)
        if copy.shaded:
            self.unpacking.append(copy)
        if copy.coordinate:
            self.with_coordinates.add(copy.at)

    def beside(self, copy: _Copy, folder: str) -> list[_Copy]:
        return [other for other in self.lots[copy.archive, copy.project].copies
                if other is not copy and other.at.startswith(folder)]


def java(files: dict[str, bytes], jars: Iterable[tuple[list[str], tuple | None, list[tuple]]]) -> list[str]:
    """The build files whose dependencies are not among the jars. ``jars``: (locations, coordinate, coordinates of the
    libraries unpacked into it) of each."""
    modules = _modules(files)
    if not modules:
        return []
    copies = _Copies(jars, {module.folder for module in modules})
    named = Counter(module.name for module in modules)
    covered = {module.file for module in modules if _is_covered(module, named, copies)}
    # What a build packs has the modules it uses in it, under whatever file names.
    waiting = [module for module in modules if module.file in covered]
    while waiting:
        used = waiting.pop().uses
        found = [module for module in modules if module.name in used and module.file not in covered]
        covered |= {module.file for module in found}
        waiting += found
    folders_covered = {module.folder for module in modules if module.file in covered}
    folders_covered |= {module.folder for module in modules if module.for_all
                        and any(folder.startswith(module.folder) for folder in folders_covered)}
    left = {}
    for module in modules:
        if (module.asks or module.others) and module.folder not in folders_covered:
            left.setdefault(module.folder, module.file)
    return list(left.values())


def _is_covered(module: _Module, named: Counter, copies: _Copies) -> bool:
    def may_be_for(project):
        return project is None or module.folder.startswith(project)

    def came_in(archive):
        return not archive or module.folder.startswith(archive + "!/")

    built = [copy for project in copies.built if project == module.folder or module.gradle and project.startswith(module.folder)
             for copy in copies.built[project]]
    # A jar with the project's coordinates is its own wherever it is; one of its name could be another project's.
    own = built + [copy for copy in copies.named[module.name] if (
        module.group in (None, copy.coordinate[0]) if copy.coordinate else may_be_for(copy.project))]
    inside = [lot for copy in own for lot in copies.of_archive.get(copy.at, ())]
    inside += [lot for archive in copies.archives_named[module.name] if archive not in copies.with_coordinates and not came_in(archive)
               for lot in copies.of_archive[archive] if may_be_for(lot.project)]
    libraries, beside = [], []
    for copy in own:
        # With the rest of the archive it is in; where the project is there too, with what is in and below its folder.
        folder = copy.at[:copy.at.rfind("/") + 1] if came_in(copy.archive) else ""
        beside += (others := copies.beside(copy, folder))
        libraries += [other for other in others if not folder or "lib/" in other.at[len(folder):]]
    if not module.asks:
        # It asks for modules of the inputs, or for what has no name to look for: it has them if anything is in there.
        return bool(inside or libraries) or any(copy.shaded for copy in own) or any(
            "/lib/" in copy.at[len(module.folder):] for copy in built)
    came_with = {name for lot in inside for name in lot.names & module.asks}
    for copy in own + beside:
        came_with |= module.asks & (copy.shaded | _file_names(copy.at) | {copy.coordinate[1] if copy.coordinate else ""})
    if 2 * len(came_with) >= len(module.asks):
        return True
    # Any with nearly all of them, unless it is another project's by its name.
    missing = {copy.at: module.asks - copy.shaded for copy in copies.unpacking if may_be_for(copy.project)}
    for lot in copies.lots.values():
        if may_be_for(lot.project):
            missing[lot.archive] = missing.get(lot.archive, module.asks) - lot.names
    return any(len(left) <= len(module.asks) // 5 and archive not in copies.with_coordinates and not (archive and any(
        named[name] > (name == module.name) for name in _file_names(archive))) for archive, left in missing.items())


@lru_cache(maxsize=1 << 16)
def _file_names(at: str) -> frozenset[str]:
    """The artifactIds a file name can stand for: what is before anything that looks like a version."""
    stem = re.sub(r"\.(war|ear|zip)$", "", split_name(posixpath.basename(at))[0], flags=re.I)
    return frozenset({stem} | {stem[:cut.start()] for cut in re.finditer(r"[-_.](?=v?\d)", stem)})


def _project_of(at: str, folders: set[str]) -> str | None:
    end = at.rfind("/")
    while end >= 0:
        if at[:end + 1] in folders:
            return at[:end + 1]
        end = at.rfind("/", 0, end)
    return "" if "" in folders else None


def _modules(files: dict[str, bytes]) -> list[_Module]:
    def folder_of(at):
        return at[:at.rfind("/") + 1]

    folders = {folder_of(at) for at in files}
    # A build's output holds copies of build files.
    kept = {at: data.decode("utf-8", "replace") for at, data in files.items()
            if not any(folder_of(at)[:cut.start() + 1] in folders for cut in re.finditer(r"/(?=(target|build)/)", at))}
    poms = {at: read_pom(text) for at, text in sorted(kept.items()) if at.lower().endswith("pom.xml")}
    by_name = {(pom.group, pom.artifact): pom for pom in poms.values()}
    out = []
    for at, pom in poms.items():
        module = _Module(at, folder_of(at), pom.artifact or "", pom.group)
        if pom.artifact and pom.packaging != "pom":
            for group, artifact in _packed(pom, by_name):
                if (group, artifact) in by_name:
                    module.uses.add(artifact)
                else:
                    module.ask_for(artifact)
        out.append(module)
    for at, text in sorted(kept.items()):
        if at not in poms:
            folder = folder_of(at)
            name = posixpath.basename(folder.rstrip("/")).removesuffix("!")
            out.append(_gradle(text, _Module(at, folder, name, gradle=True)))
    return out


def _packed(pom: Pom, by_name: dict[tuple, Pom]) -> list[tuple[str, str]]:
    """What a module and the parents of it among the inputs depend on, without what does not ship."""
    line = []
    while pom and pom not in line:
        line.append(pom)
        pom = by_name.get(pom.parent)
    managed = {}
    for each in reversed(line):
        managed.update(each.managed)
    return [name for each in line for name, scope in each.dependencies
            if (scope or managed.get(name) or "compile") in ("compile", "runtime")]


_CONFIGURATION = re.compile(r"(?<![\w.'\"])(?:implementation|api|compile|runtimeOnly|runtime)\b[ \t]*\(?\s*([^\n]*)")
# "group:name:version", or the three as arguments of their own.
_NOTATION = re.compile(r"""['"][^'":\s,]+(?::|['"]\s*,\s*['"])([^'":\s$,]+)(?::[^'"]*)?['"]""")
# A string is kept: it may hold what would open a comment ("**/*.jar", "https://").
_COMMENT = re.compile(r"""('(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?(?:\*/|\Z)""", re.S)


def _gradle(script: str, module: _Module) -> _Module:
    script = _without_constraints(_COMMENT.sub(lambda found: found[1] or "", script))
    module.uses = {name for path in re.findall(r"""\bproject\(\s*(?:path\s*[:=]\s*)?['"]([^'"\n]+)""", script)
                   if (name := path.rsplit(":", 1)[-1])}
    module.uses |= {path.rsplit(".", 1)[-1] for path in re.findall(r"\bprojects\.([\w.]+)", script)}
    module.for_all = bool(re.search(r"\b(subprojects|allprojects)\b", script))
    for stated in _CONFIGURATION.findall(script):
        if re.match(r"(platform|enforcedPlatform|project|projects|files|fileTree)\b", stated):
            continue
        named = _NOTATION.findall(stated) if stated[:1] in ("'", '"') else \
            re.findall(r"""\bname\s*[:=]\s*['"]([^'"$]+)""", stated) if re.match(r"group\s*[:=]", stated) else []
        for name in named:
            module.ask_for(name)
        module.others |= not named and bool(re.match(r"libs\.|kotlin\(|group\s*[:=]|['\"][^'\"\s:]+:", stated))
    return module


def _without_constraints(script: str) -> str:
    """The script without its ``constraints { }``: they say in which version something comes if it is asked for."""
    out, kept_to, depth, inside = [], 0, 0, False
    for found in re.finditer(r"\bconstraints\s*\{|[{}]", script):
        if inside:
            depth += -1 if found[0] == "}" else 1
            if not depth:
                inside, kept_to = False, found.end()
        elif len(found[0]) > 1:
            out.append(script[kept_to:found.start()])
            inside, depth, kept_to = True, 1, len(script)
    return "".join(out) + script[kept_to:]


# ---- npm ----

def npm(manifests: dict[str, object], locks: dict[str, set[str] | None], installed: dict[str, set[str]]) -> list[str]:
    """The folders of the package.json files whose dependencies no lock file and no node_modules states.
    ``manifests``: what each folder's holds. ``locks``: the packages a folder's lock file lists, None for one that
    could not be read (which has a warning of its own). ``installed``: those in a folder's node_modules."""
    own = {manifest["name"] for manifest in manifests.values()
           if isinstance(manifest, dict) and isinstance(manifest.get("name"), str)}
    left = []
    for folder, manifest in manifests.items():
        if not isinstance(manifest, dict) or _NO_PROJECTS_IN.search(folder + "/"):
            continue
        shipped = _from_registry(manifest, "dependencies") - own
        asks = shipped | _from_registry(manifest, "optionalDependencies", "devDependencies") - own
        if not asks or folder in locks or folder in installed:
            continue
        above = [folder[:cut.start()] for cut in re.finditer("/", folder)] + ([""] if folder else [])
        if not any(at in locks and (locks[at] is None or asks <= locks[at]
                                    or in_project(manifests.get(at), folder[len(at) + 1 if at else 0:]))
                   or (shipped or asks) <= installed.get(at, set()) for at in above):
            left.append(folder)
    return left


def _from_registry(manifest: dict, *kinds: str) -> set[str]:
    out = set()
    for kind in kinds:
        stated = manifest.get(kind)
        for name, spec in stated.items() if isinstance(stated, dict) else ():
            if not isinstance(spec, str):
                continue
            alias = re.match(r"npm:(@?[^@]+)", spec)
            if alias and not re.match(r"[\d^~<>=*]", alias[1]):
                out.add(alias[1])
            # A folder, a repository ("user/repo") or an address is not the registry's.
            elif alias or spec.startswith(("patch:", "catalog:")) or not re.search(r"[/:]", spec):
                out.add(name)
    return out


# ---- what is said of them ----

def first_few(found_at: list[str]) -> str:
    return ", ".join(found_at[:3]) + (f" and {len(found_at) - 3} more" if len(found_at) > 3 else "")


def warning(ecosystem: str, found_at: list[str]) -> str:
    listed = first_few(found_at)
    if ecosystem == "Java":
        return (f"Java build files found ({listed}) without the libraries they ask for: binwitness reads the jars that a "
                "build puts together, not what a pom.xml or build.gradle asks for, so these dependencies are not in this "
                "result; build the project (`mvn package`, `gradle build`) and scan the war or the jar with its "
                "libraries in it, or the folder the libraries are copied to (`mvn dependency:copy-dependencies`)")
    if ecosystem == "npm":
        return (f"package.json files found ({listed}) without a lock file or installed packages: binwitness reads the "
                "versions from package-lock.json, yarn.lock, pnpm-lock.yaml or node_modules, so these dependencies are "
                "not in this result; scan the project with the lock file it is built with (`npm install "
                "--package-lock-only` writes one)")
    if ecosystem == "Python":
        return (f"Python dependency files found ({listed}): they state no installed versions, which binwitness reads from "
                "lock files, pinned requirements and installed packages, so these dependencies are not in this result")
    return (f"{ecosystem} dependency files found ({listed}): binwitness reads Java, npm and Python packages only, so "
            f"{ecosystem} dependencies are not in this result")
