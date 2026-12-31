"""Projects among the inputs whose dependencies are not in the result, to be named rather than passed over.

A Java project states what it asks for in its pom.xml or build.gradle and has it in what its build makes; an npm
project states it in its package.json and has the versions in a lock file or in node_modules. binwitness reads the
second of each, so a project that came with the first alone would go unmentioned: a repository whose front end has a
lock file and whose back end was not built gave a result that looked complete.

What a build file asks for is looked for by artifactId among the jars that can be the project's. Where that is not
clear, a project counts as covered only by nearly all it asks for.
"""
from __future__ import annotations

import itertools
import posixpath
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from functools import cached_property, lru_cache

from binwitness.archive import BUILD_FILES, GRADLE_PROPERTIES, GRADLE_SCRIPTS, TAR_SUFFIXES, ZIP_SUFFIXES
from binwitness.dependencies import SHIPPED, Pom, containers, expand, read_pom
from binwitness.jar import split_name
from binwitness.npmtree import in_project
from binwitness.pypi import FOR_ANOTHER_USE, REQUIREMENTS_FOLDERS, folder_of_requirements, is_list, requirement_name
from binwitness.versions import maven_accepts, npm_accepts, npm_range, pypi_accepts
from binwitness.wording import beside, coded, first_few, said

_BUILT = ("target/", "build/")
# Used by the compiler or the developer; the build leaves them out of what it packs though no scope says so.
_BUILD_ONLY = {"lombok", "spring-boot-devtools", "spring-boot-configuration-processor", "mapstruct-processor"}
# Empty jars that bring others in; Spring Boot's plugins leave them out of what they pack.
_STARTER = "spring-boot-starter"
# What every one of them brings in. A project's own modules can be called after it as well.
_SPRING_BOOT = {"spring-boot", "spring-boot-autoconfigure"}
# Copies of packages, what is in an archive that lies in one, and test data.
_NO_PROJECTS_IN = re.compile(
    r"/(vendor|bower_components|site-packages|dist-packages|fixtures|__fixtures__|testdata|src/(test|it)|node_modules/[^!]+!)/", re.I)


def _is_a_copy(at: str) -> bool:
    """Whether a file is among copies of packages or test data. A folder called vendor does not make it one: a project or
    a delivery's wheels can be in it, and none is read from one that another package manager filled."""
    return bool(_NO_PROJECTS_IN.search(re.sub("/vendor(?=/)", "", at, flags=re.I)))


def nearest_first(locations: Iterable[str]) -> list[str]:
    """Those nearest the top first: a repository's own projects before the samples and test data further down."""
    return sorted(locations, key=lambda at: (at.count("/"), at))


def php(found_at: Iterable[str]) -> list[str]:
    """Of the files of PHP projects, those that Composer writes beside what it installed only where nothing above them
    tells of the project already: many are delivered without their composer.json."""
    found_at = list(found_at)
    written = {at: posixpath.dirname(posixpath.dirname(at)) for at in found_at if at.lower().endswith("/composer/installed.json")}
    told = {posixpath.dirname(at) for at in found_at if at not in written} | set(written.values())
    return [at for at in found_at if at not in written or told.isdisjoint(folders_above(posixpath.dirname(written[at])))]


# ---- Java ----

# A property of a file that is not there, or whatever is the newest.
_NO_VERSION = re.compile(r"[${}]|^(?:latest\.|LATEST$|RELEASE$)")


@dataclass
class _Module:
    file: str
    folder: str                                     # with its "/"; "" for a build file that is an input by itself
    name: str                                       # the artifactId; Gradle's default for it, the folder's name
    group: str | None = None                        # None where the tool does not write it into what it builds
    asks: set[str] = field(default_factory=set)     # artifactIds that the build packs, of no module of the inputs
    others: int = 0                                 # how much more it asks for, which cannot be looked for by name
    starters: set[str] = field(default_factory=set)
    versions: dict[str, str] = field(default_factory=dict)              # of the artifactIds, or the range of them that will do
    uses: set[tuple[str | None, str]] = field(default_factory=set)      # modules of the inputs: (group, artifactId or path)
    tool: str = "Maven"
    for_others: bool = False                        # what it asks for is all for modules below it

    def ask_for(self, artifact: str, version: str | None = None) -> None:
        if artifact.startswith(_STARTER):
            self.starters.add(artifact)
        elif artifact not in _BUILD_ONLY:
            self.asks.add(artifact)
            # "!!" makes it strict, with the one that is preferred after it.
            if version and not _NO_VERSION.search(version := version.partition("!!")[0]):
                self.versions.setdefault(artifact, version)

    @property
    def wants(self) -> int:
        return len(self.asks) + len(self.starters) + self.others

    def count_missing(self, left: set[str], has_spring_boot: bool, count: int, is_its_own: bool) -> int:
        """How much of what it asks for a place does not have that has ``count`` libraries, all but ``left`` of what can be
        looked for among them. The rest of them can be what has no name to look for: in a place of the project's own, or
        in one that has half of what it asks for. Starters come with Spring Boot itself."""
        rest = max(count - (len(self.asks) - len(left)), 0)
        starters = 0 if has_spring_boot else len(self.starters)
        if is_its_own:
            return len(left) + starters + max(self.others - rest, 0)
        has_half = 2 * (len(left) + starters + self.others) <= self.wants
        return len(left) + starters + (max(self.others - rest, 0) if has_half else self.others)

    def missing_from(self, there: dict[str, set[str | None]]) -> set[str]:
        """What it asks for that is not there, or in other versions than the one it asks for (None: which is not known)."""
        def is_it(name, version):
            wanted = self.versions.get(name)
            if wanted is None or version is None or version == wanted:
                return True
            # What follows may be a classifier, or the time a snapshot was made at.
            return version.startswith(wanted.removesuffix("-SNAPSHOT") + "-") if (inside := maven_accepts(wanted, version)) is None else inside
        return {name for name in self.asks if not any(is_it(name, version) for version in there.get(name, ()))}


@dataclass
class _Copy:
    """A jar where it was found."""
    at: str
    archive: str                    # the innermost archive it is in; "" for a file of a folder
    project: str | None             # the folder of the nearest build file above
    coordinate: tuple[str, str, str] | None
    shaded: dict[str, set[str | None]]      # the versions of the libraries unpacked into it
    is_a_module: bool = False       # of the inputs, by its name

    @cached_property
    def names(self) -> dict[str, str | None]:
        """The artifactIds it may be asked for by, with its version: sbt adds that of Scala to those of Scala's libraries."""
        if not self.coordinate:
            return _file_names(self.at)
        _, artifact, version = self.coordinate
        return dict.fromkeys((artifact, re.sub(r"_(?:2\.\d+|3)$", "", artifact)), version or None)

    @property
    def has_spring_boot(self) -> bool:
        """Whether it is a jar of Spring Boot's, or has one unpacked into it."""
        return not _SPRING_BOOT.isdisjoint(self.shaded) or not self.is_a_module and not (
            _SPRING_BOOT.isdisjoint(self.names) and _SPRING_BOOT.isdisjoint(_file_names(self.at)))


@dataclass
class _Lot:
    """The jars of one archive, or of none, that are under the same project."""
    archive: str
    project: str | None
    copies: list[_Copy] = field(default_factory=list)
    names: dict[str, set[str | None]] = field(default_factory=lambda: defaultdict(set))     # with the versions


class _Copies:
    """The jars where they were found, by what a module looks for them with: there can be thousands of each."""

    def __init__(self, jars: Iterable[tuple[list[str], tuple | None, list[tuple]]], modules: list[_Module], packed: dict[str, tuple]):
        self.folders = {module.folder for module in modules}
        self.packed = packed
        self.folders_of: dict[tuple, list[str]] = defaultdict(list)     # by the coordinates of the project
        for module in modules:
            self.folders_of[module.group, module.name].append(module.folder)
        self.lots: dict[tuple[str, str | None], _Lot] = {}
        self.of_archive: dict[str, list[_Lot]] = defaultdict(list)
        self.archives_named: dict[str, list[str]] = defaultdict(list)
        self.named: dict[str, list[_Copy]] = defaultdict(list)
        self.built: dict[str, list[_Copy]] = defaultdict(list)          # by project
        self.unpacking: list[_Copy] = []                                # those with libraries unpacked into them
        self.with_coordinates = set(packed)                             # where those are that say what they are
        self.archives_of: dict[tuple, list[str]] = defaultdict(list)
        for archive, (group, artifact, _) in packed.items():
            self.archives_of[group, artifact].append(archive)
        groups = {group for group, _ in self.folders_of}
        for locations, coordinate, embedded in jars:
            shaded = defaultdict(set)
            for _, artifact, version in embedded:
                shaded[artifact].add(version or None)
            for at in locations:
                copy = _Copy(at, self._archive_of(at), _project_of(at, self.folders), coordinate, shaded)
                copy.is_a_module = any((group, name) in self.folders_of for name in copy.names for group in (
                    {None, coordinate[0]} if coordinate else groups))
                self._add(copy)
        for archive in self.of_archive:
            for name in _file_names(archive) if archive else ():
                self.archives_named[name].append(archive)

    def _archive_of(self, at: str) -> str:
        """An application that was unpacked is one still, by the coordinates it has in it."""
        archive, folder = at.rpartition("!/")[0], at
        while self.packed and len(folder := folder[:max(folder.rfind("/"), 0)]) > len(archive):
            if folder in self.packed:
                return folder
        return archive

    def is_anothers(self, at: str, module: _Module) -> bool:
        """Whether what has the project's coordinates is nearer to another that has them too: in a copy of the repository."""
        return any(_shared(at, folder) > _shared(at, module.folder) for folder in self.folders_of[module.group, module.name])

    def _add(self, copy: _Copy) -> None:
        key = copy.archive, copy.project
        if key not in self.lots:
            self.lots[key] = _Lot(*key)
            self.of_archive[copy.archive].append(self.lots[key])
        self.lots[key].copies.append(copy)
        for name, version in (_file_names(copy.at) | copy.names).items():
            self.lots[key].names[name].add(version)
        for name in copy.names:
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


def java(files: dict[str, bytes], jars: Iterable[tuple[list[str], tuple | None, list[tuple]]],
         packed: dict[str, tuple] | None = None) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """The build files whose dependencies are not among the jars, with the artifactIds of these ("*" where they do not
    tell them all), and those that are taken for covered, with the artifactIds that are not there all the same: nothing
    says that the jars are of their build, which are nearly all that they ask for. ``jars``: (locations, coordinate,
    coordinates of the libraries unpacked into it) of each. ``packed``: the coordinates of applications that are no jars,
    by the archive or the folder they are."""
    modules = _modules(files)
    if not modules:
        return {}, {}
    copies = _Copies(jars, modules, packed or {})
    named = Counter(module.name for module in modules)
    known: dict[tuple, list[_Module]] = defaultdict(list)
    for module in modules:
        known[module.group, module.name].append(module)

    def folders_of(covered: set[str]) -> set[str]:
        # What a build packs has the modules it uses in it, under whatever file names.
        waiting = [module for module in modules if module.file in covered]
        while waiting:
            user = waiting.pop()
            found = [module for group, path in user.uses for module in _nearest(user, path, known[group, posixpath.basename(path)])
                     if module.file not in covered]
            covered |= {module.file for module in found}
            waiting += found
        there = [module for module in modules if module.file in covered]
        return {module.folder for module in there} | {module.folder for module in modules if module.for_others and any(
            other.tool == module.tool and other.folder.startswith(module.folder) for other in there)}

    built = {module.file for module in modules if _is_built(module, named, copies)
             or _is_all_there(module, named, copies, in_its_folder=True)}
    with_their_own = folders_of(set(built))
    covered = folders_of(built | {module.file for module in modules if module.file not in built and (
        _is_all_there(module, named, copies) or _is_all_there(module, named, copies, in_its_folder=True, in_any_version=True))})
    left, taken = {}, {}
    anywhere = defaultdict(set)
    for there in [lot.names for lot in copies.lots.values()] + [copy.shaded for copy in copies.unpacking]:
        for name, versions in there.items():
            anywhere[name] |= versions
    for module in modules:
        if module.wants and module.folder not in with_their_own:
            (taken if module.folder in covered else left).setdefault(module.folder, module)
    return ({module.file: module.asks | module.starters | ({"*"} if module.starters or module.others else set()) for module in left.values()},
            {module.file: module.missing_from(anywhere) for module in taken.values()})


def thin_jars(jars: Iterable[tuple[list[str], tuple | None, list[tuple], list[tuple[str, str]] | None]], files: dict[str, bytes],
              is_ours: Callable[[str], bool]) -> dict[str, set[str]]:
    """The jars of the deliverer's own that came without most of what their pom.xml asks for, with the artifactIds of it.
    ``jars``: as those of ``java``, with what one of the deliverer's own is shipped with, (groupId, artifactId) of each;
    None for any other. ``files``: the build files, for a jar whose project is there is spoken of by that."""
    jars = list(jars)
    own = [(locations, coordinate, needs) for locations, coordinate, _, needs in jars if needs is not None and coordinate]
    if not own:
        return {}
    projects, groups = {module.name for module in _modules(files)}, tuple(coordinate[0] for _, coordinate, _ in own)
    modules = {coordinate[:2] for _, coordinate, _ in own}
    # By the application that has them in it, "" for none: the names of the libraries, with _STARTER for Spring Boot itself,
    # and which of the deliverer's own jars it is made of.
    there, made_of, others = defaultdict(set), defaultdict(set), []
    for locations, coordinate, embedded, needs in jars:
        itself = ({coordinate[1]} if coordinate else set()).union(*map(_file_names, locations))
        inside = {artifact for _, artifact, _ in embedded}
        # One of the deliverer's own is not Spring Boot, whatever it is called.
        if not _SPRING_BOOT.isdisjoint(itself | inside if needs is None else {
                artifact for group, artifact, _ in embedded if coordinate is None or (group, artifact) != coordinate[:2]}):
            inside.add(_STARTER)
        for at in locations:
            applications = _applications(at)
            for place in applications or [""]:
                there[place] |= itself | inside if needs is None or applications else itself
            if needs is not None:
                there[at] |= inside
            for place in [*applications, at]:
                made_of[place] |= modules & {known[:2] for known in [*embedded, *([coordinate] if coordinate else [])]}
        if needs is None:
            others += [(at, coordinate is None) for at in locations]
    applications_of = defaultdict(list)
    for place, known in made_of.items():
        for module in known:
            applications_of[module].append(place)
    # Those of a folder are judged together, one that has libraries in it by itself.
    together: dict[tuple[str, str], dict[str, tuple[set[str], set[str]]]] = defaultdict(dict)
    for locations, coordinate, needs in own:
        asks = {name for group, name in needs if name not in _BUILD_ONLY and not is_ours(group)
                and not any(group == ours or group.startswith(ours + ".") for ours in groups)}
        shipped = there[""].union(*(there[place] for place in applications_of[coordinate[:2]]))
        missing = {name for name in asks if (_STARTER if name.startswith(_STARTER) else name) not in shipped}
        for at in locations if coordinate[1] not in projects else ():
            together[at[:at.rfind("/") + 1], at if there[at] else ""][at] = asks, missing
    out = {}
    for (folder, _), found in together.items():
        asked, missing = (set().union(*names) for names in zip(*found.values()))
        # What a build put together lacks what it was told to leave out, or what a parent says that the server has. Of jars
        # that somebody put beside one, those that do not say what they are can be what is missing, though not all that a
        # starter brings in.
        was_built = bool(_applications(folder))
        beside = sum((was_built or is_unnamed) and at.startswith(folder) and "!/" not in at[len(folder):] for at, is_unnamed in others)
        if 2 * len(missing) > len(asked) and (
                beside < len(missing) or not was_built and any(name.startswith(_STARTER) for name in missing)):
            out |= {at: missing for at, (_, missing) in found.items() if missing}
    return out


def _applications(at: str) -> list[str]:
    """The jars and web applications that something is in."""
    return [archive for archive in containers(at) if archive.lower().endswith((".jar", ".war", ".ear"))]


def _nearest(user: _Module, path: str, known: list[_Module]) -> list[_Module]:
    """Of the modules that one can mean, those of its own repository: where Gradle has a path for its default, else those
    with the most folders in common."""
    def rank(module):
        above = module.folder.removesuffix(f"{path}/")
        return above != module.folder and user.folder.startswith(above), _shared(user.folder, module.folder)
    nearest = max(map(rank, known), default=None)
    return [module for module in known if rank(module) == nearest]


def _shared(one: str, other: str) -> int:
    return posixpath.commonprefix([one, other]).rfind("/") + 1


def _is_built(module: _Module, named: Counter, copies: _Copies) -> bool:
    """Whether something that its build made is there, with what it asks for in it or beside it."""
    def may_be_for(project):
        return project is None or module.folder.startswith(project)

    def came_in(archive):
        return not archive or module.folder.startswith(archive + "!/")

    def has_its_name(project):
        # Nor is it known whose a file is that is named as two are.
        return may_be_for(project) and (named[module.name] == 1 or project == module.folder)

    built = [copy for project in copies.built if project == module.folder
             or (module.for_others or module.tool == "sbt") and project.startswith(module.folder) for copy in copies.built[project]]
    # A jar with the project's coordinates is its own wherever it is; one of its name could be another project's.
    own = built + [copy for copy in copies.named[module.name] if (
        module.group == copy.coordinate[0] and not copies.is_anothers(copy.at, module)
        if copy.coordinate and module.group else has_its_name(copy.project))]
    inside = [lot for copy in own for lot in copies.of_archive.get(copy.at, ())]
    inside += [lot for archive in copies.archives_of.get((module.group, module.name), ())
               for lot in copies.of_archive.get(archive, ()) if not copies.is_anothers(archive, module)]
    inside += [lot for archive in copies.archives_named[module.name] if archive not in copies.with_coordinates and not came_in(archive)
               for lot in copies.of_archive[archive] if has_its_name(lot.project)]
    libraries, beside = [], []
    for copy in own:
        # With the rest of the archive it is in; where the project is there too, with what is in and below its folder.
        folder = copy.at[:copy.at.rfind("/") + 1] if came_in(copy.archive) else ""
        beside += (others := copies.beside(copy, folder))
        libraries += [other for other in others if not folder or "lib/" in other.at[len(folder):]]
    if not module.wants:
        # It asks for modules of the inputs: it has them if anything is in there.
        return bool(inside or libraries) or any(copy.shaded for copy in own) or any(
            "/lib/" in copy.at[len(module.folder):] for copy in built)
    came_with = {name for lot in inside for name in lot.names.keys() & module.asks}
    for copy in own + beside:
        came_with |= module.asks & (copy.shaded.keys() | _file_names(copy.at).keys() | copy.names.keys())
    lots = {id(lot): lot for lot in inside}.values()
    # There can be very many.
    has_spring_boot = bool(module.starters) and any(copy.has_spring_boot for copy in itertools.chain(own, beside, *(lot.copies for lot in lots)))
    # What the build made is no library itself, but for those that it put in a folder of them.
    apart = {id(copy): copy for copy in beside + [copy for copy in own if "lib/" in copy.at[len(module.folder):]]}
    libraries = {id(copy) for copy in [copy for lot in lots for copy in lot.copies] + [*apart.values()] if not copy.is_a_module}
    count = len(libraries) + sum(len(copy.shaded) for copy in own + beside)
    return 2 * module.count_missing(module.asks - came_with, has_spring_boot, count, is_its_own=True) <= module.wants


def _is_all_there(module: _Module, named: Counter, copies: _Copies, in_its_folder: bool = False, in_any_version: bool = False) -> bool:
    """Whether nearly all of what it asks for is in one place, which is not another project's by its name. What is in its
    own folder can be the project's in whatever version."""
    # Everything is in the folder of a build file that is an input by itself, which says nothing.
    if not module.asks and not (in_its_folder and module.starters) or in_its_folder and not module.folder:
        return False

    def may_be_for(project):
        return project == module.folder or not in_its_folder and (project is None or module.folder.startswith(project))

    def missing_from(there):
        return module.asks - there.keys() if in_any_version else module.missing_from(there)

    # By the archive: what it does not have, whether Spring Boot is in it, and how many libraries are.
    places = {copy.at: (missing_from(copy.shaded), copy.has_spring_boot, len(copy.shaded)) for copy in copies.unpacking if may_be_for(copy.project)}
    for lot in copies.lots.values():
        if may_be_for(lot.project):
            left, has_spring_boot, count = places.get(lot.archive, (module.asks, False, 0))
            places[lot.archive] = (left & missing_from(lot.names), has_spring_boot or bool(module.starters) and any(
                copy.has_spring_boot for copy in lot.copies), count + sum(not copy.is_a_module for copy in lot.copies))
    return any(module.count_missing(*place, in_its_folder) <= module.wants // 5 and archive not in copies.with_coordinates and not (archive and any(
        named[name] and name != module.name for name in _file_names(archive))) for archive, place in places.items())


@lru_cache(maxsize=1 << 16)
def _file_names(at: str) -> dict[str, str | None]:
    """The artifactIds a file name can stand for: what is before anything that looks like a version, and that version."""
    name = posixpath.basename(at)
    ending = next((ending for ending in (*ZIP_SUFFIXES, *TAR_SUFFIXES) if name.lower().endswith(ending)), None)
    stem = name[:-len(ending)] if ending else split_name(name)[0]
    # Between the two there may be the version of Scala.
    return {stem: None} | {stem[:cut.start()]: re.sub(r"^(?:2\.\d+|3)-(?=\d)", "", stem[cut.end():]) if cut[0] == "_" else stem[cut.end():]
                           for cut in re.finditer(r"[-_.](?=v?\d)", stem)}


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

    def folder_name(at):
        return posixpath.basename(folder_of(at).rstrip("/")).removesuffix("!")

    folders = {folder_of(at) for at in files}
    # A build's output holds copies of build files.
    kept = {at: data.decode("utf-8", "replace") for at, data in files.items()
            if not any(folder_of(at)[:cut.start() + 1] in folders for cut in re.finditer(r"/(?=(target|build)/)", at))}
    poms = {at: read_pom(text) for at, text in sorted(kept.items()) if at.lower().endswith("pom.xml")}
    by_name = {(pom.group, pom.artifact): pom for pom in poms.values()}
    out = []
    for at, pom in poms.items():
        is_whole = _is_whole(kept[at], "project")
        module = _Module(at, folder_of(at), pom.artifact or ("" if is_whole else folder_name(at)), pom.group,
                         others=not is_whole, for_others=not is_whole and pom.packaging == "pom")
        if pom.artifact and pom.packaging != "pom":
            for (group, artifact), version in _packed(pom, by_name):
                if (group, artifact) in by_name:
                    module.uses.add((group, artifact))
                else:
                    module.ask_for(artifact, version)
        out.append(module)
    scripts = {at: _COMMENT.sub(lambda found: found[1] or "", text) for at, text in sorted(kept.items()) if at not in poms}
    builds = {folder_of(at) for at in scripts if posixpath.basename(at).lower() in BUILD_FILES}
    for at, text in scripts.items():
        folder, file = folder_of(at), posixpath.basename(at).lower()
        name = folder_name(at)
        if file == "build.sbt":
            out.append(_sbt(text, _Module(at, folder, name, tool="sbt")))
        elif file == "ivy.xml":
            out.append(_ivy(kept[at], _Module(at, folder, name, tool="Ivy")))
        # A settings.gradle can have each module's named as its folder.
        elif file in BUILD_FILES or folder not in builds and file in [name.lower() + ending for ending in GRADLE_SCRIPTS]:
            # What is nearer comes first: the script itself with those it applies, and the properties beside it.
            above = [folder] + [folder[:cut.end()] for cut in reversed([*re.finditer("/", folder[:-1])])] + ([""] if folder else [])
            stating = [applied := _with_applied(at, scripts)]
            stating += [scripts[path] for up in above for path in (up + name for name in (*_ROOT_SCRIPTS, GRADLE_PROPERTIES))
                        if path in scripts and path != at]
            out.append(_gradle(applied, _Module(at, folder, name, tool="Gradle"), _Variables(stating)))
    return out


_ROOT_SCRIPTS = ("build.gradle", "build.gradle.kts")


# apply from: "$rootDir/gradle/libs.gradle"; apply(from = "../libs.gradle.kts"); apply from: rootProject.file("libs.gradle")
_APPLIED = re.compile(r"""\bapply\s*\(?\s*from\s*[:=]\s*(?:[\w.]*\bfile\(\s*)?['"](?:\$(?:\{[^}'"\n]*\}|[\w.]+)/)?([^'"\n$:]+)['"]""")


def _with_applied(at: str, scripts: dict[str, str]) -> str:
    """A Gradle script with those of the inputs that it applies, and that these do."""
    taken = [at]
    for each in taken:
        for path in _APPLIED.findall(scripts[each]):
            # What it is relative to can be a variable: the module's folder or one above, the root's among them.
            folder = posixpath.dirname(at)
            above = [folder, *(folder[:cut.start()] for cut in reversed([*re.finditer("/", folder)])), ""]
            found = next((there for up in above if (there := posixpath.normpath(posixpath.join(up, path))) in scripts), None)
            if found and found not in taken:
                taken.append(found)
    return "\n".join(scripts[each] for each in taken)


def _packed(pom: Pom, by_name: dict[tuple, Pom]) -> list[tuple[tuple[str, str], str | None]]:
    """What a module and the parents of it among the inputs depend on, without what does not ship, and in which version."""
    line = []
    while pom and pom not in line:
        line.append(pom)
        pom = by_name.get(pom.parent)
    managed, versions, properties = {}, {}, {}
    for each in reversed(line):
        managed.update(each.managed)
        versions.update(each.managed_versions)
        properties.update(each.properties)
    return [(name, expand(version, properties) if (version := each.versions.get(name) or versions.get(name)) else None)
            for each in line for name, scope in each.dependencies
            if (scope or managed.get(name) or "compile") in SHIPPED]


# What a module is run with, by the end of the name (releaseImplementation), and what the plugins that pack libraries into
# the module's own jar call it.
_SHIPS = r"(?:\w*(?:[iI]mplementation|[aA]pi|[cC]ompile|[rR]untimeOnly|[rR]untime)|shade[dr]?|shadow|embed(?:ded)?|include|bundled?)"
_CONFIGURATION = re.compile(rf"""(?<![\w.:$'"-])(?:{_SHIPS}\b(?=[ \t]*[\w('"\[$])|(['"]){_SHIPS}\1(?=\s*\()|(add\s*\(\s*)(['"]){_SHIPS}\3\s*,)""")
_NOT_SHIPPED = re.compile(r"test|jmh|bench|debug|docs?(?![a-z])|samples?|examples?|compileOnly|provided", re.I)
_DEPENDENCIES = re.compile(r"(?<![\w$])dependencies\s*\{")
# After a comma a statement goes on in the next line.
_STATEMENT = re.compile(r"""'[^'\n]*'|"[^"\n]*"|,\s*|[(\[{]|[)\]}]|[\n;]""")
# The module's own or the build tool's, and what only says in which version something comes if it is asked for.
_NO_LIBRARY = re.compile(
    r"(?<![\w.$])(?:\w+\s*\.\s*){0,8}(?:(?:enforcedP|p)latform|testFixtures|project|files|fileTree|dependency|gradleApi|gradleTestKit|gradleKotlinDsl|"
    r"localGroovy|npm)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)"
    r"|(?<![\w.$])(?:(?:projects|sourceSets|configurations)\b[\w.]*|(?:rootP|p)roject\b(?!\s*\.))")
_ARGUMENT = re.compile(r"""(?P<key>\w+)\s*[:=]\s*(?:(?P<value>'[^'\n]*'|"[^"\n]*")|(?P<given>[\w.$]+))?|(?P<text>'[^'\n]*'|"[^"\n]*")"""
                       r"""|\+\s*(?:'[^'\n]*'|"[^"\n]*"|(?P<added>[\w.$]+))|(?<![\w.$])(?P<variable>[A-Za-z_][\w.$]*)""")
_COORDINATE = re.compile(r"[^:\s]+:([^:\s$@]+)(?::([^:@]*).*)?$|[^:\s]+:([^:\s$@]+)@")
# Outside of "dependencies {", where other things can be named like a configuration.
_IS_LIBRARY = re.compile(r"""[\s(\[]*(?:libs\.|kotlin\(|group\s*[:=]|['"][^'"\s:]+:)""")
_BRACE = re.compile(r"[{}]")
_CLOSURE = re.compile(r"(?<!\$)\{")
# A string is kept: it may hold what would open a comment ("**/*.jar", "https://").
_COMMENT = re.compile(r"""('(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?(?:\*/|\Z)""", re.S)


# What a constraint says is in which version something comes if it is asked for.
_CONSTRAINTS = re.compile(r"\bconstraints\s*\{")
# logVersion = "1.0", ext.logVersion = "1.0", val logVersion: String by extra("1.0"), set("logVersion", "1.0"),
# extra["logVersion"] = "1.0", versions = [log: "1.0"]; logVersion=1.0 in a gradle.properties.
_GIVEN = re.compile(r"""(?:\bset\(\s*|\bextra\[)['"]([\w.-]+)['"](?:\s*,\s*|\]\s*=\s*)['"]([^'"$\n]*)['"]"""
                    r"""|(?<![\w.$'"-])([A-Za-z_][\w.]*)\s*(?::\s*String\s*)?(?:=|by\s+extra\()\s*(?:['"]([^'"$\n]*)['"]|\[([^][]*)\])""")
_ENTRY = re.compile(r"""(?<![\w.-])(?:([\w.-]+)|['"]([\w.-]+)['"])\s*:\s*['"]([^'"$\n]*)['"]""")
_PROPERTY = re.compile(r"(?m)^[ \t]*([\w.-]+)[ \t]*[=:][ \t]*(\S+)[ \t]*\r?$")
_OF_PROJECT = re.compile(r"^(?:(?:rootProject|project|ext|extra)\s*\.\s*)+")
_USED = re.compile(r"""\$\{([^{}]*)\}|\$([A-Za-z_]\w*(?:\.\w+)*)""")
_BY_NAME = re.compile(r"""(?:(?:\w+\s*\.\s*){0,8}(?:property|findProperty|get)\(|(?:\w+\s*\.\s*){0,8}(?:extra|ext|properties)\[)\s*['"]([\w.-]+)['"]\s*[\])]""")


class _Variables:
    """What the variables of a Gradle script stand for. ``stating``: the files that say so, the nearest first."""

    def __init__(self, stating: list[str]):
        self.stating = stating

    @cached_property
    def values(self) -> list[dict[str, set[str]]]:
        out = []
        for text in self.stating:
            given = defaultdict(set)
            for by_name, value, name, plain, entries in _GIVEN.findall(text):
                name = by_name or _OF_PROJECT.sub("", name)
                if entries:
                    for key, quoted, of_entry in _ENTRY.findall(entries):
                        given[f"{name}.{key or quoted}"].add(of_entry)
                else:
                    given[name].add(value or plain)
            for name, value in _PROPERTY.findall(text):
                if value[0] not in "'\"[({":
                    given[name].add(value)
            out.append(given)
        return out

    def of(self, stated: str) -> str | None:
        """What an expression stands for, None if that is not known, or not the same everywhere in the nearest file."""
        name = found[1] if (found := _BY_NAME.fullmatch(stated.strip())) else _OF_PROJECT.sub("", stated.strip())
        nearest = next((given[name] for given in self.values if name in given), ())
        return next(iter(nearest)) if len(nearest) == 1 else None

    def fill_in(self, text: str) -> str:
        return _USED.sub(lambda used: self.of(used[1] or used[2] or "") or used[0], text)
# What one build file states for modules below it; "}.each {" goes on with those a condition left.
_FOR_MODULES = re.compile(r"\b(?:subprojects|allprojects|configure\s*\(|project\s*\(\s*['\"]:)[^\n{;]*\{|\}\s*\.\s*\w+\s*\{")


def _gradle(script: str, module: _Module, variables: _Variables) -> _Module:
    script, constraints = _apart(variables.fill_in(script), _CONSTRAINTS)
    paths = [path.replace(":", "/") for path in re.findall(r"""\bproject\(\s*(?:path\s*[:=]\s*)?['"]([^'"\n]+)""", script)]
    for accessor in re.findall(r"\bprojects\.([\w.]+)", script):
        path = accessor.replace(".", "/")
        paths += [path, re.sub(r"(?<=[a-z0-9])[A-Z]", lambda capital: "-" + capital[0].lower(), path)]
    module.uses = {(None, path.strip("/")) for path in paths if path.strip("/")}
    own, for_modules = _apart(script, _FOR_MODULES)
    _take_configurations(own, module, variables)
    asks_itself = module.wants
    _take_configurations(for_modules, module, variables)
    module.for_others = bool(for_modules) and not asks_itself
    constrained = _Module(module.file, module.folder, module.name)
    _take_configurations(constraints, constrained, variables)
    module.versions = {**constrained.versions, **module.versions}
    return module


def _take_configurations(script: str, module: _Module, variables: _Variables) -> None:
    elsewhere, dependencies = _apart(script, _DEPENDENCIES)
    for stated in [*_stated(dependencies), *filter(_IS_LIBRARY.match, _stated(elsewhere))]:
        _take_libraries(stated, module, variables)


def _stated(script: str) -> Iterable[str]:
    """What each configuration that ships is given: what is in its brackets, else the rest of the line."""
    at = 0
    while found := _CONFIGURATION.search(script, at):
        at, depth, in_brackets = len(script), int(bool(found[2])), bool(found[2]) or script[found.end():].lstrip(" \t")[:1] == "("
        for part in _STATEMENT.finditer(script, found.end()):
            if part[0] in "([" or part[0] == "{" and depth:
                depth += 1
            elif part[0] in ")]}":
                depth -= 1
            elif part[0] not in "{\n;" or depth:
                continue
            if depth < 0 or not depth and (in_brackets or part[0] in "{\n;"):
                at = part.start()
                break
        if not _NOT_SHIPPED.search(found[0]):
            yield script[found.end():at]


def _take_libraries(stated: str, module: _Module, variables: _Variables) -> None:
    named, texts, others = [], [], 0
    for part in _ARGUMENT.finditer(_NO_LIBRARY.sub("", _apart(stated, _CLOSURE)[0])):
        value = (part["value"] or part["text"] or "").strip("'\"")
        if part["key"] == "name":
            named.append((value, None))
        elif part["key"] == "version" and named:
            named[-1] = named[-1][0], value or variables.of(part["given"] or "")
        elif part["text"]:
            texts.append(value)
        elif part["added"] and texts and texts[-1].endswith(":"):
            texts[-1] += variables.of(part["added"]) or "$"
        others += bool(part["variable"])
    if len(texts) > 1 and not others and not any(":" in text for text in texts):
        named.append((texts[1], *texts[2:3], None)[:2])
        texts = []
    for text in texts:
        if found := _COORDINATE.match(text):
            named.append((found[1] or found[3], found[2]))
        else:
            others += "$" in text or ":" in text
    for name, version in named:
        if name and "$" not in name:
            module.ask_for(name, version)
        else:
            others += 1
    module.others += others


# "group" %% "name" % "version" % "scope"
_OF_SBT = re.compile(r"""['"][\w.-]+['"]\s*%{1,3}\s*['"]([\w.-]+)['"](?:\s*%\s*([^\s%,()]+)(?:\s*%\s*['"]?([\w,>-]+))?)?""")


def _is_whole(xml: str, tag: str) -> bool:
    """Whether an XML file has the end of what it is, so that nothing of it is missing."""
    return bool(re.search(rf"</(?:[\w.-]+:)?{tag}\s*>|<{tag}(?:\s[^<>]*)?/>", re.sub(r"(?s)<!--.*?(?:-->|\Z)", "", xml)))


def _ivy(stated: str, module: _Module) -> _Module:
    # conf="compile->default" has the character that ends a tag.
    for tag in re.findall(r"""<dependency\s(?:"[^"]*"|'[^']*'|[^>"'])*""", re.sub(r"(?s)<!--.*?-->", "", stated)):
        says = {name: quoted[1:-1] for name, quoted in re.findall(r"""([\w:]+)\s*=\s*("[^"]*"|'[^']*')""", tag)}
        if says.get("name") and not re.match(r"test|provided", says.get("conf", ""), re.I):
            module.ask_for(says["name"], says.get("rev"))
    module.others += not _is_whole(stated, "ivy-module")
    return module


def _sbt(script: str, module: _Module) -> _Module:
    """One file states what all the modules below it ask for."""
    for name, version, scope in _OF_SBT.findall(script):
        if not re.match(r"test|it\b|provided", scope, re.I):
            module.ask_for(name, version.strip("'\"") if version[:1] in ("'", '"') else None)
    module.others += not module.asks and "libraryDependencies" in script
    return module


def _apart(script: str, opening: re.Pattern) -> tuple[str, str]:
    """The script without the blocks that ``opening`` opens, and what is in them."""
    without, inside, kept_to = [], [], 0
    while block := opening.search(script, kept_to):
        depth, end = 1, len(script)
        for brace in _BRACE.finditer(script, block.end()):
            depth += 1 if brace[0] == "{" else -1
            if not depth:
                end = brace.start()
                break
        without.append(script[kept_to:block.start()])
        inside.append(script[block.end():end])
        # From the "}" on, which the next one may begin with.
        kept_to = end
    return "".join(without) + script[kept_to:], "\n".join(inside)


# ---- npm ----

def npm(manifests: dict[str, object], locks: dict[str, dict[str, set] | None], installed: dict[str, dict[str, set]],
        named: dict[str, set[str]], also_in: Callable[[str], set[str]],
        set_in: Callable[[str, str], set[str]], own_to: Callable[[str], dict[str, set[str] | None]], packed: Collection[str]
        ) -> tuple[list[str], list[str], list[str], dict[str, dict[str, str | None]], dict[str, dict[str, str | None]]]:
    """The folders of the package.json files whose dependencies no lock file and no node_modules states, of those that
    only one of another folder does, and of the ones among these that nothing says a lock file is for: it has all they
    ask for. Of all but the first, what they cannot do without and neither has; and, of those with a lock file that could
    not be read, what they ask for and is nowhere else. ``manifests``: what each folder's holds.
    ``locks``: the packages a folder's lock file lists and their versions, None for one that could not be read (which has
    a warning of its own). ``installed``: those in a folder's node_modules. ``named``: the folders of the projects a
    folder's lock file is for, where it says so. ``also_in``: the names that a folder's lock file or node_modules has
    something else under. ``set_in``: those that a folder's project sets the version of for that of another. ``own_to``: see :func:`names_of`,
    for the project of a folder, with the versions of the packages that lie in it in archives of their own; ``packed``:
    the folders of these."""
    # Not only by a lock file above them: Rush keeps its own in common/config/rush.
    named_anywhere = set().union(*named.values())
    left, elsewhere, taken, missing, unread_for = [], [], [], {}, {}

    def note_what_is_not_there(folder: str, above: list[str], needed: dict[str, str | None], asks: dict[str, str | None]) -> None:
        reached = {folder, *(at for at, projects in named.items() if folder in projects), *above}
        # Node looks in the folders above, and nobody for a lock file there who has one, unless it is said to be for the project.
        lock_in = {at: locks[at] for at in reached & locks.keys() if at == folder or folder not in locks or folder in named.get(at, ())
                   or in_project(manifests.get(at), folder[len(at) + 1 if at else 0:])}

        def has(at: str, name: str, wanted: str | None) -> bool:
            stated = [held[at] for held in (lock_in, installed) if name in (held.get(at) or ())]
            # A lock file may be from before it asked for this version.
            return any(_all_in(names, {name: wanted}, set_in(at, folder)) for names in stated) if stated else (
                at in lock_in or at in installed) and name in also_in(at)
        one_unread = None in lock_in.values()
        if gone := {name: wanted for name, wanted in (asks if one_unread else needed).items() if not any(has(at, name, wanted) for at in reached)}:
            (unread_for if one_unread else missing)[folder] = gone

    for folder, manifest in manifests.items():
        if not isinstance(manifest, dict | None) or _NO_PROJECTS_IN.search(folder + "/") and (
                _is_a_copy(folder + "/") or folder not in locks and folder not in installed):
            continue
        unread, own = manifest is None, own_to(folder)      # what one asks for that is not read is not known: it may be anything
        shipped = _shipped(manifest or {}, own)
        # One that is optional is so for npm, wherever else it is named.
        needed = {name: wanted for name, wanted in shipped.items() if name not in _asked_for(manifest or {}, own, "optionalDependencies")}
        # A published package still says what it is developed with, which nobody gets.
        asks = needed if folder in packed else asked_by_npm(manifest or {}, own)
        if not asks and not unread:
            continue

        above = [folder[:cut.start()] for cut in re.finditer("/", folder)] + ([""] if folder else [])
        if folder in locks or folder in installed:
            note_what_is_not_there(folder, above, needed, asks)
            continue

        has_all = [at for at in above if asks and _all_in(installed.get(at), shipped or asks, set_in(at, folder))]
        is_covered = folder in named_anywhere or any(
            at in locks and locks[at] is None or (at in locks or at in has_all) and in_project(manifests.get(at), folder[len(at) + 1 if at else 0:])
            for at in above)
        # Nothing says that it is a project of its own, nor whose it is: it is that one's if it can be.
        if not is_covered and (has_all or asks and any(_all_in(locks.get(at), asks) for at in above)):
            taken.append(folder)
            is_covered = True
        (elsewhere if is_covered else left).append(folder)
        if is_covered:
            note_what_is_not_there(folder, above, needed, asks)
    return left, elsewhere, taken, missing, unread_for


# .yarn/cache/ms-npm-2.1.3-81ff3cfac1-aa92de6080.zip/node_modules/ms/, .yarn/unplugged/ms-npm-2.1.3-81ff3cfac1/node_modules/ms/
_YARNS_OWN = re.compile(r"(?:^|/)\.yarn/(?:cache/[^/]+\.zip!|unplugged/[^/]+)$", re.I)
# Where Electron's packers put the files of an app.asar that have to be files.
_BESIDE_AN_ASAR = re.compile(r"(?<=\.asar)\.unpacked(?=/|$)", re.I)
# A node_modules that is one archive, as VS Code's is.
_ARCHIVE_OF_THEM = re.compile(r"(?<![^/])node_modules\.asar!(?=/)", re.I)


def as_a_folder(location: str) -> str:
    """Where a file would be if the node_modules that it is in were a folder."""
    return _ARCHIVE_OF_THEM.sub("node_modules", location)


def folder_installed_for(copy: str) -> str:
    """The folder of the project that an installed package is there for, by where it is: that of the node_modules, or of
    what Yarn has instead."""
    return _BESIDE_AN_ASAR.sub("!", _YARNS_OWN.sub("", as_a_folder(copy).partition("/node_modules/")[0]))


def asks_for_no_more(manifest: object, project: dict) -> bool:
    """Whether the package.json of a package asks for nothing to run that the project of it does not ask for as well."""
    def asked(of: dict) -> dict[str, object]:
        return {name: wanted for kind in ("dependencies", "optionalDependencies") if isinstance(of.get(kind), dict) for name, wanted in of[kind].items()}
    there = asked(project)
    # What takes the place of these when it is packed is the version that the repository has.
    return isinstance(manifest, dict) and all(name in there and (there[name] == wanted or str(there[name]).startswith(("workspace:", "catalog:")))
                                              for name, wanted in asked(manifest).items())


def names_of(manifests: Iterable[object]) -> dict[str, set[str] | None]:
    """The names of projects, each for any version: what asks for one of them gets the project."""
    return {manifest["name"]: None for manifest in manifests if isinstance(manifest, dict) and isinstance(manifest.get("name"), str)}


def asked_by_npm(manifest: dict, own: dict[str, set[str] | None]) -> dict[str, str | None]:
    """What a package.json asks for of others than the inputs' own projects, and in which range; None for what it takes
    from an address."""
    return {**_asked_for(manifest, own, "devDependencies", "optionalDependencies"), **_shipped(manifest, own)}


def _shipped(manifest: dict, own: dict[str, set[str] | None]) -> dict[str, str | None]:
    """What it asks for to run. In the range that it is developed with as well: of the two, yarn takes that one."""
    developed = _asked_for(manifest, own, "devDependencies")
    return {name: _either([wanted, developed.get(name, wanted)]) for name, wanted in _asked_for(manifest, own, "dependencies").items()}


def _either(ranges: list[str | None]) -> str | None:
    if None in ranges:
        return None
    return ranges[0] if len(set(ranges)) == 1 else " || ".join(dict.fromkeys(map(npm_range, ranges)))


def _all_in(there: dict[str, set] | None, asks: dict[str, str | None], in_any_version: Collection[str] = ()) -> bool:
    """Whether all that is asked for is there, in a version that is asked for as far as this can be told."""
    return bool(there) and all(name in there and (name in in_any_version or any(
        npm_accepts(wanted, version or "") is not False for version in there[name])) for name, wanted in asks.items())


# A folder or an archive beside the project, as npm tells it from "user/repo" on GitHub.
_BESIDE_IT = re.compile(r"(?:file|link|portal|workspace|exec):|[./\\]|~[/\\]|[a-z]:[/\\]|[^/:#]*/[^/:#]*/[^:]*$", re.I)


def _asked_for(manifest: dict, own: dict[str, set[str] | None], *kinds: str) -> dict[str, str | None]:
    asked = {}
    for kind in kinds:
        stated = manifest.get(kind)
        for name, spec in stated.items() if isinstance(stated, dict) else ():
            if not isinstance(spec, str):
                continue
            alias = re.match(r"npm:(@?[^@]+)", spec)
            if alias and not re.match(r"[\d^~<>=*]", alias[1]):
                asked[name] = alias[1], spec
            elif alias or spec.startswith(("patch:", "catalog:")) or not re.search(r"[/:]", spec):
                asked[name] = name, spec
            # A repository, or an address of an archive: which version that is, and what it brings, is only told there.
            elif not _BESIDE_IT.match(spec):
                asked[name] = name, None
    ranges = defaultdict(list)
    for name, spec in asked.values():
        ranges[name].append(spec)
    # Under another name it can be there in another version as well.
    out = {name: _either(specs) for name, specs in ranges.items()}
    return {name: spec for name, spec in out.items() if name not in own or own[name] is not None and all(
        npm_accepts(spec, version) is False for version in own[name])}


# ---- Python ----

# In an environment that nothing was installed into yet.
_INSTALLERS_OWN = {"pip", "setuptools", "wheel", "distribute", "pkg-resources"}


class Environment(dict[str, set[str]]):
    """The packages of an environment, each with its versions; whether it is of the project in whose folder it is; and
    whether it is no environment yet, but packages in archives in a folder below that."""

    def __init__(self, packages: dict[str, set[str]], is_the_folders: bool, is_to_install: bool = False):
        super().__init__(packages)
        self.is_the_folders = is_the_folders
        self.is_to_install = is_to_install


def python(asks: dict[str, tuple[str | None, dict[str, str | None] | None]], locks: dict[str, dict[str, set[str]] | None],
           lists: dict[str, dict[str, set[str]]], installed: dict[str, list[Environment]],
           locked_for: dict[str, set[str]], also_in: Callable[[str], set[str]], set_in: Callable[[str], set[str]],
           of_some: Collection[str] = ()
           ) -> tuple[list[str], list[str], list[str], dict[str, dict[str, str | None]], dict[str, dict[str, str | None]]]:
    """The project files whose dependencies no file states the versions of, those that only one of another folder does,
    and the ones among these that nothing says the lock file or the environment is for: it has all they ask for. Of
    those that have a lock file, or anything else of their own, what they cannot do without and it does not have in a version
    that they accept; the same of those whose lock file could not be read.
    ``asks``: the name of the project of each and the packages that it cannot do without, with the range of each, None
    where it does not tell. ``locks`` and ``lists``: what each lock file and each requirements file names, those it takes
    in included, with the versions it states; None for a lock file that could not be read, which has a warning of its own.
    ``installed``: what each environment of a folder has. ``locked_for``: the folders of the projects that lock files say
    they have the packages of, with these. ``also_in``: the names that a lock file has something else under. ``set_in``:
    those whose version is set for it, whatever the project asks for. ``of_some``: the project files that ask only for what
    some systems get, of which any other may not be there."""
    left, elsewhere, taken, missing, unread_for = [], [], [], {}, {}
    locks_in: dict[str, list[tuple[str, dict[str, set[str]] | None]]] = defaultdict(list)
    for lock, names in locks.items():
        locks_in[posixpath.dirname(lock)].append((lock, names))

    def has_any(folder: str) -> bool:
        return any(names.keys() - _INSTALLERS_OWN for names in installed.get(folder, ()) if not names.is_to_install)

    def has_all(there: dict[str, set[str]] | None, wanted: dict[str, str | None]) -> bool:
        return there is not None and all(has_python(there, name, asked) for name, asked in wanted.items())

    def note_what_is_not_there(at: str, folder: str, wanted: dict[str, str | None] | None, own: Collection[str]) -> None:
        """What none of the project's own lock files has, nor anything else in its folder."""
        def has(lock: str, name: str, asked: str | None) -> bool:
            return has_python(locks[lock], name, asked) or name in set_in(lock) if name in locks[lock] else name in also_in(lock)
        beside = [*(names for listing, names in lists.items() if _is_beside(folder, listing)),
                  *(names for names in installed.get(folder, ()) if not names.is_to_install or asks[at][0] in names)]
        if gone := {name: asked for name, asked in (wanted or {}).items() if not any(locks[lock] is not None and has(lock, name, asked) for lock in own)
                    and not any(has_all(names, {name: asked}) for names in beside)}:
            (unread_for if any(locks[lock] is None for lock in own) else missing)[at] = gone

    for at, (itself, wanted) in asks.items():
        folder, name = posixpath.dirname(at), posixpath.basename(at).lower()
        if wanted is not None and not wanted:
            continue
        if at in of_some:
            around = ([*(names for _, names in locks_in[up] if names), *(names for listing, names in lists.items() if _is_beside(up, listing)),
                       *installed.get(up, ())] for up in folders_above(folder))
            wanted = next(({name: wanted[name] for name in found} for names in around if (found := wanted.keys() & set().union(*names))), wanted)
        own_locks = [lock for lock, _ in locks_in[folder]
                     if name == ("pipfile" if posixpath.basename(lock).lower() == "pipfile.lock" else "pyproject.toml")]
        if own_locks or any(names is None or wanted is None for _, names in locks_in[folder]):
            note_what_is_not_there(at, folder, wanted, own_locks or [lock for lock, names in locks_in[folder] if names is None])
            continue
        # It is the project of these, and not the environment that another tool makes in the same folder.
        if folder in locked_for and name in ("pyproject.toml", "setup.py", "setup.cfg"):
            elsewhere.append(at)
            note_what_is_not_there(at, folder, wanted, locked_for[folder])
            continue
        beside = {listing: names for listing, names in lists.items() if _is_beside(folder, listing)}
        if wanted is None:
            # Nothing says what is missing: what is there is taken for it, unless it is for something else.
            if has_any(folder) or any(
                    names and not FOR_ANOTHER_USE.search(listing.removeprefix(folder)) for listing, names in beside.items()):
                continue
            is_covered = any(any(itself in names for names in installed.get(up, ())) or up.endswith(">") and has_any(up)
                             for up in folders_above(folder)[1:])
            (elsewhere if is_covered else left).append(at)
            continue
        # What is its own is so in whatever version. pip-compile leaves out what installs packages itself, and says so.
        listed = (wanted.keys() - _INSTALLERS_OWN or wanted.keys()) <= set().union(*beside.values(), *(names for _, names in locks_in[folder]))
        environments_with_all = [names for names in installed.get(folder, ()) if (
            wanted.keys() <= names.keys() if names.is_the_folders or itself in names else has_all(names, wanted))]
        above = folders_above(folder)[1:]
        if listed or environments_with_all:
            if not listed and not any(names.is_the_folders or itself in names for names in environments_with_all):
                elsewhere.append(at)
                taken.append(at)
            else:
                note_what_is_not_there(at, folder, wanted, [lock for lock, _ in locks_in[folder]])
            continue
        if holding := [(up, names) for up in above for names in installed.get(up, ()) if has_all(names, wanted)
                       or itself in names and wanted.keys() <= names.keys()]:
            elsewhere.append(at)
            # An image is one machine, whose environment is anybody's in it, unless it is an application's there.
            if not any(itself in names or up.endswith(">") and names.is_the_folders for up, names in holding):
                taken.append(at)
        elif any(has_all(names, wanted) for up in above for _, names in locks_in[up]):
            elsewhere.append(at)
            taken.append(at)
        else:
            left.append(at)
    return left, elsewhere, taken, missing, unread_for


def has_python(there: dict[str, set[str]], name: str, asked: str | None) -> bool:
    """Whether a package of Python is there, in a version that is asked for as far as this can be told."""
    return name in there and (not there[name] or any(pypi_accepts(asked, version) is not False for version in there[name]))


def wheels(asks: dict[str, dict[str, str | None]], stated: dict[str, dict[str, set[str]]],
           installed: dict[str, list[dict[str, set[str]]]], own: set[str]) -> dict[str, dict[str, str | None]]:
    """What the wheels among the inputs cannot do without and nothing has, neither beside them nor above. ``asks``: by
    where an installed package says it, a wheel's or not. ``stated``: what every file names. ``installed``: see
    :func:`python`."""
    by_folder: dict[str, list[dict[str, set[str]]]] = defaultdict(list)
    for at, names in stated.items():
        by_folder[posixpath.dirname(at)].append(names)
    missing = {}
    for at, wanted in asks.items():
        if re.search(r"\.whl!/[^/]+/[^/]+$", at, re.I) and not _is_a_copy(at):
            there = [names for up in folders_above(project_folder(at)) for names in (*by_folder.get(up, ()), *installed.get(up, ()))]
            if gone := {name: asked for name, asked in wanted.items() if name not in own and not any(has_python(names, name, asked) for names in there)}:
                missing[at] = gone
    return missing


# Requirements of what is done with a project, by the folder that they are in.
_FOR_ANOTHER_USE = re.compile(r"/(?:docs?|tests?|testing)/", re.I)


def lists_what_is_used(listing: str) -> bool:
    """Whether a requirements file may be of what a project is delivered with, by its place and its name."""
    name = posixpath.basename(listing)
    return not (_is_a_copy(listing) or _FOR_ANOTHER_USE.search(listing) or FOR_ANOTHER_USE.search(name) or "constraint" in name.lower())


def lists(brought: dict[str, dict[str, str | None]], together: dict[str, list[str]], stated: dict[str, dict[str, set[str]]],
          installed: dict[str, list[dict[str, set[str]]]], own: Collection[str]) -> dict[str, dict[str, str | None]]:
    """What the packages of the requirements files bring in and nothing has, neither beside them nor above. ``brought``: by
    file. ``together``: the files that each is installed with. For the others see :func:`wheels`."""
    by_folder: dict[str, list[dict[str, set[str]]]] = defaultdict(list)
    for at, names in stated.items():
        by_folder[listed_for(at)].append(names)
    missing = {}
    for at, wanted in brought.items():
        with_it = {name for file in (at, *together[at]) for name in stated.get(file, ())} | _INSTALLERS_OWN | set(own)
        there = [names for up in folders_above(listed_for(at)) for names in (*by_folder.get(up, ()), *installed.get(up, ()))]
        if gone := {name: asked for name, asked in wanted.items() if name not in with_it and not any(has_python(names, name, asked) for names in there)}:
            missing[at] = gone
    return missing


def _is_beside(folder: str, listing: str) -> bool:
    return folder in (posixpath.dirname(listing), _above_requirements(listing))


def _above_requirements(listing: str) -> str | None:
    """The folder that has the folder of requirements which the file is in."""
    parts = listing.split("/")
    at = folder_of_requirements(parts)
    return None if at is None else "/".join(parts[:at])


def folders_above(folder: str) -> list[str]:
    """The folder itself first."""
    folders = [folder]
    while (above := posixpath.dirname(folders[-1])) != folders[-1]:
        folders.append(above)
    return folders


_ENVIRONMENT = re.compile(r"/(?:lib|lib64|Lib)/(?:[^/]+/)?(?:site-packages|dist-packages)(?:/|$)")
_SYSTEM = re.compile(r"/usr(?:/local)?$")
# How an environment is named that was made for the folder it is in. One of another name may be an application there.
_MADE_FOR_THE_FOLDER = re.compile(r"^\.|env|python", re.I)


def environments(packages: Iterable[tuple[str, str, str]], projects: Collection[str] = ()) -> dict[str, list[Environment]]:
    """What each environment of a project's folder has, from the installed packages, their versions and where they are. One
    may see those of the system as well, and never those of another. A folder of packages in archives is also there for the
    project that it is in the folder of (``projects``: all of these), or beside."""
    found: dict[str, dict[str | None, dict[str, set[str]]]] = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))
    to_install: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for name, version, at in packages:
        if _PUBLISHED.search(at) and (folder := project_folder(at)) not in projects:
            to_install[next((up for up in folders_above(folder) if up in projects), posixpath.dirname(folder))][name].add(version)
        inside = _ENVIRONMENT.search(posixpath.dirname(at))
        whose = at[:inside.start()] if inside else None
        found[project_folder(at)]["the system" if whose is not None and _SYSTEM.search(whose) else whose][name].add(version)
    # Its own copy of a package comes before that of the system.
    out = {folder: [Environment({**of_folder.get("the system", {}), **names}, whose in (None, "the system") or bool(
        _MADE_FOR_THE_FOLDER.search(posixpath.basename(whose)))) for whose, names in of_folder.items()] for folder, of_folder in found.items()}
    for folder, names in to_install.items():
        out.setdefault(folder, []).append(Environment(names, False, is_to_install=True))
    return out


# What says which package it is in the archive that a registry has it in, or in the folder of its sources.
_PUBLISHED = re.compile(r"(?:^|/)(?:[^/]+\.whl!/[^/]+\.dist-info/METADATA|(?:[^/]+!/)?[^/]+-v?\d[^/]*(?<!\.egg-info)/PKG-INFO"
                        r"|[^/]+(?<!\.zip)!/package/package\.json)$", re.I)


def project_folder(location: str) -> str:
    """The folder of the project that a file is about. What a package manager installs is the project's it was installed
    for, and what is installed for the whole system anybody's in it."""
    if published := _PUBLISHED.search(location):
        return location[:published.start()]
    folder = posixpath.dirname(location)
    if environment := _ENVIRONMENT.search(folder):
        above = folder[:environment.start()]
        system = _SYSTEM.search(above)
        above = above[:system.start()] if system else posixpath.dirname(above)
        # An image is one machine: an environment at the top of it (/venv, /opt/venv, /app/.venv) serves what is there.
        image = re.match(r".*<[^<>]*>(?=/|$)", above)
        return image.group() if image and above[image.end():].count("/") < 2 else above
    return re.sub(r"/(?:node_modules|site-packages|dist-packages)(?:/.*)?$", "", as_a_folder(folder))


def without_version(result: dict) -> list[str]:
    return list(without_version_by_field(result).values())


def without_version_by_field(result: dict) -> dict[str, str]:
    return {field: said("{what}, not looked up: {names}", what=what, names=first_few(names)) for field, (_, what, names) in nameless(result).items()}


def nameless(result: dict) -> dict[str, tuple[int, str, list[str]]]:
    """What names a package that was not looked up, for want of its version or of a registry that has it, by the result's field
    that lists it: how many, the same with what they are, and their names or files. A requirement is none of them where the package is in the
    result from the project itself or from what is above it."""
    known: dict[str, set[str]] = defaultdict(set)
    for component in result["components"]:
        if component["ecosystem"] == "pypi":
            known[component["name"]] |= {listed_for(at) for at in component["locations"]}
    count, files = 0, set()
    for entry in result.get("unpinned_requirements") or []:
        above = folders_above(listed_for(entry["file"]))
        if missing := [text for text in entry["requirements"] if known[requirement_name(text) or ""].isdisjoint(above)]:
            count += len(missing)
            files.add(entry["file"])
    # A package is listed once with all its scripts, which the other numbers of scripts count one by one.
    scripts = [entry["package"] for entry in result.get("scripts_without_version") or [] for _ in entry["locations"]]
    outside = [entry["package"] for entry in result.get("outside_registry") or []]
    return {field: (number, what, names) for field, number, what, names in (
        ("unpinned_requirements", count, said(("{n} requirement without an exact version", "{n} requirements without an exact version"), n=count),
         nearest_first(files)),
        ("scripts_without_version", len(scripts), said(("{n} script of a package whose version could not be told",
                                                        "{n} scripts of packages whose version could not be told"), n=len(scripts)), sorted(set(scripts))),
        ("outside_registry", len(outside), said(("{n} package that does not come from the registry",
                                                 "{n} packages that do not come from the registry"), n=len(outside)), sorted(set(outside)))) if number}


def listed_for(location: str) -> str:
    """The folder of the project whose requirements, or whose packages, a file has."""
    if is_list(location) and (above := _above_requirements(location)) is not None:
        return above
    folder = project_folder(location)
    above, name = posixpath.split(folder)
    return above if name.lower() in REQUIREMENTS_FOLDERS else folder


# ---- scripts that others are packed into ----

# What a package manager installs into: what is in there is the project's above it.
INSTALLED_INTO = re.compile(r"(?:^|/)(?:node_modules(?:\.asar!)?|site-packages|dist-packages)(?:/.*)?$")
_APPLICATIONS_CLASSES = re.compile(r"!/(?:BOOT|WEB)-INF/classes/")


def folder_in(result: dict, location: str) -> str:
    """The folder a file is in. A single input's name is left out: the next delivery is seldom in a folder of the same
    name, or comes as an archive."""
    folder = posixpath.dirname(location)
    return folder.removeprefix(result["inputs"][0]["name"]).lstrip("!/") if len(result["inputs"]) == 1 else folder


def _packed_scripts(result: dict) -> set[str]:
    # A result of a version before 1.9.1 has only those that a bundler left its marks in.
    return {*(result.get("bundled_scripts") or ()), *(result.get("packed_scripts") or ())}


def packed_places(result: dict) -> dict[tuple[str | None, str], set[str]]:
    """The packed scripts of which it is not sure what they were made of, by where they are: the folder of the nearest lock
    file or node_modules above them, None if there is none, and the folder in it that they are in or below, or itself. What
    came in a library is made of that: in a jar as somebody published it. One that was built with the delivery is none,
    whatever coordinates it gives itself or was merged from."""
    if not (scripts := _packed_scripts(result)):
        return {}
    folders, libraries, jars = set(), set(), set()
    for item in result["components"]:
        published = {at for file in item.get("files") or [] if file.get("published") in ("identical", "repackaged", "inside-published")
                     for at in file["locations"]}
        for at in item["locations"]:
            if item["ecosystem"] == "npm" and not at.lower().endswith(".js"):
                folders.add(INSTALLED_INTO.sub("", folder_in(result, at)))
            elif item["ecosystem"] == "maven":
                jars.add(at)
                if at in published:
                    libraries.add(folder_in(result, at + "!/"))
    # Whoever made an application packed what is in it. One has other jars in it, or its own classes in a folder of theirs.
    libraries -= {folder_in(result, holder + "!/") for at in jars for holder in containers(at)}
    libraries -= {folder_in(result, at[:its_own.start() + 2]) for at in scripts if (its_own := _APPLICATIONS_CLASSES.search(at))}
    by_folder, out = defaultdict(set), defaultdict(set)
    for at in scripts:
        by_folder[folder_in(result, at)].add(at)
    for folder, there in by_folder.items():
        above = folders_above(folder)
        place = next((n for n, up in enumerate(above) if up in folders or up in libraries), None)
        if place is None:
            out[None, folder] |= there
        elif above[place] not in libraries:
            out[above[place], above[max(place - 1, 0)]] |= there
    return dict(out)


# ---- what is said of them ----

def packed_alone(result: dict) -> list[str]:
    """The packed scripts that no lock file, installed package or library says the contents of."""
    alone = {folder for project, folder in packed_places(result) if project is None}
    return nearest_first(at for at in _packed_scripts(result) if folder_in(result, at) in alone) if alone else []


def packed_unknown(result: dict) -> list[str]:
    scripts = packed_alone(result)
    return [said("{scripts} whose contents are not known: {names}", scripts=counted(len(scripts), "packed script"), names=first_few(scripts))] if scripts else []


def told_by_scripts(result: dict) -> list[str]:
    """What is known of scripts that no release was found for: what they call themselves, and who has the same file."""
    says, same_as = defaultdict(list), defaultdict(list)
    for at, hint in (result.get("script_hints") or {}).items():
        if (own := hint.get("says")) and own["name"] and own["version"]:
            says[f"{own['name']} {own['version']}"].append(at)
        if same := hint.get("same_as"):
            same_as[f"{same['package']}@{same['version']}"].append(at)

    told = []
    for by_name in (says, same_as):
        number, names = len({at for there in by_name.values() for at in there}), first_few([
            f"{name} ({nearest_first(there)[0]})" for name, there in sorted(by_name.items())])
        if not number:
            continue
        # The names are fewer than the scripts where several say the same, which would read as a number that is wrong.
        if number == len(by_name):
            told.append(said("{number} without a match by what the file says it is, which npm does not confirm: {names}" if by_name is says else
                             "{number} the same as a file that a package has only among its examples, its tests or what it carries of others: {names}",
                             number=number, names=names))
        else:
            told.append(said("{number} without a match by what the file says it is, which npm does not confirm, {different} different in all: {names}"
                             if by_name is says else
                             "{number} the same as a file that a package has only among its examples, its tests or what it carries of others, from "
                             "{different} versions of packages in all: {names}", number=number, different=len(by_name), names=names))
    return told


LONGEST_PATH = 60


def counted(number: int, one: str) -> str:
    """``one``: what they are, written out where this is called, as another language is asked for the whole of it."""
    return said((f"{{n}} {one}", f"{{n}} {one}s"), n=number)


def not_opened(incomplete: dict) -> str:
    """After a number of components or of what is known of them: what may hold more of them."""
    return f"; {there}" if (there := what_was_not_opened(incomplete)) else ""


def what_was_not_opened(incomplete: dict) -> str:
    parts = [counted(number, what) for number, what in (
        (incomplete.get("jars_not_looked_up"), "jar"), (incomplete.get("scripts_not_looked_up"), "script"), (incomplete.get("files_not_read"), "file"),
        (incomplete.get("lockfiles_not_read"), "lock file")) if number]
    if number := incomplete.get("requirements_not_looked_up"):
        parts.append(said(("what {n} package of the requirements files brings in", "what {n} packages of the requirements files bring in"), n=number))
    return said("not looked up or read: {parts}", parts=parts) if parts else ""


def shortened(path: str, limit: int = LONGEST_PATH) -> str:
    """A path by its end, which names the file: what is above that mostly says where the delivery was put."""
    if len(path) <= limit:
        return path
    *above, kept = path.split("/")
    while above and len(f".../{above[-1]}/{kept}") <= limit:
        kept = f"{above.pop()}/{kept}"
    if len(f".../{kept}") > limit:      # a name by itself can be longer than that
        half = (limit - 3) // 2
        return f"{kept[:half]}...{kept[-half:]}"
    return f".../{kept}"


def one_of(names: Sequence[str]) -> str:
    """For a line of a terminal or a log, where the name of a field that has all of them follows."""
    return shortened(names[0]) + (f" and {len(names) - 1} more" if len(names) > 1 else "")


def missing_dependencies(result: dict, listed: Callable[[list[str]], str] = first_few) -> list[str]:
    """What the projects that have a lock file or installed packages ask for and these do not have, by ecosystem."""
    out = []
    for ecosystem, files in (result.get("missing_dependencies") or {}).items():
        names = {name for asks in files.values() for name in asks}
        out.append(said("{packages} asked for and not found: {names}", packages=packages_of(ecosystem, len(names)), names=listed(sorted(names))))
    return out


def packages_of(ecosystem: str, number: int) -> str:
    return coded("packages-of", ("{n} {ecosystem} package", "{n} {ecosystem} packages"), n=number, ecosystem=ecosystem)


def not_in_it(number: int) -> str:
    """What follows from a package that was asked for and not found. The result may well have it in another version."""
    return said(("neither the version asked for nor its vulnerabilities are in this result",
                 "neither the versions asked for nor their vulnerabilities are in this result"), n=number)


def missing_warning(ecosystem: str, files: dict[str, dict[str, str | None]]) -> str:
    listed = [coded("asks-for", "{at} asks for {names}", at=at, names=first_few(list(asks))) for at, asks in list(files.items())[:3]] + (
        [coded("more-files", "and {n} more files", n=len(files) - 3)] if len(files) > 3 else [])
    why = coded("packed-into-scripts", "they were packed into its scripts") if ecosystem == "npm" else coded("wheel-without-what-it-requires", (
        "a wheel came without what it requires, or a requirements file names only what the project itself uses and not what that brings in"))
    return coded("packages-not-found", (
        "{ecosystem} packages asked for and not found: {listed}. They are not in this result, or not in a version that the project "
        "accepts: the lock file may be older than what the project asks for, or {why}"), ecosystem=ecosystem, listed=beside(listed), why=why)


def projects_and_packages(not_covered: dict[str, list[str]]) -> tuple[dict[str, list[str]], list[str]]:
    """What a result does not cover: the files of projects, by ecosystem, and the folders of Python packages that came
    without their metadata, which are the entries that end in "/"."""
    files = {ecosystem: of_projects for ecosystem, found_at in not_covered.items() if (of_projects := [at for at in found_at if at[-1:] != "/"])}
    return files, [at for at in not_covered.get("Python", ()) if at[-1:] == "/"]


def names_without_metadata(folders: list[str]) -> list[str]:
    return sorted({posixpath.basename(at[:-1]) for at in folders})


def without_metadata(folders: list[str], listed: Callable[[list[str]], str] = first_few) -> str:
    """Python packages that came without their metadata, by the names they are imported by."""
    sites = list(dict.fromkeys(posixpath.dirname(at[:-1]) for at in folders))
    names = names_without_metadata(folders)
    return coded("without-metadata-in", "{packages} without metadata in {folders}: {names}", packages=packages_of("Python", len(names)), folders=listed(sites),
                names=listed(names))


def warnings(not_covered: dict[str, list[str]]) -> list[str]:
    files, folders = projects_and_packages(not_covered)
    return [warning(ecosystem, found_at) for ecosystem, found_at in files.items()] + ([
        coded("packages-without-metadata", (
            "{packages}. Installers leave a .dist-info or .egg-info beside each package, and without it nothing "
            "states which one it is and in which version, so these are not looked up; scan the lock file or the requirements file "
            "that they were installed from as well. One of them may be the application's own"), packages=without_metadata(folders))] if folders else [])


def warning(ecosystem: str, found_at: list[str]) -> str:
    listed = first_few(found_at)
    if ecosystem == "Java":
        return coded("java-projects", (
                "Java projects found ({listed}) without the libraries they ask for: binwitness reads the jars that a "
                "build puts together, not what a pom.xml or build.gradle asks for, so these dependencies are not in this "
                "result; build the project (`mvn package`, `gradle build`) and scan the war or the jar with its "
                "libraries in it, or the folder the libraries are copied to (`mvn dependency:copy-dependencies`)"), listed=listed)
    if ecosystem == "npm":
        return coded("npm-projects", (
                "package.json files found ({listed}) without a lock file or installed packages: binwitness reads the "
                "versions from package-lock.json, yarn.lock, pnpm-lock.yaml or node_modules, so these dependencies are "
                "not in this result; scan the project with the lock file it is built with (`npm install "
                "--package-lock-only` writes one)"), listed=listed)
    if ecosystem == "Python":
        return coded("python-projects", (
                "Python dependency files found ({listed}): they state no installed versions, which binwitness reads from "
                "lock files, pinned requirements and installed packages, so what they ask for is not all in this result"), listed=listed)
    return coded("other-projects", (
            "{ecosystem} dependency files found ({listed}): binwitness reads Java, npm and Python packages only, so "
            "{ecosystem} dependencies are not in this result"), ecosystem=ecosystem, listed=listed)
