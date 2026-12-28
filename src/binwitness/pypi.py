"""Python packages from requirements files, lock files (poetry, uv, pdm, Pipenv, pylock.toml) and installed packages."""
from __future__ import annotations

import json
import posixpath
import re
import shlex
import urllib.parse
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from binwitness import origins
from binwitness.licenses import detect
from binwitness.origins import (ARCHIVE, FOLDER, REGISTRY, REPOSITORY, hosts_of, listed_in, no_object, not_all_listed, not_json, not_listed_as,
                                of_address, problem_of, text_of)
from binwitness.versions import pypi_key
from binwitness.wording import coded

# Folders whose files are requirements, whatever they are called.
REQUIREMENTS_FOLDERS = {"requirements", "requirement", "reqs"}
# Files of requirements, and extras of a package, that say in their name that they are not for the one who uses it.
FOR_ANOTHER_USE = re.compile(r"(?<![a-z])(dev|develop|development|tests?|testing|docs?|lint|linting|ci|build|typing|types)(?![a-z])", re.I)
_PINNED = re.compile(r"[\w.-]+\s*(\[[^\]]*\]\s*)?==\s*\d[\w.+!-]*\s*($|;|--hash)")
_RANGED = re.compile(r"[\w.-]+\s*(\[[^\]]*\]\s*)?(==|~=|!=|[<>])")
# In the name of a list of packages, or of its folder: they are of the system or of another language. Those named for a
# system can also be the Python packages for it, which a range tells; `apk` and `dnf` take ranges themselves.
_OF_AN_INSTALLER = re.compile(r"(?<![a-z])(apt|deb|apk|yum|dnf|rpm|brew|homebrew|npm)(?![a-z])", re.I)
_OF_THE_SYSTEM = re.compile(r"(?<![a-z])(debian|ubuntu|alpine|centos|rhel|fedora|system|node)(?![a-z])", re.I)
LOCKS = {"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "pylock.toml"}
# What installs from the registry on somebody's behalf; anything else under /usr/lib is the distribution's package.
INSTALLERS = {"pip", "uv", "poetry", "pdm", "conda"}
NO_TOML = coded("no-toml", "reading it needs Python 3.11 or later, or the tomli package")


@dataclass
class PythonPackage:
    name: str           # normalised (PEP 503), as OSV and the registry list it
    version: str | None
    scope: str | None   # "runtime" | "dev" | "unknown"; None when the source does not say
    source: str         # how the file states it
    license: dict | None = None
    archive: bool | None = None
    requires: list[str] | None = None   # of an installed one, as it declares them; None when it does not say
    hosts: tuple[str, ...] = ()


@dataclass
class Found(origins.Found):
    unpinned: list[str] = field(default_factory=list)   # requirements without an exact version
    includes: list[str] = field(default_factory=list)   # files a requirements file takes in (-r, -c)
    limits: list[str] = field(default_factory=list)     # those of them that only say in which versions (-c)
    indexes: list[tuple[str, str]] = field(default_factory=list)    # the options of a requirements file that say where to look


EGG_INFO = "egg-info"       # the folder of an egg's metadata, where another package's is <name>.egg-info


def normalized(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_requirements(parts: list[str], suffixes: tuple[str, ...] = (".txt", ".lock")) -> bool:
    """By its name. Rye calls what it locks ``requirements.lock``, and so do others what ``pip freeze`` tells them."""
    suffix = posixpath.splitext(parts[-1])[1].lower()
    return suffix in suffixes and (_is_named_requirements(parts, suffix) or _is_short_for_requirements(parts)
                                   or folder_of_requirements(parts) is not None)


def is_list(name: str) -> bool:
    """Whether a file with Python packages is a list of requirements, which pip adds to what these require themselves."""
    return name.lower().endswith((".txt", ".in", ".lock")) and not is_lock(posixpath.basename(name).lower())


def folder_of_requirements(parts: list[str]) -> int | None:
    """Where in the path of a file the folder is that has the requirements of a project, by its name: right above the
    file, or further up where there is a folder for each of what they are for (requirements/prod/base.txt)."""
    for at in range(len(parts) - 2, -1, -1):
        if parts[at].lower() in REQUIREMENTS_FOLDERS:
            return at
        if parts[at].endswith("!"):
            break       # what the archive is in is not about what is in the archive
    return None


def _is_named_requirements(parts: list[str], suffix: str) -> bool:
    name = parts[-1].lower().removesuffix(suffix)
    return name.startswith("requirements") or name.endswith("requirements") or [p.lower() for p in parts[-2:-1]] == ["requirements"]


def _is_short_for_requirements(parts: list[str]) -> bool:
    folder, name = parts[-2].lower() if len(parts) > 1 else "", parts[-1].lower()
    return bool(re.match(r"requirement(?!s)|(?:.*[-_.])?reqs?[-_.]", name)) or folder in ("requirement", "reqs")


_SENTENCE = re.compile(r"""(?:[\w'"(),:.-]+[ \t]+){4}""")


def is_prose(location: str, data: bytes) -> bool:
    """Whether a text file is only called what some call their requirements, or only lies below them: a text about what is
    asked of a project, or a list of what the system is to have, is under such a name as well."""
    parts = location.split("/")
    if is_lock(parts[-1].lower()):
        return False
    lines = [re.sub(r"(^|\s)#.*$", "", line).strip() for line in re.sub(r"\\[ \t]*\r?\n", " ", text_of(data)).splitlines()]
    if any(_PINNED.match(line) for line in lines):
        return False
    if parts[-1].lower().endswith(".lock") and any(line.startswith("digest: ") for line in lines):
        return True         # of a Helm chart
    folder = folder_of_requirements(parts)
    below = "/".join(parts[folder + 1:]) if folder is not None else ""
    if _OF_AN_INSTALLER.search(below) or _OF_THE_SYSTEM.search(below) and not any(_RANGED.match(line) for line in lines):
        return True
    if _is_named_requirements(parts, posixpath.splitext(parts[-1])[1].lower()):
        # What is no requirement in it is to be told, unless most of it is sentences.
        return 2 * sum(bool(_SENTENCE.match(line)) for line in lines) > sum(map(bool, lines))
    return not all(re.match(r"-|$|[a-z+]+://|[\w.-]+\s*(\[[^\]]*\]\s*)?($|[=<>!~;@(])", line, re.I) for line in lines)


_AS_REQUIRED = re.compile(r"""--?[a-z]|[a-z+]+://|[^\s=/\\]*[/\\]\S*$|[\w.-]+\s*(?:\[[^\]]*\]\s*)?(?:$|[=<>!~]=|[<>;@]|\(\s*[=<>!~])""", re.I)


def is_mostly_required(data: bytes) -> bool:
    """Whether a file that another takes in as a list is one. One line that pip would refuse makes it no other text."""
    text = text_of(data)
    lines = [line for one in joined_lines(text) if (line := re.sub(r"(^|\s)#.*$", "", one).strip())]
    return "\0" not in text and 2 * sum(_AS_REQUIRED.match(line) is not None for line in lines) >= len(lines)


def is_lock(name: str) -> bool:
    return name in LOCKS or re.fullmatch(r"pylock\.[^.]+\.toml", name) is not None


def folders_in_lock(data: bytes) -> list[str]:
    """Where a lock file says that projects are that it has the packages of, from its own folder."""
    text = text_of(data)
    return [stated.rstrip("/") or "." for stated in re.findall(r'\bsource = \{ (?:editable|virtual|directory) = "([^"\n]+)"', text)
            + re.findall(r'(?m)^type = "directory"\r?\nurl = "([^"\n]+)"', text) + re.findall(r'(?m)^path = "([^"\n]+)"', text)]


def names_in(data: bytes) -> set[str]:
    """The names a lock file has something under, whatever it is: a package, a repository, a folder."""
    text = text_of(data)
    return {normalized(name) for name in re.findall(r"""(?m)^name = ["']([^"'\n]+)["']""", text) or re.findall(r'"([^"\n]+)"\s*:\s*\{', text)}


# The one folder that a source package has everything in, by the package's name and version.
_OF_SOURCES = re.compile(r"[^/]-v?\d[^/]*(?<!\.egg-info)(?<!\.dist-info)$")


def is_of_sources(location: str) -> bool:
    """Whether what says a package's name and version is that of a source package, packed or not."""
    folder, name = posixpath.split(location.lower())
    return name == "pkg-info" and _OF_SOURCES.search(posixpath.basename(folder)) is not None


def is_installed(parts: list[str]) -> bool:
    """A package's own metadata where installers put it. A ``.egg-info`` elsewhere is a source tree's."""
    name, folder = parts[-1].lower(), parts[-2].lower() if len(parts) > 1 else ""
    if name == "metadata":
        return folder.endswith(".dist-info")
    if name == "pkg-info" and (folder == EGG_INFO or _OF_SOURCES.search(folder)):
        return True
    in_site = {"site-packages", "dist-packages"} & set(parts[:-1])
    return bool(in_site) and (name.endswith(".egg-info") or (name == "pkg-info" and folder.endswith(".egg-info")))


# Among a package's sources setuptools writes this for what it asks for, if that is anything, and always the other.
ASKED_FOR = "requires.txt"
_ALWAYS = "top_level.txt"


def is_note(parts: list[str]) -> bool:
    """A file beside a package's metadata that says who installed it, or that somebody asked for it by name. pip's older
    way, for a source package without a wheel, leaves only the list of its files; a distribution's package has none."""
    folder = parts[-2].lower() if len(parts) > 1 else ""
    if parts[-1] in TELL_WHAT_IS_ITS and folder.endswith((".dist-info", ".egg-info")) and {"site-packages", "dist-packages"} & set(parts[:-2]):
        return True
    if parts[-1] in (ASKED_FOR, _ALWAYS) and folder.endswith(".egg-info"):
        return any(_OF_SOURCES.search(part.lower()) for part in parts[:-2])
    return (folder.endswith(".dist-info") and parts[-1] in ("INSTALLER", "REQUESTED", "direct_url.json")) or (
        folder.endswith(".egg-info") and parts[-1] == "installed-files.txt")


# Of the files beside a package's metadata, those that say which folders are the package's.
TELL_WHAT_IS_ITS = ("RECORD", "installed-files.txt", _ALWAYS)
_PACKAGE_FOLDER = re.compile(r"((?:^|.*/)(?:site|dist)-packages)/([^/]+)(?=/)")
# Folders that a package leaves there by mistake, or that are part of another: of setuptools.
_NO_PACKAGE = {"test", "tests", "doc", "docs", "example", "examples", "samples", "benchmarks", "pkg_resources"}


def is_package_folder(parts: list[str]) -> bool:
    """Whether a file is the one that makes a folder of an environment a package that can be imported."""
    return parts[-1] in ("__init__.py", "__init__.pyc") and parts[-3:-2] in (["site-packages"], ["dist-packages"])


def owned(location: str, data: bytes) -> set[str] | None:
    """The folders that a package's metadata says are the package's, in lower case; None for a file that does not say, as
    an empty one, or one that has the files where they were built. That of a package which another one brings along
    (setuptools/_vendor) says nothing of the other's folder."""
    info, name = posixpath.split(location)
    site = posixpath.dirname(info)
    if name not in TELL_WHAT_IS_ITS or posixpath.basename(site) not in ("site-packages", "dist-packages"):
        return None
    lines = {line.strip().strip('"').replace("\\", "/") for line in text_of(data).splitlines()}
    if name == _ALWAYS:
        # Debian's python3-systemd has "systemd/_daemon" there.
        return {f"{site}/{line.partition('/')[0]}".lower() for line in lines if line} or None
    # Which files a folder has does not matter, and a large package has thousands.
    base = site if name == "RECORD" else info
    return {found.group().lower() for folder in {posixpath.dirname(line.partition(",")[0]) for line in lines}
            if (found := _PACKAGE_FOLDER.match(posixpath.normpath(posixpath.join(base, folder)) + "/"))} or None


def without_metadata(files: Iterable[str], told: Iterable[tuple[str, str | None, set[str] | None]]) -> list[str]:
    """The folders of packages in environments, each with a "/" at its end, that no metadata there is about. ``files``: those
    that make a folder a package. ``told``: of each package that has its metadata, where that is, its name, and the folders
    that it says are its. Where one that does not say cannot be told from the name, any folder there may be its."""
    owners, claimed = defaultdict(list), set()
    for info, name, folders in told:
        if folders is None:
            owners[posixpath.dirname(info)].append(_squeezed(name or ""))
        else:
            claimed |= folders
    there = defaultdict(set)
    for at in files:
        site, folder = posixpath.split(posixpath.dirname(at))
        if not is_distributions(at) and f"{site}/{folder}".lower() not in claimed:
            there[site].add(folder)
    out = []
    for site, folders in there.items():
        named = {(name, folder) for name in owners[site] for folder in folders
                 if (one := _squeezed(folder)) == name or min(len(one), len(name)) > 2 and (one in name or name in one)}
        if {name for name, _ in named} < set(owners[site]):
            continue
        out += [f"{site}/{folder}/" for folder in folders - {folder for _, folder in named}
                if folder.isidentifier() and folder[0] != "_" and folder.lower() not in _NO_PACKAGE]
    return sorted(out)


def _squeezed(name: str) -> str:
    return re.sub(r"[-_.]", "", name.lower())


# The folder that conda builds a package in: /croot/idna_1714398848350/work. pip notes it as the one the package is from.
_BUILT_BY_CONDA = re.compile(r"_\d{10,}/work(/|$)")


def requirement_name(text: str) -> str | None:
    match = _REQUIREMENT.match(text)
    return normalized(match.group(1)) if match else None


def parse(filename: str, data: bytes) -> Found:
    base = posixpath.basename(filename).lower()
    if base in ("metadata", "pkg-info") or base.endswith(".egg-info"):
        found = _installed(text_of(data), "dist-info METADATA" if base == "metadata" else "egg-info")
    elif base == "pipfile.lock":
        found = _pipfile(text_of(data))
    elif is_lock(base):
        found = _toml_lock(base, text_of(data))
    else:
        found = _requirements(text_of(data), base)
    found.drop_unwritable()
    return found


_INCLUDED = re.compile(r"""^(?:-r|--requirement|-c|--constraint)[\s=]*("[^"]+"|'[^']+'|\S+)$""")
_INDEX_OPTIONS = {"-i": "--index-url", "--index-url": "--index-url", "--pypi-url": "--index-url", "--extra-index-url": "--extra-index-url",
                  "-f": "--find-links", "--find-links": "--find-links"}


def _index_options(line: str) -> Iterator[tuple[str, str]]:
    """Those that say where packages are looked for, of a line that has nothing but options: there can be several."""
    try:
        words = iter(shlex.split(line))
    except ValueError:      # a quotation mark without another
        words = iter(line.split())
    for word in words:
        option, equals, value = word.partition("=")
        if word == "--no-index":
            yield word, ""
        elif known := _INDEX_OPTIONS.get(option):
            yield known, value if equals else next(words, "")
        elif word[:2] in ("-i", "-f"):
            yield _INDEX_OPTIONS[word[:2]], word[2:]


_REQUIREMENT = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$")


# One requirement with the hashes of some hundreds of files. What is longer was not written to be read, and takes long to.
LINE_MAX_LENGTH = 64 << 10


def joined_lines(text: str) -> list[str]:
    """The lines of a requirements file, each with those that a backslash at its end takes in, up to a length. A comment
    goes on in none."""
    lines, parts, length = [], [], 0
    for line in text.splitlines():
        if parts and length + len(line) > LINE_MAX_LENGTH:
            lines.append(" ".join(parts))
            parts, length = [], 0
        goes_on = line.rstrip().endswith("\\") and not line.lstrip().startswith("#")
        parts.append(line.rstrip()[:-1] if goes_on else line)
        length += len(parts[-1]) + 1
        if not goes_on:
            lines.append(" ".join(parts))
            parts, length = [], 0
    return [*lines, " ".join(parts)] if parts else lines


# What a version is written with; a "${VERSION}" or "{{ version }}" is yet to be filled in.
_VERSION = re.compile(r"[\w.!+-]+")


# Below the comments that Pants writes above it. A "{{ name }}" or "{% if %}" is of a template.
_JSON = re.compile(r'\s*(?://.*\n\s*)*\{\s*"')


def _requirements(text: str, base: str) -> Found:
    if _JSON.match(text):
        return Found(problem=coded("json-of-pex", "holds JSON, as the lock files of Pex and Pants do, and no list of requirements"))
    found = Found(problem=problem_of(text))
    for line in joined_lines(text):
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if len(line) > LINE_MAX_LENGTH:
            found.problem = found.problem or coded("long-line", "has a line of more than {n} characters", n=LINE_MAX_LENGTH)
            continue
        # A constraints file (-c) states versions of what others require: read or not, it is part of what is installed.
        if included := _INCLUDED.match(line):
            found.includes.append(included.group(1).strip("'\""))
            if line.startswith(("-c", "--constraint")):
                found.limits.append(found.includes[-1])
        elif line.startswith("-"):
            found.indexes += _index_options(line)
        line = re.sub(r"^(-e|--editable)[\s=]+", "", line)
        if not line or line.startswith("-"):
            continue
        # Options of one requirement (--hash=...) come after it.
        stated = re.split(r"\s--?[a-z]", line, maxsplit=1)[0].strip()
        asked = stated.split(";", 1)[0].strip()
        match = _REQUIREMENT.match(asked)
        name, wanted = match.groups() if match else ("", asked)
        wanted = wanted.strip().removeprefix("(").removesuffix(")").strip()
        if re.fullmatch(r"[\w.-]+(\[[^\]]*\])?\s+[^\s@/\\=<>!~]+", asked):
            # "django 3.2.0": pip refuses it, and nothing is installed by an address without a separator.
            found.unpinned.append(stated)
            continue
        if wanted and not re.match(r"[=<>!~]", wanted):
            # "name @ URL", or a URL or a path alone.
            by_name = wanted.startswith("@")
            address = wanted[1:].strip() if by_name else re.sub(r"(?<!\s)\s*\[[^\[\]]*\]$", "", asked)
            origin = of_address(address)
            package = PythonPackage(*_of_address(normalized(name) if by_name else None, address), "unknown", coded("pinned-in", "pinned in {file}", file=base),
                                    hosts=hosts_of(address))
            if by_name and origin in (FOLDER, ARCHIVE) and _BUILT_BY_CONDA.search(address):
                # Where conda's own build of it was, on another machine.
                if origin == FOLDER or not package.version:
                    found.unpinned.append(stated)
                    continue
                origin = REGISTRY
            if origin != FOLDER:
                found.take(origin, package)
                if origin == ARCHIVE and not package.version:
                    # A file that is called by its package's name alone, which the installed copy goes by.
                    found.elsewhere.append((normalized(_ARCHIVE_SUFFIX.sub("", package.name)), origin, package.hosts))
            elif package.name.strip("."):
                # By the name of the folder, unless it is the project's own ("-e .").
                found.folders.append(normalized(package.name))
            if not by_name and origin == REPOSITORY and not re.search(r"[#&]egg=", stated):
                found.guessed.add(package.name)
            continue
        exact = [v for op, v in re.findall(r"(===?)\s*([^\s,]+)", re.sub(r"[<>!~]=", "", wanted)) if _VERSION.fullmatch(v)]
        if exact:
            found.packages.append(PythonPackage(normalized(name), exact[0], "unknown", coded("pinned-in", "pinned in {file}", file=base)))
        else:
            found.unpinned.append(stated)
    return found


_ARCHIVE_SUFFIX = re.compile(r"\.(whl|tar\.(gz|bz2|xz|Z)|tar|tgz|zip)$")


def _of_address(name: str | None, address: str) -> tuple[str, str | None]:
    """The name and version of what a requirement takes from an address, as far as it tells them. The host is left
    off first: a password may be before it."""
    host, path = re.match(r"([a-z+]+://[^/#?]*)?([^#?]*)", address, re.I).groups()
    path = urllib.parse.unquote(path).replace("\\", "/")
    if egg := re.search(r"[#&]egg=([A-Za-z0-9._-]+)", address):
        name = name or normalized(egg.group(1))
    if of_address(address) == REPOSITORY:
        # On a forge the repository is the second part, whatever follows it (/archive/refs/tags/v1.zip).
        of_forge = re.match(r"/[^/]+/([^/@]+?)(?:\.git)?(?:[/@]|$)", path) \
            if re.search(r"(github\.com|gitlab\.com|bitbucket\.org)$", host or "") else None
        last = of_forge or re.search(r"[/:]([^/@:]+?)(?:\.git)?/*(?:@[^@]*)?$", path)
        return name or (normalized(last.group(1)) if last else "unnamed"), None
    filename = path.rstrip("/").rsplit("/", 1)[-1]
    if not name and (built := re.match(r"(.+?)-(?=v?\d)", filename)):
        name = normalized(built.group(1))
    version = file_version(name, filename) if name else None
    return name or filename, version if version and pypi_key(version) else None


def file_version(name: str, filename: str) -> str | None:
    """The version in the name of a wheel or a source archive, the files pip installs; both a project's name and its
    version may hold a "-" (scikit-learn-1.0.tar.gz, demo-1.0-1.tar.gz)."""
    stem = _ARCHIVE_SUFFIX.sub("", filename)
    if stem == filename:
        return None
    parts = stem.split("-")
    for index in range(1, len(parts)):
        if normalized("-".join(parts[:index])) == name:
            return parts[index] if filename.endswith(".whl") else "-".join(parts[index:])
    return None


def toml(text: str):
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib
        except ImportError:
            return None
    return tomllib.loads(text)


def _toml_lock(base: str, text: str) -> Found:
    try:
        document = toml(text)
    except (ValueError, RecursionError) as error:
        return Found(problem=coded("not-toml", "cannot be read as TOML ({why})", why=str(error)))
    if document is None:
        return Found(problem=NO_TOML)
    key = "packages" if base.startswith("pylock") else "package"
    listed = document.get(key, [])
    # Some of these files leave the list out for a project that needs nothing. One under another name is another matter.
    if not isinstance(listed, list) or key not in document and any(
            isinstance(value, list) and any(isinstance(e, dict) for e in value) for value in document.values()):
        return Found(problem=not_listed_as(coded("the-standard", "the standard") if key == "packages" else base[:-5]))
    entries = [e for e in listed if isinstance(e, dict) and isinstance(e.get("name"), str)]
    scope = _uv_scopes(entries) if base == "uv.lock" else \
        {"poetry.lock": poetry_scope, "pdm.lock": pdm_scope}.get(base, lambda entry: "unknown")
    found = Found(problem=coded("entry-without-a-name", "has an entry that names no package") if len(entries) < len(listed) else None)
    for entry in entries:
        version = entry["version"] if isinstance(entry.get("version"), str) else _archive_version(entry)
        found.take(_origin(entry), PythonPackage(normalized(entry["name"]), version, scope(entry), listed_in(base), hosts=_hosts(entry)))
    if base == "poetry.lock" and entries and "metadata" not in document:
        found.problem = found.problem or coded("ends-before-its-metadata", "ends before its metadata: it may have been cut short")
    # The entries are in order: what comes before the last one was left out, as pdm does with the project itself.
    listed = [normalized(entry["name"]) for entry in entries]
    found.problem = found.problem or not_all_listed((name for name in _named_for_sure(base, entries) if name > listed[-1]), listed)
    return found


def _named_for_sure(base: str, entries: list[dict]) -> Iterator[str]:
    """What the entries of a lock file need and it has to list. Poetry names what is optional as well, and pdm what is for
    another platform or another Python than the project's."""
    for entry in entries if base in ("uv.lock", "pdm.lock") else ():
        for needed in entry["dependencies"] if isinstance(entry.get("dependencies"), list) else ():
            if isinstance(needed, dict) and isinstance(needed.get("name"), str):
                yield normalized(needed["name"])
            elif isinstance(needed, str) and ";" not in needed and (name := requirement_name(needed)):
                yield name


def _origin(entry: dict) -> str:
    """Where a lock file has a package from. Each says so under names of its own: poetry in a source with a type, uv
    in a source with one key, the others among the entry's keys."""
    source = entry["source"] if isinstance(entry.get("source"), dict) else {}
    if isinstance(source.get("type"), str):
        return {"git": REPOSITORY, "directory": FOLDER, "file": ARCHIVE,
                "url": _of_archive(source.get("url"))}.get(source["type"], REGISTRY)
    stated = {**entry, **source}
    if any(stated.get(k) for k in ("git", "hg", "svn", "bzr", "vcs")):
        return REPOSITORY
    if any(stated.get(k) for k in ("directory", "editable", "virtual")):
        return FOLDER
    if archive := stated.get("archive"):
        return _of_archive(archive.get("url") if isinstance(archive, dict) else None)
    address = next((stated[k] for k in ("url", "file", "path") if isinstance(stated.get(k), str)), None)
    if address:
        return of_address(address)
    # As the standard's lock file (pylock.toml) has what lies beside it: each file by its path, and no index.
    listed = [file for file in (entry.get("sdist"), *(entry["wheels"] if isinstance(entry.get("wheels"), list) else ())) if isinstance(file, dict)]
    is_beside = any(file.get("path") for file in listed) and not any(file.get("url") for file in listed)
    return ARCHIVE if is_beside and not source and not entry.get("index") else REGISTRY


def _hosts(entry: dict) -> tuple[str, ...]:
    """Where a lock file has a package from: the index, else what holds the files it lists."""
    source, archive = (entry[key] if isinstance(entry.get(key), dict) else {} for key in ("source", "archive"))
    listed = [entry.get("sdist")]
    for key in ("wheels", "files"):
        listed += entry[key] if isinstance(entry.get(key), list) else []
    vcs = entry["vcs"] if isinstance(entry.get("vcs"), dict) else {}
    own = [stated.get(key) for stated in (source, entry) for key in ("url", "file", "path", "git", "hg", "svn", "bzr")]
    return hosts_of(source.get("registry"), *own, vcs.get("url"), entry.get("index"), archive.get("url")) or hosts_of(
        *(file.get("url") for file in listed if isinstance(file, dict)))


def _archive_version(entry: dict, name: str | None = None) -> str | None:
    """The version of an entry that states none, by the name of the archive it is of."""
    archive = entry.get("archive")
    stated = {**entry, **(archive if isinstance(archive, dict) else {})}
    address = next((stated[k] for k in ("url", "file", "path") if isinstance(stated.get(k), str)), None)
    return _of_address(normalized(name or entry["name"]), address)[1] if address else None


def _of_archive(address) -> str:
    """Of what is known for an archive: one a forge makes of a repository is that repository's."""
    origin = of_address(address) if isinstance(address, str) else ARCHIVE
    return ARCHIVE if origin == FOLDER else origin


def poetry_scope(entry: dict) -> str:
    groups = entry.get("groups")
    if isinstance(groups, list) and groups:
        # Poetry's groups other than main are for development only: installing the project leaves them out.
        return "runtime" if "main" in groups else "dev"
    category = entry.get("category")
    return "runtime" if category == "main" else "dev" if category == "dev" else "unknown"


def pdm_scope(entry: dict) -> str:
    # A group may be an extra that ships as well as a development one: only pdm's own name for the latter tells.
    groups = entry.get("groups")
    return "unknown" if not isinstance(groups, list) else \
        "runtime" if "default" in groups else "dev" if groups == ["dev"] else "unknown"


def is_uv_project(entry: dict) -> bool:
    """Whether an entry of a uv.lock is the project itself, or a member of its workspace."""
    return isinstance(entry.get("source"), dict) and bool(entry["source"].keys() & {"editable", "virtual"})


def _uv_scopes(entries: list[dict]):
    """uv states no scope: a package ships when the project's dependencies or extras lead to it, and is for
    development when only its dependency groups do."""
    by_name: dict[str, list[int]] = {}
    for number, entry in enumerate(entries):
        by_name.setdefault(entry["name"], []).append(number)
    complete = True

    def lines(value) -> list[dict]:
        return [d for d in value if isinstance(d, dict)] if isinstance(value, list) else []

    def groups(entry: dict, key: str) -> dict:
        return entry[key] if isinstance(entry.get(key), dict) else {}

    def reached(waiting: list[dict]) -> set[int]:
        nonlocal complete
        seen: set[int] = set()
        extras: set[tuple[int, str]] = set()
        while waiting:
            wanted = waiting.pop()
            numbers = [n for n in by_name.get(str(wanted.get("name")), ())
                       if wanted.get("version") in (None, entries[n].get("version"))]
            complete = complete and bool(numbers)
            for number in numbers:
                entry = entries[number]
                if number not in seen:
                    seen.add(number)
                    waiting += lines(entry.get("dependencies"))
                for extra in wanted.get("extra") if isinstance(wanted.get("extra"), list) else ():
                    if isinstance(extra, str) and (number, extra) not in extras:
                        extras.add((number, extra))
                        waiting += lines(groups(entry, "optional-dependencies").get(extra))
        return seen

    own = [e for e in entries if is_uv_project(e)]
    shipped = reached([d for e in own for part in (e.get("dependencies"), *groups(e, "optional-dependencies").values())
                       for d in lines(part)])
    development = reached([d for e in own for part in groups(e, "dev-dependencies").values() for d in lines(part)])
    numbers = {id(entry): number for number, entry in enumerate(entries)}

    def scope(entry: dict) -> str:
        number = numbers[id(entry)]
        # Past an entry that is not there, a shipped dependency may lead to this one too.
        return "runtime" if number in shipped else "dev" if number in development and complete else "unknown"
    return scope


def _pipfile(text: str) -> Found:
    if not text.strip():
        return Found()
    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as error:
        return Found(problem=not_json(error))
    if not isinstance(document, dict):
        return Found(problem=no_object())
    found = Found()
    meta = document.get("_meta")
    sources = meta.get("sources") if isinstance(meta, dict) else None
    indexes = {source.get("name"): source.get("url") for source in sources if isinstance(source, dict)} if isinstance(sources, list) else {}
    for section, listed in document.items():
        if section == "_meta" or not isinstance(listed, dict):
            continue
        # Categories of the user's own naming may ship or not.
        scope = {"default": "runtime", "develop": "dev"}.get(section, "unknown")
        for name, entry in listed.items():
            if isinstance(entry, dict):
                version = entry.get("version")
                pinned = version.lstrip("=").strip() if isinstance(version, str) and version.startswith("==") \
                    else _archive_version(entry, name)
                origin, hosts = _origin(entry), _hosts(entry)
                if origin == REGISTRY and not hosts:
                    hosts = hosts_of(*([indexes[entry["index"]]] if entry.get("index") in indexes else indexes.values()))
                found.take(origin, PythonPackage(normalized(name), pinned, scope, listed_in("pipfile.lock"), hosts=hosts))
    kept: dict[tuple[str, str], PythonPackage] = {}
    for package in found.packages:
        # As for every sighting: shipped if one section says so, for development only if all do.
        known = kept.get((package.name, package.version))
        if not known or (known.scope != "runtime" and package.scope != "dev"):
            kept[(package.name, package.version)] = package
    found.packages = list(kept.values())
    return found


def _installed(text: str, source: str) -> Found:
    fields: dict[str, list[str]] = {}
    last = None
    # Not splitlines, which also ends a line at the form feeds of a license's text.
    for line in re.split(r"\r\n|\r|\n", text):
        if not line:
            break
        if line[0] in " \t":
            # The lines after a field's first: of a license, its whole text.
            if last:
                fields[last][-1] += "\n"
            continue
        key, colon, value = line.partition(":")
        if colon:
            last = key.strip().lower()
            fields.setdefault(last, []).append(value.strip())
    name, version = (fields.get(k, [""])[0].strip() for k in ("name", "version"))
    if not name or not version:
        return Found(problem=coded("no-name-and-version", "states no name and version"))
    expressions = [e for e in fields.get("license-expression", []) if e]
    names = [c.rsplit("::", 1)[1].strip() for c in fields.get("classifier", [])
             if c.startswith("License ::") and not c.endswith("OSI Approved")] or \
        [v for v in fields.get("license", []) if v and "\n" not in v and len(v) <= 100 and v.upper() != "UNKNOWN"]
    names = list(dict.fromkeys(known for stated in names for known in detect(stated) or [stated]))
    stated = {"expressions": expressions} if expressions else {"names": names} if names else None
    # The metadata of old source packages leaves out what they require.
    requires = fields.get("requires-dist", None if source == "egg-info" else [])
    # An installed copy says nothing about whether the package is for development.
    return Found([PythonPackage(normalized(name), version, None, coded("installed-package", "installed package ({source})", source=source),
                                {**stated, "source": "package METADATA"} if stated else None, requires=requires)])


def is_distributions(location: str) -> bool:
    """Whether a package is where a Linux distribution puts its own: under ``/usr/lib``, not ``/usr/local/lib``. None
    packs them as eggs."""
    if posixpath.basename(posixpath.dirname(location)).lower() == EGG_INFO:
        return False
    return re.search(r"(^|/)usr/lib(64)?/python3?[^/]*/(site|dist)-packages/", location) is not None


def installed_from(notes: dict[str, bytes]) -> str:
    """Where an installed package is from, by its ``direct_url.json`` (PEP 610): the registry without one, and with one
    that names a file, which is most often a wheel of the registry's kept beside an image's build."""
    stated = _direct_url(notes)
    if "vcs_info" in stated:
        return REPOSITORY
    address = stated.get("url")
    if "dir_info" in stated:
        by_conda = notes.get("INSTALLER", b"").strip() == b"conda" or isinstance(address, str) and _BUILT_BY_CONDA.search(address)
        return REGISTRY if by_conda else FOLDER
    return REGISTRY if not isinstance(address, str) or address.startswith("file:") else _of_archive(address)


def hosts_installed_from(notes: dict[str, bytes]) -> tuple[str, ...]:
    return hosts_of(_direct_url(notes).get("url"))


def _direct_url(notes: dict[str, bytes]) -> dict:
    try:
        stated = json.loads(notes["direct_url.json"])
    except (KeyError, ValueError, RecursionError):
        return {}
    return stated if isinstance(stated, dict) else {}
