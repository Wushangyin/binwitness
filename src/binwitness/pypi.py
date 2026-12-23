"""Python packages from requirements files, lock files (poetry, uv, pdm, Pipenv, pylock.toml) and installed packages."""
from __future__ import annotations

import codecs
import json
import posixpath
import re
from dataclasses import dataclass, field

from binwitness.licenses import detect

LOCKS = {"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "pylock.toml"}
# What installs from the registry on somebody's behalf; anything else under /usr/lib is the distribution's package.
INSTALLERS = {"pip", "uv", "poetry", "pdm", "conda"}
NO_TOML = "reading it needs Python 3.11 or later, or the tomli package"


@dataclass
class PythonPackage:
    name: str           # normalised (PEP 503), as OSV and the registry list it
    version: str
    scope: str | None   # "runtime" | "dev" | "unknown"; None when the source does not say
    source: str         # how the file states it
    license: dict | None = None


@dataclass
class Found:
    packages: list[PythonPackage] = field(default_factory=list)
    unpinned: list[str] = field(default_factory=list)   # requirements without an exact version
    includes: list[str] = field(default_factory=list)   # files a requirements file takes in (-r)
    problem: str | None = None                          # why the file could not be read


def normalized(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_requirements(parts: list[str]) -> bool:
    name = parts[-1].lower()
    return name.endswith(".txt") and (name.startswith("requirements") or name[:-4].endswith("requirements")
                                      or [p.lower() for p in parts[-2:-1]] == ["requirements"])


def is_lock(name: str) -> bool:
    return name in LOCKS or re.fullmatch(r"pylock\.[^.]+\.toml", name) is not None


def is_installed(parts: list[str]) -> bool:
    """A package's own metadata where installers put it. A ``.egg-info`` elsewhere is a source tree's."""
    name, folder = parts[-1].lower(), parts[-2].lower() if len(parts) > 1 else ""
    if name == "metadata":
        return folder.endswith(".dist-info")
    in_site = {"site-packages", "dist-packages"} & set(parts[:-1])
    return bool(in_site) and (name.endswith(".egg-info") or (name == "pkg-info" and folder.endswith(".egg-info")))


def is_note(parts: list[str]) -> bool:
    """A file beside a package's metadata that says who installed it. pip's older way, for a source package without a
    wheel, leaves only the list of its files; a distribution's package has none."""
    folder = parts[-2].lower() if len(parts) > 1 else ""
    return (folder.endswith(".dist-info") and parts[-1] in ("INSTALLER", "direct_url.json")) or (
        folder.endswith(".egg-info") and parts[-1] == "installed-files.txt")


def requirement_name(text: str) -> str | None:
    match = _REQUIREMENT.match(text)
    return normalized(match.group(1)) if match else None


def parse(filename: str, data: bytes) -> Found:
    base = posixpath.basename(filename).lower()
    if base in ("metadata", "pkg-info") or base.endswith(".egg-info"):
        found = _installed(_text(data), "dist-info METADATA" if base == "metadata" else "egg-info")
    elif base == "pipfile.lock":
        found = _pipfile(_text(data))
    elif is_lock(base):
        found = _toml_lock(base, _text(data))
    else:
        found = _requirements(_text(data), base)
    found.packages = [p for p in found.packages if _WRITABLE.fullmatch(p.name) and _WRITABLE.fullmatch(p.version)]
    return found


_WRITABLE = re.compile(r"[^\s\x00-\x1f\ud800-\udfff]+")


def _text(data: bytes) -> str:
    # A Windows shell's ">" writes UTF-16; pip reads a requirements file by its byte order mark too.
    for mark, encoding in ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if data.startswith(mark):
            return data.decode(encoding, "replace")
    return data.decode("utf-8", "replace")


_REQUIREMENT = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$")


def _requirements(text: str, base: str) -> Found:
    found = Found()
    for line in re.sub(r"\\[ \t]*\r?\n", " ", text).splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        # A constraints file (-c) states versions of what others require: read or not, it is part of what is installed.
        if included := re.match(r"^(?:-r|--requirement|-c|--constraint)[\s=]*(\S+)$", line):
            found.includes.append(included.group(1))
        if not line or line.startswith("-"):
            continue
        # Options of one requirement (--hash=...) come after it.
        stated = re.split(r"\s--?[a-z]", line, maxsplit=1)[0].strip()
        match = _REQUIREMENT.match(stated.split(";", 1)[0].strip())
        if not match:
            continue
        name, wanted = match.groups()
        wanted = wanted.strip().removeprefix("(").removesuffix(")").strip()
        # "name @ URL", a path or a URL: not a version of the registry's.
        if wanted and not re.match(r"[=<>!~]", wanted):
            continue
        exact = [v for op, v in re.findall(r"(===?)\s*([^\s,]+)", re.sub(r"[<>!~]=", "", wanted)) if not v.endswith("*")]
        if exact:
            found.packages.append(PythonPackage(normalized(name), exact[0], "unknown", f"pinned in {base}"))
        else:
            found.unpinned.append(stated)
    return found


def _toml(text: str):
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
        document = _toml(text)
    except (ValueError, RecursionError) as error:
        return Found(problem=f"cannot be read as TOML ({error})")
    if document is None:
        return Found(problem=NO_TOML)
    listed = document.get("packages" if base.startswith("pylock") else "package")
    entries = [e for e in listed if isinstance(e, dict) and isinstance(e.get("name"), str)] if isinstance(listed, list) else []
    if base == "uv.lock":
        return Found(_uv(entries))
    scope = {"poetry.lock": _poetry_scope, "pdm.lock": _pdm_scope}.get(base, lambda entry: "unknown")
    return Found([PythonPackage(normalized(e["name"]), e["version"], scope(e), f"listed in {base}")
                  for e in entries if isinstance(e.get("version"), str) and not _elsewhere(e)])


def _elsewhere(entry: dict) -> bool:
    """Whether a package comes from a repository, a folder or a file: its name is then its own saying, and the
    registry's package of that name is another thing, with other advisories."""
    source = entry.get("source")
    if isinstance(source, dict) and (source.get("type") in ("git", "directory", "file", "url")
                                     or not source.keys().isdisjoint({"git", "directory", "path", "url", "editable", "virtual"})
                                     and "type" not in source):
        return True
    return any(entry.get(k) for k in ("git", "path", "url", "file", "editable", "directory", "vcs", "archive"))


def _poetry_scope(entry: dict) -> str:
    groups = entry.get("groups")
    if isinstance(groups, list) and groups:
        # Poetry's groups other than main are for development only: installing the project leaves them out.
        return "runtime" if "main" in groups else "dev"
    return {"main": "runtime", "dev": "dev"}.get(entry.get("category"), "unknown")


def _pdm_scope(entry: dict) -> str:
    # A group may be an extra that ships as well as a development one: only pdm's own name for the latter tells.
    groups = entry.get("groups")
    return "unknown" if not isinstance(groups, list) else \
        "runtime" if "default" in groups else "dev" if groups == ["dev"] else "unknown"


def _uv(entries: list[dict]) -> list[PythonPackage]:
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
            numbers = [n for n in by_name.get(wanted.get("name", ""), ())
                       if wanted.get("version") in (None, entries[n].get("version"))]
            complete = complete and bool(numbers)
            for number in numbers:
                entry = entries[number]
                if number not in seen:
                    seen.add(number)
                    waiting += lines(entry.get("dependencies"))
                for extra in wanted.get("extra") if isinstance(wanted.get("extra"), list) else ():
                    if (number, extra) not in extras:
                        extras.add((number, extra))
                        waiting += lines(groups(entry, "optional-dependencies").get(extra))
        return seen

    own = [e for e in entries if isinstance(e.get("source"), dict) and e["source"].keys() & {"editable", "virtual"}]
    shipped = reached([d for e in own for part in (e.get("dependencies"), *groups(e, "optional-dependencies").values())
                       for d in lines(part)])
    development = reached([d for e in own for part in groups(e, "dev-dependencies").values() for d in lines(part)])
    out = []
    for number, entry in enumerate(entries):
        if isinstance(entry.get("version"), str) and not _elsewhere(entry):
            # Past an entry that is not there, a shipped dependency may lead to this one too.
            scope = "runtime" if number in shipped else "dev" if number in development and complete else "unknown"
            out.append(PythonPackage(normalized(entry["name"]), entry["version"], scope, "listed in uv.lock"))
    return out


def _pipfile(text: str) -> Found:
    if not text.strip():
        return Found()
    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as error:
        return Found(problem=f"cannot be read as JSON ({error})")
    packages: dict[tuple[str, str], PythonPackage] = {}
    for section, listed in document.items() if isinstance(document, dict) else ():
        if section == "_meta" or not isinstance(listed, dict):
            continue
        # Categories of the user's own naming may ship or not.
        scope = {"default": "runtime", "develop": "dev"}.get(section, "unknown")
        for name, entry in listed.items():
            version = entry.get("version") if isinstance(entry, dict) else None
            if isinstance(version, str) and version.startswith("==") and not _elsewhere(entry):
                key = (normalized(name), version.lstrip("=").strip())
                # As for every sighting: shipped if one section says so, for development only if all do.
                if key in packages and (packages[key].scope == "runtime" or scope == "dev"):
                    continue
                packages[key] = PythonPackage(*key, scope, "listed in pipfile.lock")
    return Found(list(packages.values()))


def _installed(text: str, source: str) -> Found:
    fields: dict[str, list[str]] = {}
    last = None
    for line in text.splitlines():
        if not line.strip():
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
        return Found(problem="states no name and version")
    expressions = [e for e in fields.get("license-expression", []) if e]
    names = [c.rsplit("::", 1)[1].strip() for c in fields.get("classifier", [])
             if c.startswith("License ::") and not c.endswith("OSI Approved")] or \
        [v for v in fields.get("license", []) if v and "\n" not in v and len(v) <= 100 and v.upper() != "UNKNOWN"]
    names = list(dict.fromkeys(known for stated in names for known in detect(stated) or [stated]))
    stated = {"expressions": expressions} if expressions else {"names": names} if names else None
    # An installed copy says nothing about whether the package is for development.
    return Found([PythonPackage(normalized(name), version, None, f"installed package ({source})",
                                {**stated, "source": "package METADATA"} if stated else None)])


def is_distributions(location: str) -> bool:
    """Whether a package is where a Linux distribution puts its own: under ``/usr/lib``, not ``/usr/local/lib``."""
    return re.search(r"(^|/)usr/lib(64)?/python3?[^/]*/(site|dist)-packages/", location) is not None


def of_registry(notes: dict[str, bytes]) -> bool:
    """Whether an installed package's ``direct_url.json`` (PEP 610) leaves it the registry's: absent, or an archive (a
    wheel kept beside the image's build). A repository or a folder is somebody's own code under a name of theirs."""
    try:
        stated = json.loads(notes["direct_url.json"])
    except (KeyError, ValueError, RecursionError):
        return True
    return not (isinstance(stated, dict) and ("vcs_info" in stated or "dir_info" in stated))
