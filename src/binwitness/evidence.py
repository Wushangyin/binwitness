"""Evidence of a review that binwitness checks itself, beyond a scan's code store: a line of the project's own files,
a name none of them holds, a sentence of the advisory or CVE record, a flag of the scan's own.

The files are the client's to read, not ours to show. Only whole lines and whole names are compared, and an answer
says no more than whether they are there: a part of either would let a client spell out a file it was not given."""
from __future__ import annotations

import codecs
import json
import os
import re
import stat
from collections import Counter
from collections.abc import Callable, Collection, Iterable
from pathlib import Path

from binwitness import pypi
from binwitness.nvd import flags_of

LINE_MAX_CHARS = 1000
QUOTE_MIN_CHARS = 4
FILE_MAX_BYTES = 20_000_000
HEAD_BYTES = 8192       # a NUL in here tells a binary file
SHOWN = 5

# What a package manager or a version control system wrote: a name in there is not the project using it.
DEPENDENCY_FOLDERS = {"node_modules", "bower_components", "jspm_packages", "site-packages", "dist-packages",
                      "__pypackages__", "__pycache__", ".yarn", ".pnpm-store", ".tox", ".nox", ".git", ".hg", ".svn"}
MANIFESTS = {"package-lock.json", ".package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "pnpm-workspace.yaml", "bun.lock", "bun.lockb", "deno.lock", "pyproject.toml", "pipfile", "setup.cfg",
             "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "libs.versions.toml"}
# The tables of package.json that only name packages; the rest of it (scripts, a tool's settings) uses them.
DEPENDENCY_TABLES = {"dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
                     "peerDependenciesMeta", "dependenciesMeta", "bundleDependencies", "bundledDependencies",
                     "overrides", "resolutions", "pnpm"}
SOURCES = {
    "npm": {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".astro", ".html"},
    "pypi": {".py", ".pyi", ".pyx", ".ipynb"},
    "maven": {".java", ".kt", ".scala", ".groovy", ".jsp", ".jspx"},
}
# Python packages whose module has another name than the package, as "-" for "_" aside.
IMPORTED_AS = {
    "beautifulsoup4": "bs4", "django-allauth": "allauth", "django-cors-headers": "corsheaders",
    "djangorestframework": "rest_framework", "dnspython": "dns", "gitpython": "git", "mysqlclient": "MySQLdb",
    "opencv-contrib-python": "cv2", "opencv-python": "cv2", "opencv-python-headless": "cv2", "pillow": "PIL",
    "psycopg2-binary": "psycopg2", "pycrypto": "Crypto", "pycryptodome": "Crypto", "pycryptodomex": "Cryptodome",
    "pyjwt": "jwt", "pymdown-extensions": "pymdownx", "pynacl": "nacl", "pyopenssl": "OpenSSL",
    "python-dateutil": "dateutil", "python-dotenv": "dotenv", "python-engineio": "engineio", "python-jose": "jose",
    "python-ldap": "ldap", "python-multipart": "multipart", "python-socketio": "socketio", "pyyaml": "yaml",
    "pyzmq": "zmq", "scikit-image": "skimage", "scikit-learn": "sklearn",
}
# It ends in a letter or digit: "yaml." is nowhere in "import yaml".
UTF16 = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
_NAME = re.compile(r"[@$]?\w(?:[\w@./$-]{0,198}\w)?", re.ASCII)


class EvidenceError(ValueError):
    """The evidence does not show what it is cited for; the message says why."""


class NotThere(EvidenceError):
    """The project is there, and does not have the file."""


def _lines(content: str) -> list[str]:
    lines = re.split(r"\r\n|\r|\n", content)  # as an editor numbers them, not at a form feed or U+2028
    if lines[-1] == "":
        lines.pop()
    return lines


def quoted(text) -> str:
    """A quote on one line, however its source breaks and indents it."""
    return " ".join(text.split()) if isinstance(text, str) else ""


class Project:
    """The directories a scan read, found again on this machine: a result names its files from the input's own name
    down, and does not say where the input was."""

    def __init__(self, result: dict, roots: Iterable[Path] = (), started_with: Iterable[str] = ()):
        self.roots = tuple(roots)
        self.started_with = tuple(Path(p) for p in started_with)
        self.names = [i["name"] for i in result["inputs"] if i.get("type") == "directory"]
        self._found = {name: [] for name in self.names}
        for item in result["components"]:
            for location in item.get("locations") or ():
                for name in self.names:
                    if location.startswith(name + "/"):
                        self._found[name].append(location[len(name) + 1:].split("!/")[0])

    def line(self, item: dict) -> dict:
        _only(item, "file", "line", "text")
        text, number = quoted(item.get("text")), item.get("line")
        if not isinstance(item.get("file"), str) or not item["file"].strip():
            raise EvidenceError("file must be the path of a file of the project")
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise EvidenceError("line must be a positive integer")
        if not re.search(r"\w", text) or len(text) > LINE_MAX_CHARS:
            raise EvidenceError(f"text must be the whole of that line, with a letter or digit in it and at most "
                                f"{LINE_MAX_CHARS} characters")
        shown, path = self._locate(item["file"])
        try:
            if not path.is_file():
                raise NotThere(f"no such file: {shown}")
            if path.stat().st_size > FILE_MAX_BYTES:
                raise EvidenceError(f"{shown} is too large to check a line of")
            content = _decoded(path.read_bytes())
        except OSError as error:
            raise EvidenceError(f"{shown} cannot be read ({error.strerror})") from None
        lines = _lines(content)
        if number > len(lines):
            raise EvidenceError(f"{shown} has {len(lines)} lines")
        if quoted(lines[number - 1]) != text:
            at = next((i for i, line in enumerate(lines, 1) if quoted(line) == text), None)
            raise EvidenceError(f"the text is not the whole of line {number} of {shown}; "
                                + (f"it is line {at}" if at else "quote the line in full, as the file has it"))
        return {"file": shown, "line": number, "text": text}

    def lines(self, given: str) -> list[str]:
        """The lines of a file, so read that two that differ never read the same."""
        shown, path = self._locate(given)
        try:
            if not path.is_file():
                raise NotThere(f"no such file: {shown}")
            if path.stat().st_size > FILE_MAX_BYTES:
                raise EvidenceError(f"{shown} is too large to check a line of")
            data = path.read_bytes()
        except OSError as error:
            raise EvidenceError(f"{shown} cannot be read ({error.strerror})") from None
        if data.startswith(UTF16):
            try:
                return _lines(data.decode("utf-16", "surrogatepass"))
            except UnicodeDecodeError:
                pass
        return _lines(data.decode("utf-8", "surrogateescape"))

    def occurring(self, names: Iterable[str], packages: Iterable[str], place: str | None,
                  ecosystem: str) -> tuple[set[str], int, int, int]:
        """Which of the names, absent once, now occur in a directory; how many files could not be read, how many links
        were not followed, and how many source files there are."""
        _, directories = self._directories(place)
        packages = {pypi.normalized(name) for name in packages} if ecosystem == "pypi" else set()
        held, counts, _ = self._search(directories, {name: _pattern(name, packages) for name in names},
                                       SOURCES.get(ecosystem, set()))
        return {name for name, files in held.items() if files}, counts["unread"], counts["links"], counts["sources"]

    def absent(self, items: list[dict], component: dict, show_files: bool, owners: Iterable[str] = ()) -> list[dict]:
        """Names that no file of the project holds as whole words. Each directory is read once for all of them.
        ``owners``: the packages that bring the component in, which may be looked for too."""
        names = []
        for item in items:
            _only(item, "absent", "in")
            match = _NAME.fullmatch(item["absent"].strip()) if isinstance(item["absent"], str) else None
            if not match:
                raise EvidenceError("absent must be one whole name as code writes it, without quotes (letters, digits and "
                                    ". _ - / @ $ within), at most 200 characters")
            if "in" in item and (not isinstance(item["in"], str) or not item["in"].strip()):
                raise EvidenceError("in must be a directory of the project")
            names.append(match[0])
        python = component["ecosystem"] == "pypi"
        packages = {pypi.normalized(name) for name in (component["name"], *owners)} if python else set()
        where = [self._directories(item.get("in")) for item in items]
        whole = ", ".join(self.names)
        for name, (shown, _) in zip(names, where):
            # A search for "PyYAML" finds nothing in code that says ``import yaml``.
            module = IMPORTED_AS.get(pypi.normalized(name)) if pypi.normalized(name) in packages else None
            if module and not any(other == module and at in (shown, whole) for other, (at, _) in zip(names, where)):
                raise EvidenceError(f"{name} is imported as {module}: look for that name in {shown} too")
        patterns = {name: _pattern(name, packages) for name in names}
        sources = SOURCES.get(component["ecosystem"], set())
        answers: list[dict] = [{} for _ in items]
        places: dict[str, tuple[list, list[int]]] = {}
        for n, (shown, directories) in enumerate(where):
            places.setdefault(shown, (directories, []))[1].append(n)
        for shown, (directories, chosen) in places.items():
            held, counts, left_out = self._search(directories, {names[n]: patterns[names[n]] for n in chosen}, sources)
            for n in chosen:
                if held[names[n]]:
                    files = held[names[n]]
                    raise EvidenceError(
                        f"{names[n]} occurs in {len(files)} file{'' if len(files) == 1 else 's'} of {shown}"
                        + (": " + ", ".join(files[:SHOWN]) + (", ..." if len(files) > SHOWN else "") if show_files else
                           "; search for it with your own tools"))
            if not counts["sources"]:
                raise EvidenceError(f"there is no source file ({', '.join(sorted(sources))}) in {shown}, so a search of "
                                    f"it shows nothing")
            for n in chosen:
                answers[n] = {"absent": names[n], "in": shown, "files_searched": counts["files"],
                              **({"files_not_read": counts["unread"]} if counts["unread"] else {}),
                              **({"links_not_followed": counts["links"]} if counts["links"] else {}),
                              **({"left_out": dict(sorted(left_out.items()))} if left_out else {})}
        return answers

    def _locate(self, given: str) -> tuple[str, Path]:
        """The path as the scan names it, and where it is. Raises when it is not in a directory the scan read."""
        if not self.names:
            raise EvidenceError("this scan read no directory, and the files inside an archive cannot be checked")
        if not self.roots:
            raise EvidenceError("the server was started without --root, so it does not check files; start it with "
                                "--root DIR, a directory that holds the project")
        given = os.path.expanduser(given.strip())
        if os.sep == "\\":
            given = given.replace("\\", "/")
        if os.path.isabs(given):
            tried = [Path(os.path.normpath(given))]
        else:
            clean = os.path.normpath(given)
            tried = [Path(os.path.normpath(above / clean)) for above in self._above()]
        inside = [(name, base, path) for path in tried for name, base in self._bases(path)]
        # Of several places the path may mean, one where it exists.
        for name, base, path in sorted(inside, key=lambda found: not _exists(found[2])):
            shown = "/".join([name, *path.relative_to(base).parts])
            try:
                real = path.resolve()
                if not any(real.is_relative_to(root) for root in self.roots) or not real.is_relative_to(base.resolve()):
                    raise EvidenceError(f"{shown} leads outside the project")
            except (OSError, ValueError, RuntimeError) as error:  # a loop of links, a NUL in the name
                if isinstance(error, EvidenceError):
                    raise
                raise EvidenceError(f"no such file: {shown}".replace("\0", "?")) from None
            return shown, path
        start = " or ".join(name + "/" for name in self.names[:SHOWN])
        raise EvidenceError(f"{given or 'the project'} is not among the files of this scan; give it as the scan does, from "
                            f"{start}, or by its full path when that directory does not lie directly in a --root"
                            .replace("\0", "?"))

    def _above(self) -> list[Path]:
        """The directories a path of the result may start from."""
        deepest = max(len(name.split("/")) for name in self.names)
        places = [path.parents[len(name.split("/")) - 1] for path in self.started_with for name in self.names
                  if len(path.parents) >= len(name.split("/"))]
        for root in self.roots:
            places += [root, *list(root.parents)[:deepest]]
        return list(dict.fromkeys(places))

    def _bases(self, path: Path) -> list[tuple[str, Path]]:
        found = []
        for name in self.names:
            tail = Path(name)
            for above in (path, *path.parents):
                # Its name alone could be another directory's: it must hold a file the scan found there, and be what
                # the scan was given, where that is known.
                if (Path(*above.parts[-len(tail.parts):]) == tail
                        and any(_exists(above / at) for at in self._found[name][:200])
                        and (not self.started_with or any(_same(above, given) for given in self.started_with))):
                    found.append((name, above))
        return found

    def _directories(self, place: str | None) -> tuple[str, list[tuple[str, Path]]]:
        located = [self._locate(name) for name in ([place] if place else self.names or [""])]
        for shown, path in located:
            if not path.is_dir():
                raise NotThere(f"no such directory: {shown}")
        return ", ".join(shown for shown, _ in located), located

    @staticmethod
    def _search(directories, patterns: dict[str, re.Pattern],
                sources: set[str]) -> tuple[dict[str, list[str]], Counter, Counter]:
        held: dict[str, list[str]] = {name: [] for name in patterns}
        counts, left_out = Counter(), Counter()

        def unlisted(error: OSError):
            counts["unread"] += 1

        for shown, top in directories:
            for current, folders, files in os.walk(top, onerror=unlisted):
                here = Path(current)
                kept = [f for f in sorted(folders) if not _brought_in(here / f)]
                left_out["dependency folders"] += len(folders) - len(kept)
                folders[:] = kept
                counts["links"] += sum(_leads_out(here / f, top) for f in kept)
                for file in sorted(files):
                    path = here / file
                    relative = path.relative_to(top).parts
                    try:
                        if path.is_symlink():
                            counts["links"] += _leads_out(path, top)
                            continue
                        status = path.stat()  # not is_file(), which from Python 3.14 on hides that it is refused
                        if not stat.S_ISREG(status.st_mode):  # a pipe would hold the search up
                            continue
                        if (file.lower() in MANIFESTS or pypi.is_lock(file.lower())
                                or pypi.is_requirements([*relative])):
                            left_out["lock files and manifests"] += 1
                            continue
                        if status.st_size > FILE_MAX_BYTES:
                            counts["unread"] += 1
                            continue
                        with path.open("rb") as handle:
                            data = handle.read(HEAD_BYTES)
                            if (b"\0" in data and not data.startswith(UTF16)
                                    and path.suffix.lower() not in sources):
                                left_out["binary files"] += 1
                                continue
                            data += handle.read()
                    except OSError:
                        counts["unread"] += 1
                        continue
                    if data.startswith(UTF16):
                        data = _decoded(data).encode("utf-8", "replace")
                    if file == "package.json":
                        data = _without_dependencies(data)
                    counts["files"] += 1
                    counts["sources"] += path.suffix.lower() in sources
                    folded = data.lower() if any(p.flags & re.IGNORECASE for p in patterns.values()) else b""
                    for name, pattern in patterns.items():
                        # The plain search first: with its word boundaries the pattern takes 30 times as long.
                        plain, text = ((max(pypi.normalized(name).split("-"), key=len), folded)
                                       if pattern.flags & re.IGNORECASE else (name, data))
                        if plain.encode() in text and pattern.search(data):
                            held[name].append("/".join([shown, *relative]))
        return held, counts, +left_out


def record(item: dict, texts: Callable[[str], list[str]], ids: dict[str, str]) -> dict:
    """A sentence of a record: ``texts`` gives those of a finding, ``ids`` leads from every id it goes by to its own."""
    _only(item, "record", "text")
    key = ids.get(item["record"].strip().upper()) if isinstance(item["record"], str) else None
    if key is None:
        raise EvidenceError(f"record {item['record']} is not one this review judges")
    text = quoted(item.get("text"))
    if len(text) < QUOTE_MIN_CHARS:
        raise EvidenceError(f"text must quote the record, in at least {QUOTE_MIN_CHARS} characters")
    if not any(text in quoted(said) for said in texts(key)):
        raise EvidenceError(f"the record of {key} does not say that; quote it word for word, as this server shows it")
    return {"record": key, "text": text}


def said_by_nvd(entry: dict, pair: dict) -> list[str]:
    """The texts of a candidate's record, to check a quote against."""
    return [entry["description"], pair.get("versions") or "", pair.get("cna_product") or "", pair.get("cpe") or "",
            *entry["references"], *entry["cwe"]]


def flags_of_pair(kind: str, pair: dict, component: dict) -> list[str]:
    """What the scan flags a finding or a candidate with, for this component."""
    flags = [*flags_of(pair), *(["corroborated"] if pair.get("corroborated") else [])] if kind == "candidate" else []
    return flags + (["dev_only"] if component.get("scope") == "dev" else [])


def flag(item: dict, flags: list[str]) -> dict:
    _only(item, "flag")
    if item["flag"] not in flags:
        raise EvidenceError(f"binwitness did not flag this so; its flags here: {', '.join(flags) or 'none'}")
    return {"flag": item["flag"]}


def owners_of(ways: dict) -> list[str]:
    """The project's own dependencies that bring a package in, as output.brought_in has it."""
    return sorted({path[0].rsplit("@", 1)[0] for path in ways["paths"] if len(path) > 1})


def left_open(resolved: list[dict], component: dict, ways: dict, directories: list[str]) -> str | None:
    """What the evidence for a package not being called leaves open: a search of a part of the project, and what other
    packages do with it, which the project's own files do not show. Raises when nothing but names missing from those
    files is cited, and they would not name it anyway."""
    python = component["ecosystem"] == "pypi"
    owners = owners_of(ways)
    packages = {pypi.normalized(name) for name in (component["name"], *owners)} if python else set()
    searched: dict[str, set[str]] = {}
    for item in resolved:
        if "absent" in item:
            whole = item["in"] == ", ".join(directories)
            # Any spelling of a Python package's name finds all the others.
            name = spelled if (spelled := pypi.normalized(item["absent"])) in packages else item["absent"]
            searched.setdefault(name, set()).update(directories if whole else [item["in"]])
    everywhere = {name for name, places in searched.items() if places >= set(directories)}
    parts = sorted({place for name in searched.keys() - everywhere for place in searched[name]})
    notes = [f"only {', '.join(parts)} was searched, not the whole project"] if parts else []
    own = any("file" in item and not _of_a_dependency(item["file"]) for item in resolved)
    elsewhere = any(item.keys() & {"class", "fact", "resource"} or _of_a_dependency(item.get("file", "")) for item in resolved)
    if (searched or own) and not elsewhere:
        left = [name for name in owners if name not in everywhere and not (python and IMPORTED_AS.get(name) in everywhere)]
        named = ", ".join(left[:SHOWN]) + (", ..." if len(left) > SHOWN else "") if left else "more packages than the scan lists"
        if not ways["direct"] and not ways["paths"]:
            notes.append("the scan does not know what brings this package in: another package may call it, and no code "
                         "of one is cited")
        elif left or ways["total"] > len(ways["paths"]):
            if not ways["direct"] and not own:
                raise EvidenceError(
                    f"{component['name']} is brought in by {named}, so the project's own files need not name it for it to "
                    f"be called. Cite how it is used there (a line under {'site-packages' if python else 'node_modules'}), "
                    f"show that what brings it in is not used either, or record unsure")
            notes.append(f"it is {'also ' if ways['direct'] else ''}brought in by {named}, which may call it: no code of "
                         f"theirs is cited")
        elif ways["silent"]:
            notes.append(f"what {ways['silent']} of the other packages require is not known: one of them may call it")
        relied_on = {*(set(owners) - set(left)), *(() if own else (pypi.normalized(component["name"]),))} & everywhere
        if python and (unsure := sorted(relied_on - IMPORTED_AS.keys())):
            notes.append(f"the code may name a module that is not called as its package is: {', '.join(unsure[:SHOWN])}"
                         + (", ..." if len(unsure) > SHOWN else ""))
    return "; ".join(notes) or None


def _of_a_dependency(file: str) -> bool:
    return not DEPENDENCY_FOLDERS.isdisjoint(file.split("/"))


def _only(item: dict, *keys: str):
    if extra := sorted(set(item) - set(keys)):
        raise EvidenceError(f"unexpected keys: {', '.join(map(str, extra))}; this kind has {', '.join(keys)}")


def _exists(path: Path) -> bool:
    try:
        return path.exists()
    except (OSError, ValueError):
        return False


def _same(one: Path, other: Path) -> bool:
    try:
        return one == other or one.resolve() == other.resolve()
    except (OSError, ValueError, RuntimeError):
        return False


def _leads_out(path: Path, top: Path) -> bool:
    """Whether a link leads to something the search of ``top`` does not come by anyway."""
    try:
        return path.is_symlink() and path.exists() and not path.resolve().is_relative_to(top.resolve())
    except (OSError, ValueError, RuntimeError):
        return False


def _brought_in(folder: Path) -> bool:
    """Whether a package manager filled the folder, a Python environment by any name included, or a scan did."""
    return (folder.name in DEPENDENCY_FOLDERS or _exists(folder / "pyvenv.cfg") or _exists(folder / "binwitness.json"))


def _pattern(name: str, packages: Collection[str] = ()) -> re.Pattern:
    """The name as a whole word: "glob" is in "glob(p)" and in "'glob/lib'", not in "globber". The name of one of the
    Python ``packages`` in any of its spellings: "zope-interface" is in "import zope.interface", "pyqt5" in "import PyQt5"."""
    if (package := pypi.normalized(name)) in packages:
        return re.compile((r"(?<!\w)" + r"[-_.]+".join(map(re.escape, package.split("-"))) + r"(?!\w)").encode(), re.IGNORECASE)
    return re.compile(((r"(?<!\w)" if name[0] not in "@$" else "") + re.escape(name) + r"(?!\w)").encode())


def _decoded(data: bytes) -> str:
    """The text of a file; what a Windows editor saved as UTF-16 included."""
    return data.decode("utf-16" if data.startswith(UTF16) else "utf-8-sig", "replace")


def _without_dependencies(data: bytes) -> bytes:
    try:
        manifest = json.loads(data)
    except (ValueError, RecursionError):
        return data
    if not isinstance(manifest, dict):
        return data
    kept = {}
    for key, value in manifest.items():
        if key not in DEPENDENCY_TABLES:
            kept[key] = value
        elif isinstance(value, dict):  # "old-glob": "npm:glob@7" lets the code name glob otherwise: that stays
            kept[key] = {k: v for k, v in value.items() if isinstance(v, str) and v.startswith("npm:")}
    return json.dumps(kept, ensure_ascii=False).encode("utf-8", "surrogatepass")
