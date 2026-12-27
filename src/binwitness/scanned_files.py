"""What the files of a scanned directory were, to know them again when a review cites them.

A result names files from the directory's own name down, and does not say where that lay. Two deliveries are often unpacked
to directories of one name, with the same packages in them, and what one of them holds is no evidence for the scan of the
other. So a scan keeps a digest of each file that a review may cite, beside the result and not in it. The file holds no name
and no path in plain text. Both digests are salted, with the salt beside them: whoever has the file can try a name."""
from __future__ import annotations

import codecs
import contextlib
import hashlib
import itertools
import json
import os
import posixpath
import re
import secrets
import stat
import time
from collections import Counter
from collections.abc import Container, Iterable, Iterator
from pathlib import Path

from binwitness import pypi

FILE_NAME = "project-files.json"
FORMAT = 1
FILE_MAX_BYTES = 20_000_000
HEAD_BYTES = 8192       # a NUL in here tells a binary file
FILES_AHEAD, BYTES_AHEAD = 64, 256 * 1024
CLOCKS_APART = 2_000_000_000        # ns: what the time of a file can be ahead of the clock's, as some keep it in steps of two seconds
CLOCK_STEP = 20_000_000             # ns: what it can be behind, as systems take it from a clock that moves on every 4 to 16 ms
UTF16 = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)

# What a package manager or a version control system wrote: a name in there is not the project using it.
DEPENDENCY_FOLDERS = {"node_modules", "bower_components", "jspm_packages", "site-packages", "dist-packages",
                      "__pypackages__", "__pycache__", ".yarn", ".pnpm-store", ".tox", ".nox", ".git", ".hg", ".svn"}
MANIFESTS = {"package-lock.json", ".package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "pnpm-workspace.yaml", "bun.lock", "bun.lockb", "deno.lock", "pyproject.toml", "pipfile", "setup.cfg",
             "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "libs.versions.toml"}
SOURCES = {
    "npm": {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".astro", ".html"},
    "pypi": {".py", ".pyi", ".pyx", ".ipynb"},
    "maven": {".java", ".kt", ".scala", ".groovy", ".jsp", ".jspx"},
}
ANY_SOURCE = set().union(*SOURCES.values())
# What a scan, and what is done with its result, writes into a directory beside binwitness.json.
WRITTEN = {"binwitness.json", "sbom.cdx.json", "sbom.spdx.json", "components.csv", "vulnerabilities.csv", "candidates.csv",
           FILE_NAME, "reviews.json", "reviews.csv", "comparison.json", "comparison.csv", "job.json", "summary.txt", "scan.log",
           "gate.json", "upgrades.csv", "requests.jsonl", "requests.unfinished.jsonl", "report.html"}
_RESULT = re.compile(rb'\s*\{\s*"tool"\s*:\s*\{\s*"name"\s*:\s*"binwitness"')
_ENVIRONMENT = re.compile(rb"^\s*home\s*=", re.IGNORECASE | re.MULTILINE)
# A file against what the scan kept of it: UNREAD then, and NEW since.
SAME, CHANGED, UNREAD, BINARY, NEW = "same", "changed", "unread", "binary", "new"
# Another version may leave out other files: its record says nothing of what a search of this one goes through.
RULES = hashlib.blake2b(repr([FILE_MAX_BYTES, HEAD_BYTES, sorted(DEPENDENCY_FOLDERS), sorted(MANIFESTS), sorted(ANY_SOURCE),
                              sorted(WRITTEN)]).encode(), digest_size=8).hexdigest()


def exists(path: Path) -> bool:
    try:
        return path.exists()
    except (OSError, ValueError):
        return False


def of_a_dependency(path: str) -> bool:
    return not DEPENDENCY_FOLDERS.isdisjoint(path.split("/"))


def _head(path: Path) -> bytes:
    try:
        if not path.is_file():      # a pipe would hold the search up
            return b""
        with path.open("rb") as handle:
            return handle.read(HEAD_BYTES)
    except OSError:
        return b""


def _brought_in(folder: Path) -> bool:
    """Whether a package manager filled the folder, a Python environment by any name included, or a scan kept code in it. A file
    by the name of what tells so is not enough: whatever lies beside it would not be searched."""
    return folder.name in DEPENDENCY_FOLDERS or bool(_ENVIRONMENT.search(_head(folder / "pyvenv.cfg"))) or (
        folder.name == "code" and exists(folder / "names.json") and _is_result(folder.parent / "binwitness.json"))


def _is_result(path: Path) -> bool:
    return bool(_RESULT.match(_head(path)))


def is_link(status: os.stat_result) -> bool:
    """A directory junction of Windows is one as well, which os.walk follows, in a circle if it leads up."""
    return stat.S_ISLNK(status.st_mode) or getattr(status, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)


def leads_out(path: Path, top: Path) -> bool:
    """Whether a link leads to something the search of ``top`` does not come by anyway."""
    try:
        return path.exists() and not path.resolve().is_relative_to(top.resolve())
    except (OSError, ValueError, RuntimeError):
        return False


def is_binary(data: bytes) -> bool:
    return b"\0" in data[:HEAD_BYTES] and not data.startswith(UTF16)


def walk(top: Path, left_out: Counter) -> Iterator[tuple[tuple[str, ...], Path, os.stat_result | None]]:
    """What a directory holds that is the project's own, each with its path below it: the files, the links, which are not
    followed, and, without a status, what cannot be looked at, folders included."""
    closed = []
    for current, folders, files in os.walk(top, onerror=lambda error: closed.append(Path(error.filename))):
        here = Path(current)
        below = here.relative_to(top).parts
        own, links = [], []
        for name in sorted(folders):
            folder = here / name
            if _brought_in(folder):
                left_out["dependency folders"] += 1
                continue
            try:
                status = folder.lstat()
            except OSError:     # in one whose names can be read, and nothing more
                closed.append(folder)
                continue
            if is_link(status):
                links.append(((*below, name), folder, status))
            else:
                own.append(name)
        folders[:] = own
        if "binwitness.json" in files and _is_result(here / "binwitness.json"):
            left_out["files that binwitness wrote"] += len(WRITTEN.intersection(files))
            files = [name for name in files if name not in WRITTEN]
        yield from links
        for name in sorted(files):
            path = here / name
            try:
                status = path.lstat()  # not is_file(), which from Python 3.14 on hides that it is refused
            except OSError:
                status = None
            if status is None or is_link(status) or stat.S_ISREG(status.st_mode):  # a pipe would hold the search up
                yield (*below, name), path, status
    for folder in closed:
        yield folder.relative_to(top).parts, folder, None


def read_ahead(found: Iterable[tuple], known: Container[Path] = ()) -> Iterator[tuple]:
    """What walk yields, the system being asked for the next files meanwhile: a disk takes several times as long to give them one
    after the other."""
    if not hasattr(os, "posix_fadvise"):
        yield from found
        return
    found = iter(found)
    while some := list(itertools.islice(found, FILES_AHEAD)):
        for _, path, status in some:
            if status and stat.S_ISREG(status.st_mode) and path not in known:
                with contextlib.suppress(OSError):
                    file = os.open(path, os.O_RDONLY)
                    try:
                        os.posix_fadvise(file, 0, BYTES_AHEAD, os.POSIX_FADV_WILLNEED)
                    finally:
                        os.close(file)
        yield from some


def content(path: Path, status: os.stat_result | None) -> tuple[bytes | None, bool]:
    """What a file holds, None where it is not read; and whether it is binary, which is read only if it goes by the name of a
    source."""
    if status is None or status.st_size > FILE_MAX_BYTES:
        return None, False
    try:
        with path.open("rb") as handle:
            head = handle.read(HEAD_BYTES)
            binary = is_binary(head)
            return (None if binary and path.suffix.lower() not in ANY_SOURCE else head + handle.read()), binary
    except OSError:
        return None, False


def stamp(status: os.stat_result) -> tuple[int, ...]:
    """What is not the same any more when a file was written to."""
    return status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns


def is_manifest(parts: tuple[str, ...]) -> bool:
    name = parts[-1].lower()
    return name in MANIFESTS or pypi.is_lock(name) or pypi.is_requirements([*parts])


class Files:
    """Of one scanned directory: the digest of each file, None for what was not read (a link that leads elsewhere, a closed
    folder) and False for a binary file; how many of them a search of a folder comes by; and how many of the project's own
    have a digest."""

    def __init__(self, salt: bytes, files: dict[str, str | None] | None = None, folders: dict[str, int] | None = None, own: int = 0):
        self.salt, self.files, self.folders, self.own = salt, files or {}, folders or {}, own

    def _digest(self, data: bytes, of: bytes) -> str:
        return hashlib.blake2b(data, digest_size=16, key=self.salt, person=of).hexdigest()

    def _key(self, parts: tuple[str, ...]) -> str:
        return self._digest(os.fsencode("/".join(parts)), b"path")

    def digest(self, data: bytes) -> str:
        return self._digest(data, b"content")

    def add(self, base: Path, folder: Path) -> Iterator[tuple[str, Path, os.stat_result]]:
        """What ``folder`` holds, which is the directory itself or one in it. Yields the key of each file that was read."""
        try:
            top = folder.resolve()
            inner = top.relative_to(base.resolve()).parts
        except (OSError, ValueError, RuntimeError):     # a link to somewhere else
            return
        searched = Counter({inner: 0})
        for below, path, status in read_ahead(walk(top, Counter())):
            parts, key = inner + below, self._key(inner + below)
            if status and is_link(status):
                if not leads_out(path, top):    # a search comes by what it leads to anyway, if there is anything
                    continue
                data, is_binary = None, False
            else:
                data, is_binary = content(path, status)
            self.files[key] = self.digest(data) if data is not None else False if is_binary else None
            if (data is not None or not is_binary) and parts and not is_manifest(parts):
                for depth in range(len(inner), len(parts)):
                    searched[parts[:depth]] += 1
            if data is not None:
                yield key, path, status
        self.folders |= {self._key(parts): number for parts, number in searched.items()}

    def knows(self, parts: tuple[str, ...]) -> bool:
        """Whether the scan came by a file or a folder there."""
        return (key := self._key(parts)) in self.files or key in self.folders

    def compare(self, parts: tuple[str, ...], digest: str | None) -> str:
        then = self.files.get(self._key(parts), NEW)
        if then == NEW:
            return NEW
        if then is None:
            return UNREAD
        return BINARY if then is False else SAME if then == digest else CHANGED

    def searched(self, parts: tuple[str, ...]) -> int | None:
        """How many files a search of the folder comes by, those of the folders in it included; None for a folder that the scan
        did not have, or kept nothing of."""
        return self.folders.get(self._key(parts))


def _time_before() -> int:
    """What time it was a moment ago. A file that was finished by then has this time or an earlier one, and one that is written
    from now on a later one, though the times of files lag behind the clock."""
    then, until = time.time_ns(), time.monotonic() + 0.2
    while time.time_ns() <= then + CLOCK_STEP and time.monotonic() < until:     # a clock can be set back
        time.sleep(0.002)
    return then


def _ahead() -> int:
    """How far the clock is ahead of the one that is never set."""
    return time.time_ns() - int(time.monotonic() * 1e9)


class Recorder:
    def __init__(self, inputs: Iterable[Path], labels: Iterable[str]):
        """Reads the directories: what comes into them while the scan runs is not what was scanned."""
        self.salt = secrets.token_bytes(16)
        self.began, self._ahead = _time_before(), _ahead()
        self.directories = [(label, Path(path), Files(self.salt)) for path, label in zip(inputs, labels) if Path(path).is_dir()]
        self._read = [(files, key, path, stamp(status)) for _, base, files in self.directories
                      for key, path, status in files.add(base, base)]
        self._read_later: list[tuple[Files, str, Path, tuple[int, ...]]] = []

    def _written_meanwhile(self, status: os.stat_result) -> bool:
        """Whether a file read just now was written to since the scan began. When it was last changed can be set to anything, the
        future included, as unpacking an archive does. What nobody can set is st_ctime, which on Windows is something else."""
        times = (status.st_ctime_ns, status.st_mtime_ns) if os.name == "nt" else (status.st_ctime_ns,)
        # On a clock that was set back since, what is written now has a time from before the scan.
        set_back = self._ahead - _ahead()
        began = self.began - (set_back if set_back > CLOCK_STEP else 0)
        return any(began < at <= time.time_ns() + CLOCKS_APART for at in times)

    def add_packages(self, result: dict):
        """The installed packages that a review may have to cite: those with findings or candidates, and those that bring them
        in. To read all that is installed would take as long as the scan."""
        judged = {purl for table in ("vulnerabilities", "candidates") for entry in (result.get(table) or {}).values()
                  for purl in entry["affects"]}
        chosen = [c for c in result["components"] if c["ecosystem"] in ("npm", "pypi")]
        ways = {(c["ecosystem"], package) for c in chosen if c["purl"] in judged
                for entry in c.get("introduced_by") or () for way in entry["paths"] for package in way["path"]}
        for component in chosen:
            if component["purl"] in judged or (component["ecosystem"], f"{component['name']}@{component['version']}") in ways:
                for location in component["locations"]:
                    for label, base, files in self.directories:
                        inside = location[len(label) + 1:]
                        if location.startswith(label + "/") and "!/" not in location and of_a_dependency(inside):
                            for folder in _installed_in(base, inside):
                                for key, path, status in files.add(base, folder):
                                    if self._written_meanwhile(status):
                                        files.files[key] = None
                                    self._read_later.append((files, key, path, stamp(status)))

    def write(self, directory: Path, result: dict):
        for of_the_project, read in ((True, self._read), (False, self._read_later)):
            for files, key, path, before in read:
                try:
                    is_as_read = stamp(path.lstat()) == before
                except OSError:
                    is_as_read = False
                files.own += of_the_project and is_as_read
                if not is_as_read:      # nobody knows which of the two the scan saw
                    files.files[key] = None
        if not self.directories:
            (directory / FILE_NAME).unlink(missing_ok=True)     # that of an earlier scan
            return
        directory.mkdir(parents=True, exist_ok=True)
        text = json.dumps({"format": FORMAT, "rules": RULES, "scan": result["identity"], "salt": self.salt.hex(), "directories": [
            {"files": files.files, "folders": files.folders, "own": files.own} for _, _, files in self.directories]},
            separators=(",", ":"))
        text = f'{text[:-1]},"sum":"{_sum(text[:-1], result["identity"])}"}}'
        unfinished = directory / f".{FILE_NAME}.tmp-{secrets.token_hex(4)}"
        try:
            unfinished.write_text(text, "utf-8")
            os.replace(unfinished, directory / FILE_NAME)
        finally:
            unfinished.unlink(missing_ok=True)


def _installed_in(base: Path, location: str) -> list[Path]:
    """The folders of a package that is installed, from the file that tells of it."""
    info = posixpath.dirname(location)
    if posixpath.basename(location) == "package.json":
        return [base / info]
    site = posixpath.dirname(info)
    for name in pypi.TELL_WHAT_IS_ITS:
        try:
            if owned := pypi.owned(f"{info}/{name}", (base / info / name).read_bytes()):
                return [folder for folder in (base / site).iterdir() if f"{site}/{folder.name}".lower() in owned and folder.is_dir()]
        except OSError:
            continue
    return []


def _sum(text: str, identity: str) -> str:
    """Of all before it: one number that a disk or an editor changed would let a file that is gone go unnoticed."""
    return hashlib.blake2b(text.encode(), digest_size=16, key=identity.encode()[:64]).hexdigest()


def load(directory: Path, result: dict) -> dict[str, Files] | None:
    """By the names that the result has for its directories. None where the scan kept none, or what is there is another scan's or
    not as it was written."""
    names = [i["name"] for i in result["inputs"] if i.get("type") == "directory"]
    identity = result.get("identity")
    if not isinstance(identity, str) or not identity:
        return None
    try:
        text, _, told = (directory / FILE_NAME).read_text("utf-8").rpartition(',"sum":"')
        if told != _sum(text, identity) + '"}':
            return None
        kept = json.loads(text + "}")
        if kept["format"] != FORMAT or kept["rules"] != RULES or kept["scan"] != identity or len(kept["directories"]) != len(names):
            return None
        salt = bytes.fromhex(kept["salt"])
        return {name: Files(salt, one["files"], one["folders"], one["own"]) for name, one in zip(names, kept["directories"])}
    except (OSError, ValueError, KeyError):
        return None
