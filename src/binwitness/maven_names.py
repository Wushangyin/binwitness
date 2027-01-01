"""Which Maven names are public. A name is sent to a public service only when something shows that everybody can know it: jars
state coordinates of modules that their owner never published, and nothing in a jar says that they are of that kind.

The names of every artifact that Maven Central has a jar of, and of every one that OSV has an advisory for, come with binwitness
as ``maven_names.xz``. ``python -m binwitness.maven_names FILE`` makes that file from the installed datasets; it is made anew
for every release.
"""
from __future__ import annotations

import json
import lzma
import re
import sys
import threading
from collections.abc import Iterable
from importlib import resources
from pathlib import Path

FILE_NAME = "maven_names.xz"
SOURCES = ("maven-hashes", "osv-maven")
# Why a service is not told something.
NAME, VERSION, CLASSIFIER = "name-not-public", "version-not-public", "classifier-not-public"
# A version may be public, and the lists that would tell it could not be read.
UNDECIDED = "versions-not-read"
# Whom what was read during a scan is no secret for: every service, or only the mirror that it was read from. That may be a
# firm's own repository manager, where the firm's modules are beside everybody's.
EVERYBODY, THE_MIRROR = "everybody", "the mirror"


class Listed:
    """The names as they are packed: a line with the dates of the sources, then one for each groupId, in the order of their bytes,
    with its artifactIds after it."""

    def __init__(self, packed: bytes):
        head, _, self._lines = lzma.decompress(packed).partition(b"\n")
        self.as_of: dict[str, str] = json.loads(head)

    def artifacts(self, group: str) -> list[bytes]:
        # Looked for in the text itself: as a dictionary the names take five times the memory, and longer to put in than to search.
        key, lines = group.encode(), self._lines
        low, high = 0, len(lines)
        while low < high:
            start = max(lines.rfind(b"\n", low, (low + high) // 2) + 1, low)
            end = lines.find(b"\n", start)
            found, *artifacts = lines[start:end].split(b"\t")
            if found == key:
                return artifacts
            if found < key:
                low = end + 1
            else:
                high = start
        return []

    def has(self, name: str) -> bool:
        group, _, artifact = name.partition(":")
        return artifact.encode() in self.artifacts(group)

    def groups(self, artifact: str) -> list[str]:
        """The groupIds that have an artifact of this name."""
        starts = (self._lines.rfind(b"\n", 0, found.start()) + 1
                  for found in re.finditer(rb"\t" + re.escape(artifact.encode()) + rb"(?=[\t\n])", self._lines))
        return [self._lines[start:self._lines.index(b"\t", start)].decode() for start in starts]


def packed(names: Iterable[str], as_of: dict[str, str]) -> bytes:
    groups: dict[bytes, set[bytes]] = {}
    for name in names:
        group, _, artifact = name.encode().partition(b":")
        groups.setdefault(group, set()).add(artifact)
    lines = [json.dumps(as_of).encode(), *(b"\t".join([group, *sorted(artifacts)]) for group, artifacts in sorted(groups.items()))]
    return lzma.compress(b"\n".join(lines) + b"\n", preset=9 | lzma.PRESET_EXTREME)


_listed: Listed | None = None
_reading = threading.Lock()


def listed() -> Listed:
    """Read when the first name is in question: it takes a fifth of a second and some memory."""
    global _listed
    with _reading:
        if _listed is None:
            _listed = Listed(resources.files("binwitness").joinpath(FILE_NAME).read_bytes())
    return _listed


class Public:
    """What is known as public in one scan: the names that come with binwitness, those of the installed datasets, and what public
    services said during the scan. Any of them is enough: each has names that the others lack.

    What is read while several lookups run at once counts from the time all of them have ended, so that it does not depend on
    their order what is asked."""

    def __init__(self, db=None):
        """``db``: a :class:`binwitness.localdb.LocalDb` that only this uses: a scan names the datasets that its results rest on."""
        self._db = db
        self.undecided: set[tuple[str, str]] = set()
        self._names: dict[str, bool] = {}
        self._versions: dict[str, frozenset[str]] = {}
        self._told: set[tuple[str, ...]] = set()
        self._just_told: set[tuple[str, ...]] = set()
        self._lock = threading.Lock()

    def tell(self, facts: Iterable[tuple[str, ...]]) -> None:
        """``facts``: whom it is no secret for, then a name, and with it a version, and with that a classifier."""
        with self._lock:
            self._just_told.update(facts)

    def settle(self) -> None:
        with self._lock:
            self._told |= self._just_told
            self._just_told.clear()

    def why_not(self, name: str, version: str | None = None, classifier: str | None = None, to_mirror: bool = False,
                just_told: frozenset[tuple[str, ...]] = frozenset()) -> str | None:
        """Why a service is not told this; None when it may be. ``just_told``: facts from the line of requests that this one
        belongs to."""
        def is_told(*fact) -> bool:
            return any((audience, *fact) in told for audience in ((EVERYBODY, THE_MIRROR) if to_mirror else (EVERYBODY,))
                       for told in (self._told, just_told))

        if not (is_told(name) or self._is_listed(name)):
            return NAME
        if version is not None and not (is_told(name, version) or version in self._versions_of(name)):
            return UNDECIDED if (name, version) in self.undecided else VERSION
        if classifier is not None and not is_told(name, version, classifier):
            return CLASSIFIER
        return None

    def has_group(self, group: str) -> bool:
        """Whether something is published under a groupId. Not one above or below it: ``com.example.internal`` beside
        ``com.example``."""
        return bool(listed().artifacts(group)) or any(len(fact) == 2 and fact[0] == EVERYBODY and fact[1].partition(":")[0] == group
                                                      for fact in self._told)

    def has_version(self, version: str, just_told: frozenset[tuple[str, ...]] = frozenset()) -> bool:
        """Whether a public service named a version, of whatever it is one."""
        return any(len(fact) == 3 and fact[0] == EVERYBODY and fact[2] == version for told in (self._told, just_told) for fact in told)

    def groups(self, artifact: str) -> list[str]:
        """Those that have an artifact of this name."""
        return sorted({*listed().groups(artifact), *(self._db.maven_groups(artifact) if self._db is not None else ())})

    def _is_listed(self, name: str) -> bool:
        if name not in self._names:
            self._names[name] = self._db is not None and self._db.known_package(name) or listed().has(name)
        return self._names[name]

    def _versions_of(self, name: str) -> frozenset[str]:
        if name not in self._versions:
            group, _, artifact = name.partition(":")
            self._versions[name] = frozenset(self._db.maven_versions(group, artifact)
                                             if self._db is not None and self._db.has("maven-hashes") else ())
        return self._versions[name]

    def close(self) -> None:
        if self._db is not None:
            self._db.close()

    def as_of(self) -> str:
        """The day up to which every artifact that was published is known."""
        installed = self._db.names_as_of() if self._db is not None and self._db.has("maven-hashes") else None
        return max(listed().as_of["maven-hashes"], installed or "")[:10]


def _names_of(db) -> set[str]:
    return {f"{group}:{artifact}" for group, artifact in db.maven_artifacts()} | set(db.osv_packages("maven"))


if __name__ == "__main__":
    from binwitness.localdb import LocalDb
    datasets = LocalDb()
    Path(sys.argv[1]).write_bytes(packed(_names_of(datasets), {"maven-hashes": datasets.names_as_of(), "osv-maven": datasets.data_as_of("osv-maven")}))
