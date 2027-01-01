"""Facts a jar states about itself: Maven coordinates, embedded components, manifest and license texts."""
from __future__ import annotations

import lzma
import posixpath
import re
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from binwitness import traces
from binwitness.archive import file_digests, listed_once, open_zip
from binwitness import pom
from binwitness.dependencies import OWN_POM, Stated, is_of, names as names_needed, shipped, stated as stated_in
from binwitness.licenses import detect, manifest_value, pom_licenses

MANIFEST_KEYS = ("Implementation-Title", "Implementation-Version", "Implementation-Vendor",
                 "Bundle-SymbolicName", "Bundle-Version", "Automatic-Module-Name")
NETTY_VERSIONS = "META-INF/io.netty.versions.properties"
# Extensions a Maven artifact that is a zip of classes is published with.
ARTIFACT_EXTENSION = re.compile(r"\.(jar|hpi|jpi|aar|nar|kar|rar)$", re.I)
_ENTRY_ERRORS = (zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, OSError, RuntimeError, ValueError)


@dataclass
class JarFacts:
    filename: str
    sha1: str
    sha256: str
    size: int
    coordinate: tuple[str, str, str] | None = None    # from the jar's own pom.properties
    embedded: list[tuple[str, str, str]] = field(default_factory=list)  # other pom.properties (shaded in)
    # Those below a folder of the jar, where the application's class loader does not find them: what a Java agent
    # brings (OpenTelemetry's inst/, with classes named .classdata) and ehcache's private classpath. Never the jar itself.
    hidden: list[tuple[str, str, str]] = field(default_factory=list)
    merged: list[tuple[str, str, str]] = field(default_factory=list)    # modules of an all-in-one artifact
    # Libraries that were merged into the jar in two versions, its files listed twice: groupId, artifactId, the version
    # listed last, which is the one that Java loads and that is among those above, and another.
    twice: list[tuple[str, str, str, str]] = field(default_factory=list)
    # What libraries merged into the jar say of themselves in their own classes and resources (see traces), and the entry
    # that says it.
    traces: list[tuple[str, str, str, str]] = field(default_factory=list)
    manifest: dict[str, str] = field(default_factory=dict)
    licenses: list[str] = field(default_factory=list)
    license_source: str = ""
    # Of each coordinate among those above, the licenses that the pom.xml beside its pom.properties states; more than one
    # set when the jar holds several copies.
    pom_licenses: dict[tuple[str, str, str], set[tuple[str, ...]]] = field(default_factory=dict)
    # And what it says that the library depends on. None when several copies say different things.
    pom_dependencies: dict[tuple[str, str, str], Stated | None] = field(default_factory=dict)
    # The same of the jar's own pom.xml; None when it carries none of its own.
    dependencies: Stated | None = None
    readable: bool = True
    damaged: list[str] = field(default_factory=list)  # entries that could not be read
    # zlib-compressed "crc size name" of the file entries, NUL between them (the one character zipfile leaves
    # in no name; an entry may be named with a line break), for comparison with a published artifact.
    # Compressed, a thousand jars' listings take a few MB.
    listing: bytes | None = None
    asks: list[tuple[str, str]] = field(default_factory=list)      # those of them that the project is shipped with
    # False when the coordinate is the only pom.properties in a jar whose name does not mention it: either the
    # jar was renamed, or the properties belong to a library shaded into it (guice carries only cglib's).
    named_by_file: bool = False


def entries(facts: JarFacts) -> dict[str, tuple[int, int]] | None:
    """File entries of a jar as name -> (CRC-32, uncompressed size), from :attr:`JarFacts.listing`."""
    if facts.listing is None:
        return None
    out = {}
    for line in filter(None, zlib.decompress(facts.listing).decode("utf-8").split("\0")):
        crc, size, name = line.split(" ", 2)
        out[name] = (int(crc, 16), int(size))
    return out


def packages_in(jars: Iterable[JarFacts]) -> Iterator[str]:
    """The packages that the class files of ``jars`` are in."""
    for facts in jars:
        folders = {name.rpartition("/")[0] for name in entries(facts) or () if name.endswith(".class")}
        yield from {_WHERE_PACKAGES_BEGIN.sub("", folder).replace("/", ".") for folder in folders}


# For a later Java, or in what an application server or Spring Boot starts.
_WHERE_PACKAGES_BEGIN = re.compile(r"^(?:META-INF/versions/\d+|WEB-INF/classes|BOOT-INF/classes)(?:/|$)")


def split_name(filename: str) -> tuple[str, str]:
    """``caffeine-api.hpi`` -> (``caffeine-api``, ``.hpi``); names without a known extension keep their dots."""
    match = ARTIFACT_EXTENSION.search(filename)
    return (filename[:match.start()], match.group(0).lower()) if match else (filename, ".jar")


def jar_facts(filename: str, source: bytes | Path, digests: tuple[str, str, int] | None = None,
              collect=None, read_names: bool = True) -> JarFacts:
    """``source``: the jar's bytes or its path; ``digests`` as :func:`file_digests` returns them, if known.
    ``collect``: given every entry it ``wants(name, size)``, read anyway to check it (see reachability.Unit)."""
    facts = JarFacts(filename, *(digests or file_digests(source)))
    try:
        archive = open_zip(source, read_names)
    except _ENTRY_ERRORS as error:
        facts.readable = False
        if collect is not None:
            collect.not_read(None, f"jar cannot be opened ({error.__class__.__name__}: {error})")
        return facts
    with archive:
        _read_facts(facts, archive, collect)
    return facts


def _read_facts(facts: JarFacts, archive: zipfile.ZipFile, collect=None):
    # A name listed twice over different data reads its last listing, as zipfile does.
    listing = listed_once(archive)
    by_name = dict(listing)
    names = list(by_name)
    failed = {}

    def read(name: str, info: zipfile.ZipInfo | None = None) -> bytes:
        # A jar with one corrupt or encrypted entry is still a jar: report the entry, keep the rest.
        info = info or by_name[name]
        try:
            return archive.read(info)
        except _ENTRY_ERRORS as error:
            failed[info] = error
            return b""

    listings: dict[str, list[zipfile.ZipInfo]] = {}
    for name, info in listing:
        listings.setdefault(name, []).append(info)
    gavs, hidden = [], set()
    for name in names:
        if name.endswith("/pom.properties") and (name.startswith("META-INF/maven/") or "/META-INF/maven/" in name):
            if not (stated := coordinates(read(name))):
                continue
            if len(names) < len(listing):
                others = {coordinates(read(name, info)) for info in listings[name] if info is not by_name[name]}
                facts.twice += [(*stated, other[2]) for other in sorted(filter(None, others)) if other[:2] == stated[:2] and other != stated]
            base = name.rsplit("/", 1)[0]
            for info in listings.get(f"{base}/pom.xml", ()):
                project = pom.project(pom.decoded(read(info.filename, info)))
                # A pom.xml left from another library, or another version of it, says nothing of this one, and one that
                # names no license leaves that to its parent. What cannot be read, or not be told which license it
                # means, may say otherwise than the rest.
                if not project or project.coordinate == stated and project.licenses:
                    facts.pom_licenses.setdefault(stated, set()).add(
                        tuple(sorted(detect(project.licenses))) if project else ())
            text = pom.decoded(read(f"{base}/pom.xml")) if f"{base}/pom.xml" in by_name else ""
            if is_of(text, stated) and (needed := stated_in(text)) is not None:
                known = facts.pom_dependencies.setdefault(stated, needed)
                if known is not None and (known.parent != needed.parent or set(names_needed(known)) != set(names_needed(needed))):
                    facts.pom_dependencies[stated] = None
            if name.startswith("META-INF/maven/"):
                gavs.append((*stated, base))
            else:
                hidden.add(stated)
    pick = max(gavs, key=lambda entry: filename_match(facts.filename, entry[:3]), default=None)
    if pick:
        facts.named_by_file = bool(filename_match(facts.filename, pick[:3]))
    if pick and (facts.named_by_file or len(gavs) == 1):
        g, a, v, base = pick
        facts.coordinate = (g, a, v)
        facts.embedded = sorted({x[:3] for x in gavs if x[:3] != (g, a, v)})
        if f"{base}/pom.xml" in names:
            text = pom.decoded(read(f"{base}/pom.xml"))
            # One left from another project says nothing of this one.
            if is_of(text, (g, a, v)):
                found = pom_licenses(text)
                if found:
                    facts.licenses, facts.license_source = found, OWN_POM
                # An entry that could not be read says nothing, not "no dependencies".
                facts.dependencies = stated_in(text)
                facts.asks = shipped(text)
    else:
        # No pom.properties matches the file: every embedded GAV is a candidate, none is the jar itself.
        facts.embedded = sorted({x[:3] for x in gavs})
    facts.hidden = sorted(hidden.difference(x[:3] for x in gavs))
    if "META-INF/MANIFEST.MF" in names:
        raw = read("META-INF/MANIFEST.MF")
        facts.manifest = {k: v for k in MANIFEST_KEYS if (v := manifest_value(raw, k))}
        if not facts.licenses:
            value = manifest_value(raw, "Bundle-License")
            if value and detect(value):
                facts.licenses, facts.license_source = detect(value), "jar: MANIFEST Bundle-License"
    if not facts.licenses:
        for name in sorted(names, key=len):
            base = posixpath.basename(name).lower()
            if (name.count("/") <= 1 and not name.endswith("/")
                    and re.match(r"(license|licence|copying)([._-].*)?$", base)):
                # Read the whole text: exceptions such as Classpath are appended after the GPL body.
                found = detect(read(name)[:200_000].decode("utf-8", "replace"), first_only=True)
                if found:
                    facts.licenses, facts.license_source = found, f"jar: {name}"
                    break
    if NETTY_VERSIONS in names:
        modules = {}
        for key, value in _properties(read(NETTY_VERSIONS)).items():
            if key.endswith(".version"):
                modules[key[: -len(".version")]] = value.strip()
        own = facts.coordinate[1] if facts.coordinate else None
        # Every netty module jar carries this file listing itself; only all-in-one jars list several.
        if len(modules) > 1:
            facts.merged = sorted(("io.netty", artifact, version) for artifact, version in modules.items()
                                  if artifact != own and version)
    _record_listing(facts, archive, listing, failed, collect)


def coordinates(data: bytes) -> tuple[str, str, str] | None:
    """What a pom.properties states."""
    properties = _properties(data)
    stated = tuple(properties.get(key, "").strip() for key in ("groupId", "artifactId", "version"))
    return stated if all(stated) else None


def own_stem(stem: str, coordinate: tuple[str, str, str]) -> str:
    """A file name without the groupId some packagers put before it (Quarkus and WildFly's bootable jar:
    ``org.example.lib-1.0``), when it is this coordinate's."""
    group, artifact, version = coordinate
    return stem[len(group) + 1:] if f"{stem}-".startswith(f"{group}.{artifact}-{version}-") else stem


def filename_match(filename: str, coordinate: tuple[str, str, str]) -> tuple[int, ...]:
    """Prefer the longest artifactId, then the full version over a shorter one with a classifier."""
    _, artifact, version = coordinate
    stem = own_stem(split_name(filename)[0], coordinate)
    base = f"{artifact}-{version}"
    if stem == base or (stem.startswith(base + "-") and len(stem) > len(base) + 1):
        return len(artifact), len(version)
    return ()


def version_hints(facts: JarFacts) -> list[str]:
    """Versions a jar suggests for itself: manifest headers, then the tail of its file name.

    Hints only narrow a search; whatever the search returns is accepted only if its published contents match.
    """
    hints = [facts.manifest.get("Implementation-Version"), facts.manifest.get("Bundle-Version")]
    stem = split_name(facts.filename)[0]
    # log4j-1.2-api-2.17.1: a digit after a hyphen does not always start the version, so try every one.
    for match in re.finditer(r"-(?=\d)", stem):
        parts = stem[match.end():].split("-")
        hints += ["-".join(parts[:i]) for i in range(len(parts), 0, -1)]
    return [h for h in dict.fromkeys(hints) if h and re.fullmatch(r"[\w.+-]{1,64}", h)][:8]


def name_hints(facts: JarFacts) -> list[str]:
    """ArtifactIds a jar suggests for itself: its file name without the version, and its manifest title.
    Like :func:`version_hints`, they only say where to look."""
    stem = split_name(facts.filename)[0]
    names = [stem[:-len(v) - 1] for v in version_hints(facts) if stem.endswith("-" + v)]
    names.append(facts.manifest.get("Implementation-Title", ""))
    return [n for n in dict.fromkeys(names) if n and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", n)][:2]


def representative_class(names) -> str | None:
    """A class of the jar's own main package, as a dotted name: the most common three-level package wins,
    so that classes shaded in from other projects are not chosen."""
    classes = [n[:-len(".class")] for n in names if n.endswith(".class") and "$" not in n and "/" in n
               and not n.startswith(("META-INF/", "BOOT-INF/", "WEB-INF/"))
               and posixpath.basename(n) not in ("module-info.class", "package-info.class")]
    if not classes:
        return None
    prefixes = Counter("/".join(c.split("/")[:-1][:3]) for c in classes)
    top = max(prefixes, key=lambda p: (prefixes[p], -len(p), p))
    pick = min((c for c in classes if c.startswith(top + "/")), key=lambda c: (c.count("/"), len(c), c))
    return pick.replace("/", ".")


def _record_listing(facts: JarFacts, archive: zipfile.ZipFile, listing, failed, collect=None):
    lines, told = [], set()
    for name, info in listing:
        wanted = collect is not None and collect.wants(name, info.file_size)
        if name.endswith("/"):
            continue
        telling = traces.wants(name, info.file_size)
        data = None
        failure = failed.get(info)
        if failure is None:
            try:
                # The CRC a zip states is only a claim. A class edited in place with its old CRC left standing
                # still loads (the JVM does not check), so every entry is read and checked before it is trusted.
                with archive.open(info) as stream:
                    if wanted or telling:
                        data = stream.read()
                    while stream.read(1 << 20):
                        pass
            except _ENTRY_ERRORS as error:
                failure = error
        if failure is not None:
            facts.damaged.append(f"{name}: {failure}")
            if wanted:
                collect.not_read(name, f"cannot be read ({failure.__class__.__name__}: {failure})")
            continue
        if wanted:
            collect.take(name, data)
        if telling and (trace := traces.of_entry(name, data)):
            told.add((*trace[0].split(":"), trace[1], name))
        lines.append(f"{info.CRC:08x} {info.file_size} {name}")
    facts.traces = sorted(told)
    # Comparing a partial listing would treat an unreadable entry as a missing one.
    if not facts.damaged:
        facts.listing = zlib.compress("\0".join(lines).encode("utf-8"))


_PROPERTY = re.compile(r"((?:\\.|[^\\=:\s])+)\s*(?:[=:]\s*)?(.*)")


def _properties(raw: bytes) -> dict[str, str]:
    """As java.util.Properties reads them: ``key=value``, ``key: value`` or ``key value``."""
    out, begun = {}, ""
    for line in raw.decode("utf-8", "replace").splitlines():
        line = begun + line.lstrip()
        begun = ""
        if line.startswith(("#", "!")):
            continue
        if re.search(r"(?<!\\)(?:\\\\)*\\$", line):
            begun = line[:-1]
        elif match := _PROPERTY.match(line):
            key, value = (re.sub(r"\\(u[0-9a-fA-F]{4}|.)", lambda m: chr(int(m[1][1:], 16)) if len(m[1]) > 1 else m[1], part)
                          for part in match.groups())
            # A character outside the basic plane is written as two; half of one is no text, and cannot be written.
            out[key] = value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    return out
