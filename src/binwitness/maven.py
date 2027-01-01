"""Maven coordinates from registries: hash lookups, published-artifact comparison and POM licenses.

A coordinate is only ever taken from a registry hash match or from the jar's own pom.properties. A file name
alone is never turned into coordinates: jars built by Gradle carry no pom.properties, and a guessed groupId
attaches the wrong project's advisories. It is used only for a file the local hash index has, to recognise
the original of a republication that the index files the jar under.
"""
from __future__ import annotations

import base64
import posixpath
import re
import struct
import urllib.parse
from collections import Counter
from collections.abc import Iterable
from contextlib import suppress

from binwitness import outgoing, pom, zip_names
from binwitness.dependencies import every_name, stated
from binwitness.jar import own_stem, split_name
from binwitness.licenses import detect, pom_licenses
from binwitness.maven_names import CLASSIFIER, EVERYBODY, UNDECIDED, VERSION
from binwitness.net import Kind, Net, NetError, NotPublic, Unreadable
from binwitness.origins import central_index_copy
from binwitness.versions import compare
from binwitness.wording import coded

DEPS_DEV = "https://api.deps.dev/v3"
CENTRAL = outgoing.CENTRAL
CENTRAL_SEARCH = "https://search.maven.org/solrsearch/select"
# The end of a jar holds its central directory: the name, CRC-32 and size of every entry. 64 KiB covers the
# directory of a jar with several hundred entries in one request; larger ones take a second.
TAIL = 64 * 1024
LIST_LIMIT = 20
# The most that the search gives at once.
SEARCH_LIMIT = 200
# io.netty has about 130 artifacts; a group larger than this is not one project.
GROUP_LIMIT = 200
# A name like "core" or "utils" is that of an artifact in hundreds of groups.
NAMESAKES = 5
# Rewritten whenever a jar is re-zipped, without changing any code it ships: the manifest (attributes
# reordered, version headers dropped), the jar index, and signatures, which re-zipping invalidates. Maven's
# build metadata (pom.xml, pom.properties) is in the same position: release builds rewrite the pom (Nacos
# flattens it), and vendors strip it from the jars they rename.
PACKAGING = re.compile(r"META-INF/(MANIFEST\.MF|INDEX\.LIST|[^/]+\.(SF|RSA|DSA|EC)|maven/.+)$", re.I)
FILE_NAME = coded("file-name", "file name")
SHA1 = re.compile(rb"\b[0-9a-fA-F]{40}\b")
# Some checksum files name the file too ("SHA1(lib-1.0.jar)= ..."); a page may hold 40 hex digits by chance.
CHECKSUM = Kind("a SHA-1 checksum", lambda body: bool(SHA1.search(body)) and len(body) < 1024 and b"<" not in body)
_PROJECT = rb"(?:[\w.-]+:)?project"


def _is_pom(body: bytes) -> bool:
    """To its end: one cut short would tell of a project without dependencies. Not whether it is well-formed: Maven
    reads some that are not."""
    text = body.replace(b"\0", b"")
    return bool(re.search(rb"<" + _PROJECT + rb"\b", text)
                and re.search(rb"</" + _PROJECT + rb"\s*>|<" + _PROJECT + rb"\b[^<>]*/>", text))


POM = Kind("a POM", _is_pom)
ZIP = Kind("part of a jar", lambda body: body.startswith(b"PK"))
ZIP_END = Kind("the end of a jar", lambda body: b"PK\x05\x06" in body)
HASH_RESULTS = Kind("a list of results", lambda d: isinstance(d, dict) and isinstance(d.get("results"), list))
SEARCH_RESULTS = Kind("a list of results", lambda d: isinstance(d, dict) and isinstance(d.get("response"), dict)
                      and isinstance(d["response"].get("docs"), list)
                      and all(isinstance(doc, dict) for doc in d["response"]["docs"]))
DEPS_DEV_VERSION = Kind("a version of a package", lambda d: isinstance(d, dict) and ("versionKey" in d or "licenses" in d)
                        and isinstance(d.get("licenses", []), list) and all(isinstance(e, str) for e in d.get("licenses", [])))
# To its end as well: in one cut short, a version that is public would be missing.
VERSION_LIST = Kind("a maven-metadata.xml", lambda body: bool(re.search(rb"<metadata\b[^>]*(?:/>|>.*</metadata\s*>)", body, re.S)))
DEPS_DEV_PACKAGE = Kind("the versions of a package", lambda d: isinstance(d, dict) and isinstance(d.get("versions"), list) and all(
    isinstance(one, dict) and isinstance(one.get("versionKey"), dict) and isinstance(one["versionKey"].get("version"), str) for one in d["versions"]))
_LINK = re.compile(rb"""<a\s[^>]*?\bhref\s*=\s*["']([^"'?#]+)["']""", re.I)
FILE_LIST = Kind("a list of files", lambda body: bool(_LINK.search(body)))
# Neither a path nor a URL: coordinates come from the files scanned, from POMs, and from lists that may have been edited.
_PART = r"[A-Za-z0-9_][A-Za-z0-9_.+~-]*"
COORDINATE = re.compile(rf"{_PART}(?::{_PART}){{2}}")


def withheld(net: Net, coordinate: tuple[str, str, str], to: str = CENTRAL, classifier: str | None = None, *,
             is_noted: bool = True) -> str | None:
    """Why a public service, of which ``to`` is the address, is not asked about a coordinate; None where it is. Whether its version
    was ever released is asked by its name, once that is known to be public, and which files there are of it by both of them.
    NetError when that could not be told: it may well be one that everybody can have."""
    name, version = ":".join(coordinate[:2]), coordinate[2]
    find_out_version(net, coordinate, to)
    if net.withholds(to, name, version, classifier, is_noted=False) == CLASSIFIER and any(
            _classifier(file, coordinate) == classifier for file in _files(net, coordinate)):
        net.is_told(CENTRAL, name, version, classifier=classifier)
    return net.withholds(to, name, version, classifier, is_noted=is_noted)


def named_for_all(net: Net, coordinate: tuple[str, str, str], filename: str, others: Iterable[str]) -> str:
    """The name of a jar that Maven Central is asked by: ``filename``, unless what that has after the version is nothing that was
    published, or that cannot be found out. Then one of ``others``, what copies of it are called in the delivery, where that is."""
    def is_withheld(name: str) -> str | None:
        try:
            return withheld(net, coordinate, classifier=_classifier(name, coordinate), is_noted=False)
        except NetError:
            return CLASSIFIER

    if is_withheld(filename) != CLASSIFIER:
        return filename
    # To ask by a name that could not be judged fails the same way, and is told of.
    return next((name for name in sorted(others, key=lambda name: (bool(_classifier(name, coordinate)), name)) if not is_withheld(name)), filename)


def find_out_version(net: Net, coordinate: tuple[str, str, str], to: str = DEPS_DEV) -> None:
    """Asks the public lists of the versions of an artifact, where that is what it takes to know whether ``to`` may be told this
    one. NetError when one of them could not be read, and the others do not have it."""
    group, artifact, version = coordinate
    failure = None
    if net.withholds(to, f"{group}:{artifact}", version, is_noted=False) not in (VERSION, UNDECIDED):
        return
    # Some artifacts have no list of versions on Maven Central, and some lists lack a few of them.
    for listed in (released, _released_by_deps_dev):
        try:
            listed(net, group, artifact)
            if not net.withholds(to, f"{group}:{artifact}", version, is_noted=False):
                return
        except NotPublic:
            continue        # only a mirror may be asked about it
        except NetError as error:
            failure = failure or error
    if failure:
        outgoing.versions_not_read(f"{group}:{artifact}", version)
        raise failure


def released(net: Net, group: str, artifact: str, repository: str = CENTRAL) -> list[str] | None:
    """The versions of an artifact that a repository lists; None where it has no list."""
    body = net.get(f"{repository}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml", kind=VERSION_LIST)
    if body is None:
        return None
    block = re.search(rb"<versions>(.*?)</versions>", body, re.S)
    versions = [v.decode("utf-8", "replace").strip() for v in re.findall(rb"<version>([^<]+)</version>", block.group(1) if block else b"")]
    if repository == CENTRAL:
        net.is_told(CENTRAL, f"{group}:{artifact}", *versions)
    return versions


def _released_by_deps_dev(net: Net, group: str, artifact: str) -> list[str] | None:
    name = f"{group}:{artifact}"
    found = net.get_json(f"{DEPS_DEV}/systems/maven/packages/{urllib.parse.quote(name, safe='')}", kind=DEPS_DEV_PACKAGE)
    if found is None:
        return None
    versions = [one["versionKey"]["version"] for one in found["versions"]]
    net.is_told(DEPS_DEV, name, *versions)
    return versions


def _files(net: Net, coordinate: tuple[str, str, str]) -> list[str]:
    """What Maven Central has of a version, by the page that lists it: no index tells the classifiers."""
    url = _folder(coordinate) + "/"
    page = net.get(url, stable=True, kind=FILE_LIST)
    if page is None:
        raise NetError(f"{url}: there is no list of its files")
    return [urllib.parse.unquote(link.decode("utf-8", "replace")).rstrip("/").rpartition("/")[2] for link in _LINK.findall(page)]


def lookup_hash(net: Net, sha1: str, filename: str, db=None, declared: tuple[str, str, str] | None = None,
                package=lambda: None) -> dict | None:
    """Registry entry whose published file has exactly this SHA-1, or None. ``declared`` is the coordinate in
    the jar's own pom.properties: of several coordinates publishing the same file, it names the original.
    ``package`` returns the jar's main package, which tells whose namespace the jar is in.

    Which of several coordinates is taken depends only on the jar and the installed datasets, never on what
    the response cache happens to hold: a local scan of the same jar names it the same way every time."""
    stem = split_name(filename)[0]
    if db is not None and db.has("maven-hashes"):
        indexed = db.coordinates_for_sha1(sha1)
        if indexed:
            # A name that spells the indexed groupId too (com.github.java-json-tools.btf-1.3) leaves nothing to ask.
            spelled = [c for c in indexed if own_stem(stem, c) != stem]
            own = None if spelled else _displaced(db, indexed, _without_group(db, stem), declared, package)
            pick = own[0] if own else _choose(spelled or indexed, stem, declared, package, db)
            hit = {"coordinate": pick, "source": central_index_copy(), "licenses": None,
                   "alternatives": [c for c in indexed if c != pick], "namesakes": _namesakes(db, [pick, *indexed], package)}
            if own:
                hit["named_by"] = own[1]
            return hit
    candidates, source = _deps_dev(net, sha1), "deps.dev"
    if not candidates:
        query = urllib.parse.quote(f'1:"{sha1}"')
        candidates = [(*coordinate, None) for coordinate in _coordinates(_search(net, query, LIST_LIMIT))]
        source = "search.maven.org"
    if not candidates:
        return None
    for group, artifact, version, _ in candidates:
        outgoing.is_public(EVERYBODY, f"{group}:{artifact}", version)
    pick = _choose([c[:3] for c in candidates], stem, declared, package)
    return {"coordinate": pick, "source": source, "licenses": next(c[3] for c in candidates if c[:3] == pick),
            "alternatives": list(dict.fromkeys(c[:3] for c in candidates if c[:3] != pick)), "namesakes": []}


def _namesakes(db, known: list, package) -> list[tuple[str, str, str]]:
    """The coordinates the same file may have besides, that the index, with its one coordinate per file, cannot tell:
    hsqldb-1.8.0.10.jar is hsqldb:hsqldb there, and was published as org.hsqldb:hsqldb as well, which is what the
    advisories are filed under. A groupId that the jar's packages are in, or that ends in the same name (org.dnsjava and
    dnsjava), whose artifact of that name has no file in the index for the version. That it has the version is for an
    advisory to say, by listing it."""
    group, artifact, version = known[0]
    groups = [g for g in db.maven_groups(artifact) if g not in {c[0] for c in known if c[1] == artifact}]
    if not groups:
        return []
    namespace = package() or ""
    if any(_shared(c[0], namespace) for c in known):
        return []
    # Old packages have no domain: org.freemarker's are in freemarker.
    names = {group.rpartition(".")[2], namespace.partition(".")[0]}
    return [(g, artifact, version) for g in groups if (_shared(g, namespace) or g.rpartition(".")[2] in names)
            and version not in db.maven_versions(g, artifact)]


def _without_group(db, stem: str) -> str:
    """``commons-io-2.6`` for ``commons-io.commons-io-2.6``, where the index knows that groupId and artifactId."""
    for dot in re.finditer(r"\.", stem):
        artifact = re.match(r"(.+?)-\d", stem[dot.end():])
        if artifact and stem[:dot.start()] in db.maven_groups(artifact[1]):
            return stem[dot.end():]
    return stem


def _names(stem: str, coordinate) -> bool:
    stem = own_stem(stem, coordinate)
    return stem == f"{coordinate[1]}-{coordinate[2]}" or stem.startswith(f"{coordinate[1]}-{coordinate[2]}-")


def names_version(filename: str, coordinate) -> bool:
    return _names(split_name(filename)[0], coordinate)


def _shared(group: str, package: str | None) -> int:
    """How many names long a groupId is, when the package begins with all of them and they are at least two
    (org.bouncycastle for org.bouncycastle.crypto). A groupId that only shares org.apache with the package
    is as likely a bundler that republished it."""
    names = group.split(".")
    return len(names) if len(names) >= 2 and (package or "").split(".")[:len(names)] == names else 0


def _choose(candidates: list, stem: str, declared, package, db=None) -> tuple[str, str, str]:
    """The same file under several coordinates (a project that moved its groupId, a republication): the jar's
    own pom.properties, then its file name, then the groupId its packages are in, then the line with the most
    releases in the hash index, the line that went on publishing; and finally the alphabet, the order deps.dev
    lists them in. The groupId's length says nothing: com.oracle.ojdbc moved to com.oracle.database.jdbc,
    while xerces was republished as org.exist-db.thirdparty.xerces."""
    namespace = package() if len(candidates) > 1 else None
    return min(candidates, key=lambda c: (c != declared, not _names(stem, c), -_shared(c[0], namespace),
                                          -len(db.maven_versions(*c[:2])) if db is not None else 0, c))


def _fields(version: str) -> int:
    match = re.match(r"\d+(?:\.\d+)*", version)
    return match.group().count(".") + 1 if match else 0


def _related(artifact: str, other: str) -> bool:
    return artifact == other or other.startswith(artifact + "-") or artifact.startswith(other + "-") \
        or other.endswith("-" + artifact) or artifact.endswith("-" + other)


def _displaced(db, indexed: list, stem: str, declared, package) -> tuple[tuple[str, str, str], str] | None:
    """The jar's own coordinate when the local index files the jar under a republication of it, and why.

    The index keeps one coordinate per file, so a jar that another project republished unchanged sits under
    whichever coordinate the index met first: commons-io 2.6 under NetBeans', bcprov-jdk14 1.38 under the
    old bouncycastle groupId with the version 138. The original then has no file for that version. The
    jar's pom.properties, or else its file name, is taken when that version is missing under it and its
    artifactId is related to the indexed one; for a file name, the groupId is the one the jar's packages are
    in, the one whose releases come before and after the version, the indexed one, or the one with the most
    releases, among those that lack the version and number their versions alike (1.38 is not of the 124-140
    line), and only where the release is known to exist by more than the file's name.

    It is the same with a jar that a project released again unchanged: the index has one of the versions."""
    def surrounds(group, artifact, version) -> bool:
        order = {compare("maven", v, version) for v in db.maven_versions(group, artifact)}
        return -1 in order and 1 in order

    def missing(group, artifact, version) -> bool:
        versions = db.maven_versions(group, artifact)
        # A word none of its releases has is whoever renamed the file's: 5.3.18-custom.
        words = set(re.findall(r"[a-z]+", version.lower())) - {w for v in versions for w in re.findall(r"[a-z]+", v.lower())}
        if version in versions or versions and words:
            return False
        # The file is a release of this very artifact: whoever renamed it may have made the other version up
        # (h2-2.2.999.jar), unless the project released something as that without changing this jar (0.7.1, between
        # 0.6 and 0.8). Its modules need not share their numbers (log4j-api-scala 11.0).
        if (group, artifact) in {c[:2] for c in indexed}:
            return surrounds(group, artifact, version) and db.maven_released(group, version)
        return not versions or _fields(version) in {_fields(v) for v in versions}

    if declared in indexed:
        return None
    # The project's own release whose pom.properties lacks the variant suffix (7.4.1 for 7.4.1.jre8) or names
    # the snapshot it was built from is no republication.
    if declared and declared[:2] in {c[:2] for c in indexed}:
        return None
    # Nor is a module that calls itself something else there (byteman's jar says byteman-agent).
    if declared and any((declared[0], declared[2]) == (c[0], c[2]) for c in indexed):
        return None
    # A republisher's coordinate can fit the file name just as well (json-lib-2.4-jdk15 under a mirror's
    # groupId), so the pom.properties is asked first.
    if declared and (_names(stem, declared) or any(_related(declared[1], c[1]) for c in indexed)):
        found = declared[0] in db.maven_groups(declared[1]) and missing(*declared)
        return (declared, "pom.properties") if found else None
    fitting = [c for c in indexed if _names(stem, c)]
    if fitting:
        return _behind_republication(db, fitting, package)
    for split in reversed(list(re.finditer(r"-(?=\d)", stem))):
        artifact, version = stem[:split.start()], stem[split.end():]
        if not any(_related(artifact, c[1]) for c in indexed):
            continue
        # A file name alone invents coordinates: ecj-4.18.jar is org.eclipse.jdt:ecj 3.24.0, and no groupId
        # ever published an ecj 4.18. The name is believed where something else says the release exists:
        # releases of that groupId before and after it, the indexed groupId itself, a republisher that
        # named its artifact after the very file (asm-7.2 under NetBeans') or kept the version's digits
        # (bcprov-jdk14 138 for 1.38), or a groupId the index knows of with no file at all, where no release
        # of it speaks against this one (commons-el 1.0, whose one file sits under Tomcat's). Otherwise the
        # indexed coordinate stands, which does publish this file.
        digits = re.sub(r"\D", "", version)
        told = any(c[1] == stem or (c[1] == artifact and re.sub(r"\D", "", c[2]) == digits) for c in indexed)
        groups = [g for g in db.maven_groups(artifact) if missing(g, artifact, version)
                  and (told or surrounds(g, artifact, version) or (g, artifact) in {c[:2] for c in indexed}
                       or not db.maven_versions(g, artifact))]
        if groups:
            own, namespace = {c[:2] for c in indexed}, package()

            group = min(groups, key=lambda g: (-_shared(g, namespace), not surrounds(g, artifact, version), (g, artifact) not in own,
                                               -len(db.maven_versions(g, artifact)), g))
            return (group, artifact, version), FILE_NAME
    return None


def _behind_republication(db, fitting: list, package) -> tuple[tuple[str, str, str], str] | None:
    """The original of a jar the index files under a republication that fits its file name just as well:
    activation-1.1.1.jar, without pom.properties, sits under one.gfw:activation:1.1.1, the javax.activation
    file unchanged. An online scan sees both coordinates and takes the one the jar's packages are in; the
    index shows only the republisher, so the original is told by what the index lacks there: a groupId the
    packages are in, that published the artifact before this version, but has no file for this version.

    Only a republisher with no other version of the artifact gives way. A project that moved its groupId and
    kept its packages goes on releasing under the new one (org.apache.groovy from 4.0, packages still
    org.codehaus.groovy), and a groupId without an earlier release did not publish the version (org.dom4j
    began at 2.0.0, so dom4j-1.6.1 stays dom4j:dom4j)."""
    if len({c[1:] for c in fitting}) != 1 or any(len(db.maven_versions(*c[:2])) > 1 for c in fitting):
        return None
    namespace = package()
    if not namespace or any(_shared(c[0], namespace) for c in fitting):
        return None
    artifact, version = fitting[0][1:]

    def original(group) -> bool:
        versions = db.maven_versions(group, artifact)
        return _shared(group, namespace) > 0 and version not in versions and \
            any(compare("maven", v, version) < 0 for v in versions)

    groups = [g for g in db.maven_groups(artifact) if original(g)]
    if not groups:
        return None
    group = min(groups, key=lambda g: (-_shared(g, namespace), -len(db.maven_versions(g, artifact)), g))
    return (group, artifact, version), "packages"


def _deps_dev(net: Net, sha1: str) -> list[tuple]:
    value = urllib.parse.quote(base64.b64encode(bytes.fromhex(sha1)).decode(), safe="")
    found = net.get_json(f"{DEPS_DEV}/query?hash.type=SHA1&hash.value={value}", stable=True, kind=HASH_RESULTS)
    if found is None:
        return []
    hits = []
    for result in found["results"]:
        version = result.get("version") if isinstance(result, dict) else None
        key = version.get("versionKey") if isinstance(version, dict) else None
        if not isinstance(key, dict) or not isinstance(key.get("system"), str):
            raise NetError("deps.dev: a result has no readable version key")
        if key["system"] != "MAVEN":
            continue
        name, number = key.get("name"), key.get("version")
        if not isinstance(name, str) or not re.fullmatch(r"[^:]+:[^:]+", name) or not isinstance(number, str):
            raise NetError("deps.dev: a result has no readable Maven coordinate")
        hits.append((*name.split(":"), number, version.get("licenses", [])))
    return hits


def _search_url(query: str, rows: int) -> str:
    return f"{CENTRAL_SEARCH}?q={query}&rows={rows}&wt=json"


def _search(net: Net, query: str, rows: int) -> list[dict]:
    return _found(net, query, rows)[0]


def _found(net: Net, query: str, rows: int) -> tuple[list[dict], bool]:
    """What a search gives, and whether that is all there is."""
    answer = net.get_json(_search_url(query, rows), stable=True, kind=SEARCH_RESULTS)
    if answer is None:
        return [], True
    docs, number = answer["response"]["docs"], answer["response"].get("numFound")
    return docs, len(docs) < rows if type(number) is not int else number <= len(docs)


def _coordinates(docs: list[dict]) -> list[tuple[str, str, str]]:
    return [(d["g"], d["a"], d["v"]) for d in docs if d.get("g") and d.get("a") and d.get("v")]


def _published_url(coordinate: tuple[str, str, str], filename: str, repository: str = CENTRAL) -> str:
    _, artifact, version = coordinate
    classifier, extension = _classifier(filename, coordinate), split_name(filename)[1]
    name = f"{artifact}-{version}-{classifier}{extension}" if classifier else f"{artifact}-{version}{extension}"
    return f"{_folder(coordinate, repository)}/{_segment(name)}"


def _folder(coordinate: tuple[str, str, str], repository: str = CENTRAL) -> str:
    # Coordinates are whatever a jar's pom.properties says: each part goes into the address as one path
    # segment, whatever it holds (a blank, "?", "#", "/"), and none of them as a step up the tree.
    return "/".join([repository, *(_segment(part) for part in [*coordinate[0].split("."), *coordinate[1:]])])


def _classifier(filename: str, coordinate: tuple[str, str, str]) -> str | None:
    stem, usual = own_stem(split_name(filename)[0], coordinate), f"{coordinate[1]}-{coordinate[2]}-"
    return stem[len(usual):] or None if stem.startswith(usual) else None


def _segment(part: str) -> str:
    quoted = urllib.parse.quote(part, safe="")
    return quoted.replace(".", "%2E") if quoted in (".", "..") else quoted


def published_status(net: Net, coordinate: tuple[str, str, str], filename: str, sha1: str,
                     repositories: tuple[str, ...] = ()) -> tuple[str, str | None]:
    """Compare a jar that no registry recognised with the file published under its declared coordinate:
    (status, the repository that publishes it). ``repositories`` are consulted after Maven Central, and without it where that is
    not told the coordinate (:func:`withheld`, :func:`not_asked`).

    Only the checksum a repository serves next to the file decides. The local hash index cannot: it keeps
    one coordinate per file, mixes classifier jars in with the main one, and has stale entries
    (javassist 3.18.1-GA), and a wrong "differs" accuses a jar of having been rebuilt.
    """
    if coordinate[2].upper().endswith("SNAPSHOT"):
        return "snapshot", None
    differing = failure = None
    for repository in (CENTRAL, *repositories):
        try:
            if repository == CENTRAL and withheld(net, coordinate, classifier=_classifier(filename, coordinate)):
                continue
        except NetError as error:
            failure = error     # the others may have it
            continue
        try:
            text = net.get(f"{_published_url(coordinate, filename, repository)}.sha1", stable=True, kind=CHECKSUM)
        except NotPublic:
            continue        # it does not have the file itself
        if text is None:
            continue
        published = SHA1.search(text)
        if published.group().decode("ascii").lower() == sha1.lower():
            return "identical", repository
        differing = differing or repository
    if failure:
        raise failure
    return ("differs", differing) if differing else ("not-on-central", None)


def not_asked(net: Net, coordinate: tuple[str, str, str], filename: str) -> str | None:
    """Why :func:`published_status` left Maven Central out."""
    return net.withholds(CENTRAL, ":".join(coordinate[:2]), coordinate[2], _classifier(filename, coordinate), is_noted=False)


def compare_with_published(net: Net, coordinate: tuple[str, str, str], filename: str,
                           local: dict[str, tuple[int, int]], repository: str = CENTRAL) -> dict | None:
    """Entry-by-entry comparison with the published jar, read from its central directory alone.

    None when the published jar's directory cannot be read (absent, zip64, malformed).
    """
    url = _published_url(coordinate, filename, repository)
    tail = net.get(url, stable=True, headers={"Range": f"bytes=-{TAIL}"}, kind=ZIP_END)
    if tail is None:
        return None
    published = _central_directory(net, url, tail)
    if published is None:
        return None
    differences = {"changed": sorted(n for n in local.keys() & published.keys() if local[n] != published[n]),
                   "added": sorted(local.keys() - published.keys()),
                   "removed": sorted(published.keys() - local.keys())}
    packaging = sorted(n for names in differences.values() for n in names if PACKAGING.match(n))
    content = {kind: [n for n in names if not PACKAGING.match(n)] for kind, names in differences.items()}
    unchanged = sum(1 for n, v in published.items() if local.get(n) == v and not PACKAGING.match(n))
    return {"published_entries": len(published), "unchanged": unchanged, "packaging_only": packaging,
            "counts": {kind: len(names) for kind, names in content.items()},
            "relocated": _relocation(content["removed"], content["added"]),
            **{kind: names[:LIST_LIMIT] for kind, names in content.items()}}


def published_entries(net: Net, name: str, version: str, repositories: tuple[str, ...] = ()) -> frozenset[str] | None:
    """The file entries of the jar published under ``groupId:artifactId`` at a version, read from its central
    directory alone; None when no repository has one (the coordinates publish a POM or a distribution only).
    ``repositories`` are consulted after Maven Central. Raises NetError when none has it and one was not asked or did
    not answer, or when the directory cannot be read."""
    group, artifact = name.split(":", 1)
    failure = None
    for repository in (CENTRAL, *repositories):
        try:
            if repository == CENTRAL and withheld(net, (group, artifact, version)):
                failure = NotPublic(f"{name} {version} is not known to be public, so it was not asked for")
                continue
        except NetError as error:
            failure = error
            continue
        url = _published_url((group, artifact, version), f"{artifact}-{version}.jar", repository)
        try:
            tail = net.get(url, stable=True, headers={"Range": f"bytes=-{TAIL}"}, kind=ZIP_END)
        except NotPublic as error:
            failure = failure or error
            continue
        if tail is not None:
            directory = _central_directory(net, url, tail)
            if directory is None:
                raise Unreadable(f"{url}: its list of files cannot be read")
            return frozenset(directory)
    if failure:
        raise failure
    return None


def _relocation(removed: list[str], added: list[str]) -> dict | None:
    """The package rename that carries the most removed entries onto added ones (``org/postgresql`` ->
    ``cn/vendor``), with the number of entries it carries. Relocating rewrites class files, so their CRCs
    cannot be compared; the names still line up."""
    by_name: dict[str, list[str]] = {}
    for name in added:
        by_name.setdefault(posixpath.basename(name), []).append(name)
    renames = Counter()
    for name in removed:
        for other in by_name.get(posixpath.basename(name), [])[:20]:
            left, right = name.split("/"), other.split("/")
            shared = next(i for i in range(1, min(len(left), len(right)) + 1)
                          if i == min(len(left), len(right)) or left[-i - 1] != right[-i - 1])
            if len(left) > shared and len(right) > shared:
                renames["/".join(left[:-shared]), "/".join(right[:-shared])] += 1
    if not renames:
        return None
    (source, target), _ = renames.most_common(1)[0]
    present = set(added)
    carried = sum(1 for n in removed if n.startswith(source + "/") and f"{target}/{n[len(source) + 1:]}" in present)
    return {"from": source, "to": target, "entries": carried}


def find_by_class(net: Net, class_name: str, versions: list[str], artifacts: Iterable[str] = ()) -> list[tuple[str, str, str]]:
    """Artifacts on Maven Central that contain this class, at one of these versions. ``artifacts``: what the jar may be called.

    Candidates only: a jar that shades the class is listed as well, so each must still pass a content check.
    """
    try:
        found = _of_versions(net, class_name, versions)
    except NotPublic:
        found = _of_public_versions(net, class_name, versions, artifacts)
    _are_told(net, found)
    # The project that owns the package is the likeliest; jars that shade it come after.
    return sorted(found, key=lambda c: not class_name.startswith(c[0] + "."))


def _of_versions(net: Net, class_name: str, versions: list[str]) -> list[tuple[str, str, str]]:
    alternatives = " OR ".join(f'"{version}"' for version in versions)
    return _coordinates(_search(net, urllib.parse.quote(f"fc:{class_name} AND v:({alternatives})"), LIST_LIMIT))


def _of_public_versions(net: Net, class_name: str, versions: list[str], artifacts: Iterable[str]) -> list[tuple[str, str, str]]:
    """What :func:`find_by_class` gives where the versions may be ones that nobody knows of. Those are asked for that an artifact
    is known to have been released in, of a name that the jar may have. Where that finds nothing, what is published with the class
    is looked through here: of a class that many bundle the search takes a long time to list that, and lists the latest only."""
    def distance(group: str, artifact: str) -> tuple:
        # Old projects have the artifact's name for a groupId: commons-lang:commons-lang.
        return not class_name.startswith(group + "."), group != artifact, group.rpartition(".")[2] not in class_name.split("."), group

    known = _versions_released(net, versions, [
        (group, artifact) for artifact in artifacts
        for group in sorted(outgoing.groups(artifact), key=lambda group: distance(group, artifact))[:NAMESAKES]])
    if known and (found := _of_versions(net, class_name, known)):
        return found
    docs, is_all = _found(net, urllib.parse.quote(f"fc:{class_name}"), SEARCH_LIMIT)
    with_it = _coordinates(docs)
    found = [coordinate for coordinate in with_it if coordinate[2] in versions]
    _are_told(net, found)
    if not is_all:
        released = _versions_released(net, versions, [coordinate[:2] for coordinate in with_it if class_name.startswith(coordinate[0] + ".")])
        if more := [version for version in versions if version not in known and (version in released or version in {one[2] for one in found})]:
            found = [*_of_versions(net, class_name, more), *found]
    return list(dict.fromkeys(found))[:LIST_LIMIT]


def _are_told(net: Net, found: list[tuple[str, str, str]]) -> None:
    for group, artifact, version in found:
        net.is_told(CENTRAL_SEARCH, f"{group}:{artifact}", version)


def _versions_released(net: Net, versions: list[str], artifacts: list[tuple[str, str]]) -> list[str]:
    """Those of ``versions`` that one of the first of ``artifacts`` was released in."""
    released = set()
    for group, artifact in list(dict.fromkeys(artifacts))[:NAMESAKES]:
        for version in versions:
            if version not in released:
                with suppress(NetError):
                    find_out_version(net, (group, artifact, version), CENTRAL_SEARCH)
                    if not net.withholds(CENTRAL_SEARCH, f"{group}:{artifact}", version, is_noted=False):
                        _are_told(net, [(group, artifact, version)])
                        released.add(version)
    return [version for version in versions if version in released]


def group_artifacts(net: Net, group: str) -> list[str]:
    """The artifactIds Maven Central lists under a groupId (one search result per artifact)."""
    query = urllib.parse.quote(f'g:"{group}"')
    docs = _search(net, query, GROUP_LIMIT)
    found = sorted({d["a"] for d in docs if d.get("g") == group and d.get("a")})
    for artifact in found:
        net.is_told(CENTRAL_SEARCH, f"{group}:{artifact}")
    return found


def find_artifacts_by_class(net: Net, class_name: str) -> list[tuple[str, str]]:
    """Artifacts on Maven Central that contain this class in any release, as (groupId, artifactId).

    For releases published elsewhere only (milestones on a vendor's repository): Central's index still knows
    the artifact from its other releases."""
    query = urllib.parse.quote(f"fc:{class_name}")
    docs = _search(net, query, LIST_LIMIT)
    found = list(dict.fromkeys((d["g"], d["a"]) for d in docs if d.get("g") and d.get("a")))
    for group, artifact in found:
        net.is_told(CENTRAL_SEARCH, f"{group}:{artifact}")
    return sorted(found, key=lambda c: not class_name.startswith(c[0] + "."))


def _central_directory(net: Net, url: str, tail: bytes) -> dict[str, tuple[int, int]] | None:
    """name -> (CRC-32, size) of the file entries, from the end of a zip (or the whole of it)."""
    at = len(tail)
    while True:
        at = tail.rfind(b"PK\x05\x06", 0, at)
        if at < 0 or len(tail) - at < 22:
            return None
        count, size, offset, comment = struct.unpack("<10xHIIH", tail[at:at + 22])
        if at + 22 + comment == len(tail):
            break
    if count == 0xFFFF or size == 0xFFFFFFFF or offset == 0xFFFFFFFF:
        return None
    if at >= size:
        directory = tail[at - size:at]
    else:
        directory = net.get(url, stable=True, headers={"Range": f"bytes={offset}-{offset + size - 1}"},
                            kind=ZIP)
        if directory is not None and len(directory) > size:  # the server ignored the range
            directory = directory[offset:offset + size]
        if directory is None or len(directory) != size:
            return None
    listed, values, position = [], [], 0
    for _ in range(count):
        if directory[position:position + 4] != b"PK\x01\x02" or len(directory) < position + 46:
            return None
        flags, crc, file_size, name_length, extra_length, comment_length = struct.unpack(
            "<8xH6xI4xIHHH12x", directory[position:position + 46])
        extra_at = position + 46 + name_length
        listed.append((directory[position + 46:extra_at], flags, directory[extra_at:extra_at + extra_length]))
        values.append((crc, file_size))
        position = extra_at + extra_length + comment_length
    # As the names of a jar that is at hand are.
    names = [name.replace("\\", "/") for name in zip_names.read(listed)[0]]
    return {name: value for name, value in zip(names, values) if not name.endswith("/")}


def registry_licenses(net: Net, coordinate: tuple[str, str, str]) -> list[str]:
    if withheld(net, coordinate, DEPS_DEV):
        return []
    group, artifact, version = coordinate
    quote = urllib.parse.quote
    name = f"{group}:{artifact}"

    def holds(answer) -> bool:
        if not DEPS_DEV_VERSION.holds(answer):
            return False
        key = answer.get("versionKey", {})
        return isinstance(key, dict) and key.get("name", name) == name and key.get("version", version) == version

    found = net.get_json(f"{DEPS_DEV}/systems/maven/packages/{quote(name, safe='')}/versions/{quote(version, safe='')}",
                         stable=True, kind=Kind(f"about {name}:{version}", holds)) or {}
    return [e for e in found.get("licenses", []) if e and e.lower() != "non-standard"]


def published_pom(net: Net, coordinate: tuple[str, str, str], repositories: tuple[str, ...] = (), first: str = CENTRAL
                  ) -> tuple[str, str] | None:
    """The POM published for ``coordinate`` and the repository it came from: ``first``, then ``repositories`` and Maven Central.
    ``first``: Maven Central, or where the POM that names this one was."""
    group, artifact, version = coordinate
    failure = None
    for repository in dict.fromkeys((first, *repositories, CENTRAL)):
        try:
            if repository == CENTRAL and withheld(net, coordinate):
                continue
        except NetError as error:
            failure = error
            continue
        try:
            body = net.get(f"{repository}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom",
                           stable=True, kind=POM)
        except NotPublic:
            continue
        if body:
            text = pom.decoded(body)
            if repository == CENTRAL and (said := stated(text)):
                net.are_told(CENTRAL, every_name(said))
                if said.parent:
                    _names_a_parent(net, said.parent, repository)
            return text, repository
    if failure:
        raise failure
    return None


def _names_a_parent(net: Net, parent: tuple[str, str, str], repository: str) -> None:
    """The POM that names it came from ``repository``."""
    if repository == CENTRAL:
        outgoing.is_told_by_a_registry("maven", ":".join(parent[:2]))
        net.is_told(CENTRAL, ":".join(parent[:2]), parent[2])


# Above each other: more than any project has, and an end to a line that has none.
MOST_PARENTS = 12


def published_poms(net: Net, coordinate: tuple[str, str, str], repositories: tuple[str, ...] = ()
                   ) -> list[tuple[str, str]] | None:
    """The POM published for ``coordinate`` as :func:`published_pom` gives it, then those of its parents that are published."""
    out = []
    while coordinate and len(out) <= MOST_PARENTS and COORDINATE.fullmatch(":".join(coordinate)) and (
            found := published_pom(net, coordinate, repositories)):
        out.append(found)
        said = stated(found[0])
        coordinate = said and said.parent
    return out or None


def published_licenses(net: Net, coordinate: tuple[str, str, str], repository: str = CENTRAL, depth: int = 0) -> list[str]:
    """``<licenses>`` of the POM published in ``repository``, following ``<parent>`` the way Maven inherits it (4 levels)."""
    if outgoing.keeps("maven", ":".join(coordinate[:2])):
        return []
    found = published_pom(net, coordinate, first=repository)
    if not found:
        return []
    project = pom.project(found[0])
    if not project:     # Maven reads some that are not well-formed; the parent of such a one is not asked for
        return pom_licenses(found[0])
    names = detect(project.licenses)
    if names or not project.parent or depth >= 4 or not COORDINATE.fullmatch(":".join(project.parent)):
        return names
    _names_a_parent(net, project.parent, found[1])
    return published_licenses(net, project.parent, found[1], depth + 1)


def licenses_for(net: Net, coordinate: tuple[str, str, str], hinted: list[str] | None,
                 repositories: tuple[str, ...] = ()) -> dict | None:
    """License declaration from the registry; ``hinted`` are expressions a hash lookup already returned."""
    hinted = [e for e in (hinted or []) if e and e.lower() != "non-standard"]
    # deps.dev, and then the repositories. Where the first two cannot be asked about this version, the others may have it.
    failure = None
    for repository in (None, CENTRAL, *repositories):
        try:
            said = published_licenses(net, coordinate, repository) if repository else hinted or registry_licenses(net, coordinate)
        except NetError as error:
            if net.withholds(CENTRAL, ":".join(coordinate[:2]), coordinate[2], is_noted=False) != UNDECIDED:
                raise
            failure = error
            continue
        if repository and said:
            return {"names": said, "source": "Maven Central POM" if repository == CENTRAL else f"POM from {repository}"}
        if any(map(detect, said)):
            return {"expressions": said, "source": "deps.dev"}
    if failure:
        raise failure
    return None
