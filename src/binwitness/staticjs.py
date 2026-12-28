"""Vendored JavaScript files (``static/js/jquery.min.js``) matched to npm releases.

The jsDelivr hash index answers with whichever copy it saw first, often some GitHub repository that
vendors the library, so a hit only counts when the file is byte-identical to a file of an npm release.
It also names one release when many hold the same file (a polyfill unchanged across a dozen releases),
so a hit is only pinned to a version once the releases next to it hold a different file.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import posixpath
import re
import urllib.parse
from collections.abc import Callable, Iterable, Mapping
from typing import NamedTuple

from binwitness import banners, traces
from binwitness.net import Kind, Net, NetError, OfflineMiss, cited
from binwitness.npm_names import NPM_NAMES
from binwitness.outgoing import keeps
from binwitness.upgrades import NPM_ABBREVIATED, NPM_REGISTRY
from binwitness.versions import compare, prerelease
from binwitness.wording import beside, coded

JSDELIVR = "https://data.jsdelivr.com/v1"
HASH_HIT = Kind("a file's package", lambda d: isinstance(d, dict) and isinstance(d.get("type"), str)
                and isinstance(d.get("name"), str) and (d["type"] != "npm" or isinstance(d.get("version"), str)))
RELEASE_FILES = Kind("a release's file list", lambda d: isinstance(d, dict) and isinstance(d.get("files"), list)
                     and all(isinstance(f, dict) and isinstance(f.get("name"), str) for f in d["files"]))
# The registry's document of an unpublished package has no versions, yet names the package.
NPM_PACKAGE = Kind("a package of the npm registry", lambda d: isinstance(d, dict) and (
    isinstance(d["versions"], dict) if "versions" in d else isinstance(d.get("name"), str)))
HEAD_SIZE = 4096
# Build and tool configuration: always the project's own.
CONFIG_FILE = re.compile(r"(?:^|[.-])(?:config|conf)\.[cm]?js$|^\.[\w.-]+rc\.[cm]?js$|^(?:gulpfile|gruntfile)\.[cm]?js$",
                         re.I)
# Where projects keep their own sources, and where copied libraries and web assets go. A file under both
# (src/main/webapp/js/) counts as an asset.
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "mock", "mocks", "__mocks__"}
SOURCE_DIRS = {"src", "source", "sources", "scripts", *TEST_DIRS}
ASSET_DIRS = {"vendor", "vendors", "lib", "libs", "plugin", "plugins", "third-party", "thirdparty", "third_party",
              "3rdparty", "bower_components", "webjars", "external", "externals", "static", "assets", "public",
              "webapp", "webroot", "wwwroot", "resources", "js", "javascript", "javascripts", "dist"}
# What published files carry and a project's own sources rarely do: a license notice, a UMD or CommonJS
# wrapper left by a library build, or minification.
LIBRARY_SIGNS = re.compile(rb"/\*!|//!|@license|@preserve|copyright|\(c\)\s*(?:19|20)\d\d|licen[cs]ed (?:under|to)|"
                           rb"released under|public domain|typeof exports\s*===?\s*['\"]object|"
                           rb"typeof define\s*===?\s*['\"]function|define\.amd|__esModule|"
                           rb"\(function\s*\(\s*(?:global|root)\s*,\s*factory", re.I)
MINIFIED_LINE = 500
# What bundlers write around what they pack: webpack, Vite, SystemJS, Parcel, Turbopack, ncc, esbuild, browserify.
BUNDLERS = (b"webpackJsonp", b"webpackChunk", b"webpackBootstrap", b"__webpack_require__", b"__webpack_modules__", b"__vite",
            b"System.register(", b"parcelRequire", b"TURBOPACK", b"__nccwpck_require__", b"__create = Object.create", b"__commonJS",
            b"__toESM", b"[function(require,module,exports){", b"getDefaultExportFromCjs")
# What esbuild merged and did not minify has the name of each file above what was in it.
MERGED_FILE = re.compile(rb"^[ \t]*// (?:\.\./)*node_modules/", re.M)
CONTENT_HASH = re.compile(r"[.-]([A-Za-z0-9_]{8,})(?:\.min)?\.[cm]?js$")
# "/*! jQuery v3.6.0 | ..." or "/** @license React v16.14.0" style banners.
BANNER = re.compile(r"/\*[*!]\s*(?:@license\s+)?([A-Za-z@][\w.@/-]{0,60}?)\s+v?(\d+\.\d+\.\d+[\w.+-]*)")


def worth_looking_up(locations: list[str], head: bytes) -> bool:
    """False for the project's own files, which no registry holds: build configuration, and plain sources
    under a source directory (src/, scripts/, tests/) outside any asset or library directory. Everything
    else is looked up, so a copied library is not missed for want of a banner."""
    names = [posixpath.basename(location.rsplit("!/", 1)[-1]) for location in locations]
    if all(CONFIG_FILE.search(name) for name in names):
        return False
    for location in locations:
        parts = {part.lower() for part in location.replace("!/", "/").split("/")[:-1]}
        # Of a package in node_modules that came without its package.json, the sources are all there is to tell it by. Its
        # tests are often those of another release or package as well.
        installed = "node_modules" in location.rpartition("!/")[2].split("/")[:-1] and not parts & TEST_DIRS
        if installed or parts & ASSET_DIRS or not parts & SOURCE_DIRS:
            return True
    return bool(LIBRARY_SIGNS.search(head)) or any(len(line) >= MINIFIED_LINE for line in head.split(b"\n"))


class Look(NamedTuple):
    """What the whole of a script shows of how it was made."""
    bundled: bool               # a bundler left its marks in it
    minified: bool
    libraries: frozenset[str]   # those whose banners are in it


def look(data: bytes) -> Look:
    return Look(any(mark in data for mark in BUNDLERS) or bool(MERGED_FILE.search(data)), any(len(line) >= MINIFIED_LINE for line in data.split(b"\n")),
                frozenset(name for name, _ in _banners(data)))


def is_named_by_its_content(location: str) -> bool:
    found = CONTENT_HASH.search(posixpath.basename(location))
    return bool(found and re.search(r"\d", found.group(1)) and re.search(r"[A-Za-z]", found.group(1)))


def is_bundle(locations: list[str], looks: Look) -> bool:
    """Bundler output (webpack, Vite, Parcel chunks): the project's code compiled together with libraries,
    so no published file matches it."""
    return looks.bundled or any(map(is_named_by_its_content, locations))


def may_hold_others(locations: list[str], looks: Look, hit: dict | None) -> bool:
    """Whether libraries that nothing tells of may be packed into a script. Not into one that was published as it is; one
    known by the banner at its top may be a copy of that library that somebody changed, or the first of many."""
    if not hit or "error" in hit:
        return looks.minified or is_bundle(locations, looks)
    if hit.get("confidence") != "declared":
        return False
    name = hit["name"].rpartition("/")[2].lower()
    return looks.bundled or len(looks.libraries) > 1 or (
        looks.minified and not all(name in posixpath.basename(location).lower() for location in locations))


def digests_of(data: bytes) -> tuple[bytes, ...]:
    """The SHA-256 of a script as it is, and then of the same text with the line ends that it may have been published with:
    a checkout or an editor changes those of a whole file."""
    as_it_is = hashlib.sha256(data).digest()
    if b"\r\n" in data:
        return as_it_is, hashlib.sha256(data.replace(b"\r\n", b"\n")).digest()
    return (as_it_is, hashlib.sha256(data.replace(b"\n", b"\r\n")).digest()) if b"\n" in data else (as_it_is,)


class Script(NamedTuple):
    digests: tuple[bytes, ...]      # see digests_of
    head: bytes                     # the first bytes, where banners live
    looks: Look = Look(False, False, frozenset())
    traces: frozenset[tuple[str, str]] = frozenset()        # the libraries that left their version numbers in it
    has_crlf: bool = False


def read(data: bytes) -> Script:
    return Script(digests_of(data), data[:HEAD_SIZE], look(data), frozenset(traces.of_script(data)), b"\r\n" in data)


class Place(NamedTuple):
    """Where one copy of a script lies. Of the same file in two applications each is judged by what is around it."""
    location: str
    project: tuple[str, str] | None = None                  # the name and version in the package.json above it
    stated: Mapping[str, Iterable[str]] = {}                # what the lock files and installed packages there say
    stated_elsewhere: Mapping[str, Iterable[str]] = {}      # those of other places, where there are none


class Releases:
    """What npm and the hash index say, each asked for once in a scan.

    A script of the project's own says a name and a version at its top as a library does, and its folders have names as well. A name
    is told to nobody unless it is known to be that of a published package, and a version unless npm has it."""

    def __init__(self, net: Net):
        self.net = net
        self._named_by_the_index: set[str] = set()
        self._told_by_the_index: set[tuple[str, str]] = set()
        self._files: dict[tuple[str, str], dict[str, list[str]] | None] = {}
        self._versions: dict[str, list[str]] = {}
        self._hits: dict[bytes, dict | None] = {}
        self.too_large_to_list: set[tuple[str, str]] = set()

    def hit(self, digest: bytes) -> dict | None:
        if digest not in self._hits:
            self._hits[digest] = hit = self.net.get_json(f"{JSDELIVR}/lookup/hash/{digest.hex()}", stable=True, kind=HASH_HIT)
            if hit and hit["type"] == "npm":
                self._told_by_the_index.add((hit["name"], hit["version"]))
                self._named_by_the_index.update((hit["name"], *(name for name, _ in _named_by_folder(hit.get("file", "").lstrip("/")))))
        return self._hits[digest]

    def is_public(self, name: str) -> bool:
        if keeps("npm", name):
            return False
        return name.lower() in NPM_NAMES or name in self._named_by_the_index

    def files(self, name: str, version: str) -> dict[str, list[str]] | None:
        """A release's files by their hash; None without such a release, or without a list of them."""
        if not self.is_public(name) or (name, version) not in self._told_by_the_index and version not in self.versions(name):
            return None
        if (name, version) not in self._files:
            try:
                listing = _release_files(self.net, name, version)
            except NetError as error:
                # For good: nothing is to be learned by asking again.
                if error.status != 403 or b"size exceeded" not in error.answer:
                    raise
                listing = None
                self.too_large_to_list.add((name, version))
            by_hash: dict[str, list[str]] = {}
            for entry in (listing or {}).get("files", []):
                by_hash.setdefault(entry.get("hash") or "", []).append(entry["name"])
            # The scripts are gone through side by side: all go by the answer that came first.
            self._files.setdefault((name, version), by_hash if listing else None)
        return self._files[name, version]

    def versions(self, name: str) -> list[str]:
        if not self.is_public(name):
            return []
        if name not in self._versions:
            self._versions[name] = release_versions(self.net, name)
        return self._versions[name]

    def held(self, name: str, version: str, script: Script) -> tuple[str, bool] | None:
        """The path of a script in a release that holds it, and whether that has it with other line ends."""
        listed = self.files(name, version) or {}
        for number, digest in enumerate(script.digests):
            if paths := listed.get(base64.b64encode(digest).decode()):
                return paths[0], number > 0
        return None


# What a package has in these folders is what its documentation, its examples and its tests need, or somebody else's.
FOREIGN_DIRS = {"doc", "docs", "documentation", "externaldocs", "example", "examples", "demo", "demos", "test", "tests", "__tests__",
                "spec", "specs", "sample", "samples", "third_party", "third-party", "thirdparty", "external", "externals", "node_modules",
                "bower_components", "jspm_packages"}
# Where a package has the libraries of others.
CARRIED_DIRS = {"vendor", "vendors", "third-party", "thirdparty", "third_party", "3rdparty", "3rd-party", "external", "externals",
                "bower_components", "node_modules"}
# What a name has more or less where one library is published under several.
_SAME_LIBRARY = {"", "js", "dist", "npm", "browser", "core"}
# What only says how a package has the library in it.
_PACKED = {"npm", "bundle", "bundled", "cdn", "assets", "asset", "static", "files", "min", "minified", "build", "builds", "package", "copy", "fork",
           "local", "vendor"}
# Names of folders and files that are no sign of a package that is called so.
_ANYBODYS = {*ASSET_DIRS, *SOURCE_DIRS, *FOREIGN_DIRS, *CARRIED_DIRS, *_PACKED, "admin", "app", "client", "common", "component", "components", "core",
             "css", "helper", "helpers", "index", "js", "main", "module", "modules", "shared", "theme", "themes", "util",
             "utils", "web", "www"}
MAX_RELEASES_TRIED = 40
_IDENTICAL = coded("npm-identical", "byte-identical to a file of the npm release (jsDelivr)")
_IDENTICAL_BUT_FOR_LINE_ENDS = coded("npm-identical-but-line-ends", "identical to a file of the npm release but for its line ends (jsDelivr)")
_OF_A_LOCKFILE = coded("version-of-a-lockfile", "the version is the one a lockfile or package.json declares")


def ask_the_index(releases: Releases, script: Script) -> list[dict]:
    """What the hash index says of a script as it is, and of one with CRLF in it, as it was before somebody's checkout."""
    hits = []
    for number, digest in enumerate(script.digests if script.has_crlf else script.digests[:1]):
        if (hit := releases.hit(digest)) and not any(hit["name"] == other["name"] for other in hits):
            hits.append({**hit, "line_ends": number > 0})
    return hits


def root_of(location: str, file: str) -> str:
    """The folder that a package would lie in, of which ``file`` is at ``location``: as much of the path as is the same is the
    package's own."""
    parts, its_own = location.split("/"), file.strip("/").split("/")
    while parts and its_own and parts[-1] == its_own[-1]:
        parts.pop()
        its_own.pop()
    return "/".join(parts) if not its_own else posixpath.dirname(location)


def is_foreign(file: str) -> bool:
    return not FOREIGN_DIRS.isdisjoint(part.lower() for part in file.split("/")[:-1])


def is_carried(script: Script, location: str, hit: dict) -> bool:
    """Whether the package that the index names has a script among the libraries of others, and the script says that it is one:
    then it is no file of the package, unless it lies in the package's own folder."""
    folders = {part.lower() for part in hit.get("file", "").split("/")[:-1]}
    if any(name == hit["name"] for name, _ in _named_by_folder(location)):
        return False
    said = [each for each in banners.said(script.head) if each.name]
    if not said or any(_is_of(each, location, hit) or _is_edition_of(hit, each) for each in said):
        return False
    # As many have their own scripts in lib/ as have those of others there.
    return not CARRIED_DIRS.isdisjoint(folders) or "lib" in folders and any(
        each.version != hit.get("version") and _is_called_after(location, each) for each in said)


def _is_called_after(location: str, said: banners.Said) -> bool:
    """Whether a file is called what the library is that it says it is."""
    own = _without_js(banners.stem(location))
    return not {own, own.removeprefix("jquery")}.isdisjoint(map(_without_js, banners.names_said(said.name)))


def _is_edition_of(hit: dict, said: banners.Said) -> bool:
    """Whether a package is the library itself, made for something: bootstrap-sass 3.4.3 has the scripts of Bootstrap 3.4.1."""
    mine, number = _core(hit["name"]), re.match(r"\d+\.\d+", said.version)
    names = [library] if (library := banners.part_of(said)) else banners.names_said(said.name)
    return bool(number) and f"{hit.get('version', '')}.".startswith(f"{number[0]}.") and any(
        len(other) > 3 and mine.startswith(other) for other in map(_core, names))


def says_a_library(script: Script, location: str, hit: dict, is_carried: bool = False) -> tuple[banners.Said, list[str]] | None:
    """The library that a script says it is, where all of it speaks for that one and not for the package that the index names:
    its file is called what the library is, and there is no word of another in it, nor a bundler's mark. (Of what a package
    carries it is known already that it is another's.)"""
    said = banners.said(script.head)
    if len(said) != 1 or not said[0].name or said[0].has_others or script.looks.bundled and not is_carried:
        return None
    if banners.part_of(said[0]):
        return None if _is_of(said[0], location, hit) or _is_edition_of(hit, said[0]) else (said[0], banners.names(said[0], location))
    names = banners.names(said[0], location, banners.is_for_others(script.head))
    number = re.match(r"[\d.]+", said[0].version)[0].rstrip(".")
    if _is_of(said[0], location, hit) or _has_a_longer_name(hit, said[0], number) or not _is_called_after(location, said[0]):
        return None
    return said[0], names


def _is_of(said: banners.Said, location: str, hit: dict) -> bool:
    """Whether a script says itself that it is of the package that the index names."""
    if hit["name"] in banners.names(said, location):
        return True
    if _is_one_library(hit["name"], said.name):
        # @somebody/foo 4.21.6 with the foo.js of 4.21.0 is a copy that somebody numbers on.
        return not hit["name"].startswith("@") or hit.get("version") in banners.versions(said.version) or not banners.versions(said.version)
    # "jQuery UI Accordion 1.12.1" is a part of jquery-ui.
    name = banners.plain(hit["name"])
    return len(name) > 3 and banners.plain(said.name).startswith(name) and said.version == hit.get("version")


def is_a_sign_of(script: Script, location: str, hit: dict) -> bool:
    """Whether a file that a package has speaks for the package where it is: not where it says that it is of another, nor where
    it needs a sign itself."""
    said = [each for each in banners.said(script.head) if each.name]
    if said:
        return any(_is_of(each, location, hit) for each in said)
    return not hit.get("line_ends") or _is_in_the_path(hit["name"], location)


def _is_in_the_path(name: str, location: str) -> bool:
    """Whether the file or a folder that it is in is called what the package is."""
    *folders, _ = location.lower().replace("!/", "/").split("/")
    scope, _, base = name.lower().rpartition("/")
    if base in _ANYBODYS:       # @popperjs/core
        base = scope.removeprefix("@")
    stem, mine = banners.stem(location), _core(base)
    if not mine:
        return False
    as_a_word = re.compile(rf"(?:^|[._-]){re.escape(base)}(?:[._-]|$)")
    for part in (*folders, stem):
        own = _core(part)
        if mine == own or as_a_word.search(part) or len(mine) > 3 and mine in own:
            return True
        # json-tree-builds has json-tree.js, qrcodejs2 has qrcode.js.
        if len(own) > 2 and part not in _ANYBODYS and own in mine and (
                (more := mine.replace(own, "", 1).removeprefix("js")) in _PACKED or more.isdigit()):
            return True
    return name in banners.known_as(stem)


def _core(name: str) -> str:
    """What is left of a package's or a library's name without what many have in it."""
    return re.sub(r"^jquery(?=.{3})|(?:js|plugin)$", "", banners.plain(name.rpartition("/")[2]))


def _without_js(name: str) -> str:
    return re.sub(r"js$", "", banners.plain(name))


def _is_one_library(name: str, said: str) -> bool:
    mine, other = _without_js(name.rpartition("/")[2]), _without_js(said)
    return bool(mine and other) and mine.startswith(other) and mine[len(other):] in _SAME_LIBRARY


def _has_a_longer_name(hit: dict, said: banners.Said, version: str) -> bool:
    """Whether a package is what the library itself is published as, where its short name was taken: "Pace 1.0.2" is
    pace-progress 1.0.2. One of the same name that adds nothing but how it is packed is somebody's copy."""
    mine, other = _core(hit["name"]), _core(said.name)
    if len(other) < 3 or other not in mine:
        return False
    return mine == other or hit.get("version", "").startswith(version) and mine.replace(other, "", 1) not in _PACKED


def identify(releases: Releases, script: Script, place: Place, has_others: Callable[[str], bool] = lambda name: False) -> dict | None:
    """The npm release that the copy of a script at a place is of. ``has_others``: whether other files of a package are right
    beside it.

    Without one, the answer may still say what is known of the file: what it calls itself (``says``), and the package that
    has the same file among its examples or its tests (``same_as``)."""
    return _Search(releases, script, place, has_others).run()


class _Search:
    def __init__(self, releases: Releases, script: Script, place: Place, has_others):
        self.releases, self.script, self.place, self.has_others = releases, script, place, has_others
        self.said = banners.said(script.head)
        self.stem = banners.stem(place.location)
        # What it is called at the place, and in the packages that carry it.
        self.stems = {self.stem}
        # A check besides the first lookup that could not be made leaves the answer as it would be without it.
        self.failed: NetError | None = None

    def run(self) -> dict | None:
        hits = ask_the_index(self.releases, self.script)
        npm = [hit for hit in hits if hit.get("type") == "npm"]
        backed = [hit for hit in hits if self._is_backed(hit)]
        found = self._of_npm(own, backed) if (own := [hit for hit in npm if hit in backed]) else None
        if not found:
            found = self._released(self._candidates(6)) or self._of_a_tag(backed) or self._by_path(npm)
        if not found:
            found = self._told([hit for hit in npm if hit not in backed])
        same_as = None
        if not found and npm:
            hit = npm[0]
            found = self._inside(hit)
            same_as = {"package": hit["name"], "version": hit["version"], "file": hit.get("file", "")}
        found = found or self._declared()
        if not found and self.failed:
            raise self.failed
        if not found and (same_as or self.said):
            says = next((each for each in self.said if each.name), self.said[0]) if self.said else None
            return {"name": None, "same_as": same_as, "says": says and {"name": says.name, "version": says.version}}
        if found and self.failed and not isinstance(self.failed, OfflineMiss):
            found["not_checked"] = cited(self.failed)
        if found and found.get("confidence") == "exact" and (other := self._also_called(found["name"])):
            found["method"] = beside([found["method"], coded(
                "npm-also-has", "npm also has a package called {other}, and nothing at the place says {name}", other=other, name=found["name"])])
        return found

    def _also_called(self, name: str) -> str | None:
        """The package that has the script's name where the one that has the file is called that and more: codemirror.js in
        codemirror-minified."""
        base, location = name.rpartition("/")[2].lower(), self.place.location
        is_called_more = len(self.stem) > 2 and re.search(rf"(?:^|[._-]){re.escape(self.stem)}(?:[._-]|$)", base)
        if not is_called_more or _is_one_library(name, self.stem) or _core(base) == _core(self.stem) or (
                name in self.place.stated or name in banners.known_as(self.stem) or banners.plain(base) in banners.plain(location)
                or any(banners.plain(base) == banners.plain(said.name) for said in self.said)):
            return None
        try:
            return self.stem if self.releases.versions(self.stem) else None
        except NetError:
            return None         # it is a remark, and the release holds the file either way

    def _of_npm(self, hits: list[dict], all_hits: list[dict]) -> dict | None:
        # The index can name a package that carries a copy of the library: the file says whose it is.
        for hit in hits:
            if any(_is_of(said, self.place.location, hit) for said in self.said):
                return self._pin(hit)
        # swagger-ui-dist has the files of swagger-ui, whose advisories it is not named in.
        if found := self._released([(name, version) for name, version in _named_by_folder(self.place.location) if version]):
            return found
        if found := self._released(self._candidates(4)):
            return found
        if not any(self._is_named(hit["name"]) for hit in hits) and (found := self._by_path(hits) or self._of_a_tag(all_hits)):
            return found
        carried = [hit for hit in hits if is_carried(self.script, self.place.location, hit)]
        self.stems.update(banners.stem(hit["file"]) for hit in carried)
        kept = [hit for hit in hits if hit not in carried and self._may_be_from(hit)]
        if not kept:
            return self._told(carried)
        # Under a scope is a copy that somebody made of it, more often than not.
        known = banners.known_as(self.stem)
        hit = min(kept, key=lambda hit: (not self._is_named(hit["name"]), hit["name"] not in known,
                                         self.stem not in re.split("[./-]", hit["name"]),
                                         hit["name"].startswith("@") and not hit["name"].startswith(f"@{self.stem}")))
        library = self._library_it_says(hit)
        return self._as_it_says(hit, *library) if library else self._pin(hit)

    def _told(self, hits: list[dict]) -> dict | None:
        """The library that the script says it is, where a package that somebody else has it in is not to be named."""
        for hit in hits:
            library = self._library_it_says(hit, is_carried(self.script, self.place.location, hit))
            if library and (found := self._as_it_says(hit, *library)):
                return found
        return None

    def _is_backed(self, hit: dict) -> bool:
        """The index names one of the packages that have a file, and it may be any that has a copy. For one that it only knows with
        other line ends there has to be a sign of the package at the place as well."""
        name, location = hit["name"], self.place.location
        return not hit.get("line_ends") or name in self.place.stated or bool(self.place.project and self.place.project[0] == name) or (
            _is_in_the_path(name, location) or any(_is_of(said, location, hit) or _is_edition_of(hit, said) for said in self.said if said.name)
            or self.has_others(name))

    def _is_named(self, name: str) -> bool:
        return _without_js(name.rpartition("/")[2]) in (_without_js(self.stem), _without_js(self.stem).removeprefix("jquery"))

    def _candidates(self, most: int) -> list[tuple[str, str]]:
        """The releases that a script says it is of, by its opening comments and by the version numbers in its code."""
        for_others = banners.is_for_others(self.script.head)
        named = [(name, version) for said in self.said for name in banners.names(said, self.place.location, for_others)[:most]
                 for version in banners.versions(said.version)]
        return list(dict.fromkeys([*named, *_banners(self.script.head[:HEAD_SIZE]), *sorted(self.script.traces)]))

    def _released(self, candidates: Iterable[tuple[str, str]]) -> dict | None:
        """The first of the releases that holds the file."""
        for name, version in candidates:
            if held := self._held(name, version):
                return _exact(name, version, held)
        return None

    def _held(self, name: str, version: str) -> tuple[str, bool] | None:
        try:
            return self.releases.held(name, version, self.script)
        except NetError as error:
            self.failed = error
            return None

    def _versions(self, name: str) -> list[str]:
        try:
            return self.releases.versions(name)
        except NetError as error:
            self.failed = error
            return []

    def _stated(self, name: str) -> set[str]:
        """A project's version is told to nobody unless npm has it."""
        project = self.place.project
        own = {project[1]} & set(self.releases.versions(name)) if project and project[0] == name else set()
        return set((self.place.stated or self.place.stated_elsewhere).get(name, ())) | own

    def _by_path(self, hits: list[dict]) -> dict | None:
        """The package that the folder is named after, where that has the file."""
        for name, version in _named_by_folder(self.place.location):
            if any(hit["name"] == name or _is_one_library(hit["name"], name) for hit in hits):
                return None
            if not version and (own := {v: held for v in sorted(self._stated(name), key=_npm_order) if (held := self._held(name, v))}):
                exact = _exact(name, *list(own.items())[-1])
                return {**exact, "versions": list(own), "method": beside([exact["method"], _OF_A_LOCKFILE])}
            versions = [version] if version else [v for said in self.said for v in banners.versions(said.version)]
            if found := self._released((name, version) for version in dict.fromkeys(versions)):
                return found
            if not version and hits and (found := self._any_release(name)):
                return found
        return None

    def _any_release(self, name: str) -> dict | None:
        """For a file that is known to be published, by somebody."""
        releases = [version for version in self._versions(name) if not prerelease("npm", version)]
        for version in releases[-MAX_RELEASES_TRIED:][::-1]:
            if held := self._held(name, version):
                return self._pin({"name": name, "version": version, "file": held[0], "line_ends": held[1]})
        return None

    def _inside(self, hit: dict) -> dict | None:
        """The package whose folder the file is in where the package has it that the index names."""
        inner = _named_by_folder(hit.get("file", "").lstrip("/"))
        return self._any_release(inner[0][0]) if inner and self._is_backed({**hit, "name": inner[0][0]}) else None

    def _may_be_from(self, hit: dict) -> bool:
        """Not where the package has the file among its examples, its tests or other packages only, and nothing at the place
        is a sign of the package."""
        name = hit["name"]
        if not is_foreign(hit.get("file", "")) or name in self.place.stated or self.place.project and self.place.project[0] == name:
            return True
        plain = banners.plain(name.rpartition("/")[2])
        if any(plain in banners.plain(part) for part in self.place.location.split("/")) or self.has_others(name):
            return True
        try:
            listed = self.releases.files(name, hit["version"]) or {}
        except NetError as error:
            self.failed = error
            return False
        return any(not is_foreign(path) for digest in self.script.digests for path in listed.get(base64.b64encode(digest).decode(), ()))

    def _library_it_says(self, hit: dict, is_carried: bool = False) -> tuple[str, str] | None:
        """The package and the version that all else speaks for than that the package which the index names has the file."""
        if not (says := says_a_library(self.script, self.place.location, hit, is_carried)):
            return None
        said, names = says
        there = [library for library in names if self._versions(library)]
        for library in there:
            if any(version in self._versions(library) and self._has_one_of_its_name(library, version) for version in banners.versions(said.version)):
                return library, said.version
        # A version that npm has of no library of the name is one of what goes on with it: typeahead.js 1.3.3 is corejs-typeahead.
        if not there or there[0] not in banners.known_as(self.stem) and _has_a_longer_name(hit, said, ""):
            return None
        return there[0], said.version

    def _as_a_part(self, library: str, said: banners.Said) -> dict | None:
        """The library that a script says it is a part of, whether npm has its version or not."""
        try:
            for version in banners.versions(said.version)[:1]:
                return {**_declared_as(library, version), "method": beside([
                    coded("banner-of-a-part", "the library and its version are from the banner comment, which names a part of it"),
                    _DIFFERS if version in self._versions(library) else _NOT_ON_NPM])}
        except NetError as error:
            self.failed = error
        return None

    def _as_it_says(self, hit: dict, library: str, said: str) -> dict | None:
        """A library of which no release has the file as it is. None for a version that npm would not write like that: the
        package with the file has a copy all the same."""
        for version in banners.versions(said)[:1]:
            return {"name": library, "version": version, "file": "", "confidence": "declared",
                    "method": beside([_SAYS, _DIFFERS if version in self._versions(library) else _NOT_ON_NPM, coded(
                        "has-the-same-file", "{package} has the same file ({file})", package=f"{hit['name']}@{hit['version']}", file=hit.get("file", ""))])}
        return None

    def _pin(self, hit: dict) -> dict:
        return pin(self.releases, hit, self.script, self._stated(hit["name"]))

    def _of_a_tag(self, hits: list[dict]) -> dict | None:
        for hit in hits:
            if hit.get("type") == "gh" and re.match(r"v?\d", hit.get("version") or ""):
                name, version = hit["name"].rsplit("/", 1)[-1].lower(), hit["version"].lstrip("v")
                if held := self._held(name, version):
                    return self._pin({"name": name, "version": version, "file": held[0], "line_ends": held[1]})
        return None

    def _exists(self, name: str, version: str) -> bool:
        try:
            return self.releases.files(name, version) is not None
        except NetError as error:
            self.failed = error
            return False

    def _has_one_of_its_name(self, name: str, version: str) -> bool:
        try:
            listed = self.releases.files(name, version) or {}
        except NetError as error:
            self.failed = error
            return False
        return any(banners.stem(path) in self.stems for paths in listed.values() for path in paths)

    def _declared(self) -> dict | None:
        """The release that a script says it is of, where that has a file of its name: somebody changed it since."""
        for_others = banners.is_for_others(self.script.head)
        for said in self.said:
            if (library := banners.part_of(said)) and (found := self._as_a_part(library, said)):
                return found
            names = banners.names(said, self.place.location, for_others)
            # "Cross-Browser Split 1.1.1", in a list of what is in the script, is no version of the script.
            is_its_own = said.is_heading or len(said.name.split()) > 3 or banners.is_alike(said.name, self.stem)
            by_the_file = banners.names_by_the_file(self.place.location, said.version) if for_others and is_its_own else []
            for name in dict.fromkeys([*names, *by_the_file]):
                for version in banners.versions(said.version):
                    if self._has_one_of_its_name(name, version):
                        return _declared_as(name, version)
                    # Of a release that npm never had there is nothing to compare with, and the code says the same.
                    if (name, version) in self.script.traces and (there := self._versions(name)) and version not in there:
                        return {**_declared_as(name, version), "method": beside([
                            _SAYS, _NOT_ON_NPM, coded("same-number-in-the-code", "the number in the code is the same")])}
        looks = self.script.looks
        for name, version in _banners(self.script.head[:HEAD_SIZE])[:1]:
            # Without an opening comment it is one further down, which is of something in the script as often as of the script.
            is_its_own = any(version == said.version for said in self.said) if self.said else self._is_named(name)
            if is_its_own and self._has_one_of_its_name(name, version):
                return _declared_as(name, version)
            # A script that was put together of several has it in it either way, whatever the script is called.
            if (looks.bundled or is_its_own and len(looks.libraries) > 1) and self._exists(name, version):
                return {**_declared_as(name, version), "method": beside([
                    _SAYS, coded("holds-more", "the script holds more than that library")])}
        return None


_SAYS = coded("banner", "the library and its version are from the banner comment")
_NOT_ON_NPM = coded("not-on-npm", "npm has no such version")
_DIFFERS = coded("differs-from-the-release", "the file differs from the release")


def _declared_as(name: str, version: str) -> dict:
    return {"name": name, "version": version, "file": "", "confidence": "declared",
            "method": beside([_SAYS, coded("differs-from-its-name", "the file differs from the one of that name in the release")])}


def _exact(name: str, version: str, held: tuple[str, bool]) -> dict:
    file, line_ends = held
    return {"name": name, "version": version, "file": file, "confidence": "exact",
            "method": _IDENTICAL_BUT_FOR_LINE_ENDS if line_ends else _IDENTICAL}


def _named_by_folder(location: str) -> list[tuple[str, str]]:
    """The package that a file lies in the folder of, and its version where the path says it."""
    parts = location.replace("!/", "/").split("/")[:-1]
    for at in range(len(parts) - 1, -1, -1):
        below = parts[at + 1:]
        if parts[at] == "webjars" and len(below) >= 2 and re.match(r"\d", below[1]):
            # WebJars of a package with a scope: "angular__core".
            scope, _, name = below[0].rpartition("__")
            return [(f"@{scope}/{name}" if scope else name, re.sub(r"-\d+$", "", below[1]) if below[1].count("-") else below[1])]
        if parts[at] in ("node_modules", "bower_components") and below:
            return [("/".join(below[:2]) if below[0].startswith("@") and len(below) > 1 else below[0], "")]
    return []


def pin(releases: Releases, hit: dict, script: Script, stated: Iterable[str]) -> dict:
    """A version for a file-hash hit. Returns either name/version or, when releases next to the hit hold the
    same file, ``version`` None with ``same_file_in``."""
    name, version, file = hit["name"], hit["version"], hit.get("file", "")
    index = coded("npm-index-but-line-ends", "jsDelivr file-hash index, which has it with other line ends") if hit.get("line_ends") else coded(
        "npm-index", "jsDelivr file-hash index")
    own = [v for v in sorted(stated, key=_npm_order) if releases.held(name, v, script)]
    if own:
        return {"name": name, "versions": own, "file": file, "confidence": "exact",
                "method": beside([index, _OF_A_LOCKFILE])}
    published = releases.versions(name)
    if version not in published:
        return {"name": name, "version": None, "file": file, "same_file_in": [version],
                "reason": coded("release-not-listed", "the npm registry does not list the release the hash index names")}
    pool = [v for v in published if v == version or prerelease("npm", version) or not prerelease("npm", v)]
    at = pool.index(version)
    neighbours = pool[max(at - 1, 0):at + 2]
    same = [v for v in neighbours if v == version or releases.held(name, v, script)]
    if len(same) > 1:
        return {"name": name, "version": None, "file": file, "same_file_in": same,
                "reason": coded("neighbours-have-it", "releases next to each other hold this exact file")}
    if any((name, v) in releases.too_large_to_list for v in neighbours if v != version) and not any(
            version in banners.versions(said.version) for said in banners.said(script.head)):
        return {"name": name, "version": None, "file": file, "same_file_in": same,
                "reason": coded("neighbour-too-large", "a release next to it may hold this exact file: it is too large for its files to be listed")}
    return {"name": name, "version": version, "file": file, "confidence": "exact",
            "method": beside([index, coded("neighbours-differ", "the neighbouring releases hold a different file")])}


def is_project_s_own(releases: Releases, hit: dict, project: tuple[str, str] | None, filename: str, head: bytes) -> bool:
    """Whether a file is of the ``project`` (name, version) whose package.json is above it, and not of the release of
    the same name that holds the same file: the project's version is none that npm has, and neither the file's name nor
    what is at the top of it says the release. A copy of a library says the release it is of, or that release's number
    with something added (3.6.0-acme.1)."""
    if project is None or project[0] != hit["name"]:
        return False
    number = re.split(r"[-+]", project[1])[0]
    held_by = {re.split(r"[-+]", v)[0] for v in hit.get("versions") or hit.get("same_file_in") or [hit["version"]]}
    told = set(re.findall(r"\d+(?:\.\d+)+", filename + "\n" + head[:HEAD_SIZE].decode("utf-8", "replace")))
    return held_by.isdisjoint({number, *told}) and project[1] not in releases.versions(hit["name"])


_HOLDS_THE_NAME = re.compile(r"-security(?:\.\d+)?$")


def release_versions(net: Net, name: str) -> list[str]:
    """Published versions in version order (the registry's abbreviated document, shared with upgrade advice)."""
    document = net.get_json(f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@')}",
                            headers={"Accept": NPM_ABBREVIATED}, kind=NPM_PACKAGE)
    listed = (document or {}).get("versions") or {}
    # What npm puts in the place of a package that it took down, so that nobody else has the name.
    return [] if all(_HOLDS_THE_NAME.search(version) for version in listed) else sorted(listed, key=_npm_order)


_npm_order = functools.cmp_to_key(lambda a, b: compare("npm", a, b))


def _banners(data: bytes) -> list[tuple[str, str]]:
    out = []
    for name, version in BANNER.findall(data.decode("utf-8", "replace")):
        name = name.lower()
        name = re.sub(r"\.js$", "", name)
        out.append((name, version))
    return out


def _release_files(net: Net, name: str, version: str) -> dict | None:
    quote = urllib.parse.quote
    return net.get_json(f"{JSDELIVR}/packages/npm/{quote(name, safe='@/')}@{quote(version, safe='')}?structure=flat",
                        stable=True, kind=RELEASE_FILES)
