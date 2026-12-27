"""Vendored JavaScript files (``static/js/jquery.min.js``) matched to npm releases.

The jsDelivr hash index answers with whichever copy it saw first, often some GitHub repository that
vendors the library, so a hit only counts when the file is byte-identical to a file of an npm release.
It also names one release when many hold the same file (a polyfill unchanged across a dozen releases),
so a hit is only pinned to a version once the releases next to it hold a different file.
"""
from __future__ import annotations

import base64
import functools
import posixpath
import re
import urllib.parse
from collections.abc import Iterable
from typing import NamedTuple

from binwitness.net import Kind, Net
from binwitness.npm_names import NPM_NAMES
from binwitness.upgrades import NPM_ABBREVIATED, NPM_REGISTRY
from binwitness.versions import compare, prerelease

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


def identify(net: Net, digest: bytes, head: bytes, declared: dict | None = None,
             projects: Iterable[tuple[str, str]] = ()) -> dict | None:
    """``digest`` is the file's SHA-256, ``head`` its first bytes (where banners live), ``declared`` the npm
    versions that lockfiles or installed packages in the same scan name, by package, ``projects`` the names and
    versions in the package.json files that the file is below.

    A script of the project's own says a name and a version at its top as a library does. A name is told to nobody unless it is
    known to be that of a published package, and a version unless npm has it."""
    def stated(name: str) -> set[str]:
        """A project's version is told to nobody unless npm has it."""
        own = {version for project, version in projects if project == name}
        return set((declared or {}).get(name, ())) | (own and own.intersection(release_versions(net, name)))

    hit = net.get_json(f"{JSDELIVR}/lookup/hash/{digest.hex()}", stable=True, kind=HASH_HIT)
    sha256_b64 = base64.b64encode(digest).decode()
    candidates = [said for said in banners(head) if said[0] in NPM_NAMES]
    if hit and hit.get("type") == "npm":
        # The index can name a package that carries a copy of the library: the file says whose it is.
        library = _released(net, [said for said in candidates if said[0] != hit["name"].lower()], sha256_b64)
        return library or pin(net, hit, sha256_b64, stated(hit["name"]))
    if hit and hit.get("type") == "gh" and re.match(r"v?\d", hit.get("version") or ""):
        name, version = hit["name"].rsplit("/", 1)[-1].lower(), hit["version"].lstrip("v")
        if (name, version) not in candidates:
            file = file_in_release(net, name, version, sha256_b64)
            if file:
                return pin(net, {"name": name, "version": version, "file": file}, sha256_b64, stated(name))
    if library := _released(net, candidates, sha256_b64):
        return library
    for name, version in candidates[:1]:
        if version in release_versions(net, name) and release_exists(net, name, version):
            return {"name": name, "version": version, "file": "",
                    "method": "banner comment names an npm release; file differs from the release",
                    "confidence": "declared"}
    return None


def _released(net: Net, candidates: list[tuple[str, str]], sha256_b64: str) -> dict | None:
    """The first of the releases that a file's banners name, by package and version, that holds the file."""
    for name, version in dict.fromkeys(candidates):
        if version in release_versions(net, name) and (file := file_in_release(net, name, version, sha256_b64)):
            return {"name": name, "version": version, "file": file,
                    "method": "byte-identical to a file of the npm release (jsDelivr)", "confidence": "exact"}
    return None


def pin(net: Net, hit: dict, sha256_b64: str, declared) -> dict:
    """A version for a file-hash hit. Returns either name/version or, when releases next to the hit hold the
    same file, ``version`` None with ``same_file_in``."""
    name, version, file = hit["name"], hit["version"], hit.get("file", "")
    releases = release_versions(net, name)
    own = [v for v in sorted(declared, key=_npm_order) if v in releases and file_in_release(net, name, v, sha256_b64)]
    if own:
        return {"name": name, "versions": own, "file": file, "confidence": "exact",
                "method": "jsDelivr file-hash index; the version is the one a lockfile or package.json declares"}
    if version not in releases:
        return {"name": name, "version": None, "file": file, "same_file_in": [version],
                "reason": "the npm registry does not list the release the hash index names"}
    pool = [v for v in releases if v == version or prerelease("npm", version) or not prerelease("npm", v)]
    index = pool.index(version)
    same = [v for v in pool[max(index - 1, 0):index + 2]
            if v == version or file_in_release(net, name, v, sha256_b64)]
    if len(same) > 1:
        return {"name": name, "version": None, "file": file, "same_file_in": same,
                "reason": "releases next to each other hold this exact file"}
    return {"name": name, "version": version, "file": file, "confidence": "exact",
            "method": "jsDelivr file-hash index; the neighbouring releases hold a different file"}


def is_project_s_own(net: Net, hit: dict, project: tuple[str, str] | None, filename: str, head: bytes) -> bool:
    """Whether a file is of the ``project`` (name, version) whose package.json is above it, and not of the release of
    the same name that holds the same file: the project's version is none that npm has, and neither the file's name nor
    what is at the top of it says the release. A copy of a library says the release it is of, or that release's number
    with something added (3.6.0-acme.1)."""
    if project is None or project[0] != hit["name"]:
        return False
    number = re.split(r"[-+]", project[1])[0]
    held_by = {re.split(r"[-+]", v)[0] for v in hit.get("versions") or hit.get("same_file_in") or [hit["version"]]}
    told = set(re.findall(r"\d+(?:\.\d+)+", filename + "\n" + head[:HEAD_SIZE].decode("utf-8", "replace")))
    return held_by.isdisjoint({number, *told}) and project[1] not in release_versions(net, hit["name"])


def release_versions(net: Net, name: str) -> list[str]:
    """Published versions in version order (the registry's abbreviated document, shared with upgrade advice)."""
    document = net.get_json(f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@')}",
                            headers={"Accept": NPM_ABBREVIATED}, kind=NPM_PACKAGE)
    return sorted((document or {}).get("versions") or {}, key=_npm_order)


_npm_order = functools.cmp_to_key(lambda a, b: compare("npm", a, b))


def banners(head: bytes) -> list[tuple[str, str]]:
    return _banners(head[:HEAD_SIZE])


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


def file_in_release(net: Net, name: str, version: str, sha256_b64: str) -> str | None:
    listing = _release_files(net, name, version)
    for entry in (listing or {}).get("files", []):
        if entry.get("hash") == sha256_b64:
            return entry["name"]
    return None


def release_exists(net: Net, name: str, version: str) -> bool:
    return bool(_release_files(net, name, version))
