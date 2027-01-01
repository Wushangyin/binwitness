"""Walk delivered artifacts and yield the files that carry composition evidence.

Inputs can be directories, archives (zip/jar/war/ear and the other zip-based Java packages, tar and compressed
tar, rar/7z through an external tool) and container images (``docker save`` tarballs and OCI image layouts,
packed or unpacked), nested to any depth. A file whose name does not say what it is is recognised by its
content. Locations are written Java-URL style, ``outer.tar!/app/lib/app.jar!/BOOT-INF/lib/dep.jar``, rooted at
the input's own name so results never contain the scanning machine's absolute paths.
"""
from __future__ import annotations

import bisect
import bz2
import contextlib
import gzip
import hashlib
import io
import json
import lzma
import os
import posixpath
import re
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import warnings
import zipfile
import zlib
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import BinaryIO

from binwitness import classfile, pypi, zip_names
from binwitness.wording import coded, first_few

# Zip-based packages that a library or plugin is published as (Jenkins plugins, Android and NiFi archives,
# Karaf features): each is identified as a whole, as a jar is, and the jars inside it as well.
JAR_SUFFIXES = (".jar", ".hpi", ".jpi", ".aar", ".nar", ".kar")
ZIP_SUFFIXES = (".zip", ".war", ".ear", ".sar", ".esa", ".eba", ".whl", ".egg")
TAR_SUFFIXES = (".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tbz2", ".tbz", ".tb2", ".tar.xz", ".txz", ".tar.lzma", ".tlz")
# What is read of a jar's entries: a server packed as one jar keeps its modules in a zip or a war in it.
IN_A_JAR = (*JAR_SUFFIXES, *ZIP_SUFFIXES, *TAR_SUFFIXES, ".rar", ".7z", ".js")
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", ".package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
SKIP_DIRS = {".git", ".svn", ".hg", "__MACOSX"}
# Build tools' caches: never deployed, and nothing in them is a published file (.next/cache runs to gigabytes).
# Directories tagged with CACHEDIR.TAG (Cargo's target/, pytest's cache) count as well.
CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
CACHE_DIRS = ((".next", "cache"), (".nuxt", "cache"), (".angular", "cache"), ("node_modules", ".cache"),
              ("node_modules", ".vite"), (".parcel-cache",), (".turbo",),
              # What apt-get update downloads: lists of packages, in a compression that Python does not read.
              ("var", "lib", "apt", "lists"))
_IN_CACHE_DIRS = frozenset(pair[-1] for pair in CACHE_DIRS)
# Manifests of ecosystems binwitness does not read: a delivery holding only these would otherwise look empty.
# A Python project file states no installed versions: it counts when no file has those it asks for (see uncovered).
FOREIGN_MANIFESTS = {"pyproject.toml": "Python", "setup.py": "Python", "setup.cfg": "Python", "pipfile": "Python",
                     "environment.yml": "Python", "environment.yaml": "Python", "pixi.toml": "Python",
                     "go.mod": "Go", "cargo.toml": "Rust", "cargo.lock": "Rust", "gemfile": "Ruby",
                     "gemfile.lock": "Ruby", "composer.json": "PHP", "composer.lock": "PHP",
                     "packages.config": ".NET", "vcpkg.json": "C/C++", "conanfile.txt": "C/C++", "conanfile.py": "C/C++",
                     "pubspec.yaml": "Dart", "package.swift": "Swift",
                     "podfile": "CocoaPods", "mix.exs": "Elixir", "deno.json": "Deno", "deno.jsonc": "Deno",
                     "project.clj": "Clojure", "deps.edn": "Clojure", "module.bazel": "Bazel", "maven_install.json": "Bazel"}
FOREIGN_SUFFIXES = {".csproj": ".NET", ".fsproj": ".NET", ".vbproj": ".NET", ".deps.json": ".NET"}
# What a Java project asks for; what it got is in the jars its build makes (see uncovered). Not those of other
# projects among a project's sources: test data, templates, the build's own code.
BUILD_FILES = {"pom.xml", "build.gradle", "build.gradle.kts", "build.sbt", "ivy.xml"}
GRADLE_PROPERTIES = "gradle.properties"
# Of a Gradle build, what does not say what it asks for.
NO_BUILD_SCRIPTS = {GRADLE_PROPERTIES, "settings.gradle", "settings.gradle.kts"}
# One of any name can be what a module is built with, or applied by one that is.
GRADLE_SCRIPTS = (".gradle", ".gradle.kts")
# Where Maven writes the coordinates of what it packs, from the top of that.
APPLICATIONS_OWN = re.compile(r"(?:!/|/|^)META-INF/maven/[^/]+/[^/]+/pom\.properties$")
_NOT_A_PROJECT = re.compile(r"(^|/)(src/(test|it|main|integration-?test|testFixtures|functional-?test)/|META-INF/maven/"
                            r"|archetype-resources/|buildSrc/|fixtures/|__fixtures__/|testdata/)", re.I)
# Files with these extensions never hold anything this tool reads, so their content is not sniffed. Office
# documents are zips too, but carry no component of an ecosystem read here.
NOT_ARCHIVES = frozenset("""
    class java kt kts scala groovy gradle py pyc pyo rb go rs c h cc cpp hpp cs php pl pm lua swift ts tsx jsx
    mjs cjs vue svelte json json5 map md markdown rst txt text log csv tsv xml xsd xsl xslt dtd wsdl tld html htm
    xhtml jsp jspf ftl vm css scss sass less styl properties yml yaml toml ini cfg conf config env sql sh bash
    zsh bat cmd ps1 mf sf rsa dsa ec pem crt cer der key p12 pfx jks keystore truststore csr pub asc sig lock
    gitignore gitattributes npmignore editorconfig license notice png jpg jpeg gif bmp ico svg webp tif tiff psd
    mp3 mp4 wav ogg webm avi mov flv woff woff2 ttf otf eot pdf so dll dylib exe o a lib obj node wasm docx xlsx
    pptx doc xls ppt odt ods odp epub nupkg jmod ko
""".split())
# What is installed or mounted rather than unpacked. A delivery may be nothing but one, so each is named.
NOT_OPENED = frozenset("deb rpm msi msix cab iso dmg apk aab ipa appimage flatpak".split())
_NOT_OPENED_MAGIC = (b"!<arch>\ndebian-binary", b"\xed\xab\xee\xdb", b"MSCF\0\0\0\0", b"xar!", b"hsqs", b"070701", b"070702", b"070707")
# What is in a Windows installer made with NSIS (whose uninstallers have the first bit set), Inno Setup or 7-Zip. The
# last is also in every program that opens such archives: one that is there has a header with the right checksum.
_INSTALLER = re.compile(rb"[\x00\x02\x04\x06\x08\x0a\x0c\x0e]\0\0\0\xef\xbe\xad\xdeNullsoftInst"
                        rb"|rDlPtS(?:0[2-7]\x87eVx|\xcd\xe6\xd7\x7b\x0b\x2a)"
                        rb"|7z\xbc\xaf\x27\x1c..(?P<checksum>.{4})(?P<header>.{20})", re.S)
_PACKAGE = coded("system-package", "a package of the system, an installer or a disk image, not opened: unpack it and scan the directory")
# What PyInstaller leaves at the end of a program that it packed in one file, a signature behind it. The mark alone is also
# in a program that looks for it.
_PYINSTALLER = re.compile(rb"MEI\x0c\x0b\x0a\x0b\x0e.{16}[^\0]{0,50}py(?:thon|py)", re.S | re.I)
_PROGRAMS = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe")         # of Windows, Linux and macOS
# Files outside a jar that may name the classes a framework makes (Walker.code), and the folders they are in.
CODE_RESOURCES = (".xml", ".properties", ".yml", ".yaml", ".factories", ".imports", ".ini", ".tld", ".conf",
                  ".cfg", ".handlers", ".schemas", ".mf")
CODE_FOLDERS = {"WEB-INF", "META-INF", "BOOT-INF", "classes"}
CODE_MAX_SIZE = 1 << 20
# Source code of Java, and of a front end that has to be built (Walker.takes_source). A script counts beside one of the latter only:
# a page can load it as it is.
TO_BE_BUILT = (".vue", ".ts", ".tsx", ".jsx")
SOURCE_CODE = (".java", *TO_BE_BUILT, ".js", ".mjs")
# What is read of a file of it, whose imports are at the beginning.
SOURCE_HEAD = 64 << 10
# What a browser gets, or what makes it on the server, for the code store (Walker.pages).
PAGES = (".js", ".mjs", ".cjs", ".html", ".htm", ".xhtml", ".jsp", ".jspx", ".jspf", ".tag", ".tagx", ".ftl", ".ftlh", ".vm", ".vue")
PAGE_MAX_SIZE = 8 << 20
# Where a program that comes with its start scripts keeps its configuration, and what a Spring Boot jar reads beside it.
CONFIG_FOLDERS = {"conf", "config", "configuration", "etc"}
CONFIG_FILES = (".xml", ".properties", ".yml", ".yaml", ".json", ".conf", ".cfg", ".cnf", ".config", ".ini", ".toml", ".env")
# What starts a program often has the only word of its -D switches, its JAVA_OPTS and the variables of its environment.
START_FILES = (".sh", ".bash", ".bat", ".cmd", ".ps1", ".service", ".options", ".vmoptions", ".policy", ".dockerfile")
_START_NAMES = frozenset({"dockerfile", "containerfile", "procfile"})
_COPIES = (".example", ".sample", ".template", ".bak", ".dist")
# Of a system: each file there has the variables that one service is started with, and is called what the service is.
_OF_SERVICES = re.compile(r"(?:.*/)?etc/(?:default|sysconfig|conf\.d)/")
# Folders of what was installed there, whose files are a library's.
INSTALLED_PACKAGES = frozenset({"node_modules", "site-packages", "dist-packages"})
# A class file is read whatever its size up to this: the largest a compiler makes are a few megabytes.
CLASS_MAX_SIZE = 16 << 20
# Vendored scripts below this size are almost never a library worth a registry lookup.
JS_MIN_SIZE = 1024
JS_MAX_SIZE = 16 * 1024 * 1024
# A script of an installed package is read for what others are packed into it only: a smaller one has no room for any.
PACKED_JS_MIN_SIZE = 16 * 1024
# A script or a program with a jar behind it is larger than this, one with a whole distribution larger than that.
PROGRAM_MIN_SIZE = 16 * 1024
PACKED_MIN_SIZE = 1024 ** 2
MANIFEST_MAX_SIZE = 256 * 1024 ** 2
# One that is read only because another file names it.
LIST_MAX_SIZE = 16 * 1024 ** 2
IMAGE_METADATA_MAX_SIZE = 16 * 1024 ** 2
ENTRY_MAX_SIZE = 4 * 1024 ** 3
# Entries larger than this are copied to a temporary file and read from there, so that memory does not grow
# with the size of what is delivered (a nested fat jar, a tarball inside a zip).
SPOOL_SIZE = 16 * 1024 ** 2
# What a compressed tar unpacks to is kept while it is read, up to this.
UNPACKED_MAX = 16 * 1024 ** 3
# Jars and archives are compressed already; a large entry that expands a hundredfold is a decompression bomb.
BOMB_RATIO = 100
HEAD_SIZE = 4096
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
# How a file compressed in a way that Python does not read begins; the third byte of compress's says with what options.
_NOT_DECOMPRESSED = {"zstd": re.compile(re.escape(ZSTD_MAGIC)), "lz4": re.compile(rb"\x04\x22\x4d\x18"), "lzip": re.compile(rb"LZIP\x01"),
                     "compress": re.compile(rb"\x1f\x9d[\x09-\x10\x89-\x90]")}
# A block of bzip2's holds up to 900000 bytes, and nothing of it can be read before all of it is there.
_BZIP2_BLOCK = 1_000_000
# Those of a tar that Python reads: how a file made with one begins, and what unpacks it.
_DECOMPRESSORS: dict[bytes, Callable[[BinaryIO], BinaryIO]] = {
    b"\x1f\x8b": lambda file: gzip.GzipFile(fileobj=file, mode="rb"), b"BZh": bz2.BZ2File, b"\xfd7zXZ\x00": lzma.LZMAFile,
    b"\x5d\0\0": lzma.LZMAFile}
# An Electron application's archive: four lengths, and a list of files in JSON.
_ASAR_MAGIC = re.compile(rb"\x04\0\0\0.{12}\{\s*\"files\"\s*:", re.S)
JDK_JARS = {"jrt-fs.jar", "rt.jar", "tools.jar", "charsets.jar", "jce.jar", "jsse.jar", "resources.jar",
            "dnsns.jar", "localedata.jar", "nashorn.jar", "sunec.jar", "sunjce_provider.jar", "sunpkcs11.jar",
            "zipfs.jar", "cldrdata.jar", "jaccess.jar", "jfr.jar", "management-agent.jar"}
# What else a JDK or JRE brings itself, where it is known by its folder. Any other jar in there may be a library somebody
# added (a cryptography provider in jre/lib/ext).
RUNTIME_JARS = JDK_JARS | {
    "dt.jar", "jconsole.jar", "sa-jdi.jar", "jfxrt.jar", "jfxswt.jar", "ant-javafx.jar", "javafx-mx.jar", "packager.jar",
    "plugin.jar", "deploy.jar", "javaws.jar", "us_export_policy.jar", "local_policy.jar", "access-bridge.jar",
    "access-bridge-32.jar", "access-bridge-64.jar", "alt-rt.jar", "alt-string.jar"}
# A JDK or JRE installation has a ``release`` file next to one of these, whatever directory it is in.
_JAVA_FOLDER = re.compile(r"/jre/lib/|/jmods/|/lib(32|64)?/jvm/[^/]+/|/jvm/[^/]*(jdk|jre|java|openj9|temurin|zulu|corretto|graalvm|"
                          r"semeru)[^/]*/")
# Folders of packages: a link under such a name, or in such a folder, stands for what is installed.
_PACKAGE_FOLDERS = {"node_modules", "site-packages", "dist-packages"}
_INSTALLED_KINDS = {"npm-package", "python-package", "python-note", "python-folder"}
# Beside the package.json of a project, and not in what it publishes.
_OF_A_PROJECT = ("node_modules", "package-lock.json", "yarn.lock", "pnpm-lock.yaml")
# Where npm puts a package, or the folder of those of one owner.
_INSTALLED_PACKAGE = re.compile(r"(?:^|/)node_modules/(?!node_modules$)(?:@[^/]+/)?[^/.][^/]*$")
_IN_A_PACKAGE = re.compile(r"(?:^|/)node_modules/(?!node_modules/)(?:@[^/]+/)?[^/.@][^/]*(?=/)")
# Where Yarn keeps a package that it installs as pnpm does (nodeLinker: pnpm), in node_modules or beside it: by the name of
# its place alone, so that it is the links to it that say what it is.
_STORED = re.compile(r"(?:^|/)\.store/[^/]+-[0-9a-f]{10}/package(?:/|$)")
# What says which folders of a repository are projects of its own.
_WORKSPACES = {"pnpm-workspace.yaml", "lerna.json"}
JAVA_HOME_MARKERS = ("bin/java", "bin/java.exe", "lib/modules", "lib/rt.jar", "jre/lib/rt.jar")


@dataclass
class Item:
    # "jar" | "runtime-jar" (in a JDK or JRE, though not known to be its own) | "lockfile" | "npm-package" | "npm-project" |
    # "npm-workspaces" | "python-lock" | "python-package" | "python-note" | "js" | "npm-script" (of an
    # installed package that its package.json tells of) | "class" | "resource" (see Walker.code and
    # Walker.settings) | "page" (see Walker.pages)
    kind: str
    location: str
    # The content, or for jars the path of a file holding it: a file on disk, or an entry too large to keep
    # in memory, valid until the walk moves on to the next item.
    source: bytes | Path

    def read(self) -> bytes:
        return self.source if isinstance(self.source, bytes) else self.source.read_bytes()


@dataclass
class _Entry:
    """A file inside an input, read only as far as needed."""
    size: int | None
    open: Callable[[], BinaryIO]
    path: Path | None = None        # set when the file is on disk
    compressed: int | None = None   # stored size of a zip entry

    def head(self, count: int = HEAD_SIZE) -> bytes:
        with self.open() as handle:
            return handle.read(count)

    def read(self) -> bytes:
        with self.open() as handle:
            return handle.read()


# Kinds of Item that are read for what they say; the others are identified by their content.
_READ_AS_TEXT = {"lockfile", "npm-package", "npm-project", "java-build", "python-lock", "python-package", "python-note", "foreign:Python"}
_ARCHIVES = {"jar", "runtime-jar", "zip", "zip-or-jar", "tar", "asar", "external", "rar", "sniff", "program", "package"}
EXTERNAL_TIMEOUT = 3600  # seconds an external extractor may take over one archive


def _too_large(limit: int) -> str:
    return coded("too-large", "larger than {n} bytes, skipped", n=limit)


def _likely_bomb(size: int, compressed: int) -> str:
    return coded("likely-bomb", "expands {times}:1 to {n} bytes, skipped as a likely decompression bomb", times=size // max(compressed, 1), n=size)


class _Unsupported(Exception):
    pass


_NOT_HELD = "a symbolic link to what the delivery does not hold"
# What reading a member of an archive may raise.
UNREADABLE = (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zlib.error,
               lzma.LZMAError, _Unsupported)


@dataclass
class Walker:
    scan_js: bool = True
    exclude: tuple[str, ...] = ()
    max_depth: int = 8
    unpacker: str | None = None
    # Also yield the class files outside any jar (a war's WEB-INF/classes) and, beside them, the files that may name
    # classes (web.xml, a Spring XML): the application's own code, for reachability.
    code: bool = False
    # For the code store, never in the scan's own pass: every file outside a jar that may hold settings (see holds_settings)
    # is yielded as a "resource" whatever else it is (a pom.xml, a package.json), if this says by the location that it is wanted.
    settings: Callable[[str], bool] | None = None
    # Why there is no room for a "resource" at this location and of this size, if there is none: it is not read then.
    no_room: Callable[[str, int], str | None] | None = None
    # Is told of every file outside a jar by its location, and whether a Java runtime has it.
    told_of: Callable[[str, bool], None] | None = None
    # Is given every file of source code outside a jar, by its location and with its beginning.
    takes_source: Callable[[str, bytes], None] | None = None
    # Also yield the scripts and pages, those in jars too, of which this says by the location that they are wanted.
    pages: Callable[[str], bool] | None = None
    # Yield nothing but the files at these locations, each as a "python-list", and open only what holds one: requirements
    # files take them in, whatever they are called.
    lists: Collection[str] | None = None
    # What an image with a requirements file has in the end (see _in_the_end), by its location and layers. The walk for
    # ``lists`` is given it: to unpack all layers for that once more takes as long as the first time.
    images: dict[tuple[str, ...], tuple[dict[str, int], dict[str, str], set[str]]] = field(default_factory=dict)
    resource_max: int = CODE_MAX_SIZE
    # The images that were gone through, each by its location.
    read_images: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # The zips that do not say in which encoding their names are, where that was concluded from the names: how many of them it was.
    read_as_gbk: dict[str, int] = field(default_factory=dict)
    # Where something is that could not be opened or read whole: what it holds is not in the result.
    not_read: list[str] = field(default_factory=list)
    # Those of them that hold other files, and what may be among these: "archive", or "python-archive" with no Java code.
    not_opened: dict[str, str] = field(default_factory=dict)
    # The SHA-1 of the archives outside any jar that state their own coordinates, as a war does.
    applications: dict[str, str] = field(default_factory=dict)
    skipped_runtime_jars: int = 0
    skipped_caches: list[str] = field(default_factory=list)
    not_covered: dict[str, list[str]] = field(default_factory=dict)
    # The files that make a folder of a Python environment a package, whatever says what it is.
    python_folders: list[str] = field(default_factory=list)
    # The package.json files that a link puts among the installed packages: the folder it is in by its own name, and whether
    # that looks like a project. It may be one of the repository's own, which the package.json files above it tell.
    linked: dict[str, tuple[str, bool]] = field(default_factory=dict)
    # Where Yarn keeps an installed package (see _STORED) -> the folder of the name that it is installed by.
    stored: dict[str, str] = field(default_factory=dict)
    # (location, why) of the class files outside any jar that were not read (see code), and of the files beside them
    # that may name classes
    skipped_classes: list[tuple[str, str]] = field(default_factory=list)
    skipped_resources: list[tuple[str, str]] = field(default_factory=list)
    skipped_pages: list[tuple[str, str]] = field(default_factory=list)
    skipped_runtime_pages: int = 0
    # The packages of the class files outside any jar, whether --no-reachability leaves these out or not, if ``takes_source`` is given.
    class_packages: set[str] = field(default_factory=set)
    # The folders of a class whose package is laid out as they are: the others in them are in the same.
    _class_folders: set[str] = field(default_factory=set)
    # How many jars what is read now is in.
    _jars_around: int = 0
    _runtime_jars: set[str] = field(default_factory=set)

    def __post_init__(self):
        # With every folder and archive that one is in.
        self._on_the_way = frozenset(way for at in self.lists or () for part in [at, *(at[:cut.start()] for cut in re.finditer("/", at))]
                                     for way in (part, part.removesuffix("!")))

    def leads_nowhere(self, location: str) -> bool:
        """Whether there is nothing to look for at a location or in what is there, if only some files are (see ``lists``)."""
        return self.lists is not None and location not in self._on_the_way

    def walk(self, path: Path, label: str | None = None) -> Iterator[Item]:
        path = Path(path)
        label = label or path.name or str(path)
        if path.is_dir():
            whole = Path(os.path.abspath(path))
            # What such a folder holds is told by the folder's name, which is not in the names of what is in it.
            if (whole.name in _PACKAGE_FOLDERS or whole.name.lower() in pypi.REQUIREMENTS_FOLDERS) and label.endswith(whole.name):
                yield from self._directory(whole.parent, label.removesuffix(whole.name), 0, follow_links=True, only=whole.name)
            else:
                yield from self._directory(path, label + "/", 0, follow_links=True)
        elif path.is_file():
            # A list of packages goes by any name where somebody gives it by itself; whether it is one, its content tells.
            listed = path.name.lower().endswith((".txt", ".in"))
            yield from self._file(label, f"requirements/given/{path.name}" if listed else path.name, _disk_entry(path), 0)
        else:
            self._unread(label, coded("no-regular-file", "not found or not a regular file, skipped"))

    def told(self) -> int:
        """How much there is so far that is told of though it is no item."""
        return (len(self.warnings) + len(self.skipped_caches) + self.skipped_runtime_jars + len(self.python_folders)
                + sum(map(len, self.not_covered.values())))

    def _unread(self, location: str, why: str, holds: str | None = "archive"):
        """``holds``: see ``not_opened``; None for a file that is no archive."""
        self._warn(location, why)
        self.not_read.append(location)
        if holds:
            self.not_opened.setdefault(location, holds)

    def _warn(self, location: str, why: str) -> None:
        self.warnings.append(coded("at", "{where}: {what}", where=location, what=why))

    # ---- containers -----------------------------------------------------------------------------------

    def _directory(self, root: Path, prefix: str, depth: int, follow_links: bool, only: str = "") -> Iterator[Item]:
        """``follow_links``: true for what the user named, false for what an archive unpacked, whose links
        could point anywhere on the scanning machine. ``only``: the folder in it that is walked, and nothing beside it."""
        visited: dict[object, str] = {}
        homes: list[str] = []
        told: set[str] = set()
        links: dict[str, str] = {}      # those of an archive, which are looked at when all of it was walked
        again: list[tuple[str, str]] = []       # folders of packages that were walked under another name
        def unread(error: OSError):
            # os.walk passes over a directory it cannot list; what it holds would go unscanned and unsaid.
            inner = os.path.relpath(error.filename, root).replace(os.sep, "/") if error.filename else "."
            self._unread(f"{prefix}{'' if inner == '.' else inner}",
                         coded("directory-not-read", "directory cannot be read ({why}), not scanned", why=error.strerror or error.__class__.__name__))

        top = os.path.realpath(root / only)

        def leads_to(package: Path, relative: str) -> str | None:
            """The folder in here that is walked by its own name, and that a package is a link to."""
            real = os.path.realpath(package)
            if real == os.path.join(os.path.realpath(package.parent), package.name):
                return None
            try:
                folder = os.path.relpath(real, top).replace(os.sep, "/")
            except ValueError:
                return None         # on another drive
            is_outside = folder.split("/")[0] in (".", "..")
            folder = posixpath.join(only, folder)
            parts = folder.split("/")
            is_elsewhere = is_outside or "node_modules" in parts and not _STORED.search(folder)
            return None if is_elsewhere or relative.startswith(folder + "/") or SKIP_DIRS & set(parts) or _is_cache(parts) else folder

        for current, dirs, files in os.walk(root, followlinks=follow_links, onerror=unread):
            here = Path(current)
            relative = here.relative_to(root).as_posix()
            relative = "" if relative == "." else relative + "/"
            if only and not relative:
                dirs[:] = [only]
                continue
            if follow_links and self.lists is None:
                # A link back up the tree, or two links to one directory: walk it once.
                status = here.stat()
                identity = (status.st_dev, status.st_ino) if status.st_ino else here.resolve()
                if identity in visited:
                    dirs[:] = []
                    if here.name in _PACKAGE_FOLDERS:
                        again.append((relative.rstrip("/"), visited[identity].rstrip("/")))
                    continue
                visited[identity] = relative
            if refused := _refuses_entry(here, dirs + files):
                self._unread(f"{prefix}{relative.rstrip('/')}", coded("directory-not-entered", "directory cannot be entered ({why}), not scanned", why=str(refused)))
                dirs[:] = []
                continue
            if not follow_links:
                links |= {relative + name: _target(here / name) for name in dirs + files if (here / name).is_symlink()}
            kept = []
            for name in sorted(dirs):
                if name in SKIP_DIRS or self._pruned(f"{prefix}{relative}{name}") or self.leads_nowhere(f"{prefix}{relative}{name}"):
                    continue
                if _is_cache(f"{relative}{name}".split("/")) or _tagged_cache(here / name):
                    self.skipped_caches.append(f"{prefix}{relative}{name}")
                    continue
                if follow_links and _INSTALLED_PACKAGE.search(relative + name) and (folder := leads_to(here / name, relative)):
                    again.append((relative + name, folder))
                    continue
                kept.append(name)
            dirs[:] = kept
            images = self._image_list(lambda name: _read_small(here / name), lambda name: (here / name).is_file(),
                                      (prefix + relative).rstrip("/")) if _may_be_image(files) else None
            if images is not None:
                dirs[:] = []
                for tag, layers in images:
                    label = f"{prefix}{relative}<{tag}>"
                    if not any(fnmatch(label, pattern) for pattern in self.exclude):
                        yield from self._image(lambda layer, listed: _open_layer_file(here / layer, listed), layers, label, depth)
                continue
            if "release" in files and any((here / marker).is_file() for marker in JAVA_HOME_MARKERS):
                homes.append(relative)
            told |= _told_packages([relative + name for name in files] + [f"{relative}{name}/" for name in dirs])
            for name in sorted(files):
                full = here / name
                rel = relative + name
                if self.leads_nowhere(prefix + rel) or any(fnmatch(prefix + rel, pattern) for pattern in self.exclude):
                    continue
                if full.is_symlink():
                    if not follow_links:
                        continue
                    if not full.exists():
                        why = coded("broken-link", "broken symbolic link, skipped")
                        if self._stands_for_a_component(rel, _target(full)):
                            self._unread(prefix + rel, why, _held_by_name(rel))
                        else:
                            self._warn(prefix + rel, why)
                        self._not_there(prefix + rel, rel, tuple(homes))
                        continue
                if not full.is_file():
                    continue
                yield from self._file(prefix + rel, rel, _disk_entry(full), depth, tuple(homes), told)
        def under(folder: str) -> Iterator[str]:
            for at, _, names in os.walk(root / folder):
                yield from (Path(at, name).relative_to(root).as_posix() for name in names if not Path(at, name).is_symlink())

        def is_there(path: str) -> bool:
            return os.path.lexists(root / path)

        for name, target in [*self._linked(links, is_there, lambda path: (root / path).is_file(), under, prefix, tuple(homes)),
                             *(made for link, folder in again for made in self._made_packages(link, folder, under, is_there, prefix))]:
            # A link that was passed over on the way may lead out of what was unpacked.
            if (root / target).is_file() and (follow_links or os.path.realpath(root / target).startswith(os.path.join(top, ""))):
                yield from self._file(prefix + name, name, _disk_entry(root / target), depth, tuple(homes), told)

    def _made_packages(self, link: str, folder: str, under: Callable[[str], Iterable[str]], is_there: Callable[[str], bool],
                       prefix: str) -> Iterator[tuple[str, str]]:
        """What a folder holds that is an installed package by the name of a link to the folder, and not by its own."""
        of_packages = posixpath.basename(link) in _PACKAGE_FOLDERS
        manifest = posixpath.join(folder, "package.json")
        for name in under(folder) if of_packages or posixpath.basename(link).startswith("@") else [manifest] if is_there(manifest) else ():
            renamed = link + "/" + name[len(folder) + 1 if folder else 0:]
            kind = self._kind(renamed, posixpath.basename(renamed).lower())
            if kind in _INSTALLED_KINDS and kind != self._kind(name, posixpath.basename(name).lower()):
                package = posixpath.dirname(name)
                if _STORED.search(package):
                    self.stored.setdefault(prefix + package, prefix + posixpath.dirname(renamed))
                elif not of_packages:
                    self.linked[prefix + renamed] = (prefix + package, any(is_there(posixpath.join(package, own)) for own in _OF_A_PROJECT))
                yield renamed, name

    def _linked(self, links: dict[str, str], holds: Callable[[str], bool], is_file: Callable[[str], bool],
                under: Callable[[str], Iterable[str]], prefix: str, homes: tuple[str, ...],
                whole_system: bool = False) -> Iterator[tuple[str, str]]:
        """What the symbolic links of an archive lead to in it, where it is not read as what the link's name says. One
        that leads out of it to a component or a lock file is named as not read: whoever unpacks it may have that. Of
        a ``whole_system`` the others are not told of: they lead to what is there when it runs (/proc/mounts).
        ``under``: the files in a folder of it."""
        if self.lists is not None:
            for at in sorted(self._on_the_way):
                name = at.removeprefix(prefix)
                if name != at and (held := _resolved(name, links)) not in (None, name) and is_file(held):
                    yield name, held
            return
        astray = []
        # A folder may have nothing but links in it.
        folders = _with_folders(map(posixpath.dirname, links))

        def is_there(path: str) -> bool:
            return path in folders or holds(path)

        for name, target in links.items():
            if any(fnmatch(prefix + name, pattern) for pattern in self.exclude):
                continue
            kind = self._kind(name, posixpath.basename(name).lower())
            is_settings = _is_named_for_settings(name) and self._may_hold_settings(prefix + name, name, homes)
            held = _resolved(name, links)
            if held is None or not is_there(held):
                held = next((path for path in _as_installed(name, target) if is_there(path)), None)
            if held is None:
                self._not_there(prefix + name, name, homes)
                if self._stands_for_a_component(name, target):
                    self._unread(prefix + name, coded("link-to-nothing", "a symbolic link to {target}, which the archive does not hold", target=target), _held_by_name(name))
                elif kind is not None and not whole_system:
                    astray.append(name)
            elif posixpath.basename(name) in _PACKAGE_FOLDERS or _INSTALLED_PACKAGE.search(name):
                for place, folder in _installed_by(name, held, links):
                    if posixpath.basename(place) in _PACKAGE_FOLDERS or folder and not place.startswith(folder + "/") and (
                            "node_modules" not in folder.split("/") or _STORED.search(folder)):
                        yield from self._made_packages(place, folder, under, is_there, prefix)
            elif (kind not in (None, "sniff") and (kind in _READ_AS_TEXT or kind != self._kind(held, posixpath.basename(held).lower()))
                    # A system's own are left out by where they are, and the link to one may be what makes it a program's.
                    or self._is_page(name) or is_settings):
                yield name, held
                continue
            # Of one that is read the name is told of when it is.
            if self.told_of and held is not None and is_file(held) and not self._is_left_out(prefix + name, name):
                self.told_of(prefix + name, _is_of_runtime(name, homes))
        if astray:
            self._warn(prefix.removesuffix("!/"), coded("links-to-nothing", (
                "{n} symbolic link leads to what it does not hold ({names})", "{n} symbolic links lead to what it does not hold ({names})"),
                n=len(astray), names=first_few(astray)))

    def _stands_for_a_component(self, link: str, target: str) -> bool:
        """Whether something that would have been read is where a link leads, going by their names."""
        if _is_java_runtime(link) and posixpath.basename(link).lower() in RUNTIME_JARS | {"src.zip"}:
            return False    # Debian's JDK links to its sources, which are in a package of their own
        for path in (link, target.replace("\\", "/").rstrip("/")):
            parts = path.split("/")
            if (self._kind(path, parts[-1].lower()) not in (None, "sniff", "sniff-resource", "resource", "class", "js", "npm-script", "program", "npm-workspaces", "python-folder")
                    or parts[-1] in _PACKAGE_FOLDERS or parts[-2:] in (["WEB-INF", "lib"], ["BOOT-INF", "lib"])):
                return True
        # A package. One that a project links to where it would be installed is the lock file's to tell of.
        parts = link.split("/")
        return parts[-2:-1] == ["node_modules"] and parts[-1] != ".bin" or parts[-3:-2] == ["node_modules"] and parts[-2][:1] == "@"

    def _is_left_out(self, location: str, inner_name: str) -> bool:
        # macOS archivers add __MACOSX/ and ._name AppleDouble entries: metadata, never content.
        # An image's layer marks a file as removed with an empty one, .wh.<name>.
        *folders, name = inner_name.split("/")
        return (any(fnmatch(location, pattern) for pattern in self.exclude) or bool(SKIP_DIRS & set(folders))
                or name.startswith(("._", ".wh.")) or _is_cache(folders))

    def _may_hold_settings(self, location: str, inner_name: str, homes: tuple[str, ...]) -> bool:
        """By its name. Of one without an extension only its beginning says it."""
        return (("." not in posixpath.basename(inner_name) or _is_named_for_settings(inner_name))
                and self._are_settings_wanted(location, inner_name, homes))

    def _are_settings_wanted(self, location: str, inner_name: str, homes: tuple[str, ...]) -> bool:
        return (self.settings is not None and not INSTALLED_PACKAGES.intersection(inner_name.split("/")[:-1])
                and not _is_of_runtime(inner_name, homes) and self.settings(location))

    def _file(self, location: str, inner_name: str, entry: _Entry, depth: int,
              homes: tuple[str, ...] = (), told: Collection[str] | None = None, only_page: bool = False) -> Iterator[Item]:
        """``homes``: see _java_homes. ``told``: see _told_packages; None where nobody looked. ``only_page``: a page in a jar,
        which nothing else is asked about."""
        if self.leads_nowhere(location) or self._is_left_out(location, inner_name):
            return
        name = posixpath.basename(inner_name)
        if self.told_of and not only_page:
            self.told_of(location, _is_of_runtime(inner_name, homes))
        if self.takes_source and not only_page:
            self._source(location, inner_name, entry, homes)
        is_page = self._is_page(inner_name)
        kind = None if only_page else self._kind(inner_name, name.lower(), homes, told)
        may_hold = not only_page and self._may_hold_settings(location, inner_name, homes)
        # A start script may be an archive with a script in front, as an executable jar is.
        is_named_for_it = may_hold and _is_named_for_settings(inner_name)
        if is_named_for_it and (kind is None or holds_settings(name) and not name.lower().endswith(START_FILES)):
            kind = "resource"
        if self.lists is not None and location in self.lists:
            kind = "python-list"
        if kind is None:
            if is_page:
                yield from self._page(location, inner_name, entry, homes)
            return
        if kind == "runtime-jar" and posixpath.basename(inner_name).lower() in RUNTIME_JARS:
            self.skipped_runtime_jars += 1
            return
        if kind == "python-folder":
            # What is at the top of a wheel or an egg has its metadata beside it there.
            if pypi.is_package_folder(location.split("/")):
                self.python_folders.append(location)
            return
        if kind == "foreign:Python" and inner_name.lower().endswith(".in") and self._is_no_requirements(entry, location):
            return
        if kind.startswith("foreign:"):
            self.not_covered.setdefault(kind.split(":", 1)[1], []).append(location)
            if kind != "foreign:Python":
                return
            # It says what the project requires, though not in which versions.
            kind = "python-project"
        try:
            if kind in ("sniff", "rar", "sniff-resource", "program"):
                sniffed = self._sniffed_kind(entry, "sniff" if kind == "sniff-resource" else kind, location)
                # A file under a name a resource may have (spring.factories) is one unless it is an archive.
                kind = "resource" if sniffed is None and (
                    kind == "sniff-resource" or is_named_for_it or may_hold and begins_as_script(entry.head())) else sniffed
                if kind is None:
                    if is_page:
                        yield from self._page(location, inner_name, entry, homes)
                    return
            if kind == "package":
                # Not a text that is named for one: Dockerfile.deb.
                if not (head := entry.head()) or b"\0" in head:
                    self._unread(location, _PACKAGE)
                return
            if kind == "class":
                if entry.size is not None and entry.size > CLASS_MAX_SIZE:
                    self.skipped_classes.append((location, f"larger than {CLASS_MAX_SIZE} bytes, not read"))
                elif self._bomb(entry, location, warn=False):
                    self.skipped_classes.append((location, "a likely decompression bomb, not read"))
                else:
                    # Read only for reachability: a class that cannot be read is listed there, and is no warning
                    # (without the analysis it would not have been read at all).
                    try:
                        data = entry.read()
                    except UNREADABLE as error:
                        self.skipped_classes.append((location, f"cannot be read ({error.__class__.__name__}: "
                                                               f"{error})"))
                        return
                    yield Item(kind, location, data)
                return
            if kind == "resource":
                # Read only for reachability, as a class is: one not read is listed there, and is no warning.
                if entry.size is not None and entry.size > self.resource_max:
                    self.skipped_resources.append((location, f"larger than {self.resource_max} bytes, not read"))
                elif self._bomb(entry, location, warn=False):
                    self.skipped_resources.append((location, "a likely decompression bomb, not read"))
                elif self.no_room and entry.size is not None and (why := self.no_room(location, entry.size)):
                    self.skipped_resources.append((location, why))
                else:
                    try:
                        data = entry.read()
                    except UNREADABLE as error:
                        self.skipped_resources.append((location, f"cannot be read ({error.__class__.__name__}: "
                                                                 f"{error})"))
                        return
                    yield Item(kind, location, data)
                return
            if (kind in ("lockfile", "npm-package", "npm-project", "npm-workspaces", "java-build", "java-coordinates", "js", "npm-script")
                    or kind.startswith("python-")):
                is_script = kind in ("js", "npm-script")
                if kind == "npm-script" and entry.size is not None and entry.size < PACKED_JS_MIN_SIZE:
                    return
                limit = JS_MAX_SIZE if is_script else LIST_MAX_SIZE if kind == "python-list" else MANIFEST_MAX_SIZE
                if entry.size is not None and entry.size > limit:
                    if not is_script:
                        self._unread(location, _too_large(limit), None)
                    return
                if self._bomb(entry, location, holds=None):
                    return
                data = entry.read()
                if is_script and not JS_MIN_SIZE <= len(data) <= JS_MAX_SIZE:
                    return
                yield Item(kind, location, data)
                return
            if depth >= self.max_depth:
                self._unread(location, coded("nested-too-deep", "nested deeper than {n} archives, not opened", n=self.max_depth))
                return
            if entry.path is None and entry.size is not None and entry.size > ENTRY_MAX_SIZE:
                self._unread(location, _too_large(ENTRY_MAX_SIZE))
                return
            if self._bomb(entry, location):
                return
            if kind == "tar":
                _refuse_compression(entry.head())
            with _materialized(entry) as source:
                if self._are_settings_wanted(location, inner_name, homes):
                    yield from self._script_in_front(source, location)
                if kind == "zip-or-jar":
                    kind = "jar" if _holds_classes(source) else "zip"
                if kind in ("jar", "runtime-jar"):
                    if kind == "runtime-jar":
                        self._runtime_jars.add(location)
                    yield Item(kind, location, source)
                    self._jars_around += 1
                    try:
                        yield from self._zip(source, location, depth + 1, inside_jar=True)
                    finally:
                        self._jars_around -= 1
                elif kind == "zip":
                    states_itself = False
                    for item in self._zip(source, location, depth + 1):
                        states_itself |= item.kind == "java-coordinates" and bool(APPLICATIONS_OWN.fullmatch(item.location, len(location)))
                        yield item
                    if states_itself:
                        self.applications[location] = file_digests(source)[0]
                elif kind == "tar":
                    yield from self._tar(source, location, depth + 1)
                elif kind == "asar":
                    yield from self._asar(source, location, depth + 1)
                elif kind == "external":
                    yield from self._external(source, location, depth + 1)
        except UNREADABLE as error:
            if kind == "sniff-resource":
                self.skipped_resources.append((location, f"cannot be read ({error.__class__.__name__}: {error})"))
                return
            self._unread(location, coded("cannot-open", "cannot open ({why})", why=f"{error.__class__.__name__}: {error}"), "archive" if kind in _ARCHIVES else None)

    def _source(self, location: str, inner_name: str, entry: _Entry, homes: tuple[str, ...]):
        if not _is_source(inner_name, homes):
            return
        is_class, folder = inner_name.lower().endswith(".class"), posixpath.dirname(location)
        # What is in a jar is the jar's, in an archive in it as well.
        if (folder in self._class_folders if is_class else self._jars_around) or self._bomb(entry, location, warn=False):
            return
        # It is no component, whatever is in it, so one that cannot be read leaves nothing out of the result.
        with contextlib.suppress(*UNREADABLE, classfile.Malformed):
            if not is_class:
                self.takes_source(location, entry.head(SOURCE_HEAD))
            elif (package := classfile.outline(entry.head(CODE_MAX_SIZE)).name.rpartition("/")[0]):
                self.class_packages.add(package.replace("/", "."))
                if f"/{folder}".endswith(f"/{package}"):
                    self._class_folders.add(folder)

    def _script_in_front(self, archive: bytes | Path, location: str) -> Iterator[Item]:
        """What an executable jar begins with starts it: Spring Boot's launcher may have the JAVA_OPTS written into it."""
        with open(archive, "rb") if isinstance(archive, Path) else io.BytesIO(archive) as handle:
            script = handle.read(HEAD_SIZE)
            if not begins_as_script(script):
                return
            script += handle.read(self.resource_max)
        script = script.partition(b"PK\x03\x04")[0]
        if len(script) > self.resource_max:
            self.skipped_resources.append((location, f"the script in front of an archive is larger than {self.resource_max} bytes, not read"))
        elif self.no_room and (why := self.no_room(location, len(script))):
            self.skipped_resources.append((location, why))
        else:
            yield Item("resource", location, script)

    def _is_page(self, name: str) -> bool:
        return self.pages is not None and name.lower().endswith(PAGES)

    def _not_there(self, location: str, inner_name: str, homes: tuple[str, ...]):
        """A link that leads to nothing, if it is named for a page or for settings."""
        folders = inner_name.split("/")[:-1]
        if self._is_page(inner_name) and not (SKIP_DIRS & set(folders) or _is_cache(folders)) and self.pages(location):
            self.skipped_pages.append((location, _NOT_HELD))
        if (_is_named_for_settings(inner_name) and self._may_hold_settings(location, inner_name, homes)
                and not self._is_left_out(location, inner_name)):
            if self.told_of:
                self.told_of(location, False)
            self.skipped_resources.append((location, _NOT_HELD))

    def _page(self, location: str, inner_name: str, entry: _Entry, homes: tuple[str, ...]) -> Iterator[Item]:
        if _is_java_runtime(inner_name) or inner_name.startswith(homes) or location.rpartition("!/")[0] in self._runtime_jars:
            self.skipped_runtime_pages += 1
        elif not self.pages(location):
            return
        elif entry.size is not None and entry.size > PAGE_MAX_SIZE:
            self.skipped_pages.append((location, f"larger than {PAGE_MAX_SIZE >> 20} MiB"))
        elif self._bomb(entry, location, warn=False):
            self.skipped_pages.append((location, "a likely decompression bomb, not read"))
        else:
            # The scan has told of what it could not read, and a page that it did not read at all is no warning.
            try:
                data = entry.read()
            except UNREADABLE as error:
                self.skipped_pages.append((location, f"cannot be read ({error.__class__.__name__})"))
                return
            yield Item("page", location, data)

    def _kind(self, inner_name: str, lower: str, homes: tuple[str, ...] = (), told: Collection[str] | None = None) -> str | None:
        parts = inner_name.split("/")
        foreign = FOREIGN_MANIFESTS.get(lower) or next(
            (language for suffix, language in FOREIGN_SUFFIXES.items() if lower.endswith(suffix)), None)
        if pypi.is_requirements(parts, (".in",)):
            foreign = "Python"
        # Lies in what Composer installed, and tells of the project that it was installed for.
        if lower == "installed.json" and parts[-2:-1] == ["composer"] and "node_modules" not in parts:
            return "foreign:PHP"
        installed_here = ({"node_modules", "site-packages", "dist-packages"} & set(parts[:-1])
                          or any(part.endswith(".egg") or part == "vendor" and told and "/".join(parts[:at + 1]) in told
                                 for at, part in enumerate(parts[:-1])))
        if foreign and not installed_here:
            # Libraries of JavaScript that were copied there have a composer.json as well.
            return None if lower == "composer.json" and "vendor" in parts[:-2] else f"foreign:{foreign}"
        if (lower in BUILD_FILES or lower == GRADLE_PROPERTIES or lower.endswith(GRADLE_SCRIPTS)) and not installed_here and not _NOT_A_PROJECT.search(inner_name):
            return "java-build"
        if lower == "pom.properties" and APPLICATIONS_OWN.search(inner_name) and "classes" not in parts:
            return "java-coordinates"
        if pypi.is_lock(lower) or lower not in LOCKFILES and pypi.is_requirements(parts):
            return None if installed_here else "python-lock"
        if pypi.is_installed(parts):
            return "python-package"
        if pypi.is_note(parts):
            return "python-note"
        if pypi.is_package_folder(parts):
            return "python-folder"
        if lower in LOCKFILES:
            return "lockfile" if _is_project_lockfile(parts) else None
        installed_by_npm = "node_modules" in parts[:-1] or bool(_STORED.search(inner_name))
        if lower == "package.json":
            return "npm-package" if _is_node_module_manifest(parts) else None if installed_by_npm else "npm-project"
        if lower in _WORKSPACES:
            return None if installed_by_npm else "npm-workspaces"
        if lower.endswith(JAR_SUFFIXES):
            return "runtime-jar" if _is_java_runtime(inner_name) or inner_name.startswith(homes) else "jar"
        if lower.endswith(".rar"):
            # RAR archives and Java EE resource adapters share the extension; only the content tells them apart.
            return "rar"
        if lower.endswith(".7z"):
            return "external"
        if lower.endswith(ZIP_SUFFIXES):
            return "zip"
        if lower.endswith(TAR_SUFFIXES):
            return "tar"
        if lower.endswith(".asar"):
            return "asar"
        if lower.endswith(".js"):
            if not self.scan_js or lower.endswith((".map.js", ".d.js")):
                return None
            return "js" if not installed_by_npm or told is not None and _is_told_by_nothing(inner_name, told) else "npm-script"
        extension = posixpath.splitext(lower)[1][1:]
        if extension in ("exe", "sh", "bash"):
            return "program"
        if extension in NOT_OPENED:
            return "package"
        if self.code and not (_is_java_runtime(inner_name) or inner_name.startswith(homes)):
            if lower.endswith(".class"):
                return None if lower == "module-info.class" else "class"
            # A service file is named for the interface it lists implementations of, without an extension of its own.
            if CODE_FOLDERS & set(parts[:-1]) and (lower.endswith(CODE_RESOURCES) or parts[-3:-1] == ["META-INF", "services"]):
                return "resource" if extension in NOT_ARCHIVES else "sniff-resource"
        # Shared libraries (libc.so.6) and manual pages carry numbered extensions.
        if extension in NOT_ARCHIVES or extension.isascii() and extension.isdigit():
            return None
        # A JDK keeps zips of its own under other names (lib/ct.sym, the API signatures javac reads).
        if _is_java_runtime(inner_name) or inner_name.startswith(homes):
            return None
        return "sniff"

    def _sniffed_kind(self, entry: _Entry, kind: str, location: str) -> str | None:
        head = entry.head()
        if kind != "rar" and head.startswith((b"#!", b"MZ")):
            return self._appended(entry, head, location)
        if kind != "rar" and head.startswith(_PROGRAMS) and (entry.size is None or entry.size >= PACKED_MIN_SIZE):
            with _materialized(entry) as source, open(source, "rb") if isinstance(source, Path) else io.BytesIO(source) as handle:
                self._packed_python(handle, location)
            return None
        if kind == "program":
            return None
        found = _magic(entry.head(_BZIP2_BLOCK) if head.startswith(b"BZh") else head)
        if kind == "rar":
            if found == "zip":
                return "jar"    # a resource adapter, published like a jar
            if found == "external":
                return "external"
            self._unread(location, coded("no-rar", "neither a RAR archive nor a resource adapter (zip), skipped"))
            return None
        # Of a log or a table (access.log.zst) it is known that it holds nothing to read.
        if found is None and posixpath.splitext(posixpath.splitext(location.lower())[0])[1][1:] not in NOT_ARCHIVES:
            _refuse_compression(head)
        if found == "compressed":
            raise _Unsupported("an archive that was compressed once more is not supported")
        return "zip-or-jar" if found == "zip" else found

    def _appended(self, entry: _Entry, head: bytes, location: str) -> str | None:
        """What is behind the script or the program a file begins with: Spring Boot's executable jars, launch4j's
        programs and Python's zipapps are zips with something in front of them."""
        if entry.size is not None and entry.size < PROGRAM_MIN_SIZE or self._bomb(entry, location, warn=False):
            return None
        with _materialized(entry) as source:
            with open(source, "rb") if isinstance(source, Path) else io.BytesIO(source) as handle:
                if zipfile.is_zipfile(handle):
                    return "zip-or-jar"
                size = handle.seek(0, os.SEEK_END)
                handle.seek(max(size - HEAD_SIZE, 0))
                if head.startswith(b"#!") and size >= PACKED_MIN_SIZE and b"\0" in handle.read():
                    self._unread(location, coded("self-extracting", "a script with packed data behind it (a self-extracting installer), not opened"))
                if head.startswith(b"MZ") and not self._packed_python(handle, location):
                    handle.seek(0)
                    return "package" if _is_installer(handle) else None
        return None

    def _packed_python(self, program: BinaryIO, location: str) -> bool:
        program.seek(max(program.seek(0, os.SEEK_END) - PACKED_MIN_SIZE, 0))
        found = _PYINSTALLER.search(program.read()) is not None
        if found:
            self._unread(location, coded("pyinstaller", "a program made with PyInstaller, not opened: the Python packages in it are not in this result"),
                         "python-archive")
        return found

    def _is_no_requirements(self, entry: _Entry, location: str) -> bool:
        """Whether a file is only called what a list of required Python packages is; what cannot be read is one."""
        try:
            return (entry.size or 0) <= CODE_MAX_SIZE and pypi.is_prose(location, entry.head(CODE_MAX_SIZE))
        except UNREADABLE:
            return False

    def _bomb(self, entry: _Entry, location: str, warn: bool = True, holds: str | None = "archive") -> bool:
        """``warn``: False for a file read only for reachability, which without it would not be read at all.
        ``holds``: see _unread."""
        if (entry.compressed is not None and entry.size is not None and entry.size > SPOOL_SIZE
                and entry.size > BOMB_RATIO * max(entry.compressed, 1)):
            if warn:
                self._unread(location, _likely_bomb(entry.size, entry.compressed), holds)
            return True
        return False

    def _pruned(self, label: str) -> bool:
        """A directory every file under which --exclude leaves out ("*/target/*", or "*/target" itself)."""
        return any(fnmatch(label, pattern) or (pattern.endswith("*") and fnmatch(label + "/", pattern[:-1]))
                   for pattern in self.exclude)

    def _zip(self, source: bytes | Path, location: str, depth: int, inside_jar: bool = False) -> Iterator[Item]:
        with open_zip(source) as archive:
            if archive.read_as_gbk:
                self.read_as_gbk[location] = archive.read_as_gbk
            infos = [(name, info) for name, info in listed_once(archive) if not name.endswith("/")]
            pages = {name for name, _ in infos if name.lower().endswith(PAGES)} if self.pages and inside_jar else set()
            # A jar's own lockfiles or package.json (webjars) describe the jar, which is identified itself. What npm
            # installed among the static files of a Spring Boot application is no part of it.
            if inside_jar:
                infos = [(name, info) for name, info in infos if name.lower().endswith(IN_A_JAR) or name in pages
                         or name.endswith("/package.json") and _is_node_module_manifest(name.split("/"))]
            homes = () if inside_jar else _java_homes(name for name, _ in infos)
            # A wheel is what pip unpacks into site-packages, and an egg lies there: a requirements file in it is no
            # more the project's.
            folder = "site-packages/" if location.lower().endswith((".whl", ".egg")) else ""
            told = _told_packages(folder + name for name, _ in infos)
            links = {} if inside_jar else {
                name: archive.read(info).decode("utf-8", "replace") for name, info in infos
                if stat.S_ISLNK(info.external_attr >> 16) and info.file_size <= HEAD_SIZE and not info.flag_bits & 1}
            entries = [(name, _Entry(info.file_size, lambda info=info: archive.open(info), compressed=info.compress_size))
                       for name, info in infos if name not in links]
            files = dict(entries)
            # Of two files of one path the later is what an unpacked archive has. It comes first: what is kept of one path is
            # the first that comes.
            for name, entry in sorted(entries, key=lambda one: files[one[0]] is not one[1]):
                yield from self._file(f"{location}!/{name}", folder + name, entry, depth, homes, told,
                                      only_page=name in pages and not name.lower().endswith(IN_A_JAR))
            files = files if links else {}
            held = _with_folders(files)
            for name, target in self._linked(links, held.__contains__, files.__contains__, _under(files), f"{location}!/", homes):
                if target in files:
                    yield from self._file(f"{location}!/{name}", folder + name, files[target], depth, homes, told)

    def _asar(self, source: bytes | Path, location: str, depth: int) -> Iterator[Item]:
        with open(source, "rb") if isinstance(source, Path) else io.BytesIO(source) as archive:
            size = archive.seek(0, os.SEEK_END)
            archive.seek(0)
            begins, tree = _asar_list(archive, size)
            files, links, damaged = {}, {}, 0
            # VS Code, and what is made from it, has the whole of its node_modules in one.
            top = "node_modules/" if posixpath.basename(location).lower() == "node_modules.asar" else ""
            left = [(top, tree)]
            while left:
                folder, listed = left.pop()
                for name, about in listed.items():
                    path = folder + name
                    if not isinstance(about, dict):
                        damaged += 1
                    elif isinstance(about.get("files"), dict):
                        left.append((path + "/", about["files"]))
                    elif isinstance(about.get("link"), str):
                        links[path] = f"/{top}{about['link']}"
                    elif about.get("unpacked") is not True:     # else it is beside the archive, in <its name>.unpacked
                        length, offset = about.get("size"), str(about.get("offset"))
                        if (isinstance(length, int) and length >= 0 and re.fullmatch(r"[0-9]{1,18}", offset)
                                and begins + int(offset) + length <= size):
                            files[path] = _Entry(length, lambda at=begins + int(offset), length=length:
                                                 io.BufferedReader(_Part(archive, at, length)))
                        else:
                            damaged += 1
            if damaged:
                self._unread(location, coded("listed-not-whole", "{n} of the files it lists are not whole in it: it is cut short or damaged", n=damaged))
            homes, told = _java_homes(files), _told_packages(files)
            for name, entry in files.items():
                yield from self._file(f"{location}!/{name.removeprefix(top)}", name, entry, depth, homes, told)
            for name, target in self._linked(links, _with_folders(files).__contains__, files.__contains__, _under(files), f"{location}!/", homes):
                if target in files:
                    yield from self._file(f"{location}!/{name.removeprefix(top)}", name, files[target], depth, homes, told)

    def _tar(self, source: bytes | Path, location: str, depth: int) -> Iterator[Item]:
        stored = source.stat().st_size if isinstance(source, Path) else len(source)
        with open(source, "rb") if isinstance(source, Path) else io.BytesIO(source) as file, _open_tar(file, stored) as archive:
            members = archive.getmembers()
            if not _is_whole(archive):
                self._unread(location, coded("tar-ends-early", "ends without the mark a tar ends with: it is cut short or damaged, what is before it was read"))
            named = {_clean(m.name): m for m in members}
            files = {name: m for name, m in named.items() if m.isfile() or m.islnk()}
            expanded = sum(m.size for m in files.values())
            if expanded > SPOOL_SIZE and expanded > BOMB_RATIO * max(stored, 1):
                self._unread(location, _likely_bomb(expanded, stored))
                return

            unreadable = set()

            def has(name: str) -> bool:
                return name not in unreadable and (name in files or (name in named and named[name].issym()))

            def read(name: str) -> bytes | None:
                try:
                    return _read_member(archive, named[name])
                except (tarfile.TarError, OSError, EOFError, ValueError, RuntimeError, zlib.error,
                        lzma.LZMAError, _Unsupported) as error:
                    unreadable.add(name)
                    self._unread(f"{location}!/{name}", coded("image-metadata-not-read", "cannot read image metadata ({why})", why=str(error)))
                    return None

            # Older ``docker save`` output links a layer that two images share instead of storing it twice.
            images = self._image_list(read, has, location)
            if images is not None and (images or not unreadable):
                for tag, layers in images:
                    label = f"{location}!/<{tag}>"
                    if not any(fnmatch(label, pattern) for pattern in self.exclude):
                        yield from self._image(lambda layer, listed: _open_layer(archive, named[layer], listed), layers,
                                               label, depth)
                return
            homes, told = _java_homes(files), _told_packages(files)
            for member in members:
                name = _clean(member.name)
                # A name stored twice unpacks to its last member.
                if name not in unreadable and named[name] is member and (member.isfile() or member.islnk()):
                    yield from self._file(f"{location}!/{name}", name, _tar_entry(archive, member), depth, homes, told)
            links = {name: m.linkname for name, m in named.items() if m.issym() and name not in unreadable}
            held = _with_folders(name for name, m in named.items() if not m.issym()) if links else set()
            for name, target in self._linked(links, held.__contains__, files.__contains__, _under(files), f"{location}!/", homes):
                if target in files and target not in unreadable:
                    yield from self._file(f"{location}!/{name}", name, _tar_entry(archive, files[target]), depth, homes, told)

    # ---- container images -----------------------------------------------------------------------------

    def _image_list(self, read: Callable[[str], bytes | None], has: Callable[[str], bool],
                    location: str) -> list[tuple[str, list[str]]] | None:
        """(tag, layer paths) of each image a ``docker save`` tarball or an OCI image layout holds, or None
        when the container is not an image."""
        if has("manifest.json"):
            images, broken = _docker_images(read("manifest.json"), has)
            if broken and not (has("index.json") and has("oci-layout")):
                self._unread(location, coded("manifest-json", "the image's manifest.json {problem}", problem=broken))
            if images:
                if has("index.json") and has("oci-layout"):
                    # Docker writes both, and names the image of one platform alone in the manifest.json.
                    images += self._oci_images(read, has, location, [layers for _, layers in images])
                return images
        if has("index.json") and has("oci-layout"):
            return self._oci_images(read, has, location)
        return None

    def _oci_images(self, read, has, location: str, known: Sequence[list[str]] = ()) -> list[tuple[str, list[str]]]:
        """``known``: the layers of the images that are read already. What the index names beside them and the
        container leaves out is the image of a platform that was not saved with them."""
        images: list[tuple[str, list[str]]] = []
        try:
            index = json.loads(read("index.json") or b"")
        except ValueError:
            index = None
        if not isinstance(index, dict):
            if has("index.json"):
                self._unread(location, coded("index-json-not-read", "OCI index.json cannot be read"))
            return images
        absent = []

        def visit(descriptor, name: str | None, platform: str, nesting: int):
            if not isinstance(descriptor, dict) or nesting > 4:
                return
            annotations = descriptor.get("annotations") or {}
            # Image indexes list build attestations next to the images; they hold no filesystem.
            if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
                return
            name = (annotations.get("io.containerd.image.name") or annotations.get("org.opencontainers.image.ref.name")
                    or name)
            described = descriptor.get("platform") or {}
            if described.get("os") == "unknown":
                return
            if described.get("os"):
                platform = "/".join(str(described[k]) for k in ("os", "architecture", "variant") if described.get(k))
            path = _blob_path(descriptor)
            if path is None or not has(path):
                absent.append(str(descriptor.get("digest")))
                if not known:
                    self._warn(location, coded("manifest-missing", "manifest {digest} is missing from the layout, skipped", digest=str(descriptor.get("digest"))))
                return
            stated = read(path)
            if stated is None:
                return      # said already
            try:
                document = json.loads(stated)
            except ValueError:
                document = None
            if not isinstance(document, dict):
                self._unread(location, coded("manifest-not-read", "manifest {digest} cannot be read, skipped", digest=str(descriptor.get("digest"))))
                return
            if isinstance(document.get("manifests"), list):
                for child in document["manifests"]:
                    visit(child, name, platform, nesting + 1)
                return
            layers = [_blob_path(layer) for layer in document.get("layers") or []
                      if isinstance(layer, dict) and "tar" in str(layer.get("mediaType") or "tar")]
            if layers in known:
                return
            tag = name or str(descriptor.get("digest", "image"))[:19]
            if platform:
                tag = f"{tag} ({platform})"
            missing = [layer for layer in layers if layer is None or not has(layer)]
            if missing:
                if not known:
                    self._unread(location, coded("lacks-layers", "<{image}> lacks {n} of its layers, skipped", image=tag, n=len(missing)))
                return
            images.append((tag, layers))

        for descriptor in index.get("manifests") or []:
            visit(descriptor, None, "", 0)
        if absent and not images and not known:
            # An index names the image of every platform, and most often only one of them is delivered.
            self.not_read.append(location)
            self.not_opened.setdefault(location, "archive")
        return images

    def _image(self, open_layer: Callable[[str, bool], contextlib.AbstractContextManager[tarfile.TarFile]], layers: list[str],
               location: str, depth: int) -> Iterator[Item]:
        """Walk only the files present in the final image. ``open_layer``: takes the layer, and whether it is only listed."""
        held = self.images.get((location, *layers)) or self._in_the_end(open_layer, layers, location)
        if held is None:
            return
        self.read_images.append(location)
        final, links, folders = held
        homes, told = _java_homes(final), _told_packages(final)
        named_by_links: dict[str, list[str]] = {}
        there = _with_folders([*final, *folders]) if links else set()
        for name, target in self._linked(links, there.__contains__, final.__contains__, _under(final), f"{location}/", homes, whole_system=True):
            named_by_links.setdefault(target, []).append(name)
        in_layers: dict[int, set[str]] = {}
        for path, index in final.items():
            if self.lists is not None and all(self.leads_nowhere(f"{location}/{name}") for name in [path, *named_by_links.get(path, [])]):
                continue
            kind = self._kind(path, posixpath.basename(path).lower(), homes, told)
            if kind in ("python-lock", "foreign:Python"):
                self.images[(location, *layers)] = held
            if (path in named_by_links or self._is_page(path) or kind is not None
                    or self._may_hold_settings(f"{location}/{path}", path, homes) or self.lists is not None
                    or self.takes_source and _is_source(path, homes)):
                in_layers.setdefault(index, set()).add(path)
            elif self.told_of and not self._is_left_out(f"{location}/{path}", path):
                self.told_of(f"{location}/{path}", _is_of_runtime(path, homes))
        for index, layer in enumerate(layers):
            if not (wanted := in_layers.get(index)):
                continue
            with open_layer(layer, False) as layer_tar:
                # A name stored twice in a layer unpacks to its last member.
                last = {path: member for member in layer_tar for path in [_clean(member.name)] if path in wanted}
                for path, member in last.items():
                    if member.isfile() or member.islnk():
                        for name in [path, *named_by_links.get(path, [])]:
                            yield from self._file(f"{location}/{name}", name, _tar_entry(layer_tar, member), depth, homes, told)

    def _in_the_end(self, open_layer: Callable[[str, bool], contextlib.AbstractContextManager[tarfile.TarFile]], layers: list[str],
                    location: str) -> tuple[dict[str, int], dict[str, str], set[str]] | None:
        """What there is when the layers were applied in order (whiteouts included): the files with the layer that each is in,
        the links with their targets, and the folders."""
        final: dict[str, int] = {}
        links: dict[str, str] = {}
        folders: set[str] = set()
        try:
            for index, layer in enumerate(layers):
                added: dict[str, int] = {}
                linked: dict[str, str] = {}
                gone, emptied, entered = set(), set(), set()
                with open_layer(layer, True) as layer_tar:
                    for member in layer_tar:
                        path = _clean(member.name)
                        head, base = posixpath.split(path)
                        if base == ".wh..wh..opq":
                            emptied.add(head)
                        elif base.startswith(".wh."):
                            gone.add(posixpath.join(head, base[4:]))
                        elif member.isdir():
                            entered.add(path)
                        else:
                            # A name stored twice in a layer unpacks to its last member.
                            gone.add(path)
                            added.pop(path, None)
                            linked.pop(path, None)
                            if member.issym():
                                linked[path] = member.linkname
                            elif member.isfile() or member.islnk():
                                added[path] = index
                    if not _is_whole(layer_tar):
                        self._unread(location, coded(
                            "layer-ends-early", "a layer ends without the mark a tar ends with: it is cut short or damaged, what is before it was read"))
                # Whiteouts hide what the layers below put there, never what their own layer adds.
                if gone or emptied or entered:
                    for path in [p for p in final if p in entered or _hidden(p, gone, emptied)]:
                        del final[path]
                    folders = {path for path in folders if not _hidden(path, gone, emptied)}
                links = {path: target for path, target in links.items() if path not in entered and not _hidden(path, gone, emptied)}
                final.update(added)
                links.update(linked)
                folders |= entered
        except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError, _Unsupported) as error:
            self._unread(location, coded("layer-not-read", "a layer cannot be read ({why}), image skipped", why=str(error)))
            return None
        return final, links, folders

    def _external(self, source: bytes | Path, location: str, depth: int) -> Iterator[Item]:
        tool = self.unpacker or next((t for t in ("unrar", "7zz", "7z", "bsdtar") if shutil.which(t)), None)
        if tool is None:
            self._unread(location, coded("no-extractor", "no rar/7z extractor found (install unrar, 7z or bsdtar), skipped"))
            return
        with tempfile.TemporaryDirectory(prefix="binwitness-") as work:
            archive_path = source if isinstance(source, Path) else Path(work) / "archive.bin"
            if not isinstance(source, Path):
                archive_path.write_bytes(source)
            out = Path(work) / "out"
            out.mkdir()
            name = Path(tool).name.lower().removesuffix(".exe")
            # Absolute, so that no file name can be read as an option.
            packed = os.path.abspath(archive_path)
            if name.startswith("unrar"):
                command = [tool, "x", "-idq", "-o+", "-p-", packed, str(out) + "/"]
            elif name.startswith("7z"):
                command = [tool, "x", "-y", "-bd", f"-o{out}", packed]
            else:
                command = [tool, "-xf", packed, "-C", str(out)]
            try:
                # No terminal to ask a password on: an encrypted archive fails instead of waiting for one.
                done = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL,
                                      timeout=EXTERNAL_TIMEOUT)
            except subprocess.TimeoutExpired:
                self._unread(location, coded("extractor-too-slow", "{name} did not finish in {n} minutes, skipped", name=name, n=EXTERNAL_TIMEOUT // 60))
                return
            if done.returncode != 0:
                self._unread(location, coded("extractor-failed", "{name} failed ({why})", name=name, why=done.stderr.decode(errors="replace")[:200]))
            yield from self._directory(out, location + "!/", depth, follow_links=False)


# The header in front of an entry's data, with a method of compression in use and a plausible length of the name.
_ENTRY_HEADER = re.compile(rb"PK\x03\x04[\x00-\x3f]{2}..[\x00\x08\x09\x0c\x0e\x5d\x5f]\x00.{16}(?!\x00\x00).[\x00-\x0f]", re.S)


class _Overlaid(io.RawIOBase):
    """A file that has ``data`` in place of what it holds from ``start`` on."""

    def __init__(self, file: BinaryIO, start: int, data: bytes):
        self._file, self._start, self._data = file, start, data

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self._file.seek(offset, whence)

    def readinto(self, buffer) -> int:
        at = self._file.tell()
        count = self._file.readinto(buffer)
        first, last = max(at, self._start), min(at + count, self._start + len(self._data))
        if first < last:
            buffer[first - at:last - at] = self._data[first - self._start:last - self._start]
        return count

    def close(self):
        self._file.close()
        super().close()


class _Mended(zipfile.ZipFile):
    """Closes the file it was given, as one that opened it does."""

    def close(self):
        file = self.fp
        super().close()
        if file is not None:
            file.close()


def _mended(source: bytes | Path) -> zipfile.ZipFile | None:
    """The archive without the extra fields of its entries that do not end where they say, or that have a name which is none,
    None if it has none such. bnd up to version 4, which Maven's bundle plugin packed with, leaves such in the entries that it copies from other jars. zipfile
    opens no archive that has one, while Java did until its updates of July 2023, and does when told to."""
    file = open(source, "rb") if isinstance(source, Path) else io.BytesIO(source)
    try:
        if (directory := _directory_without_broken_fields(file)) is not None:
            return _Mended(io.BufferedReader(_Overlaid(file, *directory)))
    except BaseException:
        file.close()
        raise
    file.close()
    return None


def _directory_without_broken_fields(file: BinaryIO) -> tuple[int, bytes] | None:
    """Where the directory of a zip begins, and what is to be read there. Its length stays: zeros are fields of no length."""
    size = file.seek(0, os.SEEK_END)
    file.seek(max(size - (1 << 16) - 22, 0))
    tail = file.read()
    end = tail.rfind(b"PK\x05\x06")
    length = int.from_bytes(tail[end + 12:end + 16], "little")
    # Between the two of an archive with very many entries are the records that count these.
    start = size - len(tail) + end - length - (76 if tail[max(end - 20, 0):end].startswith(b"PK\x06\x07") else 0)
    if end < 0 or start < 0:
        return None
    file.seek(start)
    directory, at, mended = bytearray(file.read(length)), 0, False
    while directory[at:at + 4] == b"PK\x01\x02" and at + 46 <= length:
        name, extra, comment = struct.unpack_from("<3H", directory, at + 28)
        start_of_name = at + 46
        field = start_of_name + name
        at = field + extra + comment
        if at > length:
            return None
        while extra >= 4:
            taken = 4 + int.from_bytes(directory[field + 2:field + 4], "little")
            if taken > extra:
                directory[field:field + extra] = bytes(extra)
                mended = True
                break
            if (int.from_bytes(directory[field:field + 2], "little") == zip_names.FIELD
                    and zip_names.field_is_broken(bytes(directory[start_of_name:start_of_name + name]), bytes(directory[field + 4:field + taken]))):
                directory[field:field + 2] = b"\xff\xff"        # a number that nothing has: what follows it stays where it is
                mended = True
            field, extra = field + taken, extra - taken
    return (start, bytes(directory)) if mended else None


def open_zip(source: bytes | Path, read_names: bool = True) -> zipfile.ZipFile:
    """The directory of a zip is at its end, and zipfile takes the last one it finds for it: in an archive that is cut
    short this can be that of a jar stored in it, which would then be all there is."""
    try:
        archive = zipfile.ZipFile(source if isinstance(source, Path) else io.BytesIO(source))
    except zipfile.BadZipFile:
        if (archive := _mended(source)) is None:
            raise
    try:
        if _is_of_one_inside(archive):
            raise zipfile.BadZipFile("it is cut short: the directory it ends with is that of an archive inside it")
        if read_names:
            _name_entries(archive)
    except BaseException:
        archive.close()
        raise
    return archive


def say_nothing_of_empty_fields():
    """Python from 3.12 on warns of each empty field for a name in UTF-8, which says no more than none. That is no matter of
    whoever scans the archive. Once for all: a filter for the time of one call is not safe with threads."""
    warnings.filterwarnings("ignore", message="Empty unicode path extra field", category=UserWarning)


say_nothing_of_empty_fields()


def _name_entries(archive: zipfile.ZipFile) -> None:
    """Gives the entries the names that :mod:`zip_names` reads, and the archive how many of them are a guess. What they are
    opened by, ``orig_filename``, stays."""
    names, archive.read_as_gbk = names_read(archive)
    infos = archive.infolist()
    for info, name in zip(infos, names):
        info.filename = name
    archive.NameToInfo = {info.filename: info for info in infos}


def names_read(archive: zipfile.ZipFile) -> tuple[list[str], int]:
    """The names of the entries as :mod:`zip_names` reads them, whatever they are called in ``archive``; and how many are a guess."""
    infos = archive.infolist()
    if all((info.orig_filename.isascii() or info.flag_bits & zip_names.MARKED_AS_UTF_8) and b"up" not in info.extra for info in infos):
        return archive.namelist(), 0        # "up" is how the number of the field with a name in it begins
    raws = [info.orig_filename.encode("utf-8" if info.flag_bits & zip_names.MARKED_AS_UTF_8 else "cp437") for info in infos]
    names, guessed = zip_names.read([(raw, info.flag_bits, info.extra) for info, raw in zip(infos, raws)])
    return names if os.sep == "/" else [name.replace(os.sep, "/") for name in names], guessed       # as zipfile has them


_UNPAIRED = re.compile(r"[\ud800-\udfff]")


def printable(value):
    """What is to be written, with every half of a surrogate pair replaced. A file name that is not UTF-8 reaches Python
    as such halves, and a string holding one can be neither written to a file nor printed: the scan would end
    with no result at all over the name of one file."""
    if isinstance(value, str):
        return value if value.isascii() else _UNPAIRED.sub("\ufffd", value)
    if isinstance(value, list):
        return [printable(v) for v in value]
    if isinstance(value, dict):
        return {printable(k): printable(v) for k, v in value.items()}
    return value


def as_written(name: str) -> str:
    """The name without what says that the file is a sample or an older state: application.yml.example is a YAML file."""
    while name.lower().endswith(_COPIES):
        name = name.rpartition(".")[0]
    return name


def holds_settings(path: str) -> bool:
    """Whether a file of this name is one that holds settings, or that starts a program. One without an extension may be a
    start script as well, which only its beginning says (see begins_as_script)."""
    name = as_written(path.rpartition("/")[2].lower())
    return name.endswith((*CONFIG_FILES, *START_FILES)) or name in _START_NAMES or name.startswith((".env.", "dockerfile."))


def _is_named_for_settings(path: str) -> bool:
    return holds_settings(path) or _OF_SERVICES.match(path) is not None


def begins_as_script(head: bytes) -> bool:
    return head.startswith(b"#!")


def _held_by_name(link: str) -> str | None:
    """What a link that leads nowhere may stand for (see Walker.not_opened): an archive or a folder, unless it is named as a text."""
    return None if posixpath.splitext(link)[1][1:].lower() in NOT_ARCHIVES else "archive"


def _is_source(inner_name: str, homes: tuple[str, ...]) -> bool:
    """Source code, or a class that can be built from it, that is no part of an installed package or of a Java runtime."""
    return (inner_name.lower().endswith((".class", *SOURCE_CODE)) and not INSTALLED_PACKAGES.intersection(inner_name.split("/")[:-1])
            and not _is_of_runtime(inner_name, homes))


def _is_of_runtime(path: str, homes: tuple[str, ...]) -> bool:
    return _is_java_runtime(path) or bool(homes) and path.startswith(homes)


def _is_of_one_inside(archive: zipfile.ZipFile) -> bool:
    """Whether entries of another archive are in front of the one whose directory this is. A script or a program may be."""
    entries, handle, begins = archive.infolist(), archive.fp, archive.start_dir
    if entries:
        handle.seek(archive.start_dir + 42)
        stated = int.from_bytes(handle.read(4), "little")
        # Where the entry is, less where its own archive says it is; the largest number stands for one kept elsewhere.
        begins = 0 if stated == 0xFFFFFFFF else entries[0].header_offset - stated
    handle.seek(0)
    kept = b""
    while begins > 0 and (chunk := handle.read(min(begins, 1 << 20))):
        begins -= len(chunk)
        if _ENTRY_HEADER.search(kept + chunk):
            return True
        kept = (kept + chunk)[-29:]
    return False


def listed_once(archive: zipfile.ZipFile) -> list[tuple[str, zipfile.ZipInfo]]:
    """The archive's entries, an entry listed twice over the same data once. Some published jars list an entry
    twice (spring-boot-jarmode-layertools 2.4.1, its LICENSE.txt and NOTICE.txt); Python 3.12's zip-bomb check
    takes the second listing for data that overlaps the first's, and reading the name reads the second."""
    seen = set()
    out = []
    for info in archive.infolist():
        # zipfile only normalises Windows separators on Windows. Opening the entry still needs its original info.
        name = info.filename.replace("\\", "/")
        if (name, info.header_offset) not in seen:
            seen.add((name, info.header_offset))
            out.append((name, info))
    return out


def _refuses_entry(directory: Path, names: list[str]) -> str | None:
    """Why nothing in a directory can be opened though its names can be listed. ``Path.is_file`` raises then, and
    from Python 3.14 on says that there is no such file."""
    try:
        for name in names[:1]:
            os.lstat(directory / name)
    except PermissionError as error:
        return error.strerror or error.__class__.__name__
    except OSError:
        pass  # gone since it was listed
    return None


def _disk_entry(path: Path) -> _Entry:
    return _Entry(path.stat().st_size, lambda: open(path, "rb"), path=path)


def _tar_entry(archive: tarfile.TarFile, member: tarfile.TarInfo) -> _Entry:
    size = member.size
    if member.islnk():
        try:
            size = archive.getmember(member.linkname).size
        except KeyError:
            size = None
    return _Entry(size, lambda: _extracted(archive, member) or io.BytesIO())


def _extracted(archive: tarfile.TarFile, member: tarfile.TarInfo):
    try:
        return archive.extractfile(member)
    except KeyError:
        raise _Unsupported(f"a link to {member.linkname}, which the archive does not hold") from None


@contextlib.contextmanager
def _materialized(entry: _Entry):
    """The entry as bytes, or as a path when it is on disk already or too large to keep in memory."""
    if entry.path is not None:
        # Whoever takes the path opens it later, outside what reports a file that cannot be opened.
        with open(entry.path, "rb"):
            pass
        yield entry.path
        return
    if entry.size is not None and entry.size <= SPOOL_SIZE:
        yield entry.read()
        return
    handle, name = tempfile.mkstemp(prefix="binwitness-")
    try:
        with os.fdopen(handle, "wb") as target, entry.open() as source:
            shutil.copyfileobj(source, target, 1024 * 1024)
        yield Path(name)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(name)


def _is_installer(program: BinaryIO) -> bool:
    before = b""
    while block := program.read(1 << 20):
        for found in _INSTALLER.finditer(before + block):
            if found["header"] is None or zlib.crc32(found["header"]) == int.from_bytes(found["checksum"], "little"):
                return True
        before = block[-64:]
    return False


def _magic(head: bytes, inner_of_another: bool = False) -> str | None:
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"Cr24")):      # the last: a browser extension, signed
        return "zip"
    if head.startswith((b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c")):
        return "external"
    if _ASAR_MAGIC.match(head):
        return "asar"
    if head.startswith(_NOT_OPENED_MAGIC):
        return "package"
    if head[257:262] == b"ustar":
        return "tar"
    try:
        if head.startswith(b"\x1f\x8b"):
            inner = zlib.decompressobj(31).decompress(head, 512)
        elif head.startswith(b"\xfd7zXZ\x00"):
            inner = lzma.LZMADecompressor().decompress(head, 512)
        elif head.startswith(b"\x5d\0\0"):
            inner = lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(head, 512)
        elif head.startswith(b"BZh"):
            inner = bz2.BZ2Decompressor().decompress(head, 512)
        else:
            return None
    except (zlib.error, lzma.LZMAError, EOFError, OSError):
        return None
    if any(begins.match(inner) for begins in _NOT_DECOMPRESSED.values()):
        return "compressed"
    if inner.startswith((b"\x1f\x8b", b"\xfd7zXZ\x00", b"\x5d\0\0", b"BZh")):
        # What is in bzip2's cannot be told from its beginning, and a file can be made that is in itself without end.
        return "compressed" if inner_of_another or inner.startswith(b"BZh") or _magic(inner, True) else None
    found = _magic(inner)
    return "compressed" if found in ("zip", "external", "asar") else found


def _refuse_compression(head: bytes):
    for name, begins in _NOT_DECOMPRESSED.items():
        if begins.match(head):
            raise _Unsupported(f"{name} compression is not supported")


def _resolved(link: str, links: dict[str, str]) -> str | None:
    """Where a link in an archive leads to when it and those on the way are followed; None out of the archive or around
    in circles."""
    left, at, followed = link.split("/")[::-1], [], 0
    while left:
        part = left.pop()
        if part == ".." and not at:
            return None
        if part == "..":
            at.pop()
        elif part not in ("", "."):
            at.append(part)
            target = links.get("/".join(at))
            if target is not None:
                followed += 1
                if followed > 40:
                    return None
                at = [] if target.startswith("/") else at[:-1]
                left += target.replace("\\", "/").split("/")[::-1]
    return "/".join(at)


def _installed_by(link: str, held: str, links: dict[str, str]) -> Iterator[tuple[str, str]]:
    """The places that a link makes among the installed packages, each with the folder that is there: its own and, where
    it is of a folder of packages, those of the links in what it leads to."""
    yield link, held
    if posixpath.basename(link) != "node_modules" and not posixpath.basename(link).startswith("@"):
        return
    for inner in links:
        place = f"{link}/{inner[len(held) + 1:]}"
        if inner.startswith(held + "/") and _INSTALLED_PACKAGE.search(place) and (folder := _resolved(inner, links)):
            yield from _installed_by(place, folder, links)


def _target(link: Path) -> str:
    """Where a link leads, with the slashes of an archive: Windows gives its own."""
    return os.readlink(link).replace(os.sep, "/")


def _as_installed(link: str, target: str) -> Iterator[str]:
    """Where what a link leads to by its full path may be in an archive that is not of a whole system: the root of one is
    in a folder of it (rootfs/), or its top folder is in one of the system it is for (/opt)."""
    parts = [part for part in target.split("/") if part]
    if target.startswith("/") and not {".", ".."} & set(parts):
        folder = posixpath.dirname(link)
        while folder:
            yield posixpath.join(folder, *parts)
            folder = posixpath.dirname(folder)
        for first in range(1, len(parts) - 1):
            yield "/".join(parts[first:])


def _with_folders(names: Iterable[str]) -> set[str]:
    out = set()
    for name in names:
        while name not in out:
            out.add(name)
            name = posixpath.dirname(name)
    return out


def _under(names: Iterable[str]) -> Callable[[str], list[str]]:
    ordered: list[str] = []

    def under(folder: str) -> list[str]:
        if not ordered:
            ordered.extend(sorted(names))
        return ordered[bisect.bisect_left(ordered, folder + "/"):bisect.bisect_left(ordered, folder + "0")]     # what "/" is followed by
    return under


class _Part(io.RawIOBase):
    """A part of a file, read as a file of its own."""

    def __init__(self, whole: BinaryIO, begins: int, size: int):
        self.whole, self.at, self.ends = whole, begins, begins + size

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        self.whole.seek(self.at)
        data = self.whole.read(min(len(buffer), self.ends - self.at))
        buffer[:len(data)] = data
        self.at += len(data)
        return len(data)


def _asar_list(archive: BinaryIO, size: int) -> tuple[int, dict]:
    """Where the files of an Electron application's archive begin in it, and the list of them."""
    head = archive.read(16)
    if len(head) < 16:
        raise _Unsupported("not an Electron archive")
    before, length = int.from_bytes(head[4:8], "little") + 8, int.from_bytes(head[12:], "little")
    if length > min(size - 16, MANIFEST_MAX_SIZE):
        raise _Unsupported("the list of its files is not whole")
    tree = json.loads(archive.read(length))
    if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
        raise _Unsupported("it has no list of files")
    return before, tree["files"]


def file_digests(source: bytes | Path) -> tuple[str, str, int]:
    """SHA-1, SHA-256 and size, reading a file in chunks."""
    sha1, sha256 = hashlib.sha1(), hashlib.sha256()
    if isinstance(source, bytes):
        sha1.update(source)
        sha256.update(source)
        return sha1.hexdigest(), sha256.hexdigest(), len(source)
    size = 0
    with open(source, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            sha1.update(chunk)
            sha256.update(chunk)
            size += len(chunk)
    return sha1.hexdigest(), sha256.hexdigest(), size


def _holds_classes(source: bytes | Path) -> bool:
    """A zip with classes of its own is a jar, whatever it is called; a war keeps them under WEB-INF/."""
    with open_zip(source) as archive:
        return any(name.endswith(".class") and not name.startswith(("WEB-INF/", "BOOT-INF/"))
                   for name, _ in listed_once(archive))




class _Member(tarfile.TarInfo):
    """tarfile takes a header that is damaged, cut short or not there for the end of the tar, and says nothing of it."""

    @classmethod
    def fromtarfile(cls, tarfile_: tarfile.TarFile):
        try:
            return super().fromtarfile(tarfile_)
        except tarfile.EOFHeaderError:      # the block of zeros that every tar ends with
            setattr(tarfile_, "came_to_its_end", True)
            raise


def _is_whole(read: tarfile.TarFile) -> bool:
    """Whether a tar whose members were all listed was listed to its end."""
    return getattr(read, "came_to_its_end", False)


class _Unpacked(io.RawIOBase):
    """What a compressed tar unpacks to. A decompressor goes back by beginning anew, and whoever reads a tar goes back for
    each file that is looked at before it is read; so what was unpacked is kept, as far as there is room for it. It all comes
    from the decompressor first, so that of a tar that is cut short or damaged there is as much to read as without this."""

    def __init__(self, stream: BinaryIO, room: int):
        self.stream, self.room, self.at, self.held = stream, room, 0, 0
        self.kept = tempfile.SpooledTemporaryFile(SPOOL_SIZE)
        self.failed: Exception | None = None

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_END:
            raise io.UnsupportedOperation("where it ends is not known")
        self.at = offset + (self.at if whence == os.SEEK_CUR else 0)
        return self.at

    def readinto(self, buffer) -> int:
        count = min(len(buffer), 1 << 20)
        data = self._read_again(count) or self._read_on(count)
        buffer[:len(data)] = data
        self.at += len(data)
        return len(data)

    def _read_again(self, count: int) -> bytes:
        if self.at >= self.held:
            return b""
        try:
            self.kept.seek(self.at)
            return self.kept.read(min(count, self.held - self.at))
        except OSError:
            self._forget()
            return b""

    def _read_on(self, count: int) -> bytes:
        if self.failed is not None:
            raise self.failed       # a decompressor that is asked again may give what is not in the tar
        # What is passed over is kept as well.
        while self.held < self.at and self.held < self.room:
            if not self._unpack(self.at - self.held, self.held):
                return b""
        return self._unpack(count, self.at)

    def _unpack(self, count: int, at: int) -> bytes:
        try:
            self.stream.seek(at)
            # What comes before the place where it is damaged is given only when little is asked for at a time.
            data = self.stream.read1(min(count, io.DEFAULT_BUFFER_SIZE))
        except Exception as error:
            if self.held < self.room:
                self.failed = error
            raise
        if at == self.held < self.room:
            self._keep(data)
        return data

    def _keep(self, data: bytes):
        if self.held + len(data) > self.room:
            self.room = self.held
            return
        try:
            self.kept.seek(self.held)
            self.kept.write(data)
            self.held += len(data)
        except OSError:     # the disk is full
            self._forget()

    def _forget(self):
        self.room = self.held = 0
        with contextlib.suppress(OSError):
            self.kept.close()

    def close(self):
        self._forget()
        self.stream.close()
        super().close()


def _room() -> int:
    """How much of what a tar unpacks to may be kept: never more than half of what is free where temporary files go."""
    try:
        return max(min(shutil.disk_usage(tempfile.gettempdir()).free // 2, UNPACKED_MAX), SPOOL_SIZE)
    except OSError:
        return SPOOL_SIZE


@contextlib.contextmanager
def _open_tar(file: BinaryIO, size: int, listed: bool = False) -> Iterator[tarfile.TarFile]:
    """``size``: that of the file. ``listed``: whether the tar is only listed, which never goes back in it."""
    head = file.read(8)
    file.seek(0)
    opened = None if listed else next((o for begins, o in _DECOMPRESSORS.items() if head.startswith(begins)), None)
    if opened is not None:
        with _Unpacked(opened(file), min(_room(), max(size * BOMB_RATIO, SPOOL_SIZE))) as unpacked:
            try:
                archive = tarfile.open(fileobj=io.BufferedReader(unpacked, 1 << 16), mode="r:", tarinfo=_Member)
            except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError):
                archive = None
            if archive is not None:
                with archive:
                    yield archive
                return
        file.seek(0)
    with tarfile.open(fileobj=file, mode="r:*", tarinfo=_Member) as archive:
        yield archive


def _clean(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def _read_member(archive: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    handle = _extracted(archive, member)
    if handle is None:
        raise _Unsupported("not a file")
    with handle:
        data = handle.read(IMAGE_METADATA_MAX_SIZE + 1)
    if len(data) > IMAGE_METADATA_MAX_SIZE:
        raise _Unsupported(f"larger than {IMAGE_METADATA_MAX_SIZE} bytes")
    return data


def _read_small(path: Path) -> bytes | None:
    """Image metadata (index, manifests, configs) is small; anything large is not metadata."""
    try:
        return path.read_bytes() if path.stat().st_size <= IMAGE_METADATA_MAX_SIZE else None
    except OSError:
        return None


def _may_be_image(files: list[str]) -> bool:
    return "manifest.json" in files or ("index.json" in files and "oci-layout" in files)


@contextlib.contextmanager
def _open_layer(archive: tarfile.TarFile, member: tarfile.TarInfo, listed: bool) -> Iterator[tarfile.TarFile]:
    handle = _extracted(archive, member)
    if handle is None:
        raise _Unsupported(f"{member.name} is not a file")
    with handle:
        if handle.read(4) == ZSTD_MAGIC:
            raise _Unsupported("zstd-compressed layers are not supported")
        size = handle.seek(0, os.SEEK_END)
        handle.seek(0)
        with _open_tar(handle, size, listed) as layer:
            yield layer


@contextlib.contextmanager
def _open_layer_file(path: Path, listed: bool) -> Iterator[tarfile.TarFile]:
    with open(path, "rb") as handle:
        if handle.read(4) == ZSTD_MAGIC:
            raise _Unsupported("zstd-compressed layers are not supported")
        handle.seek(0)
        with _open_tar(handle, path.stat().st_size, listed) as layer:
            yield layer


def _tagged_cache(directory: Path) -> bool:
    try:
        # uv tags each virtual environment it makes to keep it out of backups: what is installed there is in use.
        if (directory / "pyvenv.cfg").is_file():
            return False
        with open(directory / "CACHEDIR.TAG", "rb") as handle:
            return handle.read(len(CACHEDIR_SIGNATURE)) == CACHEDIR_SIGNATURE
    except OSError:
        return False


def _is_cache(parts: list[str]) -> bool:
    return not _IN_CACHE_DIRS.isdisjoint(parts) and any(tuple(parts[i:i + len(pair)]) == pair for pair in CACHE_DIRS for i in range(len(parts)))


def _blob_path(descriptor) -> str | None:
    algorithm, _, digest = str((descriptor or {}).get("digest", "")).partition(":")
    if not re.fullmatch(r"[a-z0-9]+", algorithm) or not re.fullmatch(r"[a-f0-9]+", digest):
        return None
    return f"blobs/{algorithm}/{digest}"


def _docker_images(manifest: bytes | None, has: Callable[[str], bool]) -> tuple[list[tuple[str, list[str]]], str | None]:
    """The images a ``docker save`` manifest lists, and what is wrong with it. Another program's manifest.json (a web
    application's) is no image's, and nothing is wrong with it."""
    try:
        entries = json.loads(manifest or b"")
    except (ValueError, RecursionError):
        return [], coded("cannot-be-read", "cannot be read") if has("repositories") else None
    if not isinstance(entries, list):
        return [], None
    images = []
    for entry in entries:
        layers = entry.get("Layers") if isinstance(entry, dict) else None
        if layers in ([], None) and isinstance(entry, dict) and isinstance(entry.get("Config"), str) \
                and has(_clean(entry["Config"])):
            continue        # an image FROM scratch that nothing was copied into
        if not layers or not isinstance(layers, list) or not all(isinstance(layer, str) for layer in layers):
            return [], None
        # A layer path leading out of the image would read a file of the scanning machine as part of it.
        missing = [layer for layer in layers if ".." in layer.replace("\\", "/").split("/") or not has(_clean(layer))]
        if missing:
            return [], coded("names-missing-layers", ("names {n} layer that is not there", "names {n} layers that are not there"), n=len(missing))
        tags = entry.get("RepoTags") or []
        tag = tags[0] if tags else (entry.get("Config") or "image").rsplit("/", 1)[-1][:19]
        images.append((tag, [_clean(layer) for layer in layers]))
    return images, None


def _hidden(path: str, gone: set[str], emptied: set[str]) -> bool:
    if path in gone:
        return True
    parent = path
    while "/" in parent:
        parent = parent.rsplit("/", 1)[0]
        if parent in gone or parent in emptied:
            return True
    return "" in emptied


def _java_homes(names: Iterable[str]) -> tuple[str, ...]:
    """Directories (with a trailing slash) that hold a JDK or JRE installation."""
    present = set(names)
    homes = []
    for name in present:
        if name == "release" or name.endswith("/release"):
            home = name[:-len("release")]
            if any(home + marker in present for marker in JAVA_HOME_MARKERS):
                homes.append(home)
    return tuple(sorted(homes))


# What Go, Composer, Bundler and Cargo leave in the folder that they fill with packages, and what they have beside it.
_FILLED = re.compile(r"(?:^|.*/)vendor(?=/(?:modules\.txt$|autoload\.php$|(?:github\.com|golang\.org|composer|bundle)/|[^/]+/\.cargo-checksum\.json$))")
_FILLS = re.compile(r"(?:^|/)(?:go\.mod|composer\.(?:json|lock)|Gemfile|Cargo\.toml)$")


def _told_packages(names: Iterable[str]) -> set[str]:
    """The folders that npm installed a package into and that have its package.json, and those called ``vendor`` that another
    package manager filled. Any other of that name can be a service of the project's own, which is about vendors."""
    told = set()
    for name in names:
        if name.endswith("/package.json") and _INSTALLED_PACKAGE.search(folder := posixpath.dirname(name)):
            told.add(folder)
        elif _FILLS.search(name):
            told.add(posixpath.join(posixpath.dirname(name), "vendor"))
        elif "vendor/" in name and (filled := _FILLED.match(name)):
            told.add(filled.group())
    return told


def _is_told_by_nothing(name: str, told: Collection[str]) -> bool:
    """Whether a file is of a package in node_modules and no package.json there is of a package it is in: some take
    these out of what they publish. What is in no package (.bin, .cache) tools made there."""
    packages = [name[:found.end()] for found in _IN_A_PACKAGE.finditer(name)]
    return bool(packages) and not any(folder in told for folder in packages)


def _is_project_lockfile(parts: list[str]) -> bool:
    """Packages publish their own lockfiles, which ship inside node_modules but were never installed. There,
    only npm's hidden lockfile (``node_modules/.package-lock.json``) describes what is present."""
    if "node_modules" not in parts[:-1]:
        return True
    return parts[-1].lower() == ".package-lock.json" and parts[-2] == "node_modules" \
        and parts.count("node_modules") == 1


def _is_node_module_manifest(parts: list[str]) -> bool:
    """``node_modules/<name>/package.json`` or ``node_modules/@scope/<name>/package.json`` only: packages
    carry extra package.json files deeper down (``"type": "module"`` markers) that are not packages."""
    if len(parts) >= 3 and parts[-3] == "node_modules":
        return True
    return len(parts) >= 4 and parts[-4] == "node_modules" and parts[-3].startswith("@")


def _is_java_runtime(path: str) -> bool:
    """Jars that belong to a JDK/JRE installation inside an image or bundle, not to the application."""
    lowered = "/" + path.lower()
    if _JAVA_FOLDER.search(lowered):
        return True
    return (lowered.rsplit("/", 1)[-1] in JDK_JARS
            and re.search(r"/[^/]*(jdk|java|jre)[^/]*/lib/(ext/)?[^/]+$", lowered) is not None)
