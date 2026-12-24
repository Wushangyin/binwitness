"""Walk delivered artifacts and yield the files that carry composition evidence.

Inputs can be directories, archives (zip/jar/war/ear and the other zip-based Java packages, tar and compressed
tar, rar/7z through an external tool) and container images (``docker save`` tarballs and OCI image layouts,
packed or unpacked), nested to any depth. A file whose name does not say what it is is recognised by its
content. Locations are written Java-URL style, ``outer.tar!/app/lib/app.jar!/BOOT-INF/lib/dep.jar``, rooted at
the input's own name so results never contain the scanning machine's absolute paths.
"""
from __future__ import annotations

import contextlib
import io
import json
import lzma
import os
import posixpath
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import BinaryIO

from binwitness import pypi, pypitree

# Zip-based packages that a library or plugin is published as (Jenkins plugins, Android and NiFi archives,
# Karaf features): each is identified as a whole, as a jar is, and the jars inside it as well.
JAR_SUFFIXES = (".jar", ".hpi", ".jpi", ".aar", ".nar", ".kar")
ZIP_SUFFIXES = (".zip", ".war", ".ear", ".sar", ".esa", ".eba", ".whl")
TAR_SUFFIXES = (".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", ".package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
SKIP_DIRS = {".git", ".svn", ".hg", "__MACOSX"}
# Build tools' caches: never deployed, and nothing in them is a published file (.next/cache runs to gigabytes).
# Directories tagged with CACHEDIR.TAG (Cargo's target/, pytest's cache) count as well.
CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
CACHE_DIRS = ((".next", "cache"), (".nuxt", "cache"), (".angular", "cache"), ("node_modules", ".cache"),
              ("node_modules", ".vite"), (".parcel-cache",), (".turbo",))
# Manifests of ecosystems binwitness does not read: a delivery holding only these would otherwise look empty.
# A Python project file states no installed versions: it counts when no lock or requirements file beside it was read.
FOREIGN_MANIFESTS = {"pyproject.toml": "Python", "setup.py": "Python", "pipfile": "Python",
                     "go.mod": "Go", "cargo.toml": "Rust", "cargo.lock": "Rust", "gemfile": "Ruby",
                     "gemfile.lock": "Ruby", "composer.json": "PHP", "composer.lock": "PHP",
                     "packages.config": ".NET", "pubspec.yaml": "Dart", "package.swift": "Swift",
                     "podfile": "CocoaPods", "mix.exs": "Elixir"}
# What a Java project asks for; what it got is in the jars its build makes (see uncovered). Not those of other
# projects among a project's sources: test data, templates, the build's own code.
BUILD_FILES = {"pom.xml", "build.gradle", "build.gradle.kts"}
_NOT_A_PROJECT = re.compile(r"(^|/)(src/(test|it|main|integration-?test|testFixtures|functional-?test)/|META-INF/maven/"
                            r"|archetype-resources/|buildSrc/|fixtures/|__fixtures__/|testdata/)", re.I)
# Files with these extensions never hold anything this tool reads, so their content is not sniffed. Office
# documents and browser extensions are zips too, but carry no component of an ecosystem read here.
NOT_ARCHIVES = frozenset("""
    class java kt kts scala groovy gradle py pyc pyo rb go rs c h cc cpp hpp cs php pl pm lua swift ts tsx jsx
    mjs cjs vue svelte json json5 map md markdown rst txt text log csv tsv xml xsd xsl xslt dtd wsdl tld html htm
    xhtml jsp jspf ftl vm css scss sass less styl properties yml yaml toml ini cfg conf config env sql sh bash
    zsh bat cmd ps1 mf sf rsa dsa ec pem crt cer der key p12 pfx jks keystore truststore csr pub asc sig lock
    gitignore gitattributes npmignore editorconfig license notice png jpg jpeg gif bmp ico svg webp tif tiff psd
    mp3 mp4 wav ogg webm avi mov flv woff woff2 ttf otf eot pdf so dll dylib exe o a lib obj node wasm docx xlsx
    pptx doc xls ppt odt ods odp epub apk ipa xpi crx vsix nupkg egg jmod deb rpm dmg iso msi cab
""".split())
# Files outside a jar that may name the classes a framework makes (Walker.code), and the folders they are in.
CODE_RESOURCES = (".xml", ".properties", ".yml", ".yaml", ".factories", ".imports", ".ini", ".tld", ".conf",
                  ".cfg", ".handlers", ".schemas", ".mf")
CODE_FOLDERS = {"WEB-INF", "META-INF", "BOOT-INF", "classes"}
CODE_MAX_SIZE = 1 << 20
# A class file is read whatever its size up to this: the largest a compiler makes are a few megabytes.
CLASS_MAX_SIZE = 16 << 20
# Vendored scripts below this size are almost never a library worth a registry lookup.
JS_MIN_SIZE = 1024
JS_MAX_SIZE = 16 * 1024 * 1024
MANIFEST_MAX_SIZE = 256 * 1024 ** 2
IMAGE_METADATA_MAX_SIZE = 16 * 1024 ** 2
ENTRY_MAX_SIZE = 4 * 1024 ** 3
# Entries larger than this are copied to a temporary file and read from there, so that memory does not grow
# with the size of what is delivered (a nested fat jar, a tarball inside a zip).
SPOOL_SIZE = 16 * 1024 ** 2
# Jars and archives are compressed already; a large entry that expands a hundredfold is a decompression bomb.
BOMB_RATIO = 100
HEAD_SIZE = 4096
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
JDK_JARS = {"jrt-fs.jar", "rt.jar", "tools.jar", "charsets.jar", "jce.jar", "jsse.jar", "resources.jar",
            "dnsns.jar", "localedata.jar", "nashorn.jar", "sunec.jar", "sunjce_provider.jar", "sunpkcs11.jar",
            "zipfs.jar", "cldrdata.jar", "jaccess.jar", "jfr.jar", "management-agent.jar"}
# A JDK or JRE installation has a ``release`` file next to one of these, whatever directory it is in.
JAVA_HOME_MARKERS = ("bin/java", "bin/java.exe", "lib/modules", "lib/rt.jar", "jre/lib/rt.jar")


@dataclass
class Item:
    # "jar" | "lockfile" | "npm-package" | "npm-project" | "python-lock" | "python-package" | "python-note" | "js" | "class" |
    # "resource" (see Walker.code)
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


EXTERNAL_TIMEOUT = 3600  # seconds an external extractor may take over one archive


class _Unsupported(Exception):
    pass


@dataclass
class Walker:
    scan_js: bool = True
    exclude: tuple[str, ...] = ()
    max_depth: int = 8
    unpacker: str | None = None
    # Also yield the class files outside any jar (a war's WEB-INF/classes) and, beside them, the files that may name
    # classes (web.xml, a Spring XML): the application's own code, for reachability.
    code: bool = False
    # Also yield .json files inside CODE_FOLDERS when building the code store (never set during the scan pass).
    json_resources: bool = False
    warnings: list[str] = field(default_factory=list)
    skipped_runtime_jars: int = 0
    skipped_caches: list[str] = field(default_factory=list)
    not_covered: dict[str, list[str]] = field(default_factory=dict)
    # (location, why) of the class files outside any jar that were not read (see code), and of the files beside them
    # that may name classes
    skipped_classes: list[tuple[str, str]] = field(default_factory=list)
    skipped_resources: list[tuple[str, str]] = field(default_factory=list)

    def walk(self, path: Path, label: str | None = None) -> Iterator[Item]:
        path = Path(path)
        label = label or path.name or str(path)
        if path.is_dir():
            yield from self._directory(path, label + "/", 0, follow_links=True)
        elif path.is_file():
            yield from self._file(label, path.name, _disk_entry(path), 0)
        else:
            self.warnings.append(f"{label}: not found or not a regular file, skipped")

    # ---- containers -----------------------------------------------------------------------------------

    def _directory(self, root: Path, prefix: str, depth: int, follow_links: bool) -> Iterator[Item]:
        """``follow_links``: true for what the user named, false for what an archive unpacked, whose links
        could point anywhere on the scanning machine."""
        visited = set()
        homes: list[str] = []
        def unread(error: OSError):
            # os.walk passes over a directory it cannot list; what it holds would go unscanned and unsaid.
            inner = os.path.relpath(error.filename, root).replace(os.sep, "/") if error.filename else "."
            self.warnings.append(f"{prefix}{'' if inner == '.' else inner}: directory cannot be read "
                                 f"({error.strerror or error.__class__.__name__}), not scanned")

        for current, dirs, files in os.walk(root, followlinks=follow_links, onerror=unread):
            here = Path(current)
            relative = here.relative_to(root).as_posix()
            relative = "" if relative == "." else relative + "/"
            if follow_links:
                # A link back up the tree, or two links to one directory: walk it once.
                status = here.stat()
                identity = (status.st_dev, status.st_ino) if status.st_ino else here.resolve()
                if identity in visited:
                    dirs[:] = []
                    continue
                visited.add(identity)
            if refused := _refuses_entry(here, dirs + files):
                self.warnings.append(f"{prefix}{relative.rstrip('/')}: directory cannot be entered ({refused}), "
                                     "not scanned")
                dirs[:] = []
                continue
            kept = []
            for name in sorted(dirs):
                if name in SKIP_DIRS or self._pruned(f"{prefix}{relative}{name}"):
                    continue
                if _is_cache(f"{relative}{name}".split("/")) or _tagged_cache(here / name):
                    self.skipped_caches.append(f"{prefix}{relative}{name}")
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
                        yield from self._image(lambda layer: _open_layer_file(here / layer), layers, label, depth)
                continue
            if "release" in files and any((here / marker).is_file() for marker in JAVA_HOME_MARKERS):
                homes.append(relative)
            for name in sorted(files):
                full = here / name
                rel = relative + name
                if any(fnmatch(prefix + rel, pattern) for pattern in self.exclude):
                    continue
                if full.is_symlink():
                    if not follow_links:
                        self.warnings.append(f"{prefix}{rel}: symbolic link inside an archive, not followed")
                        continue
                    if not full.exists():
                        self.warnings.append(f"{prefix}{rel}: broken symbolic link, skipped")
                        continue
                if not full.is_file():
                    continue
                yield from self._file(prefix + rel, rel, _disk_entry(full), depth, tuple(homes))

    def _file(self, location: str, inner_name: str, entry: _Entry, depth: int,
              homes: tuple[str, ...] = ()) -> Iterator[Item]:
        if any(fnmatch(location, pattern) for pattern in self.exclude):
            return
        # macOS archivers add __MACOSX/ and ._name AppleDouble entries: metadata, never content.
        if "__MACOSX/" in inner_name or posixpath.basename(inner_name).startswith("._"):
            return
        if _is_cache(inner_name.split("/")[:-1]):
            return
        kind = self._kind(inner_name, posixpath.basename(inner_name).lower(), homes)
        if kind is None:
            return
        if kind == "runtime-jar":
            self.skipped_runtime_jars += 1
            return
        if kind.startswith("foreign:"):
            self.not_covered.setdefault(kind.split(":", 1)[1], []).append(location)
            if posixpath.basename(inner_name).lower() not in pypitree.PROJECT_OF.values():
                return
            # It says what the project requires, though not in which versions.
            kind = "python-project"
        try:
            if kind in ("sniff", "rar", "sniff-resource"):
                sniffed = self._sniffed_kind(entry, "sniff" if kind == "sniff-resource" else kind, location)
                # A file under a name a resource may have (spring.factories) is one unless it is an archive.
                kind = "resource" if sniffed is None and kind == "sniff-resource" else sniffed
                if kind is None:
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
                    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, RuntimeError,
                            NotImplementedError, zlib.error, lzma.LZMAError) as error:
                        self.skipped_classes.append((location, f"cannot be read ({error.__class__.__name__}: "
                                                               f"{error})"))
                        return
                    yield Item(kind, location, data)
                return
            if kind == "resource":
                # Read only for reachability, as a class is: one not read is listed there, and is no warning.
                if entry.size is not None and entry.size > CODE_MAX_SIZE:
                    self.skipped_resources.append((location, f"larger than {CODE_MAX_SIZE} bytes, not read"))
                elif self._bomb(entry, location, warn=False):
                    self.skipped_resources.append((location, "a likely decompression bomb, not read"))
                else:
                    try:
                        data = entry.read()
                    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, RuntimeError,
                            NotImplementedError, zlib.error, lzma.LZMAError) as error:
                        self.skipped_resources.append((location, f"cannot be read ({error.__class__.__name__}: "
                                                                 f"{error})"))
                        return
                    yield Item(kind, location, data)
                return
            if kind in ("lockfile", "npm-package", "npm-project", "java-build", "js") or kind.startswith("python-"):
                limit = JS_MAX_SIZE if kind == "js" else MANIFEST_MAX_SIZE
                if entry.size is not None and entry.size > limit:
                    if kind != "js":
                        self.warnings.append(f"{location}: larger than {limit} bytes, skipped")
                    return
                if self._bomb(entry, location):
                    return
                data = entry.read()
                if kind == "js" and not JS_MIN_SIZE <= len(data) <= JS_MAX_SIZE:
                    return
                yield Item(kind, location, data)
                return
            if depth >= self.max_depth:
                self.warnings.append(f"{location}: nested deeper than {self.max_depth} archives, not opened")
                return
            if entry.path is None and entry.size is not None and entry.size > ENTRY_MAX_SIZE:
                self.warnings.append(f"{location}: larger than {ENTRY_MAX_SIZE} bytes, skipped")
                return
            if self._bomb(entry, location):
                return
            if kind == "tar" and entry.head(4) == ZSTD_MAGIC:
                raise _Unsupported("zstd compression is not supported")
            with _materialized(entry) as source:
                if kind == "zip-or-jar":
                    kind = "jar" if _holds_classes(source) else "zip"
                if kind == "jar":
                    yield Item("jar", location, source)
                    yield from self._zip(source, location, depth + 1, inside_jar=True)
                elif kind == "zip":
                    yield from self._zip(source, location, depth + 1)
                elif kind == "tar":
                    yield from self._tar(source, location, depth + 1)
                elif kind == "external":
                    yield from self._external(source, location, depth + 1)
        except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, RuntimeError,
                NotImplementedError, zlib.error, lzma.LZMAError, _Unsupported) as error:
            if kind == "sniff-resource":
                self.skipped_resources.append((location, f"cannot be read ({error.__class__.__name__}: {error})"))
                return
            self.warnings.append(f"{location}: cannot open ({error.__class__.__name__}: {error})")

    def _kind(self, inner_name: str, lower: str, homes: tuple[str, ...] = ()) -> str | None:
        parts = inner_name.split("/")
        foreign = FOREIGN_MANIFESTS.get(lower)
        installed_here = {"node_modules", "site-packages", "dist-packages", "vendor"} & set(parts[:-1])
        if foreign and not installed_here:
            return f"foreign:{foreign}"
        if lower in BUILD_FILES and not installed_here and not _NOT_A_PROJECT.search(inner_name):
            return "java-build"
        if pypi.is_lock(lower) or pypi.is_requirements(parts):
            return None if installed_here else "python-lock"
        if pypi.is_installed(parts):
            return "python-package"
        if pypi.is_note(parts):
            return "python-note"
        if lower in LOCKFILES:
            return "lockfile" if _is_project_lockfile(parts) else None
        if lower == "package.json":
            return "npm-package" if _is_node_module_manifest(parts) else \
                "npm-project" if "node_modules" not in parts[:-1] else None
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
        if lower.endswith(".js"):
            return ("js" if self.scan_js and "node_modules" not in parts
                    and not lower.endswith((".map.js", ".d.js")) else None)
        extension = posixpath.splitext(lower)[1][1:]
        if self.code and not (_is_java_runtime(inner_name) or inner_name.startswith(homes)):
            if lower.endswith(".class"):
                return None if lower == "module-info.class" else "class"
            # A service file is named for the interface it lists implementations of, without an extension of its own.
            if CODE_FOLDERS & set(parts[:-1]) and (lower.endswith(CODE_RESOURCES)
                                                   or (self.json_resources and lower.endswith(".json"))
                                                   or parts[-3:-1] == ["META-INF", "services"]):
                return "resource" if extension in NOT_ARCHIVES else "sniff-resource"
        # Shared libraries (libc.so.6) and manual pages carry numbered extensions.
        if extension in NOT_ARCHIVES or extension.isdigit():
            return None
        # A JDK keeps zips of its own under other names (lib/ct.sym, the API signatures javac reads).
        if _is_java_runtime(inner_name) or inner_name.startswith(homes):
            return None
        return "sniff"

    def _sniffed_kind(self, entry: _Entry, kind: str, location: str) -> str | None:
        found = _magic(entry.head())
        if kind == "rar":
            if found == "zip":
                return "jar"    # a resource adapter, published like a jar
            if found == "external":
                return "external"
            self.warnings.append(f"{location}: neither a RAR archive nor a resource adapter (zip), skipped")
            return None
        if found == "zstd":
            raise _Unsupported("zstd compression is not supported")
        return "zip-or-jar" if found == "zip" else found

    def _bomb(self, entry: _Entry, location: str, warn: bool = True) -> bool:
        """``warn``: False for a file read only for reachability, which without it would not be read at all."""
        if (entry.compressed is not None and entry.size is not None and entry.size > SPOOL_SIZE
                and entry.size > BOMB_RATIO * max(entry.compressed, 1)):
            if warn:
                self.warnings.append(f"{location}: expands {entry.size // max(entry.compressed, 1)}:1 to "
                                     f"{entry.size} bytes, skipped as a likely decompression bomb")
            return True
        return False

    def _pruned(self, label: str) -> bool:
        """A directory every file under which --exclude leaves out ("*/target/*", or "*/target" itself)."""
        return any(fnmatch(label, pattern) or (pattern.endswith("*") and fnmatch(label + "/", pattern[:-1]))
                   for pattern in self.exclude)

    def _zip(self, source: bytes | Path, location: str, depth: int, inside_jar: bool = False) -> Iterator[Item]:
        with zipfile.ZipFile(source if isinstance(source, Path) else io.BytesIO(source)) as archive:
            infos = [(name, info) for name, info in listed_once(archive) if not name.endswith("/")]
            # A jar's own lockfiles or package.json (webjars) describe the jar, which is identified itself.
            if inside_jar:
                infos = [(name, info) for name, info in infos if name.lower().endswith(JAR_SUFFIXES + (".js",))]
            homes = () if inside_jar else _java_homes(name for name, _ in infos)
            # A wheel is what pip unpacks into site-packages: a requirements file in it is no more the project's there.
            folder = "site-packages/" if location.lower().endswith(".whl") else ""
            for name, info in infos:
                yield from self._file(f"{location}!/{name}", folder + name,
                                      _Entry(info.file_size, lambda info=info: archive.open(info),
                                             compressed=info.compress_size), depth, homes)

    def _tar(self, source: bytes | Path, location: str, depth: int) -> Iterator[Item]:
        stored = source.stat().st_size if isinstance(source, Path) else len(source)
        with _open_tar(source) as archive:
            members = archive.getmembers()
            named = {_clean(m.name): m for m in members}
            files = {name: m for name, m in named.items() if m.isfile() or m.islnk()}
            expanded = sum(m.size for m in files.values())
            if expanded > SPOOL_SIZE and expanded > BOMB_RATIO * max(stored, 1):
                self.warnings.append(f"{location}: expands {expanded // max(stored, 1)}:1 to {expanded} bytes, "
                                     f"skipped as a likely decompression bomb")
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
                    self.warnings.append(f"{location}!/{name}: cannot read image metadata ({error})")
                    return None

            # Older ``docker save`` output links a layer that two images share instead of storing it twice.
            images = self._image_list(read, has, location)
            if images is not None and (images or not unreadable):
                for tag, layers in images:
                    label = f"{location}!/<{tag}>"
                    if not any(fnmatch(label, pattern) for pattern in self.exclude):
                        yield from self._image(lambda layer: _open_layer(archive, named[layer]), layers, label,
                                               depth)
                return
            homes = _java_homes(files)
            for member in members:
                name = _clean(member.name)
                # A name stored twice unpacks to its last member.
                if name not in unreadable and named[name] is member and (member.isfile() or member.islnk()):
                    yield from self._file(f"{location}!/{name}", name, _tar_entry(archive, member), depth, homes)

    # ---- container images -----------------------------------------------------------------------------

    def _image_list(self, read: Callable[[str], bytes | None], has: Callable[[str], bool],
                    location: str) -> list[tuple[str, list[str]]] | None:
        """(tag, layer paths) of each image a ``docker save`` tarball or an OCI image layout holds, or None
        when the container is not an image."""
        if has("manifest.json"):
            images = _docker_images(read("manifest.json"), has)
            if images:
                return images
        if has("index.json") and has("oci-layout"):
            return self._oci_images(read, has, location)
        return None

    def _oci_images(self, read, has, location: str) -> list[tuple[str, list[str]]]:
        images: list[tuple[str, list[str]]] = []
        try:
            index = json.loads(read("index.json") or b"")
        except ValueError:
            index = None
        if not isinstance(index, dict):
            if has("index.json"):
                self.warnings.append(f"{location}: OCI index.json cannot be read")
            return images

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
                self.warnings.append(f"{location}: manifest {descriptor.get('digest')} is missing from the "
                                     f"layout, skipped")
                return
            try:
                document = json.loads(read(path) or b"")
            except ValueError:
                document = None
            if not isinstance(document, dict):
                return
            if isinstance(document.get("manifests"), list):
                for child in document["manifests"]:
                    visit(child, name, platform, nesting + 1)
                return
            layers = [_blob_path(layer) for layer in document.get("layers") or []
                      if isinstance(layer, dict) and "tar" in str(layer.get("mediaType") or "tar")]
            tag = name or str(descriptor.get("digest", "image"))[:19]
            if platform:
                tag = f"{tag} ({platform})"
            missing = [layer for layer in layers if layer is None or not has(layer)]
            if missing:
                self.warnings.append(f"{location}: <{tag}> lacks {len(missing)} of its layers, skipped")
                return
            images.append((tag, layers))

        for descriptor in index.get("manifests") or []:
            visit(descriptor, None, "", 0)
        return images

    def _image(self, open_layer: Callable[[str], tarfile.TarFile], layers: list[str], location: str,
               depth: int) -> Iterator[Item]:
        """Apply the layers in order (whiteouts included) and walk only the files present in the final image."""
        final: dict[str, int] = {}
        try:
            for index, layer in enumerate(layers):
                added: dict[str, int] = {}
                gone, emptied = set(), set()
                with open_layer(layer) as layer_tar:
                    for member in layer_tar:
                        path = _clean(member.name)
                        head, base = posixpath.split(path)
                        if base == ".wh..wh..opq":
                            emptied.add(head)
                        elif base.startswith(".wh."):
                            gone.add(posixpath.join(head, base[4:]))
                        elif member.isfile() or member.islnk():
                            gone.add(path)
                            added[path] = index
                        elif not member.isdir():
                            gone.add(path)
                # Whiteouts hide what the layers below put there, never what their own layer adds.
                if gone or emptied:
                    for path in [p for p in final if _hidden(p, gone, emptied)]:
                        del final[path]
                final.update(added)
        except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError, _Unsupported) as error:
            self.warnings.append(f"{location}: a layer cannot be read ({error}), image skipped")
            return
        homes = _java_homes(final)
        for index, layer in enumerate(layers):
            wanted = {p for p, i in final.items()
                      if i == index and self._kind(p, posixpath.basename(p).lower(), homes) is not None}
            if not wanted:
                continue
            with open_layer(layer) as layer_tar:
                # A name stored twice in a layer unpacks to its last member.
                last = {path: member for member in layer_tar for path in [_clean(member.name)] if path in wanted}
                for path, member in last.items():
                    if member.isfile() or member.islnk():
                        yield from self._file(f"{location}/{path}", path, _tar_entry(layer_tar, member), depth,
                                              homes)

    def _external(self, source: bytes | Path, location: str, depth: int) -> Iterator[Item]:
        tool = self.unpacker or next((t for t in ("unrar", "7zz", "7z", "bsdtar") if shutil.which(t)), None)
        if tool is None:
            self.warnings.append(f"{location}: no rar/7z extractor found (install unrar, 7z or bsdtar), skipped")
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
                self.warnings.append(f"{location}: {name} did not finish in {EXTERNAL_TIMEOUT // 60} minutes, "
                                     f"skipped")
                return
            if done.returncode != 0:
                self.warnings.append(f"{location}: {name} failed ({done.stderr.decode(errors='replace')[:200]})")
            yield from self._directory(out, location + "!/", depth, follow_links=False)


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


def _magic(head: bytes) -> str | None:
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head.startswith((b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c")):
        return "external"
    if head.startswith(ZSTD_MAGIC):
        return "zstd"
    if head[257:262] == b"ustar":
        return "tar"
    try:
        if head.startswith(b"\x1f\x8b"):
            inner = zlib.decompressobj(31).decompress(head, 512)
        elif head.startswith(b"\xfd7zXZ\x00"):
            inner = lzma.LZMADecompressor().decompress(head, 512)
        else:
            return None
    except (zlib.error, lzma.LZMAError, EOFError):
        return None
    return "tar" if inner[257:262] == b"ustar" else None


def _holds_classes(source: bytes | Path) -> bool:
    """A zip with classes of its own is a jar, whatever it is called; a war keeps them under WEB-INF/."""
    with zipfile.ZipFile(source if isinstance(source, Path) else io.BytesIO(source)) as archive:
        return any(name.endswith(".class") and not name.startswith(("WEB-INF/", "BOOT-INF/"))
                   for name, _ in listed_once(archive))


def _open_tar(source: bytes | Path) -> tarfile.TarFile:
    if isinstance(source, Path):
        return tarfile.open(source, mode="r:*")
    return tarfile.open(fileobj=io.BytesIO(source), mode="r:*")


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


def _open_layer(archive: tarfile.TarFile, member: tarfile.TarInfo) -> tarfile.TarFile:
    handle = _extracted(archive, member)
    if handle is None:
        raise _Unsupported(f"{member.name} is not a file")
    if handle.read(4) == ZSTD_MAGIC:
        raise _Unsupported("zstd-compressed layers are not supported")
    handle.seek(0)
    return tarfile.open(fileobj=handle, mode="r:*")


def _open_layer_file(path: Path) -> tarfile.TarFile:
    with open(path, "rb") as handle:
        if handle.read(4) == ZSTD_MAGIC:
            raise _Unsupported("zstd-compressed layers are not supported")
    return tarfile.open(path, mode="r:*")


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
    return any(tuple(parts[i:i + len(pair)]) == pair for pair in CACHE_DIRS for i in range(len(parts)))


def _blob_path(descriptor) -> str | None:
    algorithm, _, digest = str((descriptor or {}).get("digest", "")).partition(":")
    if not re.fullmatch(r"[a-z0-9]+", algorithm) or not re.fullmatch(r"[a-f0-9]+", digest):
        return None
    return f"blobs/{algorithm}/{digest}"


def _docker_images(manifest: bytes | None, has: Callable[[str], bool]) -> list[tuple[str, list[str]]]:
    try:
        entries = json.loads(manifest or b"")
    except ValueError:
        return []
    if not isinstance(entries, list):
        return []
    images = []
    for entry in entries:
        layers = entry.get("Layers") if isinstance(entry, dict) else None
        # A layer path leading out of the image would read a file of the scanning machine as part of it.
        if not layers or not all(isinstance(layer, str) and ".." not in layer.replace("\\", "/").split("/")
                                 and has(_clean(layer)) for layer in layers):
            return []
        tags = entry.get("RepoTags") or []
        tag = tags[0] if tags else (entry.get("Config") or "image").rsplit("/", 1)[-1][:19]
        images.append((tag, [_clean(layer) for layer in layers]))
    return images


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
    if any(marker in lowered for marker in ("/jre/lib/", "/jvm/", "/jmods/")):
        return True
    return (lowered.rsplit("/", 1)[-1] in JDK_JARS
            and re.search(r"/[^/]*(jdk|java|jre)[^/]*/lib/(ext/)?[^/]+$", lowered) is not None)
