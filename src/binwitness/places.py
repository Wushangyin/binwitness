"""What stands for the places in a result, and for the names in its warnings, at ``masked``.

Every folder, archive and file in a location has a name that somebody chose, and most of them are the product's or the
client's. What is shown is therefore what is known to be public, and anything else gets a token: a list of what to hide
would leave out the name nobody thought of. Public are the folders that everybody has, the files that a framework or a
package manager defines, and an archive or a script called after the published package that it is.
"""
from __future__ import annotations

import builtins
import re
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from binwitness.archive import (BUILD_FILES, FOREIGN_MANIFESTS, GRADLE_PROPERTIES, JAR_SUFFIXES, LOCKFILES, TAR_SUFFIXES,
                                ZIP_SUFFIXES, as_written)
from binwitness.localdb import DATASETS
from binwitness.nvd import LEFT_OUT
from binwitness.pypi import LOCKS

if TYPE_CHECKING:
    from binwitness.masking import Masker

ARCHIVE_SUFFIXES = (*TAR_SUFFIXES, *JAR_SUFFIXES, *ZIP_SUFFIXES, ".rar", ".7z")
_SUFFIX = "|".join(re.escape(suffix[1:]) for suffix in sorted(ARCHIVE_SUFFIXES, key=len, reverse=True))
ARCHIVE_TOKEN = rf"J[0-9]+\.(?:{_SUFFIX})"
# A folder or a file, whose names no other token covers.
PLACE_TOKEN = r"<(?:folder|file)[0-9]+>(?:\.[a-z0-9]+)?"

PUBLIC_FOLDERS = frozenset("""
    agent app app-inf application applications apps assets bin boot-inf build bundles classes client cn com common conf conf.d config
    configuration css data db default deploy deployments dist dist-packages doc docs endorsed etc example examples ext extensions fonts home
    images img init.d io jar jars java js layers lib lib64 libs license licenses local log logs main maven meta-inf modules net node_modules
    opt org plugin plugins public resources root sbin scripts server services share shared site-packages sql src standalone static
    sysconfig system systemd target test tests tmp tools usr var vendor versions war web web-inf webapp webapps webjars www
""".split())
_PROJECT_FILES = frozenset({
    *BUILD_FILES, *FOREIGN_MANIFESTS, *LOCKFILES, *LOCKS, GRADLE_PROPERTIES, "settings.gradle", "settings.gradle.kts", "go.sum",
    "package.json", "bower.json", "requirements.txt", "requirements.in", "constraints.txt", "installed.json", "pom.properties",
    "metadata", "pkg-info", "record", "dockerfile", "containerfile", "procfile", ".env", "jvm.options", "license", "license.txt", "license.md", "notice", "notice.txt", "readme",
    "readme.txt", "readme.md", "index.html", "index.js", "__init__.py", "spring-autoconfigure-metadata.properties",
    "spring-configuration-metadata.json", "additional-spring-configuration-metadata.json", "spring.components",
})
_FILE_SUFFIXES = frozenset("""
    asar bash bat bin cer cfg class cmd cnf conf config crt css csproj csv dat db deb dll dylib env exe fsproj gradle groovy gz htm html
    imports options policy service vmoptions
    factories ini jks java js json jsp jsx key kt kts less lock log map md mjs cjs p12 pem php properties ps1 py rb rpm scss sh so
    sql svg toml ts tsx txt vbproj vue whl wsdl xml xsd xsl xslt yaml yml
""".split())
# What a build or a registry adds to the name of a package.
_WORDS_OF_A_BUILD = frozenset("""
    min bundle umd esm cjs mjs iife common global prod production dev development slim core all full dist browser runtime module legacy
    release final ga snapshot sources javadoc shaded android jre jdk jakarta javax linux windows osx macos x86 x64 amd64 arm64 aarch
    aarch64 64 86 none any py2 py3 abi3 manylinux1 manylinux2010 manylinux2014 musllinux native natives custom
""".split())
# What the artifacts of any project are called.
_WORDS_OF_ARTIFACTS = frozenset("""
    actuator all annotations aop api autoconfigure bom cache client common commons config core data dependencies dependency
    impl integration jdbc jpa json logging main model parent plugin plugins runtime security server service spi starter starters support
    test tests util utils validation web webflux webmvc websocket xml
""".split())
_BUILT_FOR = re.compile(r"(?:jdk|jre|java|cp|pp|py|v|rc|m|beta|alpha|sp|r)?[0-9]{1,4}(?:on|to[0-9]{1,2})?")

_KINDS = frozenset("""
    npm python java javascript go rust ruby php .net c/c++ dart swift cocoapods elixir deno clojure bazel maven pypi osv nvd kev cve
""".split())
# The words of the warnings that are no part of a longer phrase of binwitness's own, and those of the errors that Python raises about
# an archive or a file it cannot read.
_PLAIN_WORDS = frozenset("""
    _unsupported a accepts an and another any are as asks at be because before by candidate candidates component components could do does for from if in into is
    it its lock looked may more no not of offline older on one only or others project projects requirement requirements s state
    states than that the them they this to up versions was were with without
    file files folder folders jar jars library libraries package packages entry entries
    bad bytes bz2 bzip2 central char character checksum closed column compressed compression crc-32 data decode decoding decompressing
    decrypt delimiter directory double empty enclosed encoding encrypted end end-of-stream ended error exist expected expecting extra
    extraction field file_size filemode filename found gz gzip gzipped header headers illegal invalid json lead length level line
    local lzma lzma2 magic marker match method missing name names number object offset open opened other password position properties
    property quotes range read readable reached reading record required seek size stream successfully support supported tar toml
    truncated type unexpected unicode unknown unsupported unterminated utf-8 valid value version while xz zip zipinfo zlib zst zstd
    badzipfile largezipfile lzmaerror readerror compressionerror headererror streamerror tarerror jsondecodeerror tomldecodeerror
""".split()) | {name.lower() for name in vars(builtins) if name.endswith(("Error", "Exception"))} | LEFT_OUT.keys()
# Whom binwitness asks. Another host stands in for one of them, and is the client's.
PUBLIC_HOSTS = frozenset("""
    api.deps.dev api.osv.dev data.jsdelivr.com ghcr.io github.com nvd.nist.gov osv-vulnerabilities.storage.googleapis.com
    pypi.org raw.githubusercontent.com registry.npmjs.org repo1.maven.org search.maven.org www.cisa.gov www.cve.org
""".split())

# The name of an image is in angle brackets, and has slashes of its own.
_PART = re.compile(r"(<[^<>]*>(?=!?/|!?$)|(?:(?!!/)[^/])*)(!/|/|$)")
_ARCHIVE = re.compile(rf"(?P<name>[^\n]+?\.(?P<suffix>{_SUFFIX}))(?P<number> \([0-9]+\))?", re.IGNORECASE)
_IN_ARCHIVE = re.compile(rf"[^/\n]*?\.(?:{_SUFFIX})(?: \([0-9]+\))?!/", re.IGNORECASE)
_TOKEN = re.compile(rf"{ARCHIVE_TOKEN}|R[0-9]+\.[a-z0-9]+|[CPK][0-9]+(?:\.class)?|{PLACE_TOKEN}|<name>|<masked[a-z\-]*>")
# With what stands for the words of binwitness's own next to a name.
_SEPARATORS = r"/\s\"'(),;:=\[\]<>!\x00"
_NAME_IN_TEXT = re.compile(rf"[^{_SEPARATORS}]+")
_ABOVE = re.compile(r"(?<![\w$/])(?:[\w$]+/)+$|$")
_BETWEEN = re.compile(r"[-_.+~@: ]+")
_AFTER_A_PLACE = re.compile(r":\s.*| and [0-9]+ more$", re.DOTALL)
# How a step of a chain says where a class is named.
_NAMED_IN = re.compile(r'is (?:named|registered as its implementation) in (.+?)(?:, which it reads by the name ".*)?$')
_PLACEHOLDER = re.compile(r"(\x00#+[0-9]+\x00)")
_WORD = re.compile(r"[^\s,;()\"'=\[\]{}|\x00]+")
_NUMBER = re.compile(
    r"[<>^~=@]{0,2}v?[0-9]+(?:\.[0-9]+)*(?:[.\-](?:SNAPSHOT|RELEASE|Final|GA|RC|M|alpha|beta|sp)[0-9]*)?|[0-9.,:%+\-/*]+|"
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(?:Z|\+[0-9:]+)|[0-9.]+(?:[KMGT]i?B|s|x)|CVE-[0-9]{4}-[0-9]+|GHSA(?:-[0-9a-z]{4}){3}|[^\w]+",
    re.IGNORECASE)
# An identifier of a flaw that a scanner has given: its name, the year and a number.
_FLAW_ID = re.compile(r"[A-Za-z]{2,10}-[0-9]{4}-[0-9]+")
_VERIFIED = frozenset({"identical", "repackaged", "same-artifact"})


def archive_suffix(filename: str) -> str:
    """Of the kinds of archives, which one the name says, a jar when it says none."""
    archive = _ARCHIVE.fullmatch(filename)
    return f".{archive['suffix'].lower()}" if archive else ".jar"


def public_sources(sources: Any) -> Any:
    """``data_sources`` of a result without the host of a mirror."""
    online = sources.get("online") if isinstance(sources, dict) else None
    if not isinstance(online, dict):
        return sources
    mirrors = [host for host in online if host not in PUBLIC_HOSTS]
    return {**sources, "online": {f"<mirror{mirrors.index(host) + 1}>" if host in mirrors else host: dates
                                  for host, dates in online.items()}}


class Places:
    """The names in the places of one result, and the token of each. They are numbered in the order of the result, so that they
    are the same in every session."""

    def __init__(self, masker: Masker):
        self._masker = masker
        self.names: dict[str, str] = {}         # a folder or a file -> its token
        self.real: dict[str, str] = {}          # the reverse
        self._inputs: frozenset[str] = frozenset()
        self._shown: dict[str, str] = {}        # place -> how it is shown
        self._published: set[str] = set()       # file names that a public package has
        self._packages: set[str] = set()        # names of the packages in the result that may be shown
        self._coordinates: set[str] = set()     # group:artifact
        self._versions: set[str] = set()        # name@version of the components in the result that may be shown
        self._words: set[str] = set()           # of these
        self._package_roots: frozenset[str] = frozenset()
        self._with_separators: re.Pattern | None = None
        self._tokens_with_separators: dict[str, str] = {}
        self._learning = self._learned = self._new_archives = False

    # ---- learning ----

    def learn(self, result: dict[str, Any], units: Iterable[str] = ()):
        """Take the names in ``result``, and those of the ``units`` of its code store. What comes up later and is not among them
        gets no token of its own, which would depend on what was asked before."""
        self._learning = self._learned = True
        self._inputs = frozenset(entry["name"] for entry in result.get("inputs") or () if entry.get("name"))
        self._package_roots = self._masker.package_roots()
        self._learn_published(result)
        sentences: dict[str, None] = {}

        def walk(value: Any, key: str = ""):
            if isinstance(value, dict):
                for name, item in value.items():
                    self.shown(name, certain=True)
                    walk(item, name)
            elif isinstance(value, list):
                for item in value:
                    walk(item, key)
            elif isinstance(value, str):
                if key in ("warnings", "why"):
                    sentences.setdefault(value)
                elif key == "how":
                    if place := _NAMED_IN.match(value):
                        self.shown(place[1], certain=True)
                elif key in ("declared", "embedded_coordinates"):
                    self.coordinate(value)
                else:
                    self.shown(value, folder=key in ("application", "scope"), certain=True)

        walk(result)
        for unit in units:
            self.shown(unit, certain=True)
        for text in sentences:
            # A warning about one place begins with it.
            self.shown(self._place_in(_PLACEHOLDER.split(self._masker.shield(text)[0])[0]), certain=True)
        self._learning = False
        if self._new_archives:
            self._masker.archives_were_added()
            self._new_archives = False
        self._compile()

    def _learn_published(self, result: dict[str, Any]):
        masked = self._masker.purls
        public = [component for component in result.get("components") or () if component["purl"] not in masked]
        for component in public:
            self._versions.add(f"{component.get('name')}@{component.get('version')}")
            if component["ecosystem"] != "maven":
                self._packages.add(component["name"])
                continue
            self._coordinates.add(component["name"])
            for file in component.get("files") or ():
                # What a published library is built with is published too.
                if file.get("published") in _VERIFIED:
                    self._coordinates.update((file.get("dependencies") or {}).get("declared") or ())
        self._words = {word for name in self._coordinates for word in _BETWEEN.split(name.lower())}
        for component in public:
            called = {file["filename"] for file in component.get("files") or () if file.get("filename")}
            called |= {place.rpartition("/")[2] for place in component.get("locations") or ()}
            words = {word for part in ("name", "version") for word in re.split(r"[-_.+~@:/ ]+", (component.get(part) or "").lower())}
            if component["ecosystem"] == "maven":
                words |= self._words
            self._published |= {name for name in called if self._is_called_after(name, words)}

    @staticmethod
    def _is_called_after(filename: str, words: set[str]) -> bool:
        stem = filename.lower()
        if archive := _ARCHIVE.fullmatch(stem):
            stem = archive["name"][:-len(archive["suffix"]) - 1]
        elif stem.rpartition(".")[2] in _FILE_SUFFIXES:
            stem = stem.rpartition(".")[0]
        said = [word for word in _BETWEEN.split(stem) if word]
        return any(word in words for word in said) and all(
            word in words or word in _WORDS_OF_A_BUILD or _BUILT_FOR.fullmatch(word) for word in said)

    def _compile(self):
        odd = {**self.names, **self._masker.jars}
        self._tokens_with_separators = odd = {name: token for name, token in odd.items() if not _NAME_IN_TEXT.fullmatch(name)}
        self._with_separators = re.compile("|".join(
            rf"(?<![^{_SEPARATORS}]){re.escape(name)}(?![^{_SEPARATORS}])" for name in sorted(odd, key=len, reverse=True))) if odd else None

    # ---- places ----

    def shown(self, text: str, folder: bool = False, certain: bool = False) -> str | None:
        """How ``text`` is shown if it is a place and nothing else, or None. ``certain``: it is no sentence about one."""
        if not self._learned or (known := self._shown.get(text)) is not None:
            return known if self._learned else None
        if archive := "/" not in text and _ARCHIVE.fullmatch(text) is not None:
            if not self._learning:
                return None         # anybody can name an archive that is not here
        elif not self._begins_a_place(text, certain) or (not certain and " " in text and self._masker.has_own_words(text)):
            return None
        shown = self._part(text, last=True) if archive else self.place(text, folder)
        if self._learning:
            self._shown[text] = shown
        return shown

    def _begins_a_place(self, text: str, certain: bool) -> bool:
        if any(text.startswith(name) and (len(text) == len(name) or text[len(name)] == "/" or text.startswith("!", len(name)))
               for name in self._inputs):
            return True
        # With a space in it, it may be a sentence that a client wrote, whose first or last words are a place.
        return (certain or " " not in text) and _IN_ARCHIVE.match(text) is not None

    def place(self, place: str, folder: bool = False) -> str:
        """How ``place`` is shown, which may begin inside of an input. ``folder``: its last part is one."""
        parts = [(match[1], match[2]) for match in _PART.finditer(place)]
        last = max((at for at, (name, _) in enumerate(parts) if name), default=0)
        inside = max((at + 1 for at, (_, separator) in enumerate(parts) if separator == "!/"), default=0)
        # The part that read_resource goes by: a resource has one token for its path.
        resource_at, resource = next(((at, token) for at in range(inside, last + 1) if (
            token := self._masker.resources.get("".join(map("".join, parts[at:last + 1]))))), (None, ""))
        out, at = [], 0
        while at < len(parts):
            name, separator = parts[at]
            if at == resource_at:
                out.append(resource + parts[last][1])
                break
            above = parts[at - 1] if at else ("", "!/")
            shown, taken = self._code(parts, at, last, above)
            if not taken:
                scoped = name.startswith("@") and above[0] == "node_modules" and at < last
                if scoped and f"{name}/{parts[at + 1][0]}" in self._packages:
                    shown, taken = f"{name}/{parts[at + 1][0]}", 2
                else:
                    shown, taken = self._part(name, at == last and not folder, above[0]), 1
            out.append(shown + parts[at + taken - 1][1])
            at += taken
        return "".join(out)

    def _code(self, parts: list[tuple[str, str]], at: int, last: int, above: tuple[str, str]) -> tuple[str, int]:
        """The token of the class or the package that the folders from ``at`` on are, or their names where it is a public one, and
        how many of them it takes."""
        if parts[at][0] not in self._package_roots:
            return "", 0
        end = at
        while end < last and parts[end][1] == "/":
            end += 1
        for stop in range(end, at - 1, -1):
            run = "/".join(name for name, _ in parts[at:stop + 1])
            name, is_class = run.removesuffix(".class"), run.endswith(".class")
            if is_class and name in self._masker.classes:
                return self._masker.classes[name] + ".class", stop + 1 - at
            # A folder by itself is a package only where classes are.
            if run in self._masker.packages and (stop > at or above[0] == "classes" or above[1] == "!/"):
                return self._masker.packages[run], stop + 1 - at
            if stop > at and self._masker.is_public_code(name):
                return run, stop + 1 - at
        return "", 0

    def _part(self, name: str, last: bool, above: str = "") -> str:
        """How one part of a place is shown. ``last``: it is a file, unless it is an archive."""
        if not name.strip(".") or _TOKEN.fullmatch(name):
            return name
        if name.endswith("!"):
            return self._part(name[:-1], last, above) + "!"
        archive = _ARCHIVE.fullmatch(name)
        known, number = (archive["name"], archive["number"] or "") if archive else (name, "")
        if token := self._masker.jars.get(known) or self.names.get(known):
            return token + number
        lower = known.lower()
        if known in self._published or self._is_package_folder(known, above):
            return name
        if above == "services" and self._masker.is_public_code(known.replace(".", "/")):
            return name         # called after the interface that it names the implementations of
        if archive:
            if not self._learning:
                return "<name>"
            self._new_archives = True
            return self._masker.add_archive(known, archive_suffix(known)) + number
        if lower in PUBLIC_FOLDERS or (lower.isdecimal() and len(lower) <= 2) or re.fullmatch(r"python[23]?(?:\.[0-9]+)?", lower):
            return name
        if self._is_known_file(lower):
            return name
        suffix = lower.rpartition(".")[2]
        return self._new(known, "file" if last else "folder", f".{suffix}" if last and "." in known and suffix in _FILE_SUFFIXES else "")

    def _is_package_folder(self, name: str, above: str) -> bool:
        if above in ("node_modules", "bower_components", "webjars"):
            return name in self._packages
        if above in ("site-packages", "dist-packages"):
            stated = re.fullmatch(r"(.+?)(?:-([0-9][^-]*))?(?:\.dist-info|\.egg-info)?", name)
            return stated is not None and re.sub(r"[-_.]+", "-", stated[1]).lower() in self._packages and (
                stated[2] is None or _NUMBER.fullmatch(stated[2]) is not None)
        return False

    def _is_known_file(self, lower: str) -> bool:
        lower = as_written(lower)
        name, _, added = lower.rpartition(".")
        return (lower in _PROJECT_FILES or self._masker.is_public_file_name(lower)
                or name in (".env", "dockerfile") and self._masker.is_public_addition(added))

    def _new(self, name: str, kind: str, suffix: str = "") -> str:
        if not self._learning:
            return "<name>"
        token = f"<{kind}{len(self.names) + 1}>{suffix}"
        self.names[name] = token
        self.real[token] = name
        return token

    # ---- names in a text ----

    def in_text(self, text: str) -> str:
        """``text`` with the folders and the files in it that are known. A word alone is one only where a slash says so."""
        if not self.names or not ("/" in text or "." in text):
            return text

        def replaced(match: re.Match) -> str:
            name = match.group(0)
            token = self.names.get(name) or self.names.get(name := name.rstrip("."))
            if token is None:
                return match.group(0)
            source, begin, end = match.string, match.start(), match.end()
            if name.startswith(".") and source[begin - 1:begin] == ">":
                return match.group(0)       # the end of a token: <file3>.config is not a folder called .config
            if token.startswith("<file") and "." in name:
                return token + match.group(0)[len(name):]
            if source[begin - 1:begin] != "/" and not source.startswith(("/", "!/"), end):
                return match.group(0)
            # A library's package may be called like a folder of the delivery.
            above = _ABOVE.search(source, 0, begin)
            if above is not None and above[0] and self._masker.is_public_code(above[0] + name):
                return match.group(0)
            return token + match.group(0)[len(name):]

        return _NAME_IN_TEXT.sub(replaced, text)

    def odd_in_text(self, text: str) -> str:
        """``text`` without the names that hold what else is around a name, a space or a comma, and so could be read as more
        than one or as words of binwitness's own."""
        if self._with_separators is None:
            return text
        return self._with_separators.sub(lambda match: self._tokens_with_separators[match.group(0)], text)

    def holds_name(self, text: str) -> bool:
        """Whether ``text`` has a name that a token stands for."""
        return self.odd_in_text(text) != text or self.in_text(text) != text or (self._shown.get(text) or text) != text

    # ---- sentences ----

    def sentence(self, text: str) -> str:
        """A sentence of binwitness's own about the inputs, in which anything can be named: what is not its own words, a public
        name or known by a token is ``<name>``."""
        text, saved = self._masker.shield(self.odd_in_text(text))
        said = "".join(part if at % 2 else self._between_words(part) for at, part in enumerate(_PLACEHOLDER.split(text)))
        return self._masker.unshield(re.sub(r"<name>(?:[\s:]+<name>)+", "<name>", said), saved)

    def _between_words(self, text: str) -> str:
        out = []
        for at, item in enumerate(re.split(r"(, |; )", text)):
            place = self._place_in(item)
            shown = self.shown(place) if place and not at % 2 else None
            out.append(item if at % 2 else item.replace(place, shown) if shown is not None else _WORD.sub(self._word, item))
        return "".join(out)

    @staticmethod
    def _place_in(text: str) -> str:
        text = text.strip().removeprefix("in ")
        return _AFTER_A_PLACE.sub("", text).strip(" :.\"'")

    def _word(self, match: re.Match) -> str:
        word = match.group(0).rstrip(".:!?")
        end = match.group(0)[len(word):]
        if not word or self._may_be_said(word):
            return match.group(0)
        name, at, version = word.rpartition("@")
        if at and name and self._may_be_said(name) and _NUMBER.fullmatch(version):
            return match.group(0)
        return (self.shown(word) or self._masker.jars.get(word) or self.names.get(word) or "<name>") + end

    def _may_be_said(self, word: str) -> bool:
        lower = word.lower()
        return bool(_TOKEN.fullmatch(word) or _NUMBER.fullmatch(word)) or lower in _PLAIN_WORDS or lower in _KINDS \
            or lower in PUBLIC_HOSTS or word in DATASETS or word in self._packages or word in self._coordinates \
            or (word.startswith("pkg:") and self._is_shown_purl(word))

    def _is_shown_purl(self, purl: str) -> bool:
        kind, _, name = purl.removeprefix("pkg:").rpartition("@")[0].partition("/")
        return (name.replace("/", ":") in self._coordinates) if kind == "maven" else name.replace("%40", "@") in self._packages

    # ---- coordinates ----

    def shows_coordinate(self, coordinate: str) -> bool:
        """Whether ``group:artifact`` is public: of a library in the result, of what one is built with, or made of their words in a
        group that is a public package. A group alone does not say so, as anybody can write one."""
        name = ":".join(coordinate.split(":")[:2])
        group, _, artifact = name.partition(":")
        return name in self._coordinates or bool(artifact) and self._masker.is_kept_package(group.replace(".", "/")) and all(
            word in self._words or word in _WORDS_OF_ARTIFACTS or word.isdecimal() for word in _BETWEEN.split(artifact.lower()))

    def coordinate(self, coordinate: str) -> str:
        """How the ``group:artifact`` of something that a jar asks for is shown."""
        if self.shows_coordinate(coordinate):
            return coordinate
        group, separator, artifact = coordinate.partition(":")
        internal = group.replace(".", "/")
        shown = group if self._masker.is_kept_package(internal) or _TOKEN.fullmatch(group) else \
            self._masker.packages.get(internal) or self._named(group)
        return f"{shown}{separator}{artifact if not artifact or _TOKEN.fullmatch(artifact) else self._named(artifact)}"

    def _named(self, name: str) -> str:
        """The token of a part of a coordinate."""
        return self._masker.mask_name(name) if self._learning else self._masker.config_keys.get(name, "<name>")

    # ---- another scanner's report ----

    def reported(self, finding: dict[str, Any]) -> dict[str, Any]:
        """How a finding of another scanner is shown. Its report names the application's own components too."""
        known = _NUMBER.fullmatch(finding["id"]) or _FLAW_ID.fullmatch(finding["id"])
        return {**finding, "component": self.reported_component(finding["component"]), "id": finding["id"] if known else "<name>",
                # The address that did not answer can have a group in it.
                "detail": "" if finding["class"] == "lookup-failed" else finding["detail"]}

    def reported_component(self, component: str) -> str:
        name, _, version = component.rpartition("@")
        if component in self._versions:
            return component
        shown = self.coordinate(name) if ":" in name else name if name in self._packages else "<name>"
        return f"{shown}@{version if _NUMBER.fullmatch(version) else self._named(version)}"
