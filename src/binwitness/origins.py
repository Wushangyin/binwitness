"""Where a package comes from, by the address a lock file, a requirement or an installed package's notes give."""
from __future__ import annotations

import codecs
import functools
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from binwitness.wording import coded, first_few

REGISTRY = "registry"
ARCHIVE = "archive"         # built as a registry's packages are, kept somewhere else
REPOSITORY = "repository"   # a copy of somebody's source, whose name and version are its own saying
FOLDER = "folder"           # beside the project: a part of it

_WRITABLE = re.compile(r"[^\s\x00-\x1f\ud800-\udfff]+")
_NAME = re.compile(r"(@[^\s/:@%]+/)?[^\s/:@%]+")
_ARCHIVE_NAME = re.compile(r"\.(tgz|tar|tar\.gz|tar\.bz2|tar\.xz|whl|zip)$", re.I)
# What comes before a host, and the host: "https://user:password@nexus.example:8081/x", "//nexus.example/x".
_HOST = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?//(?:[^/?#\\]*@)?(\[[^\]/?#]*\]|[^/?#:\\]*)", re.I)
# As git and ssh take it: "git@git.example:team/lib.git". And as npm does: "github:owner/lib".
_SCP = re.compile(r"[\w.-]+@([\w.-]+):(?!//)")
_FORGES = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org", "gist": "github.com"}
_VARIABLE = re.compile(r"\$\{?\w+\}?")
_FORGE = re.compile(r"((www|codeload|api)\.)?github\.com|(www\.)?(gitlab\.com|bitbucket\.org)")


@dataclass
class Found:
    """What a file states. A package has a ``name``, a ``version`` (None when the file states none to look up), ``archive``:
    whether it is from an archive kept outside a registry, None when the file does not say, and ``hosts``: those that it may
    come from by what the file says, none when it does not say."""
    packages: list = field(default_factory=list)
    # (name, version if stated) of what is from a repository, which is another thing than the registry's package of
    # that name and has advisories of its own, or from an archive of a version nobody states.
    left_out: list[tuple[str, str | None]] = field(default_factory=list)
    folders: list[str] = field(default_factory=list)    # names of what is from a folder: a part of the project
    problem: str | None = None      # why the file, or a part of it, could not be read
    guessed: set[str] = field(default_factory=set)      # names among them that only the address of a repository tells
    # (name, origin, hosts) of the ``left_out``: an installed copy does not tell where it is from.
    elsewhere: list[tuple[str, str, tuple[str, ...]]] = field(default_factory=list)

    def take(self, origin: str, package) -> None:
        if origin == FOLDER:
            self.folders.append(package.name)
        elif package.version and origin != REPOSITORY:
            package.archive = origin == ARCHIVE
            self.packages.append(package)
        elif origin != REGISTRY:
            self.left_out.append((package.name, package.version))
            self.elsewhere.append((package.name, origin, package.hosts))
        else:
            self.problem = self.problem or coded("no-version-for", "states no version that can be looked up for {name}", name=without_credentials(package.name))

    def drop_unwritable(self) -> None:
        """A name or version with blanks, control characters or half a surrogate pair is no package's. Nor is an address
        in the place of a name, and it may hold a password."""
        def writable(name: str, version: str | None) -> bool:
            return bool(_NAME.fullmatch(name) and _WRITABLE.fullmatch(name + (version or "")))

        packages = [package for package in self.packages if writable(package.name, package.version)]
        if len(packages) < len(self.packages):
            self.packages = packages
            self.problem = self.problem or coded("entry-of-no-package", "has an entry whose name or version is no package's")
        self.left_out = [stated for stated in self.left_out if writable(*stated)]
        self.folders = [name for name in self.folders if writable(name, None)]
        self.elsewhere = [stated for stated in self.elsewhere if writable(stated[0], None)]


def text_of(data: bytes) -> str:
    # A Windows shell's ">" writes UTF-16; npm and pip read a file by its byte order mark too.
    for mark, encoding in ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if data.startswith(mark):
            return data.decode(encoding, "replace")
    return data.decode("utf-8", "replace")


def problem_of(text: str) -> str | None:
    """What keeps a file from being read line by line, whatever is in it."""
    if "\0" in text:
        return coded("not-utf-8", "is not text in UTF-8")
    if re.search(r"(?m)^(<{7}|>{7}|\|{7})( |$)", text):
        return coded("unfinished-merge", "has the marks of a merge that was not finished in it")
    return None


def not_all_listed(named: Iterable[str], listed: Iterable[str]) -> str | None:
    """What is wrong with a lock file that leads to packages it has no entries of. A copy that was broken off reads like
    a shorter one, and only this tells."""
    if left := sorted(set(named) - set(listed)):
        return coded("not-all-listed", "names packages that it does not list ({names}): it may have been cut short",
                     names=first_few([*map(without_credentials, left)]))
    return None


def not_json(why: object) -> str:
    return coded("not-json", "cannot be read as JSON ({why})", why=str(why))


def no_object() -> str:
    return coded("no-json-object", "holds no JSON object")


def listed_in(file: str) -> str:
    return coded("listed-in", "listed in {file}", file=file)


def same_sha1(source: str) -> str:
    return coded("sha1-matches", "file SHA-1 matches the published artifact ({source})", source=source)


def central_index_copy() -> str:
    return coded("central-index-copy", "Maven Central index, local copy")


@functools.cache
def usual_methods() -> dict[str, str]:
    """By the English of it, how most components are known: for the results of versions before 1.20.0, which wrote no code."""
    files = ("yarn.lock", "pnpm-lock.yaml", *(f"package-lock v{n}" for n in (1, 2, 3)), "package.json in the package's archive",
             "node_modules package.json", "uv.lock", "poetry.lock", "pdm.lock", "pipfile.lock")
    return {str(one): one for one in (*map(listed_in, files), *map(same_sha1, (central_index_copy(), "deps.dev", "search.maven.org")))}


def not_listed_as(whose: str) -> str:
    return coded("not-listed-as", "does not list packages the way {whose} does", whose=whose)


def without_credentials(stated: str) -> str:
    """A range or a key as it may be shown: an address in it without the user, the password and the query, where the keys
    to a private server are."""
    return re.sub(r"(://)(?:[^/?#\s]*@)?([^?#\s]*)(?:\?[^#\s]*)?", r"\1\2", stated)


def host_of(address: object) -> str | None:
    """The host of an address, with nothing of what is around it: the user, the password, the port. None for what is on the
    machine itself. An address that a variable of the environment holds is of a host that is not known, called as it is."""
    if not isinstance(address, str) or re.match(r"\s*file:", address, re.I):
        return None
    if found := _HOST.match(address.strip()):
        return found[1].strip("[]").rstrip(".").lower() or None
    if found := _SCP.match(address.strip()):
        return found[1].lower()
    if forge := _FORGES.get(address.strip().partition(":")[0]):
        return forge
    variable = _VARIABLE.match(address.strip())
    return variable[0].lower() if variable else None


def hosts_of(*addresses: object) -> tuple[str, ...]:
    """Those that something may come from by its addresses, each once."""
    return tuple(dict.fromkeys(filter(None, map(host_of, addresses))))


def of_address(address: str) -> str:
    if re.match(r"(git|hg|svn|bzr)\+|git:|git@|ssh:|(github|gitlab|bitbucket|gist):", address, re.I) \
            or re.search(r"\.git(?=[#@?]|$)|#commit=", address):
        return REPOSITORY
    if web := re.match(r"https?://(?:[^/@]*@)?([^/:?#]+)(?::\d+)?([^?#]*)", address, re.I):
        return _of_web_address(web.group(1).lower(), web.group(2))
    if re.match(r"(?!file:)[a-z][a-z.+-]+:", address, re.I):
        return FOLDER       # workspace:, link:, portal: and whatever else a package manager keeps for its own use
    return ARCHIVE if _ARCHIVE_NAME.search(re.split(r"[#?]|::", address, maxsplit=1)[0]) else FOLDER


def _of_web_address(host: str, path: str) -> str:
    if "/packages/" in path.partition("/api/v4")[2]:
        return REGISTRY     # GitLab's own, on the host its repositories are on
    if "/releases/download/" in path:
        return ARCHIVE      # built by its authors and put beside a release
    if _FORGE.fullmatch(host) or "/-/archive/" in path:
        return REPOSITORY
    # "/-/" is in every address the npm registry's protocol gives, "/download/" in GitHub's and some mirrors'.
    # PyPI's mirrors keep its folders, named by a file's hash.
    if "/-/" in path or "/download/" in path or host in ("files.pythonhosted.org", "pypi.org", "cdn.npmmirror.com") \
            or re.search(r"/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/", path):
        return REGISTRY
    return ARCHIVE
