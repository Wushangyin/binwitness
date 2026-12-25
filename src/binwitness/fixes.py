"""The classes a fix changed: the GitHub commits a CVE record cites (NVD's, or the CNA's own) or a vendor's security
page names, read for the source files they change.

A record's text names the product, and often the feature, but rarely the module the flaw is in; the commit that
fixed it changes that module's code. A candidate whose fix changed classes that the component's jar does not hold
is flagged: the flaw may be in another module of the project. Nothing is left out for it. A class can be missing
because it had another name in an older version, and a commit cited as the fix is not always the fix itself.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

COMMIT = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/commits?/([0-9a-fA-F]{7,40})(?![0-9a-fA-F])")
PULL = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)(?!\d)")
GITHUB = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
# github.com paths that are not repositories.
NOT_OWNERS = {"advisories", "orgs", "users", "topics", "marketplace", "sponsors", "settings", "features", "about"}
# Repositories of advisories, not of code: a commit or pull request of theirs edits an advisory, not the fix.
ADVISORY_REPOSITORIES = re.compile(r"https?://github\.com/[^/]+/(?:advisory-(?:database|review)|security-advisories|"
                                   r"cvelist(?:v5)?|vuln(?:erability)?-?(?:db|list))/", re.I)
# Maven and Gradle keep main code in src/main/<directory>: java, or a build variant's own (jdk1.4 at Bouncy Castle).
# Ant builds keep it where the build file says: Tomcat's is java/ at the top of the repository.
SOURCE_DIRECTORY = re.compile(r"java\d*|jdk\d+(?:\.\d+)*|kotlin|groovy|scala")
MAIN_SOURCE = re.compile(rf"(?:^|/)src/main/({SOURCE_DIRECTORY.pattern})/(.+)\.java$|^(java)/(?!(?:.*/)?src/)(.+)\.java$")
# Reader 3 kept each class's directory, so narrowing the list in reader 4 need not invalidate every digest.
READER = 4
# Vendors that publish the commit of each fix on a security page of their own, where CVE records cite none.
VENDOR_PAGES = [f"https://tomcat.apache.org/security-{line}.html" for line in (8, 9, 10, 11)]
_PAGE_ENTRY = re.compile(r"<p>\s*<strong>", re.I)
_PAGE_CVE = re.compile(r"[?&]name=(CVE-\d{4}-\d{4,})|>(CVE-\d{4}-\d{4,})<")
# A diff larger than this rewrites a tree (a merge, a reformat) rather than fixes a flaw.
MAX_DIFF_BYTES = 16 << 20
DIFF_HEADER = b"diff --git "
UNPARSED_PATH = "a file path not written as git writes one"
# The escapes git writes in a path it quotes (quote_c_style), besides a byte's three octal digits.
_GIT_ESCAPES = {ord(k): v for k, v in (("a", 7), ("b", 8), ("t", 9), ("n", 10), ("v", 11), ("f", 12), ("r", 13),
                                       ('"', 34), ("\\", 92))}


def commits_cited(references: Iterable[str]) -> list[tuple[str, str]]:
    """(repository, sha) of each GitHub commit among a record's references, repository as ``owner/name``."""
    found = {}
    for url in references:
        match = COMMIT.match(url)
        if match and match.group(1).lower() not in NOT_OWNERS:
            found.setdefault((f"{match.group(1)}/{match.group(2)}".lower(), match.group(3).lower()), None)
    return list(found)


def pulls_cited(references: Iterable[str]) -> list[tuple[str, str]]:
    """(repository, number) of each GitHub pull request among a record's references."""
    found = {}
    for url in references:
        match = PULL.match(url)
        if match and match.group(1).lower() not in NOT_OWNERS:
            found.setdefault((f"{match.group(1)}/{match.group(2)}".lower(), match.group(3)), None)
    return list(found)


def repositories_cited(references: Iterable[str]) -> set[str]:
    """The GitHub repositories a record refers to, by any page of them."""
    out = set()
    for url in references:
        match = GITHUB.match(url)
        if match and match.group(1).lower() not in NOT_OWNERS:
            out.add(f"{match.group(1)}/{match.group(2)}".lower().removesuffix(".git"))
    return out


def commit_url(key: str) -> str:
    """The page of a commit (``owner/name@sha``), or of a pull request (``owner/name#number``)."""
    if "#" in key:
        repository, _, number = key.partition("#")
        return f"https://github.com/{repository}/pull/{number}"
    repository, _, sha = key.partition("@")
    return f"https://github.com/{repository}/commit/{sha}"


def main_source(path: str) -> tuple[str, str] | None:
    """(source directory, class) of a main-code Java file: ("java", "org.apache.catalina.realm.JNDIRealm")."""
    found = MAIN_SOURCE.search(path)
    if not found:
        return None
    directory, name = (found.group(1), found.group(2)) if found.group(1) else (found.group(3), found.group(4))
    return directory, name.replace("/", ".")


# Why the dataset set a cited commit apart from the component project's (the "elsewhere_reason" of a record; a
# dataset written before 1.3.0 gives none): its repository is not one the project's records cite (none, when they
# cite none), so it is taken to be another project's (of a product bundling the component, say; a guess, as those
# records may cite only some of the project's repositories); or, of a project of several modules, nothing showed it
# to be the module's own when the dataset was built (NVD had not tagged it as the patch, no other advisory cited its
# repository).
OTHER_REPOSITORY = "other_repository"
NOT_CORROBORATED = "not_corroborated"


def stale(read) -> bool:
    """Before reader 3, quoted paths could be lost. Reader 3's directory names reveal which classes
    reader 4 would exclude, so only those digests need refetching. Malformed digests cannot be trusted,
    but a valid unread reason remains valid across reader versions."""
    if not isinstance(read, dict):
        return True
    if any(type(read[key]) is not int for key in ("reader", "java_elsewhere", "other") if key in read):
        return True
    if "unread" in read and not isinstance(read["unread"], str):
        return True
    # An unread reason is still useful for display, but cannot vouch for a damaged class list at sync time.
    if "main" in read and not _valid_main(read["main"]):
        return True
    if read.get("unread"):
        return False
    reader = read.get("reader", 1)
    if reader < 3 or "main" not in read:
        return True
    return reader == 3 and any(not SOURCE_DIRECTORY.fullmatch(directory) for _, directory, _ in read["main"])


def page_commits(html: str) -> dict[str, list[str]]:
    """CVE id -> the commits (``owner/name@sha``) a vendor's security page gives as its fix. The page lists one
    vulnerability per entry, opening with its title in bold; an entry may give the fix of each release line."""
    out: dict[str, list[str]] = {}
    for entry in _PAGE_ENTRY.split(html)[1:]:
        cves = {a or b for a, b in _PAGE_CVE.findall(entry)}
        commits = [f"{r}@{s}" for r, s in commits_cited(re.findall(r'href="([^"]+)"', entry))]
        if commits:
            for cve in sorted(cves):
                out[cve] = list(dict.fromkeys([*out.get(cve, []), *commits]))
    return out


def read_diff(lines: Iterable[bytes], limit: int = MAX_DIFF_BYTES) -> dict:
    """What a commit's diff changes: its main-code classes with how each changed (modified, added, deleted,
    renamed: the old path), and how many other files. ``{"unread": "too large"}`` past ``limit`` bytes."""
    files, current, size = [], None, 0
    for line in lines:
        size += len(line)
        if size > limit:
            return {"unread": "too large"}
        if line.startswith(DIFF_HEADER):
            if current:
                files.append(current)
            old = _old_path(line[len(DIFF_HEADER):].rstrip(b"\r\n"))
            # One not parsed makes the diff not read rather than read wrong, its file's lines taken for the one before's.
            if old is None:
                return {"unread": UNPARSED_PATH}
            current = ["modified", old]
        elif current is None:
            continue
        elif line.startswith(b"new file mode"):
            current[0] = "added"
        elif line.startswith(b"deleted file mode"):
            current[0] = "deleted"
        elif line.startswith(b"rename from "):
            named = line[len(b"rename from "):].rstrip(b"\r\n")
            if named.startswith(b'"'):
                found = _unquoted(named)
                if found is None or found[1]:
                    return {"unread": UNPARSED_PATH}
                named = found[0]
            current = ["renamed", named.decode("utf-8", "replace")]
    if current:
        files.append(current)
    main, java_elsewhere, other = [], 0, 0
    for change, path in files:
        source = main_source(path)
        if source:
            main.append([change, *source])
        elif path.endswith(".java"):
            java_elsewhere += 1
        else:
            other += 1
    return _digest(main, java_elsewhere, {"other": other, "reader": READER})


def _digest(main: list, elsewhere: int, fields: dict) -> dict:
    result = {**fields, "main": sorted(main), "java_elsewhere": elsewhere}
    # A genuine package named src below a known source root must survive the next cache read.
    if any(directory == "java" and "src" in name.split(".")[:-1] for _, directory, name in main):
        result["source_roots_checked"] = True
    return result


def corrected(read):
    """Recover nested source roots from old Ant matches without expiring offline digests."""
    if not readable_digest(read) or read.get("unread") or read.get("source_roots_checked"):
        return read
    elsewhere = read.get("java_elsewhere", 0)
    if type(elsewhere) is not int:
        return read
    main = []
    changed = False
    for entry in read["main"]:
        change, directory, name = entry
        if directory != "java" or "src" not in name.split(".")[:-1]:
            main.append(entry)
            continue
        changed = True
        # The old dotted name flattened both path separators and the dots in jdk1.4.
        path = "java/" + name.replace(".", "/") + ".java"
        path = re.sub(r"(?<=/src/main/)jdk\d+(?:/\d+)+(?=/)", lambda match: match[0].replace("/", "."), path)
        source = main_source(path)
        if source:
            main.append([change, *source])
        else:
            elsewhere += 1
    return _digest(main, elsewhere, read) if changed else read


def _old_path(header: bytes) -> str | None:
    """The path a "diff --git" line names first, less its "a/"; None when either path is not written as git writes
    one: "a/..." then "b/...", each quoted or not."""
    if header.startswith(b'"'):
        found = _unquoted(header)
        if found is None:
            return None
        path, rest = found
    else:
        # Only the middle separator can give identical paths when a directory name itself contains " b/".
        middle = len(header) // 2
        if (header.startswith(b"a/") and header[middle:middle + 3] == b" b/"
                and header[2:middle] == header[middle + 3:] and middle > 2 and b'"' not in header):
            return header[2:middle].decode("utf-8", "replace")
        # A path git leaves unquoted holds no '"', so one after it starts the other path, quoted.
        path, separator, after = header.partition(b' "b/' if b' "b/' in header else b" b/")
        if not separator:
            return None
        rest = separator + after
    if rest.startswith(b' "'):
        other = _unquoted(rest[1:])
        if other is None or other[1] or not other[0].startswith(b"b/") or len(other[0]) <= 2:
            return None
    elif not rest.startswith(b" b/") or len(rest) <= 3 or b'"' in rest:
        return None
    return path[2:].decode("utf-8", "replace") if path.startswith(b"a/") and len(path) > 2 else None


def _unquoted(text: bytes) -> tuple[bytes, bytes] | None:
    """A path git quoted at the start of ``text`` (it does when the path holds a byte it escapes, as a non-ASCII one:
    "a/Caf\\303\\251.java"), as its bytes, and what follows it; None when it is not quoted as git quotes."""
    out, at = bytearray(), 1
    while at < len(text):
        byte = text[at]
        if byte == ord('"'):
            return bytes(out), text[at + 1:]
        if byte != ord("\\"):
            out.append(byte)
            at += 1
        elif at + 1 < len(text) and text[at + 1] in _GIT_ESCAPES:
            out.append(_GIT_ESCAPES[text[at + 1]])
            at += 2
        elif re.fullmatch(rb"[0-3][0-7][0-7]", text[at + 1:at + 4]):
            out.append(int(text[at + 1:at + 4], 8))
            at += 4
        else:
            return None
    return None


def readable_digest(found) -> bool:
    """Whether a digest of a diff (see read_diff) is of its form: one from a cache or a dataset may not be."""
    if not isinstance(found, dict):
        return False
    if found.get("unread"):
        return isinstance(found["unread"], str)
    return _valid_main(found.get("main"))


def _valid_main(main) -> bool:
    return isinstance(main, list) and all(
        isinstance(m, list) and len(m) == 3 and all(isinstance(part, str) for part in m) for m in main)


def fix_of(entry: dict | None, commits: dict) -> dict | None:
    """What the fix of a record changed, from its entry in the dataset and the commits read: None when the record
    cites no commit. The classes come from the commits NVD tagged as the patch when it tagged any; from the others
    otherwise (``classes_from`` tells which), since a record may also cite the commit that brought the flaw in, or
    a test. ``classes`` are those the fix modified, deleted or renamed (by their old name): an affected version
    holds them. Classes it added are listed apart."""
    if not entry or not (entry.get("commits") or entry.get("elsewhere")):
        return None
    tagged = entry.get("patch")
    own = entry.get("commits") or []
    used = [k for k in own if k in tagged] if tagged else own
    cited, changed, added, variants = [], set(), set(), set()
    for key in own:
        read = corrected(commits.get(key))
        # A digest not of its form, from a dataset written by another version or damaged, is one not read.
        read = read if readable_digest(read) else None
        state = "not read" if read is None else read.get("unread") or (
            "main classes" if read["main"] else "no main-code class")
        cited.append({"url": commit_url(key), "patch_tag": None if tagged is None else key in tagged, "read": state})
        # A digest of a commit not read lists no classes, whatever else it holds.
        if key not in used or read is None or read.get("unread"):
            continue
        for change, variant, name in read["main"]:
            variants.add(variant)
            (added if change == "added" else changed).add(name)
    source = "patch-tagged commits" if tagged else "commits not tagged as the patch" if tagged is not None \
        else "commits, tags not known"
    return {"commits": cited, "elsewhere": list(entry.get("elsewhere") or []),
            "elsewhere_reason": entry.get("elsewhere_reason"), "classes": sorted(changed),
            "classes_added": sorted(added - changed), "source_directories": sorted(variants),
            "classes_from": source if changed or added else None}


def held(classes: list[str], entries: set[str] | None) -> list[str] | None:
    """The classes a jar holds, by their class files (in a multi-release jar's version folders, or relocated, too);
    None when its entries are unknown."""
    if entries is None:
        return None
    paths = {name: name.replace(".", "/") + ".class" for name in classes}
    # A jar has tens of thousands of entries and an advisory's commits a few classes: only entries with one
    # of their file names are looked at.
    wanted = {path.rsplit("/", 1)[-1] for path in paths.values()}
    named = [e for e in entries if e.rsplit("/", 1)[-1] in wanted]
    return [name for name, path in paths.items() if any(e == path or e.endswith("/" + path) for e in named)]
