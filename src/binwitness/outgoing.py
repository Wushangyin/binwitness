"""What a scan asked of services on the network, and what it asked it for: kept beside the result as ``requests.jsonl``, so that
whoever delivers the files can check what was told of them. One line for each question, those answered from the cache included.

The same record keeps the names in that are the deliverer's own, and from public services every Maven name, version and
classifier that nothing shows to be public (:mod:`binwitness.maven_names`). What reads the files leaves these out before anything
is asked; :class:`binwitness.net.Withheld` is for what that missed.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.parse
from collections.abc import Collection, Iterable, Iterator
from contextlib import contextmanager, suppress
from contextvars import Context, ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from binwitness import maven_names
from binwitness.archive import printable
from binwitness.pypi import normalized

FILE_NAME = "requests.jsonl"
# Of a scan that did not come to its end. The result that may be there is an earlier one, and so is the record beside it.
UNFINISHED_FILE_NAME = "requests.unfinished.jsonl"
NETWORK, CACHE, NONE = "network", "cache", "none"
_ECOSYSTEMS = {"Maven": "maven", "npm": "npm", "PyPI": "pypi", "maven": "maven", "pypi": "pypi"}
CENTRAL = "https://repo1.maven.org/maven2"
# Services that are told no name: a digest, the number of an advisory, the address that an advisory gives, or nothing.
_TOLD_NO_NAME = {"www.cisa.gov", "github.com", "api.github.com"}
# Maven Central under its other addresses, one of which may be given as a repository of one's own.
_ALSO_CENTRAL = {"repo1.maven.org", "repo.maven.apache.org", "repo.maven.org", "central.maven.org", "uk.maven.org", "repo2.maven.org",
                 "maven-central.storage.googleapis.com", "maven-central.storage-download.googleapis.com",
                 "maven-central-eu.storage-download.googleapis.com", "maven-central-asia.storage-download.googleapis.com"}
_TOLD_MAVEN_NAMES = {"api.deps.dev", "api.osv.dev", "search.maven.org"}
# Where a repository that a scan was told to ask may send it on to. What anybody may read there, somebody may keep a log of.
_PUBLIC_REPOSITORIES = _ALSO_CENTRAL | _TOLD_MAVEN_NAMES | _TOLD_NO_NAME | set("""
    maven.pkg.github.com raw.githubusercontent.com registry.npmjs.org registry.yarnpkg.com pypi.org files.pythonhosted.org
    data.jsdelivr.com
    central.sonatype.com oss.sonatype.org s01.oss.sonatype.org repository.sonatype.org maven.google.com dl.google.com
    repo.spring.io repo.springsource.org jcenter.bintray.com dl.bintray.com bintray.com jitpack.io www.jitpack.io
    plugins.gradle.org repo.gradle.org repository.apache.org repository.jboss.org maven.repository.redhat.com packages.confluent.io
    repo.jenkins-ci.org repo.clojars.org clojars.org repo.eclipse.org maven.java.net download.java.net repo.typesafe.com
    repo.scala-sbt.org repo.akka.io repository.mapr.com repository.cloudera.com repo.hortonworks.com packages.jetbrains.team
    cache-redirector.jetbrains.com maven.pkg.jetbrains.space artifacts.elastic.co packages.atlassian.com maven.wso2.org
    maven.aliyun.com maven.aliyun-inc.com repo.huaweicloud.com mirrors.huaweicloud.com mirrors.cloud.tencent.com
    mirrors.tencent.com mirrors.163.com maven.oschina.net repo.nju.edu.cn mirrors.tuna.tsinghua.edu.cn mirrors.ustc.edu.cn
    """.split())
# Why a request is not sent of which it is not known what it tells.
UNREADABLE = "not-known-what-it-tells"
_WHEEL = re.compile(r"([^-]+)-([^-]+?)(?:-.*)?\.whl")
_USER = re.compile(r"(://)[^/?#@]*@")
# The whole of a search: what it holds besides would be told as well.
_CLASS_QUERY = re.compile(r'fc:([\w.$]+)(?: AND v:\(("[^"]+"(?: OR "[^"]+")*)\))?')
_GROUP_QUERY = re.compile(r'g:"([^"]*)"')


class Named(NamedTuple):
    """What a request tells the name of. ``ecosystem``: also "class", for a Java class by its full name, and "group", for a
    groupId."""
    ecosystem: str
    name: str
    version: str | None = None
    classifier: str | None = None       # of a file in a Maven repository, what its name has after the version

    def __str__(self):
        kind = f"{self.ecosystem} " if self.ecosystem in ("class", "group") else ""
        return kind + self.name + (f"@{self.version}" if self.version else "")


def in_groups(group: str, prefixes: Iterable[str]) -> bool:
    """Whether a groupId is one of ``prefixes`` or below one."""
    prefixes = [prefix.rstrip(".") for prefix in prefixes]
    return any(prefix and (group == prefix or group.startswith(prefix + ".")) for prefix in prefixes)


@dataclass(frozen=True)
class Own:
    """The names that are the deliverer's own, as the options give them."""
    groups: tuple[str, ...] = ()
    npm: tuple[str, ...] = ()
    pypi: tuple[str, ...] = ()

    def has(self, ecosystem: str, name: str) -> bool:
        if ecosystem == "npm":
            return name.startswith(tuple(filter(None, self.npm)))
        if ecosystem == "pypi":
            return normalized(name).startswith(tuple(filter(None, map(_start_of_names, self.pypi))))
        return in_groups(name.partition(":")[0], self.groups)


def _start_of_names(prefix: str) -> str:
    """``acme_`` as ``acme-``: how a name that starts with it does once it is normalised."""
    return re.sub(r"[-_.]+", "-", prefix.strip()).lower()


def names_in(url: str, payload: object = None, repositories: Iterable[str] = ()) -> list[Named] | None:
    """The names that a request tells, by the address of the service it is meant for; None where that is not known."""
    address = urllib.parse.urlsplit(url)
    host, path = address.hostname or "", address.path
    parts = [urllib.parse.unquote(part) for part in path.split("/")[1:]]
    for repository in (CENTRAL, *repositories):
        if url.startswith(repository + "/"):
            *group, artifact, version, file = map(urllib.parse.unquote, url[len(repository) + 1:].split("/"))
            if file == "maven-metadata.xml":
                return [Named("maven", f"{'.'.join([*group, artifact])}:{version}")]
            return [Named("maven", f"{'.'.join(group)}:{artifact}", version, _classifier(artifact, version, file))]
    if host == "api.osv.dev":
        if not isinstance(payload, dict):
            return [] if parts[1:2] == ["vulns"] else None
        queries = payload.get("queries", [payload])
        return [Named(_ECOSYSTEMS[asked["package"]["ecosystem"]], asked["package"]["name"], asked.get("version"))
                for asked in queries] if all("package" in asked for asked in queries) else None
    if host == "api.deps.dev":
        if parts[1:2] == ["query"]:
            return []
        if parts[1:2] == ["systems"] and len(parts) == 7:
            return [Named(_ECOSYSTEMS[parts[2]], parts[4], parts[6])]
        if parts[1:2] == ["systems"] and len(parts) == 5:
            return [Named(_ECOSYSTEMS[parts[2]], parts[4])]
    if host == "search.maven.org":
        query = urllib.parse.parse_qs(address.query).get("q", [""])[0]
        if re.fullmatch(r'1:"[0-9A-Fa-f]{40}"', query):
            return []
        if asked := _GROUP_QUERY.fullmatch(query):
            return [Named("group", asked[1])]
        if asked := _CLASS_QUERY.fullmatch(query):
            return [Named("class", asked[1], version) for version in re.findall(r'"([^"]+)"', asked[2] or "") or [None]]
        return None
    if host == "data.jsdelivr.com":
        if parts[1:3] == ["lookup", "hash"]:
            return []
        if parts[1:3] == ["packages", "npm"]:
            name, _, version = "/".join(parts[3:]).rpartition("@")
            return [Named("npm", name, version)]
    if host == "registry.npmjs.org":
        return [Named("npm", "/".join(parts))]
    if host == "pypi.org" and parts[0] in ("pypi", "simple"):
        return [Named("pypi", parts[1], parts[2] if parts[0] == "pypi" else None)]
    if host == "files.pythonhosted.org":
        # The address is as PyPI gave it, for a package that it was asked about.
        named = _WHEEL.match(parts[-1])
        return [Named("pypi", normalized(named[1]), named[2])] if named else None
    return [] if host in _TOLD_NO_NAME else None


def _classifier(artifact: str, version: str, file: str) -> str | None:
    """What a file in a repository is called besides its coordinate: ``jdk8`` in lib-1.0-jdk8.jar.sha1."""
    if not file:
        return None     # the page that lists the files
    stem = re.sub(r"\.[A-Za-z0-9]+$", "", file.removesuffix(".sha1"))
    usual = f"{artifact}-{version}"
    return None if stem == usual else stem.removeprefix(usual + "-")


@dataclass
class Question:
    method: str
    url: str            # as it is sent: that of a mirror, where one stands in for the service
    body: object
    span: str | None
    names: list[Named] | None
    asked: str
    items: dict[str, None] = field(default_factory=dict)
    answer: str = NONE
    status: int | None = None
    attempts: int = 0
    led_to: list[str] = field(default_factory=list)
    kept_in: list[Named] = field(default_factory=list)
    not_sent: str | None = None         # why
    not_followed: str | None = None     # why the last of ``led_to`` was not

    def answered(self, status: int, answer: str = NETWORK) -> None:
        self.status = status
        # One asked again is in the cache by then.
        if self.answer != NETWORK:
            self.answer = answer

    def written(self) -> dict:
        return {
            "time": self.asked, "service": urllib.parse.urlsplit(self.url).hostname, "method": self.method,
            "url": _without_user(self.url), **({"range": self.span} if self.span else {}),
            **({"body": self.body} if self.body is not None else {}),
            "names": None if self.names is None else list(dict.fromkeys(map(str, self.names))),
            "for": list(self.items) or list(dict.fromkeys(map(str, self.names or ()))),
            "answer": self.answer, "status": self.status, "attempts": self.attempts,
            **({"redirected_to": [_without_user(url) for url in self.led_to]} if self.led_to else {}),
            **({"not_followed": self.not_followed} if self.not_followed else {}),
            **({"not_sent": self.not_sent} if self.not_sent else {})}


def _without_user(url: str) -> str:
    return _USER.sub(r"\1", url)


class Record:
    def __init__(self, own: Own = Own(), repositories: Iterable[str] = (), public: maven_names.Public | None = None):
        self.own, self.repositories, self.public = own, tuple(repositories), public or maven_names.Public()
        # Names of packages that only a host has that is not known as public.
        self.withheld: set[tuple[str, str]] = set()
        self.kept_in: list[Named] = []      # that something asked for all the same
        self.told_by_registries: set[tuple[str, str]] = set()       # what a published file names, whether or not it is published itself
        self._questions: dict[tuple, Question] = {}
        self._is_closed = False
        self._lock = threading.Lock()

    def question(self, method: str, url: str, sent_to: str, payload: object, span: str | None, is_offline: bool = False) -> Question:
        """``url``: that of the service itself. A question that would tell what stays here has ``kept_in`` or ``not_sent``, and is
        not to be sent. ``is_offline``: nothing is sent, so all that matters is which names are the deliverer's own."""
        names = names_in(url, payload, self.repositories)
        if kept_in := [named for named in names or () if self.keeps(named.ecosystem, named.name)]:
            with self._lock:
                self.kept_in += kept_in
            return Question(method, sent_to, payload, span, names, "", kept_in=kept_in)
        if not is_offline:
            if names is None:
                return self.hold(method, sent_to, [], UNREADABLE)
            if why := self.why_not(url, names, sent_to != url):
                return self.hold(method, sent_to, [named for named in names if self.why_not(url, [named], sent_to != url)], why)
        with self._lock:
            key = (method, sent_to, span, None if payload is None else json.dumps(payload, sort_keys=True))
            question = self._questions.get(key)
            if question is None:
                question = self._questions[key] = Question(method, sent_to, payload, span, names, _now())
            question.items.update(dict.fromkeys(_items.get()))
            return question

    def why_not(self, url: str, names: Iterable[Named], to_mirror: bool = False) -> str | None:
        """Why a service is not told names of which no option says that they are the deliverer's own; None when it may be.
        ``to_mirror``: another host stands in for the service."""
        if not _is_told_only_what_is_public(url):
            return None
        for named in names:
            if named.ecosystem == "group" and not self.public.has_group(named.name):
                return maven_names.NAME
            if named.ecosystem == "class" and named.version and not self.public.has_version(named.version, _just_told.get()):
                return maven_names.VERSION
            if named.ecosystem == "maven" and (why := self.public.why_not(*named[1:], to_mirror, _just_told.get())):
                return why
        return None

    def hold(self, method: str, url: str, names: Iterable[Named], why: str) -> Question:
        """Keeps it on record that a service was not told something."""
        names = list(names)
        key = ("not sent", _host(url), why, tuple(names) or url)
        with self._lock:
            question = self._questions.setdefault(key, Question(method, url, None, None, names, _now(), kept_in=names, not_sent=why))
            question.items.update(dict.fromkeys(_items.get()))
            return question

    def follows(self, question: Question, url: str) -> bool:
        """Whether a request may be sent on to another address. A repository of the deliverer's own that sends it on to a public one
        would tell there what is asked of it, and what else the new address names."""
        question.led_to.append(url)
        host = _host(url)
        if host == _host(question.url) or host not in _PUBLIC_REPOSITORIES:
            return True
        question.not_followed = next((why for named in [*(question.names or ()), *_names_at_central(url)] if named.ecosystem == "maven"
                                      and (why := self.public.why_not(*named[1:], just_told=_just_told.get()))), None)
        return question.not_followed is None

    def not_asked(self, guessed: Collection[tuple[str, str]] = frozenset()) -> list[dict]:
        """The Maven names that public services were not told, and the versions of those that they were told: why, and which
        services. Not what was found to be public later on, and asked about then, nor a version of which it could not be found out
        whether it is public. ``guessed``: names and versions that nothing in the delivery states; the scan put them together to
        look for a jar without a name."""
        asked = {(_host(question.url), named[:length])
                 for question in self.questions() for named in question.names or () for length in (2, 3, 4)}
        out: dict[tuple[str, str], tuple[set, set]] = {}
        for question in self.held():
            if question.not_sent == maven_names.UNDECIDED:
                continue
            host = _host(question.url)
            for named in question.kept_in:
                told = {maven_names.NAME: named[:2], maven_names.VERSION: named[:3]}.get(question.not_sent, named[:4])
                if named.ecosystem == "maven" and (host, told) not in asked:
                    versions, services = out.setdefault((named.name, question.not_sent), (set(), set()))
                    versions.update(filter(None, [named.version]))
                    services.add(host)
        return [{"ecosystem": "maven", "name": name, "versions": sorted(versions), "why": why, "services": sorted(services),
                 **({"guessed": True} if versions and all((name, version) in guessed for version in versions) else {})}
                for (name, why), (versions, services) in sorted(out.items())]

    def held(self) -> list[Question]:
        with self._lock:
            return [question for question in self._questions.values() if question.not_sent]

    def goes_out(self, question: Question) -> bool:
        """Counts an attempt, if it is to be made: once the scan has ended, a lookup in another thread goes on until it notices,
        and what it sent then would be in no record."""
        with self._lock:
            question.attempts += not self._is_closed
            return not self._is_closed

    def close(self) -> None:
        with self._lock:
            self._is_closed = True

    def keeps(self, ecosystem: str, name: str) -> bool:
        return self.own.has(ecosystem, name) or (ecosystem, name) in self.withheld

    def questions(self) -> list[Question]:
        """Those sent, and those the cache answered. One that a host was not sent any more, or an offline scan, told nobody."""
        with self._lock:
            return [question for question in self._questions.values() if question.attempts or question.answer != NONE]

    def not_published(self) -> set[tuple[str, str]]:
        """The packages of which every registry that was asked says that it does not have them."""
        found, missing = set(), set()
        for question in self.questions():
            if len(question.names or ()) == 1 and question.names[0].ecosystem in ("maven", "npm", "pypi"):
                if question.status == 404:
                    missing.add(question.names[0][:2])
                elif question.status is not None and question.status < 300 and "api.osv.dev" not in question.url:
                    found.add(question.names[0][:2])
        return missing - found

    def summary(self) -> dict[str, int]:
        sent = [question for question in self.questions() if question.attempts]
        return {"services": len({urllib.parse.urlsplit(question.url).hostname for question in sent}),
                "names": len({named[:2] for question in sent for named in question.names or ()}),
                "questions": len(sent), "without_an_answer": sum(question.answer == NONE for question in sent),
                "from_cache": len(self.questions()) - len(sent), **({"not_sent": kept} if (kept := len(self.held())) else {})}

    def write(self, path: Path) -> None:
        path.write_text("".join(json.dumps(printable(question.written()), ensure_ascii=False) + "\n" for question in [*self.questions(), *self.held()]),
                        "utf-8")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _is_told_only_what_is_public(url: str) -> bool:
    return _host(url) in _ALSO_CENTRAL | _TOLD_MAVEN_NAMES


def _host(url: str) -> str:
    """The host that a request to an address goes to: one written with %72 for an r, or in full-width letters, is the same."""
    host = urllib.parse.unquote(urllib.parse.urlsplit(url).hostname or "")
    with suppress(UnicodeError):
        host = host.encode("idna").decode("ascii")
    return host.lower().rstrip(".")


def _names_at_central(url: str) -> list[Named]:
    path = urllib.parse.urlsplit(url).path
    if _host(url) not in _ALSO_CENTRAL or path.count("/") < (4 if path.endswith("/maven-metadata.xml") else 5) or not path.startswith("/maven2/"):
        return []
    return names_in(CENTRAL + path.removeprefix("/maven2")) or []


def unanswered(summary: dict) -> str:
    """To go after the number of requests. Not that nothing was sent: what got no answer may have arrived."""
    number, questions = summary.get("without_an_answer", 0), summary["questions"]
    if not number:
        return ""
    return ", without a usable answer" if questions == 1 else f", {'all' if number == questions else number} of them without a usable answer"


_record: ContextVar[Record | None] = ContextVar("record", default=None)
_items: ContextVar[tuple[str, ...]] = ContextVar("items", default=())
# What public services told in the line of requests that is being made (a POM, that of its parent), for the rest of that line.
_just_told: ContextVar[frozenset[tuple[str, ...]]] = ContextVar("just_told", default=frozenset())
_is_one_of_several: ContextVar[bool] = ContextVar("is_one_of_several", default=False)


def current() -> Record | None:
    return _record.get()


def keeps(ecosystem: str, name: str) -> bool:
    """Whether the scan that runs keeps a name to itself."""
    record = _record.get()
    return record is not None and record.keeps(ecosystem, name)


def is_told_by_a_registry(ecosystem: str, name: str) -> None:
    """A public registry's file names it, so whoever has the delivery has no secret in it."""
    if record := _record.get():
        record.told_by_registries.add((ecosystem, name))


def is_public(audience: str, name: str, *versions: str, classifier: str | None = None) -> None:
    """A public service said a Maven name, and ``versions`` of it."""
    if record := _record.get():
        facts = {(audience, name), *((audience, name, version) for version in versions)}
        if classifier is not None:
            facts |= {(audience, name, version, classifier) for version in versions}
        _tell(record, facts)


def groups(artifact: str) -> list[str]:
    """The groupIds that are known to have an artifact of this name."""
    return (record.public if (record := _record.get()) else maven_names.Public()).groups(artifact)


def versions_not_read(name: str, version: str) -> None:
    """The public lists of the versions of an artifact could not be read, and what was read does not have this one."""
    if record := _record.get():
        record.public.undecided.add((name, version))


def are_public(audience: str, names: Iterable[str]) -> None:
    if record := _record.get():
        _tell(record, {(audience, name) for name in names})


def _tell(record: Record, facts: set[tuple[str, ...]]) -> None:
    _just_told.set(_just_told.get() | facts)
    record.public.tell(facts)


def several_at_once(context: Context) -> None:
    """``context``: that of lookups which are made side by side."""
    context.run(_is_one_of_several.set, True)


def all_have_ended() -> None:
    """After such lookups: what they were told is known to all from now on, unless they are themselves a part of others."""
    if (record := _record.get()) and not _is_one_of_several.get():
        record.public.settle()


@contextmanager
def recorded(record: Record) -> Iterator[Record]:
    tokens = [(_record, _record.set(record)), (_just_told, _just_told.set(frozenset()))]
    try:
        yield record
    finally:
        for variable, token in tokens:
            variable.reset(token)


@contextmanager
def about(*items: str) -> Iterator[None]:
    """What is asked in here is asked for ``items``: a file of the delivery, a component, a finding."""
    token = _items.set(items)
    try:
        yield
    finally:
        _items.reset(token)
