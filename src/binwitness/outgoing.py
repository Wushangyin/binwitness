"""What a scan asked of services on the network, and what it asked it for: kept beside the result as ``requests.jsonl``, so that
whoever delivers the files can check what was told of them. One line for each question, those answered from the cache included.

The same record keeps the names in that are the deliverer's own. What reads the files leaves these out before anything is asked;
:class:`binwitness.net.Withheld` is for what that missed.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.parse
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from binwitness.archive import printable
from binwitness.pypi import normalized

FILE_NAME = "requests.jsonl"
# Of a scan that did not come to its end. The result that may be there is an earlier one, and so is the record beside it.
UNFINISHED_FILE_NAME = "requests.unfinished.jsonl"
NETWORK, CACHE, NONE = "network", "cache", "none"
_ECOSYSTEMS = {"Maven": "maven", "npm": "npm", "PyPI": "pypi", "maven": "maven", "pypi": "pypi"}
_CENTRAL = "https://repo1.maven.org/maven2"
# Services that are told no name: a digest, the number of an advisory, the address that an advisory gives, or nothing.
_TOLD_NO_NAME = {"www.cisa.gov", "github.com", "api.github.com"}
_WHEEL = re.compile(r"([^-]+)-([^-]+)-.*\.whl")
_USER = re.compile(r"(://)[^/?#@]*@")
_CLASS_QUERY = re.compile(r"fc:([\w.$]+)")
_GROUP_QUERY = re.compile(r'g:"([^"]*)"')


class Named(NamedTuple):
    """What a request tells the name of. ``ecosystem``: also "class", for a Java class by its full name, and "group", for a
    groupId."""
    ecosystem: str
    name: str
    version: str | None = None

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
    for repository in (_CENTRAL, *repositories):
        if url.startswith(repository + "/"):
            *group, artifact, version, file = map(urllib.parse.unquote, url[len(repository) + 1:].split("/"))
            if file == "maven-metadata.xml":
                return [Named("maven", f"{'.'.join([*group, artifact])}:{version}")]
            return [Named("maven", f"{'.'.join(group)}:{artifact}", version)]
    if host == "api.osv.dev":
        if not isinstance(payload, dict):
            return [] if parts[1:2] == ["vulns"] else None
        return [Named(_ECOSYSTEMS[asked["package"]["ecosystem"]], asked["package"]["name"], asked.get("version"))
                for asked in payload.get("queries", [payload])]
    if host == "api.deps.dev":
        if parts[1:2] == ["query"]:
            return []
        if parts[1:2] == ["systems"] and len(parts) == 7:
            return [Named(_ECOSYSTEMS[parts[2]], parts[4], parts[6])]
    if host == "search.maven.org":
        query = urllib.parse.parse_qs(address.query).get("q", [""])[0]
        if query.startswith("1:"):
            return []
        asked = [Named(kind, name) for kind, form in (("class", _CLASS_QUERY), ("group", _GROUP_QUERY)) for name in form.findall(query)]
        return asked or None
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
            **({"redirected_to": [_without_user(url) for url in self.led_to]} if self.led_to else {})}


def _without_user(url: str) -> str:
    return _USER.sub(r"\1", url)


class Record:
    def __init__(self, own: Own = Own(), repositories: Iterable[str] = ()):
        self.own, self.repositories = own, tuple(repositories)
        # Names of packages that only a host has that is not known as public.
        self.withheld: set[tuple[str, str]] = set()
        self.kept_in: list[Named] = []      # that something asked for all the same
        self.public_groups: set[str] = set()        # of Maven Central, by the files of the delivery that it has
        self.told_by_registries: set[tuple[str, str]] = set()       # what a published file names, whether or not it is published itself
        self._questions: dict[tuple, Question] = {}
        self._is_closed = False
        self._lock = threading.Lock()

    def question(self, method: str, url: str, sent_to: str, payload: object, span: str | None) -> Question:
        """``url``: that of the service itself. A question that would tell a name that stays here has ``kept_in``, and is not
        to be sent."""
        names = names_in(url, payload, self.repositories)
        kept_in = [named for named in names or () if self.keeps(named.ecosystem, named.name)]
        with self._lock:
            if kept_in:
                self.kept_in += kept_in
                return Question(method, sent_to, payload, span, names, "", kept_in=kept_in)
            key = (method, sent_to, span, None if payload is None else json.dumps(payload, sort_keys=True))
            question = self._questions.get(key)
            if question is None:
                now = datetime.now(timezone.utc).isoformat(timespec="seconds")
                question = self._questions[key] = Question(method, sent_to, payload, span, names, now)
            question.items.update(dict.fromkeys(_items.get()))
            return question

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
                "from_cache": len(self.questions()) - len(sent)}

    def write(self, path: Path) -> None:
        path.write_text("".join(json.dumps(printable(question.written()), ensure_ascii=False) + "\n" for question in self.questions()),
                        "utf-8")


def unanswered(summary: dict) -> str:
    """To go after the number of requests. Not that nothing was sent: what got no answer may have arrived."""
    number, questions = summary.get("without_an_answer", 0), summary["questions"]
    if not number:
        return ""
    return ", without a usable answer" if questions == 1 else f", {'all' if number == questions else number} of them without a usable answer"


_record: ContextVar[Record | None] = ContextVar("record", default=None)
_items: ContextVar[tuple[str, ...]] = ContextVar("items", default=())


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


def is_public_group(group: str) -> bool:
    """Whether Maven Central is known to have something of a groupId, or of one above or below it."""
    record = _record.get()
    return record is None or any(in_groups(group, (known,)) or in_groups(known, (group,)) for known in record.public_groups)


@contextmanager
def recorded(record: Record) -> Iterator[Record]:
    token = _record.set(record)
    try:
        yield record
    finally:
        _record.reset(token)


@contextmanager
def about(*items: str) -> Iterator[None]:
    """What is asked in here is asked for ``items``: a file of the delivery, a component, a finding."""
    token = _items.set(items)
    try:
        yield
    finally:
        _items.reset(token)
