"""HTTP access with an on-disk cache, retries and an offline mode.

Every answer a scan relies on is cached with the time it was fetched, so a result can state how old its
vulnerability data is, a rerun the same day costs no network round-trips, and ``--offline`` can replay a
scan on a machine that has no internet access (copy the cache directory over).
"""
from __future__ import annotations

import base64
import contextvars
import hashlib
import http.client
import json
import math
import os
import random
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple, NoReturn

from binwitness import __version__, maven_names, outgoing
from binwitness.wording import Said, coded

USER_AGENT = f"binwitness/{__version__}"
# Hash-to-coordinate answers and published POMs never change once published; advisories do.
STABLE_MAX_AGE = 30 * 24 * 3600
RETRY_STATUSES = {429, 500, 502, 503, 504}
# Maven Central's search endpoint throttles hard; everything else tolerates the default pool size.
# github.com: a fix's diff is a page of the site, not of its API, and the site turns away an address that asks fast.
HOST_CONCURRENCY = {"search.maven.org": 2, "github.com": 4}
# Answers normally arrive within two seconds, but now and then a connection stalls without ever replying.
# A long timeout parks a worker on each stall for its full length; a short one gets it back to a retry.
REQUEST_TIMEOUT = 30
# Maven Central's search front end holds about a third of requests for 30 or 60 s before it passes on an answer
# the index produced in milliseconds. Asking again after a few seconds is quicker than waiting that out.
HOST_TIMEOUT = {"search.maven.org": 8}
# A connection is made within a second or not at all: on some routes a share of handshakes is dropped outright.
# A new connection, from another port, usually gets through, so waiting longer for the lost one only idles.
CONNECT_TIMEOUT = 10
# A connection's timeout does not cover the name lookup before it. When the resolver falls back to TCP and the
# DNS server never answers (seen behind WSL's resolver), getaddrinfo blocks for good and the scan with it.
# Looked-up addresses are kept for a few minutes, so a scan asks for each host about once.
DNS_TTL = 300
_addresses: dict[tuple[str, int], tuple[float, list]] = {}
# A host is taken to be out of reach when it answered nothing at all for this long, to two different requests at least.
SILENT_FOR = 60
# The same for one that says that it is busy or broken, which passes more often.
BUSY_FOR = 120
# From then on a single request goes there after each of these pauses, and after the last of them again and again.
PAUSES = (15, 30, 60)
# So many failed attempts of a request tell something of the host.
SEVERAL = 3
# How long such a request waits for a connection and for the answer. The usual times would add up, over all the hosts that a
# scan asks, to minutes without a network.
QUICK_CONNECT, QUICK_ANSWER = 4, 8
# What the request made in this thread is about: ``tell``, whom to tell that a connection was not made (a host has several
# addresses, each tried for ten seconds: without a network it takes long until the request itself fails), ``quick``, and
# ``led_to``, whom to tell that it was sent on to another address.
_request = threading.local()


def _not_connected(why: object):
    if tell := getattr(_request, "tell", None):
        tell(why)


class NetError(Exception):
    """The service could not be reached or kept failing after retries."""

    def __init__(self, message: object = "", status: int | None = None, answer: bytes = b""):
        super().__init__(message)
        self.status = status
        self.answer = answer        # what the service said to it, in its own words


class CutShort(http.client.HTTPException):
    """The host answered, and the connection ended before the answer did."""


class OfflineMiss(NetError):
    """Offline mode and the answer is not in the cache."""


class Withheld(NetError):
    """The request would tell a name that is not sent out."""


class NotPublic(Withheld):
    """Nothing shows that what it names is public, and it would go to a public service."""


class Unreadable(NetError):
    """An answer came, and what it should hold cannot be read from it."""


def told(error: Exception) -> str:
    """Why there is no answer, as a part of a sentence: in the words of whatever failed where none are our own."""
    if isinstance(error, OfflineMiss):
        return coded("not-in-the-cache", "not in the cache (offline)")
    return cited(error)


def cited(error: Exception) -> str:
    """What an error says of itself, as a part of a sentence."""
    own = error.args[0] if error.args else None
    if isinstance(own, Said):
        return own
    return coded("no-answer-in-the-cache", "{address}", address=str(error)) if isinstance(error, OfflineMiss) else coded("diagnostic", "{text}", text=str(error))


class NotFollowed(NotPublic):
    """A host that may be asked sent the request on to a public service."""


class Kind(NamedTuple):
    """What a URL answers with. ``holds`` tells it, from the body or from the JSON document, from what else can come
    as a success: a proxy's sign-in page, the text of an error."""
    name: str
    holds: Callable[[object], bool]


Transport = Callable[[str, str, bytes | None, dict], tuple[int, bytes, dict]]

# What stands in the cache in the place of an answer, where a request was not sent, or not sent on: a scan that has nothing
# but the cache then leaves out the same, and asks for several packages at once just as they were asked for.
NOT_SENT, NOT_FOLLOWED = "not sent", "not followed"


def map_parallel(function: Callable, items: Iterable, workers: int) -> list:
    """``ThreadPoolExecutor.map`` into a list, except that an interrupt does not wait for the queue: the pool's
    own exit would run every pending lookup, each up to a timeout and its retries, before Ctrl-C took effect."""
    pool = ThreadPoolExecutor(workers)
    # What is asked in the threads is asked for the same scan. A context can be entered by one thread at a time.
    context = contextvars.copy_context()
    outgoing.several_at_once(context)
    try:
        results = list(pool.map(lambda item: context.copy().run(function, item), items))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    outgoing.all_have_ended()
    return results


def resolve(host: str, port: int, timeout: float = REQUEST_TIMEOUT, lookup=socket.getaddrinfo) -> list:
    """getaddrinfo with a deadline. A lookup that never returns is left to its own thread."""
    cached = _addresses.get((host, port))
    if cached and time.monotonic() - cached[0] < DNS_TTL:
        return cached[1]
    answer = {}

    def run():
        try:
            answer["addresses"] = lookup(host, port, 0, socket.SOCK_STREAM)
        except OSError as error:
            answer["error"] = error

    worker = threading.Thread(target=run, name=f"resolve {host}", daemon=True)
    worker.start()
    worker.join(min(timeout, CONNECT_TIMEOUT))
    if worker.is_alive():
        _not_connected("no answer to the name lookup")
        worker.join(max(timeout - CONNECT_TIMEOUT, 0))
    if "addresses" in answer:
        _addresses[(host, port)] = (time.monotonic(), answer["addresses"])
        return answer["addresses"]
    raise answer.get("error") or TimeoutError(f"name lookup of {host} got no answer in {timeout:g} s")


def _connect(address, timeout=REQUEST_TIMEOUT, source_address=None, *args, **kwargs):
    host, port = address
    failure, failed = None, []
    until = time.monotonic() + timeout
    try:
        for found in resolve(host, port, timeout):
            if failed and time.monotonic() >= until:
                break       # a registry has a dozen addresses or more; the next request begins with those not tried
            try:
                connection = socket.create_connection(found[-1][:2], min(timeout, QUICK_CONNECT if _is_quick() else CONNECT_TIMEOUT),
                                                      source_address)
            except OSError as error:
                failure = error
                failed.append(found)
                _not_connected(error)
                continue
            connection.settimeout(timeout)
            return connection
    finally:
        if failed and (known := _addresses.get((host, port))):
            _addresses[(host, port)] = (known[0], [found for found in known[1] if found not in failed] + failed)
    raise failure or OSError(f"no address for {host}")


def _is_quick() -> bool:
    return getattr(_request, "quick", False)


class _HTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _HTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTPConnection, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPSConnection, req, context=self._context)


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        following = super().redirect_request(req, fp, code, msg, headers, newurl)
        if following and (led_to := getattr(_request, "led_to", None)):
            led_to(newurl)
        if following and (following.type, following.host) != (req.type, req.host):
            following.remove_header("Authorization")        # it is for the host that was asked
        return following


_OPENER = urllib.request.build_opener(_HTTPHandler, _HTTPSHandler, _RedirectHandler)


def open_url(request: urllib.request.Request, timeout: float = REQUEST_TIMEOUT):
    """``urllib.request.urlopen``, with the name lookup bounded by the timeout as well."""
    return _OPENER.open(request, timeout=timeout)


def urllib_transport(method: str, url: str, body: bytes | None, headers: dict) -> tuple[int, bytes, dict]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        response = open_url(request, QUICK_ANSWER if _is_quick() else HOST_TIMEOUT.get(request.host, REQUEST_TIMEOUT))
    except urllib.error.HTTPError as error:
        response = error
    with response:
        try:
            return response.status, response.read() or b"", dict(response.headers or {})
        except OSError as error:
            raise CutShort(f"the answer broke off: {error!r}") from None


def default_cache_dir() -> Path:
    if os.environ.get("BINWITNESS_CACHE"):
        return Path(os.environ["BINWITNESS_CACHE"])
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "binwitness"


STORE_ATTEMPTS = 5


@dataclass
class _Failure:
    why: str
    is_silent: bool = False         # the host answered nothing at all
    pause: float | None = None      # as the host asked for


@dataclass
class _Trouble:
    not_before: float = 0.0             # when the host answered last
    since: float | None = None          # when the first request was sent that failed
    noticed: float = 0.0                # when that was known
    failures: int = 0
    # The requests that failed since.
    requests: set[int] = field(default_factory=set)


class _Host:
    """Whether a host answers, as far as the requests to it tell."""

    def __init__(self, name: str, at_a_time: int):
        self.name = name
        self.turns = threading.Semaphore(at_a_time)
        self.served = False                 # an answer came from it, other than that it is busy
        self.silent = _Trouble()            # no answer of any kind
        self.busy = _Trouble()              # none but that it is busy
        self.down: _Trouble | None = None   # the one for which requests are not sent as usual
        self.why: object = None
        self.asking: threading.Event | None = None      # set when the single request there has its outcome
        self.asked, self.ask_at = 0, 0.0
        self.told_by_one = False            # that it is down only one request says, which tells little of the others
        self.was_told = False               # the user knows that a connection to it was not made, and not yet that one was

    def will_answer(self, trouble: _Trouble | None, heard: float | None) -> bool:
        """Whether it is likely to answer again: it did before in this scan, or others did and none has since it is silent, so that
        it is the network that is gone."""
        return self.served or trouble is self.silent and heard is not None and heard < trouble.noticed

    def is_waited_for(self, heard: float | None) -> bool:
        return self.asked <= len(PAUSES) and self.will_answer(self.down, heard)

    def is_silent(self, now: float, heard: float | None) -> bool:
        """Whether it has been given up or has long been silent, and so has every other host."""
        silent = self.silent
        if silent.since is None or heard is not None and heard >= silent.noticed:
            return False
        if self.down is silent:
            return self.asked > 0 and not self.is_waited_for(heard)
        return heard is None and silent.since <= now - SILENT_FOR


@dataclass
class Net:
    cache_dir: Path = field(default_factory=default_cache_dir)
    offline: bool = False
    max_age_hours: float = 12.0
    transport: Transport = urllib_transport
    retries: int = 6
    sleep: Callable[[float], None] = time.sleep
    # origin prefix -> mirror prefix, e.g. Maven Central -> a mirror closer to this machine
    mirrors: dict[str, str] = field(default_factory=dict)
    # Told the host and why, once, when a connection is not made: the retries go on for a minute, for each of many lookups.
    on_unreachable: Callable[[str, str], None] | None = None
    # Told the host and what became of it: "reached" (once it was told as not connected to), "waited for", "given up" or "back".
    on_change: Callable[[str, str], None] | None = None
    # Told once when no host answers, as far as they were asked, which is what being without a network looks like: whether that is all
    # that there was to ask.
    on_no_answer: Callable[[bool], None] | None = None
    clock: Callable[[], float] = time.monotonic

    def __post_init__(self):
        self.cache_dir = Path(self.cache_dir)
        self._lock = threading.Lock()
        self._hosts: dict[str, _Host] = {}
        self._heard: float | None = None    # when any host last answered
        self.fetched: dict[str, list[float]] = {}  # host -> [oldest, newest] fetch time of answers used
        self._marked: set[Path] = set()
        self.offline_misses = 0
        self.offline_missed_hosts: Counter[str] = Counter()

    # ---- public helpers -------------------------------------------------------------------------------

    def get(self, url: str, *, stable: bool = False, headers: dict | None = None,
            refresh: bool = False, kind: Kind | None = None) -> bytes | None:
        """Body of a GET, or None when the server says 404. A body that is not of its ``kind`` is a failed lookup."""
        status, body = self.request("GET", url, stable=stable, headers=headers, refresh=refresh)
        if status == 404:
            return None
        if kind and not kind.holds(body):
            self._refuse("GET", url, None, headers, kind.name)
        return body

    def get_digest(self, url: str, digest: Callable[[bytes], object], name: str, *, stable: bool = True,
                   cached_only: bool = False):
        """What ``digest`` makes of a GET's body, cached in its place (as JSON): a diff of megabytes is kept as the
        few names read from it. ``name`` tells digests of one URL apart; None when the server says 404. ``digest``
        raises ValueError for a body it cannot read, which is then neither used nor cached. ``cached_only``: what
        the cache has, however old, else OfflineMiss."""
        status, body = self.request("GET", url, stable=stable, digest=(name, digest), cached_only=cached_only)
        if status == 404:
            return None
        try:
            return json.loads(body)
        except ValueError:
            raise NetError(f"GET {url}: the cached digest cannot be read") from None

    def get_json(self, url: str, *, stable: bool = False, headers: dict | None = None, refresh: bool = False,
                 kind: Kind | None = None, cached_only: bool = False):
        """``cached_only``: what the cache has, however old, else OfflineMiss."""
        if cached_only:
            status, body = self.request("GET", url, stable=stable, headers=headers, cached_only=True)
            body = None if status == 404 else body
        else:
            body = self.get(url, stable=stable, headers=headers, refresh=refresh)
        return None if body is None else self._json("GET", url, None, headers, body, kind)

    def post_json(self, url: str, payload, *, stable: bool = False, kind: Kind | None = None):
        _, body = self.request("POST", url, payload, stable=stable)
        return self._json("POST", url, payload, None, body, kind)

    def _json(self, method, url, payload, headers, body: bytes, kind: Kind | None = None):
        try:
            document = json.loads(body)
        except (ValueError, RecursionError):
            self._refuse(method, url, payload, headers, "JSON")
        if kind and not kind.holds(document):
            self._refuse(method, url, payload, headers, kind.name)
        return document

    def _refuse(self, method, url, payload, headers, expected: str) -> NoReturn:
        """A 200 that is something else (a proxy's sign-in page, an error served as a success) is a failed lookup,
        and is not kept: cached, it would fail the same way until the entry expired."""
        self.forget(method, url, payload, headers)
        raise NetError(f"{method} {self.route(url)}: the answer is not {expected}")

    def forget(self, method: str, url: str, payload=None, headers: dict | None = None) -> None:
        """Takes an answer that cannot be used, or not all of it, out of the cache. Offline there is no other to be had."""
        if not self.offline:
            self._path(method, self.route(url), self._body(payload), headers).unlink(missing_ok=True)

    def provenance(self) -> dict:
        def iso(epoch):
            return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")
        return {host: {"oldest": iso(span[0]), "newest": iso(span[1])} for host, span in sorted(self.fetched.items())}

    def route(self, url: str) -> str:
        """The URL actually fetched: a configured mirror stands in for its origin."""
        for origin, mirror in self.mirrors.items():
            if url.startswith(origin + "/"):
                return mirror + url[len(origin):]
        return url

    def withholds(self, url: str, name: str, version: str | None = None, classifier: str | None = None, *,
                  method: str = "GET", is_noted: bool = True) -> str | None:
        """Why a public service, of which ``url`` is the address, is not told a Maven name in the scan that runs, or a version of
        it; None where it is. What asks about several at once leaves these out. Offline nobody is told anything: only what the
        cache says was held back is judged again."""
        sent_to = self.route(f"{url}/")[:-1]
        named = outgoing.Named("maven", name, version, classifier)
        mark = self._path(NOT_SENT, f"{sent_to} {name} {version} {classifier}", None, None)
        if self.offline and not self._is_marked(mark):
            return None
        record = outgoing.current() or outgoing.Record()
        why = record.why_not(url, [named], sent_to != url)
        if why:
            self._mark(mark)
        if why and is_noted:
            record.hold(method, sent_to, [named], why)
        return why

    def is_told(self, url: str, name: str, *versions: str, classifier: str | None = None) -> None:
        """A public service, of which ``url`` is the address, said a Maven name and versions of it: whoever has the delivery has
        no secret in them."""
        outgoing.is_public(self.audience(url), name, *versions, classifier=classifier)

    def are_told(self, url: str, names: Iterable[str]) -> None:
        """As :meth:`is_told`, of several names."""
        outgoing.are_public(self.audience(url), names)

    def audience(self, url: str) -> str:
        """Whom it is no secret for what is read there. A mirror says it for itself alone."""
        return maven_names.EVERYBODY if self.route(f"{url}/") == f"{url}/" else maven_names.THE_MIRROR

    # ---- core -----------------------------------------------------------------------------------------

    def request(self, method: str, url: str, payload=None, *, stable: bool = False,
                headers: dict | None = None, refresh: bool = False,
                digest: tuple[str, Callable[[bytes], object]] | None = None,
                cached_only: bool = False) -> tuple[int, bytes]:
        # Routed before the cache key is made, so a mirror's answers are cached and reported as the mirror's.
        meant, url = url, self.route(url)
        body = self._body(payload)
        path = self._path(method, url, body, headers, digest[0] if digest else None)
        not_sent, not_followed = (self._path(method, url, body, headers, why) for why in (NOT_SENT, NOT_FOLLOWED))
        # Offline nothing is sent, and what was held back once is judged again: see withholds().
        is_judged = not self.offline or self._is_marked(not_sent)
        record = outgoing.current()
        question = record.question(method, meant, url, payload, (headers or {}).get("Range"), not is_judged) if record else None
        if question and question.not_sent:
            self._mark(not_sent)
        if question and question.not_sent == outgoing.UNREADABLE:
            raise Withheld(coded("not-known-what-it-tells", "{url}: not asked, for it is not known what that would tell", url=meant))
        if question and question.not_sent:
            raise NotPublic(coded("not-known-to-be-public", "{name} is not known to be public, so it was not asked for", name=question.kept_in[0]))
        if question and question.kept_in:
            raise Withheld(coded("one-of-the-names-kept", "{name} is one of the names that are not sent out, so it was not asked for", name=question.kept_in[0]))
        if not record and is_judged and outgoing.Record().why_not(meant, outgoing.names_in(meant, payload) or (), url != meant):
            self._mark(not_sent)
            raise NotPublic(coded("it-names-what-is-not-public", "{url}: not asked, for what it names is not known to be public", url=meant))
        cached = self._load(path)
        ranged = "Range" in (headers or {}) and not digest
        # What a question is posted to is there: that it is not found is a failure, and says nothing of what was asked.
        answers = (200, 404) if method == "GET" else (200,)
        if cached and cached["status"] not in answers and not ranged:
            # Never stored now; an earlier version kept part of a body, or its digest, which reads as all of it.
            cached = None
        # "Not there" is stable only until it is published: a release the registry had not indexed yet would
        # otherwise stay unidentified for a month.
        lasting = stable and not (cached and cached["status"] == 404)
        max_age = STABLE_MAX_AGE if lasting else self.max_age_hours * 3600
        # One from the future was kept while the clock was wrong: how old it is, nobody can tell.
        if cached and (self.offline or cached_only or (not refresh and 0 <= time.time() - cached["fetched"] <= max_age)):
            self._note(url, cached["fetched"])
            if question:
                question.answered(cached["status"], outgoing.CACHE)
            return cached["status"], cached["body"]
        if cached_only and not self.offline:
            raise OfflineMiss(url)
        if self.offline and self._is_marked(not_followed):
            raise NotFollowed(coded("sent-on-to-a-public-service", "{asked}: sent on to a public service, which is not told names that are not known to be public",
                                    asked=f"{method} {url}"))
        if self.offline:
            with self._lock:
                self.offline_misses += 1
                self.offline_missed_hosts[urllib.parse.urlsplit(url).netloc] += 1
            raise OfflineMiss(url)
        sent = {"User-Agent": USER_AGENT, "Accept": "application/json, */*"}
        if body is not None:
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        try:
            status, content = self._send(method, url, body, sent, question)
        except NotFollowed:
            self._mark(not_followed)
            raise
        now = time.time()
        if digest and status == 200:
            try:
                content = json.dumps(digest[1](content)).encode()
            except ValueError as error:
                raise NetError(f"{method} {url}: {error}") from None
        # Part of a body that was asked for whole, or for a digest of it, is not kept in its place.
        if status in answers or status == 206 and ranged:
            self._store(path, {"url": url, "status": status, "fetched": now,
                               "body": base64.b64encode(content).decode()})
            self._note(url, now)
            if question:
                question.answered(status)
            return status, content
        raise NetError(f"{method} {url}: HTTP {status}", status, content[:1000])

    @staticmethod
    def _body(payload) -> bytes | None:
        return None if payload is None else json.dumps(payload, sort_keys=True).encode()

    def _path(self, method: str, url: str, body: bytes | None, headers: dict | None,
              digest: str | None = None) -> Path:
        # A byte range is a different answer from the same URL; other headers do not change the answer.
        span = (headers or {}).get("Range")
        material = (f"{method} {url}\n" + (f"Range: {span}\n" if span else "")
                    + (f"Digest: {digest}\n" if digest else ""))
        key = hashlib.sha256(material.encode() + (body or b"")).hexdigest()
        return self.cache_dir / key[:2] / f"{key}.json"

    def _send(self, method, url, body, headers, question: outgoing.Question | None) -> tuple[int, bytes]:
        name = urllib.parse.urlsplit(url).hostname or ""
        with self._lock:
            host = self._hosts.setdefault(name, _Host(name, HOST_CONCURRENCY.get(name, 16)))
        request, attempts = hash((method, url, body)), 0
        while True:
            was_down = host.down
            alone = self._wait_for_turn(host, request, f"{method} {url}")
            if was_down and not alone:
                attempts = 0        # it is back
            try:
                with nullcontext() if alone else host.turns:
                    if host.down and not alone:
                        continue        # since this one stood in line
                    sent = self.clock()
                    outcome = self._attempt(host, method, url, body, headers, alone, question)
                attempts += 1
                if isinstance(outcome, tuple):
                    self._answered(host)
                    return outcome
                if self._failed(host, outcome, request, attempts, sent, alone):
                    raise NetError(f"{method} {url}: {outcome.why} after {attempts} attempt{'' if attempts == 1 else 's'}")
            finally:
                if alone:
                    with self._lock:
                        asking, host.asking = host.asking, None
                    asking.set()
            if not host.down:
                # Exponential backoff spanning about a minute: long enough to ride out a brief network drop
                # instead of losing a scan that has already been running for many minutes.
                self.sleep(outcome.pause if outcome.pause is not None else 2 ** min(attempts, self.retries) + random.random())

    def _attempt(self, host: _Host, method, url, body, headers, alone: bool,
                 question: outgoing.Question | None) -> tuple[int, bytes] | _Failure:
        def tell(why):
            with self._lock:
                told, self.on_unreachable = self.on_unreachable, None
                host.was_told = host.was_told or told is not None
            if told:
                why = getattr(why, "reason", why)
                told(host.name, getattr(why, "strerror", None) or str(why) or type(why).__name__)
        since = host.silent.since
        _request.tell = tell
        _request.quick = alone or self._silent_hosts(host) or since is not None and self.clock() - since >= SILENT_FOR
        if question:
            if not outgoing.current().goes_out(question):
                raise NetError(f"{method} {url}: not sent, for the scan has ended")
            def led_to(address):
                if not outgoing.current().follows(question, address):
                    self._answered(host)
                    raise NotFollowed(coded("sent-on-to-a-host", "{asked}: sent on to {host}, which is not told names that are not known to be public",
                                            asked=f"{method} {url}", host=urllib.parse.urlsplit(address).hostname))
            _request.led_to = led_to
        try:
            status, content, response_headers = self.transport(method, url, body, headers)
        except (http.client.InvalidURL, ValueError) as error:
            # Coordinates come from the files scanned: one with a space or a control character makes a URL
            # no server can be asked for, and asking again does not change that.
            if question:
                question.attempts -= 1
            raise NetError(f"{method} {url}: {error}") from None
        except OSError as error:
            tell(error)
            return _Failure(repr(error), is_silent=True)
        except http.client.HTTPException as error:
            # A body cut short of its Content-Length (IncompleteRead) is a dropped connection like any other, but of
            # a host that is there.
            return _Failure(repr(error))
        finally:
            _request.tell, _request.quick, _request.led_to = None, False, None
        return _Failure(f"HTTP {status}", pause=_retry_after(response_headers)) if status in RETRY_STATUSES else (status, content)

    def _wait_for_turn(self, host: _Host, request: int, what: str) -> bool:
        """Returns when the request can be sent to its host. True: as the single one that finds out whether the host answers
        again. NetError when it is not sent, for the host does not answer."""
        while True:
            with self._lock:
                if not host.down:
                    return False
                asking, pause = host.asking, host.ask_at - self.clock()
                if not asking:
                    if pause <= 0 or host.told_by_one and request not in host.down.requests:
                        host.asking = threading.Event()
                        return True
                    if not host.is_waited_for(self._heard):
                        raise NetError(coded("host-does-not-answer", "{asked}: {host} does not answer ({why})", asked=what, host=host.name, why=str(host.why)))
            if asking:
                asking.wait()
            else:
                self.sleep(pause)

    def tell_if_nobody_answered(self):
        """For the end of a scan, which one host may be all it had to ask."""
        if self._hosts and self._heard is None and self.on_no_answer:
            told, self.on_no_answer = self.on_no_answer, None
            told(True)

    def _silent_hosts(self, besides: _Host | None = None) -> int:
        """How many hosts tell that nothing can be reached."""
        now = self.clock()
        return sum(host is not besides and host.is_silent(now, self._heard) for host in list(self._hosts.values()))

    def _answered(self, host: _Host):
        with self._lock:
            became = "back" if host.down and host.asked else "reached" if host.was_told else None
            had_no_network, host.was_told = self._silent_hosts(), False
            self._heard = now = self.clock()
            host.served, host.down, host.asked = True, None, 0
            host.silent, host.busy = _Trouble(now), _Trouble(now)
            if had_no_network:
                for other in self._hosts.values():
                    other.ask_at = min(other.ask_at, now)
        if became and self.on_change:
            self.on_change(host.name, became)

    def _failed(self, host: _Host, failure: _Failure, request: int, attempts: int, sent: float, alone: bool) -> bool:
        """Notes a failed attempt. Returns whether the request is not to be made again."""
        became = tell_of_none = None
        with self._lock:
            now = self.clock()
            host.why = failure.why
            if not failure.is_silent:
                self._heard, host.silent = now, _Trouble(now)
            trouble = host.silent if failure.is_silent else host.busy
            for one in {id(trouble): trouble, id(host.busy): host.busy}.values():
                if one.since is None:
                    one.since, one.noticed = max(sent, one.not_before), now
                one.failures += 1
                one.requests.add(request)
            lasting = now - trouble.since >= (SILENT_FOR if failure.is_silent or host.served else BUSY_FOR)
            done = attempts >= self.retries or failure.is_silent and lasting and attempts >= SEVERAL
            if alone:
                host.told_by_one = host.told_by_one and trouble is host.down and len(trouble.requests) < 2
                host.down, host.asked = trouble, host.asked + 1
                host.ask_at = now + PAUSES[min(host.asked, len(PAUSES)) - 1]
                done = not host.is_waited_for(self._heard)
                if host.asked == (len(PAUSES) + 1 if host.will_answer(trouble, self._heard) else 1):
                    became = "given up"
                elif host.asked == 1:
                    became = "waited for"
            elif host.down:
                done = False        # another one found that meanwhile, and what is to be done its turn tells
            elif failure.is_silent and trouble.failures + (silent := self._silent_hosts(host)) > 2 and silent:
                # Two hosts that do not answer say as much as asking this one twice.
                host.down, host.asked, host.ask_at, host.told_by_one = trouble, len(PAUSES) + 1, now + PAUSES[0], False
                became, done = "given up", True
            elif done and lasting and (len(trouble.requests) > 1 or failure.is_silent and host.will_answer(trouble, self._heard)):
                host.down, host.asked, host.ask_at, host.told_by_one = trouble, 0, now, len(trouble.requests) < 2
                done = not host.will_answer(trouble, self._heard)
            asked = [one for one in self._hosts.values() if one.served or one.busy.since is not None]
            if became == "given up" and self._heard is None and len(asked) > 1 and self._silent_hosts() == len(asked):
                tell_of_none, self.on_no_answer = self.on_no_answer, None
        if became and self.on_change:
            self.on_change(host.name, became)
        if tell_of_none:
            tell_of_none(False)
        return done

    def _load(self, path: Path):
        try:
            record = json.loads(path.read_text("utf-8"))
            if not isinstance(record, dict) or type(record.get("status")) is not int \
                    or type(record.get("fetched")) not in (int, float) or not isinstance(record.get("body"), str):
                return None
            # Even an offline hit needs a timestamp that provenance can report.
            datetime.fromtimestamp(record["fetched"], timezone.utc)
            record["body"] = base64.b64decode(record["body"], validate=True)
            return record
        except (OSError, ValueError, OverflowError, RecursionError):
            return None

    def _mark(self, path: Path) -> None:
        if path not in self._marked and not self.offline:
            self._marked.add(path)
            self._store(path, {"url": "", "status": 0, "fetched": time.time(), "body": ""})

    def _is_marked(self, path: Path) -> bool:
        return self._load(path) is not None

    def _store(self, path: Path, record: dict):
        temporary = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        # A cache that cannot be written (read-only directory, full disk) costs the next scan a request, not
        # this one its answer.
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(json.dumps(record), "utf-8")
        except OSError:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
            return
        # Windows refuses to replace a file that is open, as when two jars ask the same URL at once and one reads
        # the answer the other is storing. The answer is in hand either way: try a few times, then leave the
        # cache as it is.
        for attempt in range(STORE_ATTEMPTS):
            try:
                os.replace(temporary, path)
                return
            except PermissionError:
                self.sleep(0.01 * (attempt + 1))
        temporary.unlink(missing_ok=True)

    def _note(self, url: str, epoch: float):
        host = urllib.parse.urlsplit(url).hostname or url
        with self._lock:
            span = self.fetched.setdefault(host, [epoch, epoch])
            span[0], span[1] = min(span[0], epoch), max(span[1], epoch)


def _retry_after(headers: dict) -> float | None:
    value = next((v for k, v in headers.items() if k.lower() == "retry-after"), None)
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return min(seconds, 60.0) if math.isfinite(seconds) and seconds >= 0 else None
