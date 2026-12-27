"""HTTP access with an on-disk cache, retries and an offline mode.

Every answer a scan relies on is cached with the time it was fetched, so a result can state how old its
vulnerability data is, a rerun the same day costs no network round-trips, and ``--offline`` can replay a
scan on a machine that has no internet access (copy the cache directory over).
"""
from __future__ import annotations

import base64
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
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple, NoReturn

from binwitness import __version__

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
# Whom to tell, in the thread that makes a connection, that one was not made. A host has several addresses, each tried
# for ten seconds: without a network it takes a minute and more until the request itself fails.
_waiting = threading.local()


def _not_connected(why: object):
    if tell := getattr(_waiting, "tell", None):
        tell(why)


class NetError(Exception):
    """The service could not be reached or kept failing after retries."""

    def __init__(self, message: object = "", status: int | None = None, answer: bytes = b""):
        super().__init__(message)
        self.status = status
        self.answer = answer        # what the service said to it, in its own words


class OfflineMiss(NetError):
    """Offline mode and the answer is not in the cache."""


class Kind(NamedTuple):
    """What a URL answers with. ``holds`` tells it, from the body or from the JSON document, from what else can come
    as a success: a proxy's sign-in page, the text of an error."""
    name: str
    holds: Callable[[object], bool]


Transport = Callable[[str, str, bytes | None, dict], tuple[int, bytes, dict]]


def map_parallel(function: Callable, items: Iterable, workers: int) -> list:
    """``ThreadPoolExecutor.map`` into a list, except that an interrupt does not wait for the queue: the pool's
    own exit would run every pending lookup, each up to a timeout and its retries, before Ctrl-C took effect."""
    pool = ThreadPoolExecutor(workers)
    try:
        return list(pool.map(function, items))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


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
    failure = None
    for *_, target in resolve(host, port, timeout):
        try:
            connection = socket.create_connection(target[:2], min(timeout, CONNECT_TIMEOUT), source_address)
        except OSError as error:
            failure = error
            _not_connected(error)
            continue
        connection.settimeout(timeout)
        return connection
    raise failure or OSError(f"no address for {host}")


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


_OPENER = urllib.request.build_opener(_HTTPHandler, _HTTPSHandler)


def open_url(request: urllib.request.Request, timeout: float = REQUEST_TIMEOUT):
    """``urllib.request.urlopen``, with the name lookup bounded by the timeout as well."""
    return _OPENER.open(request, timeout=timeout)


def urllib_transport(method: str, url: str, body: bytes | None, headers: dict) -> tuple[int, bytes, dict]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with open_url(request, HOST_TIMEOUT.get(request.host, REQUEST_TIMEOUT)) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, error.read() or b"", dict(error.headers or {})


def default_cache_dir() -> Path:
    if os.environ.get("BINWITNESS_CACHE"):
        return Path(os.environ["BINWITNESS_CACHE"])
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "binwitness"


STORE_ATTEMPTS = 5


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

    def __post_init__(self):
        self.cache_dir = Path(self.cache_dir)
        self._lock = threading.Lock()
        self._host_slots: dict[str, threading.Semaphore] = {}
        self.fetched: dict[str, list[float]] = {}  # host -> [oldest, newest] fetch time of answers used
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
        status, body = self.request("POST", url, payload, stable=stable)
        return None if status == 404 else self._json("POST", url, payload, None, body, kind)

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
        if not self.offline:
            self._path(method, self.route(url), self._body(payload), headers).unlink(missing_ok=True)
        raise NetError(f"{method} {self.route(url)}: the answer is not {expected}")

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

    # ---- core -----------------------------------------------------------------------------------------

    def request(self, method: str, url: str, payload=None, *, stable: bool = False,
                headers: dict | None = None, refresh: bool = False,
                digest: tuple[str, Callable[[bytes], object]] | None = None,
                cached_only: bool = False) -> tuple[int, bytes]:
        # Routed before the cache key is made, so a mirror's answers are cached and reported as the mirror's.
        url = self.route(url)
        body = self._body(payload)
        path = self._path(method, url, body, headers, digest[0] if digest else None)
        cached = self._load(path)
        ranged = "Range" in (headers or {}) and not digest
        if cached and cached["status"] not in (200, 404) and not ranged:
            # Never stored now; an earlier version kept part of a body, or its digest, which reads as all of it.
            cached = None
        # "Not there" is stable only until it is published: a release the registry had not indexed yet would
        # otherwise stay unidentified for a month.
        lasting = stable and not (cached and cached["status"] == 404)
        max_age = STABLE_MAX_AGE if lasting else self.max_age_hours * 3600
        # One from the future was kept while the clock was wrong: how old it is, nobody can tell.
        if cached and (self.offline or cached_only or (not refresh and 0 <= time.time() - cached["fetched"] <= max_age)):
            self._note(url, cached["fetched"])
            return cached["status"], cached["body"]
        if cached_only and not self.offline:
            raise OfflineMiss(url)
        if self.offline:
            with self._lock:
                self.offline_misses += 1
                self.offline_missed_hosts[urllib.parse.urlsplit(url).netloc] += 1
            raise OfflineMiss(url)
        sent = {"User-Agent": USER_AGENT, "Accept": "application/json, */*"}
        if body is not None:
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        status, content = self._send(method, url, body, sent)
        now = time.time()
        if digest and status == 200:
            try:
                content = json.dumps(digest[1](content)).encode()
            except ValueError as error:
                raise NetError(f"{method} {url}: {error}") from None
        # Part of a body that was asked for whole, or for a digest of it, is not kept in its place.
        if status in (200, 404) or status == 206 and ranged:
            self._store(path, {"url": url, "status": status, "fetched": now,
                               "body": base64.b64encode(content).decode()})
            self._note(url, now)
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

    def _send(self, method, url, body, headers):
        host = urllib.parse.urlsplit(url).hostname or ""
        with self._lock:
            slot = self._host_slots.setdefault(host, threading.Semaphore(HOST_CONCURRENCY.get(host, 16)))
        last = None

        def tell(why):
            with self._lock:
                told, self.on_unreachable = self.on_unreachable, None
            if told:
                why = getattr(why, "reason", why)
                told(host, getattr(why, "strerror", None) or str(why) or type(why).__name__)
        for attempt in range(self.retries):
            try:
                with slot:
                    _waiting.tell = tell
                    try:
                        status, content, response_headers = self.transport(method, url, body, headers)
                    finally:
                        _waiting.tell = None
                if status not in RETRY_STATUSES:
                    return status, content
                last = f"HTTP {status}"
                wait = _retry_after(response_headers)
            except (http.client.InvalidURL, ValueError) as error:
                # Coordinates come from the files scanned: one with a space or a control character makes a URL
                # no server can be asked for, and asking again does not change that.
                raise NetError(f"{method} {url}: {error}") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError,
                    http.client.HTTPException) as error:
                # HTTPException: a body cut short of its Content-Length (IncompleteRead) is a dropped
                # connection like any other.
                last, wait = repr(error), None
                if isinstance(error, OSError):
                    tell(error)
            if attempt + 1 < self.retries:
                # Exponential backoff spanning about a minute: long enough to ride out a brief network drop
                # instead of losing a scan that has already been running for many minutes.
                self.sleep(wait if wait is not None else 2 ** (attempt + 1) + random.random())
        raise NetError(f"{method} {url}: {last} after {self.retries} attempts")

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
