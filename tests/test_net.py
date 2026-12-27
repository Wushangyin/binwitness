"""The real transport: name lookups bounded by the request timeout."""
import http.client
import http.server
import json
import socket
import threading
import time
import urllib.error

import pytest

from binwitness import net

from helpers import ScriptedTransport


@pytest.fixture(autouse=True)
def fresh_addresses():
    net._addresses.clear()
    yield
    net._addresses.clear()


def test_a_name_lookup_that_never_answers_gives_up_at_the_deadline():
    released = threading.Event()

    def stuck(host, port, *args):
        released.wait(5)
        return []

    started = time.monotonic()
    with pytest.raises(TimeoutError, match="name lookup of mirror.example got no answer"):
        net.resolve("mirror.example", 443, timeout=0.2, lookup=stuck)
    assert time.monotonic() - started < 2
    released.set()


def test_addresses_are_looked_up_once_then_reused():
    calls = []

    def lookup(host, port, *args):
        calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    assert net.resolve("a.example", 443, lookup=lookup) == net.resolve("a.example", 443, lookup=lookup)
    assert calls == ["a.example"]


def test_a_failed_lookup_is_not_remembered():
    def missing(host, port, *args):
        raise socket.gaierror("no such host")

    with pytest.raises(socket.gaierror):
        net.resolve("gone.example", 443, lookup=missing)
    assert ("gone.example", 443) not in net._addresses


def test_a_connection_gets_less_time_than_a_reply(monkeypatch):
    """A lost handshake is retried after CONNECT_TIMEOUT; the answer still gets the full request timeout."""
    asked = []

    class Connection:
        def settimeout(self, value):
            asked.append(("reply", value))

    def create_connection(target, timeout, source_address=None):
        asked.append(("connect", timeout))
        return Connection()

    monkeypatch.setattr(net.socket, "create_connection", create_connection)
    net._addresses[("a.example", 443)] = (time.monotonic(), [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                                                              ("192.0.2.1", 443))])
    net._connect(("a.example", 443), 30)
    assert asked == [("connect", net.CONNECT_TIMEOUT), ("reply", 30)]


class Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *args):
        pass


def test_requests_go_through_the_bounded_lookup():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hello)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        status, body, _ = net.urllib_transport("GET", f"http://localhost:{port}/", None, {})
        assert (status, body) == (200, b"hello")
        assert ("localhost", port) in net._addresses
    finally:
        server.shutdown()


def answering(method, url, body, headers):
    return 200, b"answer", {}


def test_an_answer_whose_cache_file_cannot_be_replaced_is_still_returned_and_stored_once_it_can(tmp_path, monkeypatch):
    refusals, replace = [2], net.os.replace

    def refusing(source, target):
        if refusals[0]:
            refusals[0] -= 1
            raise PermissionError(13, "Access is denied")
        replace(source, target)
    monkeypatch.setattr(net.os, "replace", refusing)
    fetcher = net.Net(cache_dir=tmp_path, transport=answering, sleep=lambda s: None)
    assert fetcher.get("https://repo.example/a.sha1", stable=True) == b"answer"
    assert [path.suffix for path in tmp_path.rglob("*.*")] == [".json"]


def test_an_answer_whose_cache_file_is_never_replaced_is_returned_and_leaves_no_temporary(tmp_path, monkeypatch):
    def refusing(source, target):
        raise PermissionError(13, "Access is denied")
    monkeypatch.setattr(net.os, "replace", refusing)
    fetcher = net.Net(cache_dir=tmp_path, transport=answering, sleep=lambda s: None)
    assert fetcher.get("https://repo.example/a.sha1", stable=True) == b"answer"
    assert not [path for path in tmp_path.rglob("*") if path.is_file()]


def test_a_body_cut_short_is_asked_for_again(tmp_path):
    calls = []

    def cut_once(method, url, body, headers):
        calls.append(url)
        if len(calls) == 1:
            raise http.client.IncompleteRead(b"12345", 95)
        return 200, b'{"ok": true}', {}

    client = net.Net(cache_dir=tmp_path, transport=cut_once, sleep=lambda seconds: None)
    assert client.get_json("https://example.test/a") == {"ok": True}
    assert len(calls) == 2


def test_a_body_that_is_always_cut_short_is_a_failed_lookup(tmp_path):
    def cut(method, url, body, headers):
        raise http.client.IncompleteRead(b"12345", 95)

    client = net.Net(cache_dir=tmp_path, transport=cut, sleep=lambda seconds: None)
    with pytest.raises(net.NetError):
        client.get("https://example.test/a")


def test_a_url_no_server_can_be_asked_for_is_a_failed_lookup_not_retried(tmp_path):
    calls = []

    def refusing(method, url, body, headers):
        calls.append(url)
        raise http.client.InvalidURL("URL can't contain control characters")

    client = net.Net(cache_dir=tmp_path, transport=refusing, sleep=lambda seconds: None)
    with pytest.raises(net.NetError):
        client.get("https://example.test/g/a/1.0 x/a-1.0 x.jar.sha1")
    assert len(calls) == 1


def test_not_found_is_remembered_no_longer_than_other_answers_even_when_stable(tmp_path, monkeypatch):
    answers = [(404, b"", {}), (200, b'{"v": 1}', {})]
    client = net.Net(cache_dir=tmp_path, transport=lambda *request: answers.pop(0), sleep=lambda seconds: None)
    assert client.get_json("https://example.test/a", stable=True) is None
    assert client.get_json("https://example.test/a", stable=True) is None and len(answers) == 1
    later = time.time() + client.max_age_hours * 3600 + 60
    monkeypatch.setattr(net.time, "time", lambda: later)
    assert client.get_json("https://example.test/a", stable=True) == {"v": 1}
    # What was found stays for the stable period.
    monkeypatch.setattr(net.time, "time", lambda: later + 20 * 24 * 3600)
    assert client.get_json("https://example.test/a", stable=True) == {"v": 1}


def test_that_nothing_is_found_where_a_question_is_posted_is_not_taken_from_the_cache(tmp_path):
    """An earlier version kept it."""
    client = net.Net(cache_dir=tmp_path, transport=ScriptedTransport({"/query": {"vulns": []}}), sleep=lambda seconds: None)
    url, asked = "https://example.test/query", {"package": "a"}
    client._store(client._path("POST", url, client._body(asked), None), {"url": url, "status": 404, "fetched": time.time(), "body": ""})
    assert client.post_json(url, asked) == {"vulns": []}


def test_an_answer_from_the_future_is_asked_for_again(tmp_path, monkeypatch):
    """Kept while the clock was wrong, it would be taken for a new one until that time comes."""
    answers, now = [(200, b'{"v": 1}', {}), (200, b'{"v": 2}', {})], time.time()
    client = net.Net(cache_dir=tmp_path, transport=lambda *request: answers.pop(0), sleep=lambda seconds: None)
    monkeypatch.setattr(net.time, "time", lambda: now + 9e7)
    assert client.get_json("https://example.test/a") == {"v": 1}
    monkeypatch.setattr(net.time, "time", lambda: now)
    assert [client.get_json("https://example.test/a") for _ in range(2)] == [{"v": 2}] * 2


def test_a_success_that_is_not_json_is_a_failed_lookup_and_is_not_kept(tmp_path):
    answers = [(200, b"<html>sign in</html>", {}), (200, b'{"v": 1}', {})]
    client = net.Net(cache_dir=tmp_path, transport=lambda *request: answers.pop(0), sleep=lambda seconds: None)
    with pytest.raises(net.NetError):
        client.get_json("https://example.test/a", stable=True)
    assert client.get_json("https://example.test/a", stable=True) == {"v": 1}


def test_an_answer_is_returned_when_the_cache_cannot_be_written(tmp_path):
    blocked = tmp_path / "cache"
    blocked.write_text("a file where the cache directory should be")
    client = net.Net(cache_dir=blocked, transport=answering, sleep=lambda seconds: None)
    assert client.get("https://example.test/a") is not None


@pytest.mark.parametrize("value", ["-5", "NaN", "Infinity", "-Infinity"])
def test_invalid_retry_after_uses_backoff(tmp_path, value):
    waits = []
    answers = [(429, b"", {"Retry-After": value}), (200, b"ok", {})]
    client = net.Net(cache_dir=tmp_path, transport=lambda *args: answers.pop(0), sleep=waits.append)
    assert client.get("https://example.test/retry") == b"ok"
    assert len(waits) == 1 and 2 <= waits[0] < 3


@pytest.mark.parametrize("record", [
    [1], {"status": 200}, {"status": "200", "fetched": 9999999999, "body": ""},
    {"status": True, "fetched": 9999999999, "body": ""},
    {"status": 200, "fetched": "now", "body": ""}, {"status": 200, "fetched": False, "body": ""},
    {"status": 200, "fetched": 9999999999, "body": []},
    {"status": 200, "fetched": 9999999999, "body": "!!!!"},
    {"status": 200, "fetched": 9999999999, "body": "bad"},
])
def test_malformed_cache_is_a_miss(tmp_path, record):
    client = net.Net(cache_dir=tmp_path, offline=True, transport=answering)
    url = "https://example.test/cached"
    path = client._path("GET", url, None, {})
    path.parent.mkdir()
    path.write_text(json.dumps(record), "utf-8")
    with pytest.raises(net.OfflineMiss):
        client.get(url)
    client.offline = False
    assert client.get(url) == b"answer"


def test_connect_passes_timeout_to_resolver(monkeypatch):
    def resolve(host, port, timeout=net.REQUEST_TIMEOUT):
        assert timeout == 8
        raise TimeoutError("no answer")

    monkeypatch.setattr(net, "resolve", resolve)
    with pytest.raises(TimeoutError, match="no answer"):
        net._connect(("search.maven.org", 443), timeout=8)


def test_a_part_of_what_was_asked_for_whole_is_a_failed_lookup(tmp_path):
    asking = net.Net(cache_dir=tmp_path, transport=ScriptedTransport({"": (206, b"<project/>")}), sleep=lambda s: None)
    with pytest.raises(net.NetError, match="206"):
        asking.get("https://example.org/a.pom")
    assert asking.get("https://example.org/a.jar", headers={"Range": "bytes=0-9"}) == b"<project/>"


def test_the_first_connection_that_is_not_made_is_told_once(tmp_path):
    told, tried = [], []

    def nowhere(method, url, body, headers):
        tried.append(url)
        raise urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))
    asking = net.Net(cache_dir=tmp_path, transport=nowhere, sleep=lambda s: None, on_unreachable=lambda *what: told.append((*what, len(tried))))
    for host in ("a.example", "b.example"):
        with pytest.raises(net.NetError, match="after 6 attempts"):
            asking.get(f"https://{host}/x")
    assert told == [("a.example", "Name or service not known", 1)] and len(tried) == 12


@pytest.mark.parametrize("answer", [(503, b""), (404, b""), http.client.InvalidURL("no host given"), http.client.IncompleteRead(b"part")])
def test_an_answer_of_any_kind_is_no_failed_connection(tmp_path, answer):
    def transport(method, url, body, headers):
        if isinstance(answer, Exception):
            raise answer
        return *answer, {}
    told = []
    asking = net.Net(cache_dir=tmp_path, transport=transport, sleep=lambda s: None, on_unreachable=lambda *what: told.append(what))
    try:
        asking.get("https://a.example/x")
    except net.NetError:
        pass
    assert told == []


def test_the_first_of_a_host_s_addresses_that_does_not_answer_is_told_at_once(tmp_path, monkeypatch):
    """Eight addresses, each given ten seconds: the request itself fails after more than a minute."""
    tried, told = [], []

    def dropped(target, timeout, source_address=None):
        tried.append(target)
        raise TimeoutError("timed out")
    monkeypatch.setattr(net, "resolve", lambda *_: [(None, None, None, "", (f"192.0.2.{n}", 443)) for n in range(8)])
    monkeypatch.setattr(net.socket, "create_connection", dropped)
    asking = net.Net(cache_dir=tmp_path, retries=1, on_unreachable=lambda *what: told.append((*what, len(tried))))
    with pytest.raises(net.NetError):
        asking.get("https://a.example/x")
    assert told == [("a.example", "timed out", 1)] and len(tried) == 8


def test_a_name_lookup_without_an_answer_is_told_before_its_deadline(tmp_path, monkeypatch):
    released, told = threading.Event(), []
    monkeypatch.setattr(net, "CONNECT_TIMEOUT", 0.05)
    monkeypatch.setattr(net.socket, "getaddrinfo", lambda *_: released.wait(5) and [])

    def transport(method, url, body, headers):
        # Told while the lookup still waits: only then is it let go.
        net.resolve("a.example", 443, timeout=5, lookup=net.socket.getaddrinfo)
        return 200, b"{}", {}
    asking = net.Net(cache_dir=tmp_path, transport=transport, on_unreachable=lambda *what: (told.append(what), released.set()))
    asking.get("https://a.example/x")
    assert told == [("a.example", "no answer to the name lookup")]


def test_what_is_told_of_one_request_is_not_told_of_the_next_in_its_thread(tmp_path):
    """The connections of sync and of other tools have nobody to tell."""
    asking = net.Net(cache_dir=tmp_path, transport=ScriptedTransport({"": {}}), on_unreachable=lambda *_: pytest.fail("told"))
    asking.get("https://a.example/x")
    net._not_connected("elsewhere")
