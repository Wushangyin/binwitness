"""Hosts that do not answer, or not all of the time: a clock that only moves when somebody waits, and threads that take turns."""
import heapq
import http.client
import itertools
import socket
import threading
import types
import urllib.error
from concurrent.futures import ThreadPoolExecutor

import pytest

from binwitness import net
from binwitness.net import Net, NetError

NO_NAME = urllib.error.URLError(socket.gaierror(-3, "Temporary failure in name resolution"))
REFUSED = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
SILENT, NO_CONNECTION = TimeoutError("The read operation timed out"), urllib.error.URLError(TimeoutError("timed out"))


class World:
    """Time stands still while a thread runs and goes on to the next one that wakes up when all wait."""

    def __init__(self, monkeypatch, tmp_path, answers, workers=8):
        self.now, self.awake, self.sleepers, self.order = 0.0, 0, [], itertools.count()
        self.lock = threading.Condition()
        self.answers, self.workers = answers, workers
        self.sent: list[tuple[float, str, bool]] = []
        self.told: list[tuple[float, str, str]] = []
        self.nobody: list[tuple[float, bool]] = []
        monkeypatch.setattr(net.random, "random", lambda: 0.5)
        world = self

        class Event(threading.Event):
            """The one that another request's outcome is waited for with."""
            def wait(self, timeout=None):
                while not self.is_set():
                    world.sleep(0.25)

        class Semaphore(threading.Semaphore):
            def __enter__(self):
                while not self.acquire(blocking=False):
                    world.sleep(0.25)
        monkeypatch.setattr(net, "threading", types.SimpleNamespace(**{**vars(threading), "Event": Event, "Semaphore": Semaphore}))
        self.net = Net(tmp_path / "cache", transport=self.transport, sleep=self.sleep, clock=lambda: self.now,
                       on_change=lambda host, what: self.told.append((self.now, host, what)),
                       on_no_answer=lambda at_the_end: self.nobody.append((self.now, at_the_end)))

    def sleep(self, seconds):
        with self.lock:
            until = self.now + max(seconds, 0)
            mine = (until, next(self.order))
            heapq.heappush(self.sleepers, mine)
            self.awake -= 1
            self._pass_time()
            while mine in self.sleepers:
                self.lock.wait()

    def _pass_time(self):
        if self.awake == 0 and self.sleepers:
            self.now = max(self.now, self.sleepers[0][0])
            heapq.heappop(self.sleepers)
            self.awake += 1
            self.lock.notify_all()

    def transport(self, method, url, body, headers):
        quick = net._is_quick()
        self.sent.append((self.now, url, quick))
        answer = self.answers(self.now, url)
        if answer in (SILENT, NO_CONNECTION):
            self.sleep((8 if answer is SILENT else 4) if quick else (30 if answer is SILENT else 10))
        if isinstance(answer, Exception):
            raise answer
        return answer if len(answer) == 3 else (*answer, {})

    def ask(self, *urls):
        """What each gives: its body or the error."""
        def one(url):
            try:
                return self.net.get(url)
            except NetError as error:
                return error
            finally:
                with self.lock:
                    self.awake -= 1
                    waiting = next(self.left, None)
                    if waiting is None:
                        self._pass_time()
                    else:
                        self.awake += 1
        self.left = iter(range(max(len(urls) - self.workers, 0)))
        self.awake = min(len(urls), self.workers)
        with ThreadPoolExecutor(self.workers) as pool:
            return list(pool.map(one, urls))

    def to(self, host):
        return [(round(at, 1), quick) for at, url, quick in self.sent if host in url]


@pytest.fixture
def world(monkeypatch, tmp_path):
    return lambda answers, **options: World(monkeypatch, tmp_path, answers, **options)


def urls(host, count):
    return [f"https://{host}/{number}" for number in range(count)]


def fine(url):
    return 200, url.encode()


@pytest.mark.parametrize("failure, longest", [(NO_NAME, 70), (REFUSED, 70), (NO_CONNECTION, 100), (SILENT, 110)])
def test_a_host_that_never_answers_is_given_up_after_about_a_minute(world, failure, longest):
    there = world(lambda now, url: failure)
    answers = there.ask(*urls("a.example", 300))
    assert all(isinstance(answer, NetError) for answer in answers) and 60 <= there.now < longest
    assert [(host, what) for _, host, what in there.told] == [("a.example", "given up")]
    assert there.now - there.told[0][0] <= 0.25 and len(there.sent) < 60
    assert "a.example does not answer" in str(answers[-1]) and not list(there.net.cache_dir.rglob("*.json"))
    # Of one host alone it is not known whether it is the network, until nothing more is to be asked.
    assert there.nobody == []
    there.net.tell_if_nobody_answered()
    assert there.nobody == [(there.now, True)]


@pytest.mark.parametrize("failure, longest", [(NO_NAME, 80), (REFUSED, 80), (NO_CONNECTION, 110), (SILENT, 130)])
def test_without_a_network_every_other_host_is_given_up_soon(world, failure, longest):
    """One request to each of them, one after the other, as for a delivery with a single library."""
    there = world(lambda now, url: failure)
    for host in "abcdef":
        [answer] = there.ask(f"https://{host}.example/1")
        assert isinstance(answer, NetError)
    assert there.now < longest
    # What to do without a network is said once, when none of several is waited for any more.
    assert len(there.nobody) == 1 and there.nobody[0][1] is False and 0 < there.nobody[0][0] <= there.now
    # That a single request got no answer is not enough for the first. The second is asked twice, and with two that are silent once is enough.
    assert [host for _, host, what in there.told] == [f"{host}.example" for host in "bcdef"]
    assert [len(there.to(f"{host}.example")) for host in "bcdef"] == [2, 1, 1, 1, 1]


def test_that_there_is_no_network_is_not_said_while_a_host_is_still_tried(world):
    def answers(now, url):
        if "unsent" not in url:
            return REFUSED
        there.sleep(50)
        return ValueError("no such URL")
    there = world(answers)
    # The first one keeps its thread for 50 seconds, so that the last host is asked for the first time shortly before the other is given up.
    there.ask("https://unsent.example/1", *urls("a.example", 7), "https://late.example/1")
    (first, *one), (second, *other) = there.told
    assert one == ["a.example", "given up"] and other == ["late.example", "given up"] and first < second
    assert there.nobody == [(second, False)]


def test_who_was_told_of_a_host_that_was_not_there_is_told_that_it_is(world):
    calls, said = itertools.count(), []
    there = world(lambda now, url: REFUSED if next(calls) % 2 == 0 else fine(url))
    there.net.on_unreachable = lambda host, why: said.append((host, why))
    there.ask("https://a.example/1")
    assert said == [("a.example", "Connection refused")]
    assert [(host, what) for _, host, what in there.told] == [("a.example", "reached")]
    # Of what nobody was told there is nothing to take back.
    there.ask("https://a.example/2"), there.ask("https://b.example/1")
    assert len(said) == len(there.told) == 1 and next(calls) == 6


def test_a_host_that_answers_shows_that_there_is_a_network(world):
    there = world(lambda now, url: fine(url) if "there" in url else REFUSED)
    there.ask(*urls("there.example", 3), *urls("a.example", 40), *urls("b.example", 40))
    assert {host for _, host, what in there.told if what == "given up"} == {"a.example", "b.example"} and there.nobody == []


def test_a_network_that_goes_away_during_the_scan_was_one(world):
    """Advice for a machine without a network would be wrong: a host has answered, and may again."""
    there = world(lambda now, url: fine(url) if now < 1 else REFUSED)
    there.ask(*urls("a.example", 3))
    there.now = 100
    there.ask(*urls("a.example", 40), *urls("b.example", 40))
    assert {host for _, host, what in there.told if what == "given up"} == {"a.example", "b.example"} and there.nobody == []
    there.net.tell_if_nobody_answered()
    assert there.nobody == []


@pytest.mark.parametrize("failure", [NO_NAME, NO_CONNECTION, SILENT, (503, b""), (429, b"", {"Retry-After": "20"})], ids=str)
@pytest.mark.parametrize("begins, lasts", [(20, 25), (20, 90), (20, 150)])
def test_an_interruption_loses_nothing(world, failure, begins, lasts):
    """Of a host that had answered before."""
    def answers(now, url):
        return failure if begins <= now < begins + lasts else (200, url.encode())
    there = world(answers)
    asked = [url for part in range(40) for url in urls(f"{'ab'[part % 2]}.example/{part}", 8)]
    served = there.transport

    def slowly(*request):
        there.sleep(1)
        return served(*request)
    there.net.transport = slowly
    assert there.ask(*asked) == [url.encode() for url in asked]
    assert there.now < begins + lasts + 120
    waited_for = {host: at for at, host, what in there.told if what == "waited for"}
    assert bool(waited_for) is (lasts > 60) or lasts == 90 and failure in (SILENT, (429, b"", {"Retry-After": "20"}))
    assert there.told == sorted(there.told) and [what for _, _, what in there.told].count("back") == len(waited_for)
    for host, since in waited_for.items():
        assert all(quick for at, url, quick in there.sent if host in url and since < at < begins + lasts)


def test_a_host_that_stays_away_is_not_waited_for_a_second_time(world):
    there = world(lambda now, url: fine(url) if now < 5 else NO_NAME)
    assert there.ask("https://a.example/first") == [b"https://a.example/first"]
    there.now = 5
    assert all(isinstance(answer, NetError) for answer in there.ask(*urls("a.example", 50)))
    assert 60 + 105 <= there.now - 5 < 60 + 105 + 15 and [what for _, _, what in there.told] == ["waited for", "given up"]
    before = there.now
    assert all(isinstance(answer, NetError) for answer in there.ask(*urls("a.example", 50))) and there.now == before


def test_it_is_asked_again_now_and_then(world):
    there = world(lambda now, url: fine(url) if now > 1000 else NO_NAME)
    there.ask(*urls("a.example", 20))
    given_up = there.now
    asked = []
    for later in (1, 14, 16, 30, 44, 47, 100, 108, 160, 169, 230):
        there.now = given_up + later
        before = len(there.sent)
        assert all(isinstance(answer, NetError) for answer in there.ask(*urls("a.example", 20)))
        asked.append(len(there.sent) - before)
    assert asked == [0, 0, 1, 0, 0, 1, 0, 1, 0, 1, 1]
    there.now = 1001
    assert there.ask(*urls("a.example", 20)) == [url.encode() for url in urls("a.example", 20)]
    assert [what for _, _, what in there.told] == ["given up", "back"]


def test_answers_from_one_host_say_that_there_is_a_network(world):
    """One that is blocked takes a minute; those asked after it get all their attempts."""
    there = world(lambda now, url: NO_NAME if "blocked" in url or "shaky" in url and now < 90 else fine(url))
    there.ask(*urls("blocked.example", 20))
    assert there.ask("https://good.example/1") == [b"https://good.example/1"]
    assert there.ask("https://shaky.example/1") == [b"https://shaky.example/1"]


def test_one_request_that_gets_no_answer_leaves_the_others_to_be_asked(world):
    """A firewall can be about one address of a host."""
    there = world(lambda now, url: SILENT if url.endswith("/bad") else fine(url))
    assert there.ask("https://a.example/1") == [b"https://a.example/1"]
    [answer] = there.ask("https://a.example/bad")
    assert isinstance(answer, NetError)
    assert there.ask(*urls("a.example", 5)) == [url.encode() for url in urls("a.example", 5)]
    # Beside others that are answered it takes what it always took.
    again = world(lambda now, url: NO_NAME if url.endswith("/bad") else fine(url))
    slow = again.transport
    again.net.transport = lambda *request: (again.sleep(4), slow(*request))[1]
    answers = again.ask("https://a.example/bad", *urls("a.example", 200))
    assert isinstance(answers[0], NetError) and "after 6 attempts" in str(answers[0])
    assert answers[1:] == [url.encode() for url in urls("a.example", 200)] and again.told == []


def test_a_host_that_is_only_ever_busy_is_given_up_later(world):
    there = world(lambda now, url: (503, b"") if "busy" in url else fine(url))
    answers = there.ask(*urls("busy.example", 300))
    assert all(isinstance(answer, NetError) for answer in answers) and 120 <= there.now < 200
    assert "HTTP 503" in str(answers[-1]) and there.told[0][1:] == ("busy.example", "given up")
    # There is a network all the same: the next host has all its time.
    assert there.ask("https://good.example/1") == [b"https://good.example/1"]


def test_a_host_that_was_only_ever_busy_is_not_waited_for_because_others_answered(world):
    there = world(lambda now, url: (503, b"") if "busy" in url else fine(url))
    there.ask(*urls("good.example", 3))
    answers = there.ask(*urls("busy.example", 300))
    assert all(isinstance(answer, NetError) for answer in answers) and there.now < 200


def test_only_of_a_host_that_is_silent_the_network_may_be_the_reason():
    host = net._Host("a.example", 1)
    host.silent.noticed = host.busy.noticed = 10.0
    assert host.will_answer(host.silent, 5.0) and not host.will_answer(host.busy, 5.0)
    host.served = True
    assert host.will_answer(host.busy, 5.0)


def test_now_and_then_busy_loses_nothing(world):
    calls = itertools.count()
    there = world(lambda now, url: (429, b"", {"Retry-After": "3"}) if next(calls) % 4 == 0 else fine(url))
    asked = urls("a.example", 300)
    assert there.ask(*asked) == [url.encode() for url in asked] and there.told == []


def test_not_found_is_an_answer(world):
    there = world(lambda now, url: (404, b"") if now > 40 else NO_NAME)
    assert there.ask(*urls("a.example", 30)) == [None] * 30 and there.told == []


@pytest.mark.parametrize("cut", [http.client.IncompleteRead(b"part"), net.CutShort("the answer broke off"), http.client.BadStatusLine("SSH-2.0")])
def test_a_host_whose_answers_break_off_is_there(world, cut):
    there = world(lambda now, url: cut)
    there.ask(*urls("a.example", 40))
    assert there.now >= 120


def test_a_request_that_cannot_be_made_does_not_keep_the_others_waiting(world):
    there = world(lambda now, url: http.client.InvalidURL("a space") if "%" in url else NO_NAME if now < 200 else fine(url))
    assert isinstance(there.ask(*urls("a.example", 8))[0], NetError)
    there.now = 201
    [refused, answer] = there.ask("https://a.example/%", "https://a.example/1")
    assert "a space" in str(refused) and answer == b"https://a.example/1"


@pytest.mark.parametrize("failure", [NO_NAME, NO_CONNECTION, SILENT], ids=str)
@pytest.mark.parametrize("lasts", [50, 90, 150])
@pytest.mark.parametrize("count", [1, 30])
def test_a_host_that_is_first_asked_in_an_interruption_is_waited_for_as_well(world, failure, lasts, count):
    """Another one had answered, so there was a network."""
    there = world(lambda now, url: failure if 5 <= now < 5 + lasts else fine(url))
    assert there.ask("https://a.example/1") == [b"https://a.example/1"]
    there.now = 5
    for host in ("b.example", "c.example"):
        assert there.ask(*urls(host, count)) == [url.encode() for url in urls(host, count)]
    assert there.now < 5 + lasts + 65


@pytest.mark.parametrize("failure, longest", [(NO_NAME, 180), (NO_CONNECTION, 220), (SILENT, 250)])
def test_a_network_that_does_not_come_back_is_waited_for_once(world, failure, longest):
    there = world(lambda now, url: fine(url) if now < 5 else failure)
    there.ask("https://a.example/1")
    there.now = 5
    for host in "bcdef":
        assert all(isinstance(answer, NetError) for answer in there.ask(*urls(f"{host}.example", 20)))
    assert there.now < 5 + longest
    assert [(host[0], what) for _, host, what in there.told] == [("b", "waited for"), *((host, "given up") for host in "bcdef")]


def test_a_host_that_is_blocked_while_others_answer_is_not_waited_for(world):
    there = world(lambda now, url: NO_NAME if "blocked" in url else fine(url))
    slow = there.transport
    there.net.transport = lambda *request: (there.sleep(4), slow(*request))[1]
    answers = there.ask(*[url for pair in zip(urls("blocked.example", 200), urls("good.example", 200)) for url in pair])
    assert answers[1::2] == [url.encode() for url in urls("good.example", 200)]
    assert all(isinstance(answer, NetError) for answer in answers[::2])
    assert [(host, what) for _, host, what in there.told] == [("blocked.example", "given up")] and there.told[0][0] < 90


def test_the_minute_begins_with_the_last_answer(world):
    """And not when a request was sent that others overtook."""
    there = world(lambda now, url: SILENT if url.endswith("/slow") else fine(url) if now < 29 else NO_CONNECTION)
    served = there.transport
    there.net.transport = lambda *request: (there.sleep(0 if request[1].endswith("/slow") else 1), served(*request))[1]
    there.ask("https://a.example/slow", *urls("a.example", 400))
    assert there.told[0][2] == "waited for" and there.told[0][0] >= 29 + 60


@pytest.mark.parametrize("later", [61, 70, 85])
def test_two_hosts_are_waited_for_side_by_side(world, later):
    """That one is being waited for does not say that the other is to be given up."""
    def answers(now, url):
        return http.client.InvalidURL("a space") if "%" in url else NO_NAME if 5 <= now < 125 else fine(url)
    there = world(answers, workers=2)
    assert there.ask("https://a.example/1") == [b"https://a.example/1"]
    there.now = 5
    sent = there.transport
    there.net.transport = lambda *request: (there.sleep(later if "%" in request[1] else 0), sent(*request))[1]
    b, _, c = there.ask("https://b.example/1", "https://d.example/%", "https://c.example/1")
    assert (b, c) == (b"https://b.example/1", b"https://c.example/1")


def test_a_request_has_all_its_attempts_once_the_host_is_back(world):
    seen = set()

    def answers(now, url):
        if 5 <= now < 80:
            return NO_NAME
        if now < 80 or url in seen or url.endswith("/0"):
            return fine(url)
        seen.add(url)
        return 503, b""
    there = world(answers)
    assert there.ask("https://a.example/0") == [b"https://a.example/0"]
    there.now = 5
    assert there.ask(*urls("a.example", 8)) == [url.encode() for url in urls("a.example", 8)] and len(seen) == 7


def test_requests_that_stood_in_line_are_not_sent_to_a_host_that_is_down(world):
    there = world(lambda now, url: SILENT)
    there.ask(*urls("search.maven.org", 8))         # two at a time
    [(given_up, _, what)] = there.told
    assert what == "given up" and all(at < given_up for at, _, _ in there.sent)


def test_when_one_host_is_back_the_others_are_asked_at_once(world):
    there = world(lambda now, url: fine(url) if now > 200 else NO_NAME)
    there.ask(*urls("b.example", 8))
    there.now = 195
    there.ask(*urls("c.example", 8))
    there.now = 201
    assert isinstance(there.ask("https://c.example/1")[0], NetError)
    assert there.ask("https://b.example/1") == [b"https://b.example/1"]
    assert there.ask("https://c.example/1") == [b"https://c.example/1"]


def test_two_requests_that_a_host_has_no_answer_for_do_not_speak_for_the_others(world):
    there = world(lambda now, url: (503, b"") if url.endswith("/bad") else fine(url))
    sent = there.transport
    there.net.transport = lambda *request: (there.sleep(2), sent(*request))[1]
    good = urls("a.example", 600)
    answers = there.ask("https://a.example/1/bad", "https://a.example/2/bad", *good[:300], "https://a.example/3/bad", *good[300:])
    assert [answer for answer in answers if isinstance(answer, bytes)] == [url.encode() for url in good] and len(answers) == 603
    assert there.told == []


def test_a_host_that_is_now_silent_and_now_busy_is_there(world):
    number = itertools.count()
    there = world(lambda now, url: NO_NAME if next(number) % 2 else (503, b""))
    there.ask(*urls("a.example", 40))
    assert there.told[0][2] == "given up" and there.told[0][0] >= 120


def test_that_a_host_is_busy_says_that_there_is_a_network(world):
    begins = []

    def answers(now, url):
        if "shaky" in url:
            begins.append(now)
            return NO_NAME if now < begins[0] + 20 else fine(url)
        return NO_NAME if "blocked" in url else (503, b"")
    there = world(answers)
    there.ask(*urls("blocked.example", 20))
    there.ask("https://busy.example/1")
    assert there.ask("https://shaky.example/1") == [b"https://shaky.example/1"]
