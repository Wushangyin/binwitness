import io
import threading

import pytest

from binwitness import progress
from binwitness.progress import MB, Bar, Lines


class Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture(autouse=True)
def not_in_ci(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("TERM", "xterm")


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = 1000.0

        def monotonic(self):
            return self.now

        def sleep(self, seconds):
            threading.Event().wait(3600)    # the drawing in between is left to the test
    clock = Clock()
    monkeypatch.setattr(progress, "time", clock)
    return clock


def screen(text: str) -> list[str]:
    """The lines a terminal shows after ``text``."""
    lines, line, at = [], [], 0
    for char in text:
        if char == "\n":
            lines.append("".join(line).rstrip())
            line, at = [], 0
        elif char == "\r":
            at = 0
        else:
            line[at:at + 1] = [char]
            at += 1
    return lines + (["".join(line).rstrip()] if line else [])


def test_elsewhere_than_on_a_terminal_every_tenth_is_a_line():
    out = io.StringIO()
    log = progress.to(out)
    with log.work("osv-maven") as work:
        for done in range(0, 11):
            work(done * MB // 2, 10 * MB)
        work(10 * MB, 10 * MB)
    assert out.getvalue().splitlines() == ["osv-maven: 0 of 10 MB", "osv-maven: 1 of 10 MB", "osv-maven: 2 of 10 MB",
                                           "osv-maven: 3 of 10 MB", "osv-maven: 4 of 10 MB", "osv-maven: 5 of 10 MB",
                                           "osv-maven: 10 of 10 MB"]
    assert "\r" not in out.getvalue()


def test_elsewhere_parts_are_told_of_by_their_names_and_what_is_no_download_once():
    said = []
    log = progress.of(said.append)
    with log.work("nvd", parts=2) as work:
        work.part("2025")(MB, MB)
        work.part("2026")(3 * MB, 3 * MB)
    with log.work("nvd", "years", doing="storing the records") as work:
        work(1, 2)
        work(2, 2)
    with log.work("fixes", "commits fetched") as work:
        work(40, 80)
    assert said == ["2025: 1 of 1 MB", "2026: 3 of 3 MB", "nvd: storing the records", "fixes: 40 of 80 commits fetched"]
    assert progress.of(log) is log


def test_a_bar_has_the_share_the_size_the_speed_and_the_time_left(clock):
    out = Terminal()
    log = progress.to(out)
    assert isinstance(log, Bar)
    with log.work("osv-npm") as work:
        work(20 * MB, 100 * MB)     # a download resumed: what was there is no speed
        assert "0 KB/s" in Bar.line(work, 100)
        clock.now += 4
        work(40 * MB, 100 * MB)
        assert Bar.line(work, 110) == ("osv-npm: downloading  [############------------------]   40%   40 of 100 MB    "
                                       "5.0 MB/s   0:12 left")
        clock.now += 60             # nothing arrives any more
        assert "0 KB/s" in Bar.line(work, 110) or "0.3 MB/s" in Bar.line(work, 110)
        clock.now += 10
        Bar.line(work, 110)
        clock.now += 10
        assert "  0 KB/s" in Bar.line(work, 110) and "left" not in Bar.line(work, 110)
        work(100 * MB, 100 * MB)
    assert screen(out.getvalue())[-1].startswith("osv-npm: downloading") and "100%" in screen(out.getvalue())[-1]
    assert screen(out.getvalue())[-1].endswith("in 1:24") and out.getvalue().endswith("\n")


@pytest.mark.parametrize("width", range(20, 131, 5))
def test_a_line_never_fills_the_window_and_keeps_the_share_and_the_speed(clock, width):
    work = Lines(lambda message: None).work("maven-hashes: Central additions #812")
    work(0, 1234 * MB)
    Bar.line(work, width)
    clock.now += 2
    work(500 * MB, 1234 * MB)
    line = Bar.line(work, width)
    assert len(line) <= width and " 40%" in line and "250.0 MB/s" in line and line.isascii()


def test_a_message_in_between_stays_and_the_bar_goes_on_below_it(clock):
    out = Terminal()
    log = Bar(out)
    with pytest.raises(OSError), log.work("fixes", "commits fetched") as work:
        work(40, 80)
        log("fixes: one page could not be fetched")
        raise OSError
    log("done")
    shown = screen(out.getvalue())
    assert shown[0] == "fixes: one page could not be fetched" and shown[2] == "done" and len(shown) == 3
    assert shown[1].startswith("fixes: downloading  [############-------------]   50%  40 of 80 commits fetched")


def test_parts_that_run_side_by_side_share_one_bar(clock):
    work = Lines(lambda message: None).work("nvd", parts=4)
    work.part("a")(10 * MB, 10 * MB)
    work.part_over("a")
    work.part("b")(5 * MB, 10 * MB)
    line = Bar.line(work, 100)
    assert " 37%" in line and "15 MB" in line and " of " not in line      # how large the others are is not known yet
    work.part_over("c")                                                   # it was not published
    assert " 62%" in Bar.line(work, 100)


def test_a_terminal_that_is_gone_does_not_end_the_download(clock):
    out = Terminal()
    log = Bar(out)
    with log.work("kev") as work:
        out.close()
        work(1, 2)


def test_the_clock_moves_on_where_nothing_can_be_counted():
    drawn = threading.Event()

    class Watched(Terminal):
        def write(self, text):
            if "0:01" in text:
                drawn.set()
            return super().write(text)
    log = Bar(Watched())
    with log.work("osv-npm", doing="building the indexes"):
        assert drawn.wait(20)
    assert not [t for t in threading.enumerate() if t.name == "progress" and not t.daemon]


def test_calls_that_run_side_by_side_are_counted_as_they_end():
    said = []
    lines = progress.Lines(said.append)

    def answer(item):
        if item == 2:
            raise ValueError("no answer")
        return item * 10
    with lines.work("cvelist", "records fetched") as work:
        counted = work.counting(answer, 4)
        assert [counted(0), counted(1)] == [0, 10]
        with pytest.raises(ValueError):     # what failed is over too
            counted(2)
        assert counted(3) == 30
    assert said == [f"cvelist: {n} of 4 records fetched" for n in (1, 2, 3, 4)]


def test_a_step_of_a_scan_says_how_far_it_is_every_half_a_minute_and_nothing_when_it_is_over_sooner(clock):
    said = []
    step = progress.Step(said.append, lambda done: f"{done} of 7 done")
    double = step.counting(lambda number: number * 2)
    for number, seconds in enumerate((10, 10, 9, 1, 5, 30, 29)):
        clock.now += seconds
        assert double(number) == number * 2
    assert said == ["4 of 7 done", "6 of 7 done"]


def test_a_call_that_fails_is_one_that_is_over(clock):
    said = []
    step = progress.Step(said.append, lambda done: f"{done} done")
    clock.now += progress.SAID_EVERY
    with pytest.raises(ValueError):
        step.counting(int)("x")
    assert said == ["1 done"]


def test_a_ci_job_with_a_terminal_gets_lines(monkeypatch):
    monkeypatch.setenv("CI", "true")
    assert not isinstance(progress.to(Terminal()), Bar)


def test_a_download_within_another_step_leaves_the_bar_of_that_step(clock):
    out = Terminal()
    log = Bar(out)
    with log.work("nvd", "years", doing="storing the records") as years:
        years(3, 10)
        with log.work("nvdcve-2.0-2005") as again:      # it did not match its digest
            again(0, 2 * MB)
            again(2 * MB, 2 * MB)
        years(4, 10)
        log("a message")
        assert screen(out.getvalue())[-1].startswith("nvd: storing the records  [####")
        years(10, 10)
    shown = screen(out.getvalue())
    assert [line.split("  ")[0] for line in shown] == ["nvdcve-2.0-2005: downloading", "a message",
                                                       "nvd: storing the records"]
    assert "100%" in shown[-1]


def test_a_download_begun_again_from_the_start_counts_its_speed_from_there(clock):
    work = Lines(lambda message: None).work("maven-hashes")
    work(600 * MB, 1000 * MB)
    Bar.line(work, 100)
    clock.now += 1
    work(0, 500 * MB)           # the file is another one by now
    Bar.line(work, 100)
    clock.now += 2
    work(20 * MB, 500 * MB)
    assert "10.0 MB/s   0:48 left" in Bar.line(work, 100)
    clock.now += 48
    work(500 * MB, 500 * MB)
    assert "9.8 MB/s" in Bar.line(work, 100, over=True)


def test_what_was_there_before_does_not_shorten_the_time_left(clock):
    work = Lines(lambda message: None).work("nvd", parts=10)
    for year in range(8):
        work.part(str(year))(10 * MB, 10 * MB)      # an earlier sync had fetched these
        work.part_over(str(year))
    work.part("8")(0, 10 * MB)
    clock.now += 10
    work.part("8")(5 * MB, 10 * MB)
    assert " 85%" in Bar.line(work, 100) and "0:30 left" in Bar.line(work, 100)


@pytest.mark.parametrize("columns, drawn", [(12, 0), (12, 60), (30, 110), (1, 0)])
def test_nothing_drawn_is_wider_than_the_window(clock, monkeypatch, columns, drawn):
    monkeypatch.setattr(progress.os, "get_terminal_size", lambda fileno: progress.os.terminal_size((columns, 24)))
    monkeypatch.setattr(Terminal, "fileno", lambda self: 2)
    out = Terminal()
    log = Bar(out)
    log._drawn = drawn      # by a window that was wider then
    with log.work("maven-hashes: Central additions #812", doing="storing the records"):
        assert max(map(len, out.getvalue().split("\r"))) == max(1, columns - 1)
        assert out.getvalue().strip("\r").startswith("maven-hashes"[:max(1, columns - 1)])
