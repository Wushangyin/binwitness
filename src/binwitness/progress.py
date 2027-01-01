"""What a long download tells while it runs: on a terminal one line, drawn over, with a bar, the speed and the time left;
elsewhere (a file, a pipe, CI) a line at every tenth, as nothing there can be drawn over."""
from __future__ import annotations

import os
import sys
import threading
import time
from collections import deque
from collections.abc import Callable

from binwitness.wording import visible

MB = 1 << 20
REDRAW = 0.2            # seconds between two drawings; the clock and the speed move on also when nothing arrives
SPEED_OVER = 5.0        # seconds the speed is taken over
WIDEST_BAR = 30
NARROWEST_BAR = 8
SAID_EVERY = 30.0       # seconds without a word from a step of a scan


class Work:
    """One thing that takes a while, of one part or of ``parts`` that run side by side. ``unit``: "MB", for what is
    counted in bytes, or what the things counted are called. ``doing``: what is done, when it is not a download.
    ``over``: called when it is over, with whether it was done."""

    def __init__(self, label: str, unit: str, parts: int, doing: str,
                 moved: Callable[[Work, str, int, int | None], None], over: Callable[[Work, bool], None]):
        self.label, self.unit, self.parts, self.doing = label, unit, parts, doing
        self.began = time.monotonic()
        self.reached: dict[str, tuple[int, int | None]] = {}
        self.first: dict[str, int] = {}     # what a part began with: a download resumed has that already
        self.finished: set[str] = set()
        self.seen: deque[tuple[float, int]] = deque()
        self._lock = threading.Lock()
        self._moved, self._over = moved, over

    def __call__(self, done: int, total: int | None = None, part: str = ""):
        with self._lock:
            if self.unit != "MB":
                self.first[part] = 0
            elif done < self.first.setdefault(part, done):
                # The file changed on the server, and what was held of it is fetched again.
                self.first[part] = done
                self.seen.clear()
            self.reached[part] = (done, total)
        self._moved(self, part, done, total)

    def part(self, name: str) -> Callable[[int, int | None], None]:
        return lambda done, total=None: self(done, total, name)

    def counting(self, function: Callable, total: int) -> Callable:
        """``function``, with every call of it that is over told as one more done of ``total``."""
        calls, lock = [0], threading.Lock()

        def counted(item):
            try:
                return function(item)
            finally:
                with lock:
                    calls[0] += 1
                    self(calls[0], total)
        return counted

    def part_over(self, name: str):
        with self._lock:
            self.finished.add(name)

    def __enter__(self) -> Work:
        return self

    def __exit__(self, kind, *_):
        self._over(self, kind is None)

    def state(self, now: float) -> tuple[int, int | None, float | None, float, float | None]:
        """(done, of how many when that is known, the share done, speed per second, seconds left when that can be told)."""
        with self._lock:
            done = sum(d for d, _ in self.reached.values())
            fetched = done - sum(self.first.values())
            known = len(self.reached) == self.parts and all(t for _, t in self.reached.values())
            total = sum(t or 0 for _, t in self.reached.values()) if known else None
            shares = [1.0 if name in self.finished else min(1.0, self.reached[name][0] / self.reached[name][1])
                      for name in self.finished | self.reached.keys()
                      if name in self.finished or self.reached[name][1]]
            share = min(1.0, done / total) if total else sum(shares) / self.parts if shares else None
            held = sum(self.first[name] / self.reached[name][1] if name in self.reached and self.reached[name][1] else
                       float(name not in self.reached) for name in self.finished | self.reached.keys()) / self.parts
            self.seen.append((now, fetched))
            while len(self.seen) > 2 and now - self.seen[1][0] >= SPEED_OVER:
                self.seen.popleft()
            before, had = self.seen[0]
            speed = max(0.0, (fetched - had) / (now - before)) if now - before > 0 else 0.0
        left = None
        if total and speed:
            left = max(0, total - done) / speed
        elif self.parts > 1 and share and share > held and now - self.began > SPEED_OVER:
            left = (now - self.began) * (1 - share) / (share - held)
        return done, total, share, speed, left


class Lines:
    """Progress as lines of their own, given to ``log``."""

    def __init__(self, log: Callable[[str], None]):
        self.log = log
        self._tenths: dict[tuple[int, str], int] = {}
        self._lock = threading.Lock()

    def __call__(self, message: str):
        self.log(message)

    def work(self, label: str, unit: str = "MB", parts: int = 1, doing: str = "") -> Work:
        if doing:
            self(f"{label}: {doing}")
        return Work(label, unit, parts, doing, self._moved, self._over)

    def _moved(self, work: Work, part: str, done: int, total: int | None):
        # What is not a download has been told of by a line of its own.
        if not total or work.doing:
            return
        tenth = done * 10 // total
        with self._lock:
            if tenth <= self._tenths.get((id(work), part), -1):
                return
            self._tenths[id(work), part] = tenth
        label = part or work.label
        self(f"{label}: {done / MB:.0f} of {total / MB:.0f} MB" if work.unit == "MB" else
             f"{label}: {done} of {total} {work.unit}")

    def _over(self, work: Work, done: bool):
        with self._lock:
            for key in [key for key in self._tenths if key[0] == id(work)]:
                del self._tenths[key]


class Bar(Lines):
    """Progress as one line of a terminal, drawn over. It is drawn with a carriage return and ASCII only: an older Windows
    console knows no control sequences, and a Chinese one draws block characters two cells wide."""

    def __init__(self, stream):
        super().__init__(self._say)
        self.stream = stream
        self._screen = threading.RLock()
        self._under_way: list[Work] = []    # the last one is drawn: one may start another before it is over
        self._drawn = 0         # cells of the line last drawn, which the next one has to cover

    def work(self, label: str, unit: str = "MB", parts: int = 1, doing: str = "") -> Work:
        work = Work(label, unit, parts, doing, lambda *_: None, self._over)
        with self._screen:
            self._under_way.append(work)
            self._draw(work)
        threading.Thread(target=self._keep_drawing, args=(work,), name="progress", daemon=True).start()
        return work

    def _say(self, message: str):
        message = visible(message)
        with self._screen:
            blank = " " * min(self._drawn, self._width())
            self._write(f"\r{blank}\r{message}\n" if blank else message + "\n")
            self._drawn = 0
            if self._under_way:
                self._draw(self._under_way[-1])

    def _keep_drawing(self, work: Work):
        while True:
            time.sleep(REDRAW)
            with self._screen:
                if work not in self._under_way:
                    return
                if self._under_way[-1] is work:
                    self._draw(work)

    def _over(self, work: Work, done: bool):
        with self._screen:
            if work in self._under_way:
                self._under_way.remove(work)
                self._draw(work, over=done)
                self._write("\n")
                self._drawn = 0

    def _write(self, text: str):
        try:
            self.stream.write(text)
            self.stream.flush()
        except (OSError, ValueError):
            pass        # the terminal is gone: that is no reason to give up the download

    def _draw(self, work: Work, over: bool = False):
        width = self._width()
        line = self.line(work, width, over)
        self._write("\r" + line.ljust(min(self._drawn, width)))
        self._drawn = len(line)

    def _width(self) -> int:
        try:
            columns = os.get_terminal_size(self.stream.fileno()).columns
        except (OSError, ValueError, AttributeError):
            columns = 0
        # The last cell stays free: some consoles go on to the next line once it is filled.
        return max(1, (columns or 80) - 1)

    @staticmethod
    def line(work: Work, width: int, over: bool = False) -> str:
        now = time.monotonic()
        done, total, share, speed, left = work.state(now)
        taken = now - work.began
        if over:
            share, left = 1.0 if share is not None else None, None
            speed = max(0, done - sum(work.first.values())) / taken if taken > 0 else 0.0
        size = ""
        if work.unit == "MB":
            size = (f"{_mb(done, total).rjust(len(_mb(total, total)))} of {_mb(total, total)} MB" if total
                    else f"{_mb(done, done)} MB" if done else "")
        elif done or total:
            size = f"{done:>{len(str(total or done))}}{f' of {total}' if total else ''} {work.unit}"
        percent = "" if share is None else f"{int(share * 100):3}%"
        fast = _speed(speed).rjust(10) if work.unit == "MB" and work.reached else ""
        clock = f"in {_clock(taken)}" if over else f"{_clock(left)} left".rjust(10) if left is not None else (
            _clock(taken) if share is None else "")
        head = f"{work.label}: {work.doing or 'downloading'}"
        # What a narrow window has no room for goes in this order; the speed and the share stay longest.
        for parts in ((head, percent, size, fast, clock), (work.label, percent, size, fast, clock),
                      (work.label, percent, fast, clock), (work.label, percent, fast), (percent, fast)):
            text = "  ".join(part for part in parts if part)
            if len(text) <= width:
                break
        text = text or head
        room = min(WIDEST_BAR, width - len(text) - 4)
        if share is not None and room >= NARROWEST_BAR and text.startswith(parts[0]):
            filled = int(share * room)
            text = f"{parts[0]}  [{'#' * filled}{'-' * (room - filled)}]{text[len(parts[0]):]}"
        return text[:width]


class Step:
    """How far a step of a scan has come, for one that takes long: a line every half a minute, and none of one that is over
    sooner. ``said``: the line, by how much is done."""

    def __init__(self, log: Callable[[str], None], said: Callable[[int], str]):
        self._log, self._said = log, said
        self._done, self._last = 0, time.monotonic()
        self._lock = threading.Lock()

    def one_more(self):
        with self._lock:
            self._done += 1
            if time.monotonic() - self._last < SAID_EVERY:
                return
            self._last = time.monotonic()
            self._log(self._said(self._done))

    def counting(self, function: Callable) -> Callable:
        """``function``, with every call of it that is over counted."""
        def counted(item):
            try:
                return function(item)
            finally:
                self.one_more()
        return counted


def _mb(size: int, of: int) -> str:
    return f"{size / MB:.0f}" if of >= 10 * MB else f"{size / MB:.1f}"


def _speed(speed: float) -> str:
    return f"{speed / MB:.1f} MB/s" if speed >= MB else f"{speed / 1024:.0f} KB/s"


def _clock(seconds: float) -> str:
    minutes, seconds = divmod(int(seconds + 0.5), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours}:{minutes:02}:{seconds:02}" if hours else f"{minutes}:{seconds:02}"


def to(stream) -> Lines:
    """The progress for a stream such as sys.stderr."""
    try:
        # Some CI runners give their jobs a terminal, and keep every line drawn over in the log.
        terminal = stream.isatty() and os.environ.get("TERM") != "dumb" and not os.environ.get("CI")
    except (AttributeError, ValueError):
        terminal = False
    if terminal:
        return Bar(stream)
    return Lines(printed(stream))


def printed(stream) -> Callable[[str], None]:
    return lambda message: print(visible(message), file=stream, flush=True)


def of(log: Callable[[str], None]) -> Lines:
    return log if isinstance(log, Lines) else Lines(log)


def stderr() -> Lines:
    return to(sys.stderr)
