"""What in a program's source decides the meaning of one of its lines: the function or the member that it is part of, the types
around that by their heads, and the imports it names. Changes in another function are none of the line's; any in its own may be,
as a condition further up decides whether it is reached at all."""
from __future__ import annotations

import bisect
import hashlib
import re

LONGEST = 1 << 20       # characters: what is longer is made by a tool, and takes too long to read

_WORDS = r"""|(?P<word>[\w$\x80-\U0010ffff]+)"""
_SPACE = r"""(?P<space>\s+)"""
_REST = r"""|(?P<open>[({\[])|(?P<close>[)}\]])|(?P<other>.)"""
_SLASHES = r"""|(?P<comment>//[^\n]*|/\*.*?(?:\*/|\Z))"""
_TRIPLE = r"""|(?P<text>\"\"\".*?(?:\"\"\"|\Z)|"""
_DOUBLE = r""""(?:[^"\\\n]|\\.)*\""""
_SINGLE = r"""|'(?:[^'\\\n]|\\.)*'"""
_CHARACTER = r"""|'(?:[^'\\\n]|\\[^\n][^'\n]*)'"""
_REGULAR = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*")
_TOKENS = {
    "java": _SPACE + _SLASHES + _TRIPLE + _DOUBLE + _CHARACTER + ")" + _WORDS + _REST,
    "lines": _SPACE + _SLASHES + _TRIPLE + _DOUBLE + _CHARACTER + r"|`[^`]*`)" + _WORDS + _REST,
    "groovy": _SPACE + _SLASHES + _TRIPLE + r"'''.*?(?:'''|\Z)|" + _DOUBLE + _SINGLE + ")" + _WORDS + _REST,
    "script": _SPACE + _SLASHES + "|(?P<text>" + _DOUBLE + _SINGLE + ")" + _WORDS + r"|(?P<template>`)" + _REST,
    "python": _SPACE + r"|(?P<comment>#[^\n]*)" + _TRIPLE + r"'''.*?(?:'''|\Z)|" + _DOUBLE + _SINGLE + ")" + _WORDS + _REST,
}
_TOKENS = {style: re.compile(tokens, re.DOTALL) for style, tokens in _TOKENS.items()}
_STYLES = {"java": "java", "cs": "java", "kt": "lines", "kts": "lines", "scala": "lines", "go": "lines", "groovy": "groovy",
           "gradle": "groovy", "py": "python", "pyw": "python",
           **dict.fromkeys(("js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts"), "script")}
_TYPE = re.compile(r"(?:^|\s)(?:class|interface|enum|struct|trait|object|namespace|record|extension|annotation)\s+[\w$]")
_GOES_ON = frozenset({"else", "elif", "except", "catch", "finally", "from", "as", "extends", "implements", "with", "where", "throws"})
_GOES_ON_IN_PYTHON = frozenset({"else", "elif", "except", "finally"})
_INDENT = re.compile(r"[ \t]*")
_ANNOTATED = re.compile(r"@[\w.$]+(?:\s*\(.*\))?", re.DOTALL)
_IMPORT = re.compile(r"(?:import|using|from)\b|(?:(?:const|let|var)\s)?[\w$\s{},:]+=\s*(?:await\s+)?(?:require|import)\s*\(")
_BEFORE_REGULAR = frozenset("(,=:[!&|?{};+-*%<>~^") | {"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do"}


class Unreadable(Exception):
    """The source does not have the form that its language gives it."""


def style_of(name: str) -> str | None:
    return _STYLES.get(name.rpartition("/")[2].rpartition(".")[2])


class Source:
    """The lines of a program, each by the statement of the file or the member of a type that it is part of."""

    def __init__(self, lines: list[str], style: str):
        self.lines, self.style = lines, style
        self.source = "\n".join(lines)
        if len(self.source) > LONGEST:
            raise Unreadable
        self.offsets = [0]
        for line in lines:
            self.offsets.append(self.offsets[-1] + len(line) + 1)
        self.kinds: list[str] = []
        self.texts: list[str] = []
        self.starts: list[int] = []
        self.pair: dict[int, int] = {}          # an opening bracket -> the one that closes it
        self._tokens()
        self._memo: dict = {}

    def _tokens(self):
        pattern, source, at = _TOKENS[self.style], self.source, 0
        waiting, before = [], ""
        while at < len(source):
            token = pattern.match(source, at)
            kind, text = token.lastgroup, token[0]
            if kind == "template":
                text = source[at:self._template(at)]
                kind = "text"
            elif text == "/" and self.style in ("script", "groovy") and (not before or before in _BEFORE_REGULAR) \
                    and (regular := _REGULAR.match(source, at)):
                kind, text = "text", regular[0]
            elif text == '"' or text == "'" and self.style == "java":
                raise Unreadable            # a text that does not end on its line, as C# has them
            if kind == "open":
                waiting.append(len(self.kinds))
            elif kind == "close":
                if not waiting or self.texts[waiting[-1]] + text not in ("()", "[]", "{}"):
                    raise Unreadable
                self.pair[waiting.pop()] = len(self.kinds)
            if kind not in ("space", "comment"):
                before = text
            self.kinds.append(kind)
            self.texts.append(text)
            self.starts.append(at)
            at += len(text)
        if waiting:
            raise Unreadable

    def _template(self, at: int) -> int:
        """Where a text between backquotes ends, with the expressions and the texts in it."""
        source, waiting = self.source, ["`"]
        at += 1
        while waiting:
            if at >= len(source):
                raise Unreadable
            char = source[at]
            if char == "\\":
                at += 1
            elif waiting[-1] == "`":
                if char == "`":
                    waiting.pop()
                elif source.startswith("${", at):
                    waiting.append("{")
                    at += 1
            elif char in "`{":
                waiting.append(char)
            elif char == "}":
                waiting.pop()
            at += 1
        return at

    # ---- the statements of a file, and the members of a type

    def _units(self, first: int, after: int) -> list[tuple[int, int]]:
        """The tokens first..after as statements, each by its first and the one after its last."""
        if (first, after) not in self._memo:
            self._memo[first, after] = list((self._logical if self.style == "python" else self._braced)(first, after))
        return self._memo[first, after]

    def _braced(self, first: int, after: int):
        start, at, last = None, first, ""
        while at < after:
            kind, text = self.kinds[at], self.texts[at]
            if kind in ("space", "comment"):
                if start is not None and self.style != "java" and "\n" in text and self._ends(start, at, last, after):
                    yield start, at
                    start = None
                at += 1
                continue
            if start is None:
                start = at
            at = self.pair[at] + 1 if kind == "open" else at + 1
            last = text if kind != "open" else self.texts[at - 1]
            if text == ";" or text == "{" and not self._goes_on(start, at, after):
                yield start, at
                start = None
        if start is not None:
            yield start, after

    def _next(self, at: int, after: int) -> str:
        while at < after and self.kinds[at] in ("space", "comment"):
            at += 1
        return self.texts[at] if at < after else ""

    def _goes_on(self, start: int, at: int, after: int) -> bool:
        following = self._next(at, after)
        return following in _GOES_ON or following == "while" and self.texts[start] == "do" or following[:1] in (
            tuple(")],.;([=?:+-*/%&|<>") if self.style in ("script", "groovy") else tuple(")],.;=?:"))

    def _ends(self, start: int, at: int, last: str, after: int) -> bool:
        """Whether a statement is over at the end of a line, in a language that does not say so."""
        following = self._next(at, after)
        if last[-1:] in tuple("=,.:?&|<>+-*/%!~^") or last in ("else", "do") or following in _GOES_ON \
                or following[:1] in tuple(".?:=&|+*/%<>,)]}{") or self.style == "script" and following[:1] in ("(", "["):
            return False
        while at < after and self.kinds[at] in ("space", "comment"):
            at += 1
        if at < after and self._column(at) > self._column(start):       # the body of a condition, or of a function without braces
            return False
        return self.texts[start] != "@" or not _ANNOTATED.fullmatch(self._plain(start, at))

    def _column(self, token: int) -> int:
        """How deep the line of a token is."""
        begin = self.source.rfind("\n", 0, self.starts[token]) + 1
        return len(_INDENT.match(self.source, begin)[0].expandtabs())

    def _logical(self, first: int, after: int):
        """Python's statements, each with the lines that are deeper than its first."""
        begun, depth, start, joined, at = [], None, None, False, first
        fresh = first == 0 or self.kinds[first] == "space"
        while at < after:
            kind, text = self.kinds[at], self.texts[at]
            if kind == "space":
                fresh = fresh or "\n" in text and not joined
                joined = False
            elif kind != "comment":
                joined = text == "\\"
                if fresh:
                    column = self.starts[at] - self.source.rfind("\n", 0, self.starts[at]) - 1
                    depth = column if depth is None else depth
                    if column < depth:
                        depth = column
                    if column == depth and text not in _GOES_ON_IN_PYTHON and not (start is not None and self._decorates(start, at)):
                        if start is not None:
                            begun.append((start, at))
                        start = at
                fresh = False
                if kind == "open":
                    at = self.pair[at]
            at += 1
        if start is not None:
            begun.append((start, after))
        return begun

    def _decorates(self, start: int, at: int) -> bool:
        """Whether there is nothing but decorators so far."""
        return all(line.startswith("@") for line in self._statements(start, at))

    def _statements(self, start: int, at: int) -> list[str]:
        """The logical lines of Python, without what brackets hold."""
        found, line, token = [], "", start
        while token < at:
            kind, text = self.kinds[token], self.texts[token]
            if kind == "space" and "\n" in text:
                found.append(line)
                line = ""
            elif kind != "comment":
                line += text
            token = self.pair[token] + 1 if kind == "open" else token + 1
        return [one for one in (*found, line) if one.strip()]

    def _body(self, start: int, after: int) -> tuple[int, int] | None:
        """The tokens in the body of a type; None for anything else."""
        at, head = start, []
        while at < after:
            kind, text = self.kinds[at], self.texts[at]
            if self.style == "python" and text == ":" or text == "{":
                told = " ".join(head)
                if not _TYPE.search(told) or "=" in head or (self.style == "python" and "class" not in head):
                    return None
                if text == ":":
                    return at + 1, after
                return at + 1, self.pair[at]
            if kind == "word" or text == "=":
                head.append(text)
            at = self.pair[at] + 1 if kind == "open" else at + 1
        return None

    # ---- what decides the meaning of a line

    def around(self, at: int) -> list:
        line = self.lines[at]
        first = self.offsets[at] + len(line) - len(line.lstrip())
        after = self.offsets[at] + len(line.rstrip())
        if first >= after:
            return []
        begun = self._token(first)
        # The line may begin in a comment, or in a text of several lines.
        state = self.kinds[begun] if self.starts[begun] < first or self.kinds[begun] == "comment" else None
        above, bounds = [], (0, len(self.kinds))
        while True:
            units = self._units(*bounds)
            units = units[bisect.bisect_right(units, first, key=lambda unit: self._start(unit[1])):
                          bisect.bisect_left(units, after, key=lambda unit: self.starts[unit[0]])]
            body = self._body(*units[0]) if len(units) == 1 else None
            if body is None or first <= self.starts[body[0] - 1] or after > self._start(body[1]):
                break
            above.append(self._digest(units[0][0], body[0]))
            bounds = body
        told = []
        for unit in units:
            body = self._body(*unit)
            head = body is not None and after <= self._start(body[0])
            told.append(self._digest(unit[0], body[0] if head else unit[1]))
        return [state, above, told, self._imports(line)]

    def _token(self, position: int) -> int:
        return max(bisect.bisect_right(self.starts, position) - 1, 0)

    def _start(self, token: int) -> int:
        return self.starts[token] if token < len(self.starts) else len(self.source)

    def _imports(self, line: str) -> list[str]:
        """The statements at the top that bring in a name of the line."""
        def read():
            found = []
            for unit in self._units(0, len(self.kinds)):
                told = self._plain(unit[0], min(unit[1], unit[0] + 200))
                if _IMPORT.match(told):
                    found.append((told, set(re.findall(r"[\w$]+", told))))
            return found
        if "imports" not in self._memo:
            self._memo["imports"] = read()
        words = set(re.findall(r"[A-Za-z_$][\w$]*", line)) - {"import", "from", "require", "const", "let", "var", "as", "static", "using"}
        return sorted(told for told, names in self._memo["imports"] if names & words)

    def _digest(self, first: int, after: int) -> str:
        if ("digest", first, after) not in self._memo:
            told = self._plain(first, after).encode("utf-8", "surrogatepass")
            self._memo["digest", first, after] = hashlib.sha256(told).hexdigest()
        return self._memo["digest", first, after]

    def _plain(self, first: int, after: int) -> str:
        """The code with one space or one line break for several, and without the comments that begin a line. One behind code
        counts: what looks like it may be part of a pattern or of a text that was not recognised."""
        if ("plain", first, after) not in self._memo:
            told, gap, begin = [], "", 0
            base = self.starts[first] - self.source.rfind("\n", 0, self.starts[first]) - 1 if first < after else 0
            for at in range(first, after):
                kind, text = self.kinds[at], self.texts[at]
                if kind == "space" or kind == "comment" and (gap == "\n" or not told):
                    if "\n" in text:
                        gap = "\n"
                        begin = len(text) - text.rfind("\n") - 1 if kind == "space" else begin
                    else:
                        gap = gap or " " * (kind == "space")
                else:
                    if told and gap:
                        told.append(f"\n{begin - base}|" if gap == "\n" and self.style == "python" else gap)
                    told.append(text)
                    gap = ""
            self._memo["plain", first, after] = "".join(told)
        return self._memo["plain", first, after]
