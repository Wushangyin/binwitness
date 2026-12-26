"""What in a text file decides the meaning of one of its lines, to tell whether a line cited once still says the same.

Lines before it may have come or gone; the key it belongs to, the block it stands in and what stands beside it there may not
have changed. Of a properties file that is the key with all its values, of YAML and JSON the path of keys with the item of a
list, of XML the elements around with what is directly in them, of a program the function or the member (source_context), of
notes and lists what the indentation shows. A file whose structure is not read, as of a shell script or a page, is compared as
a whole: it is never said that a line in it means the same when something else in the file has changed."""
from __future__ import annotations

import bisect
import functools
import hashlib
import json
import re
from collections.abc import Callable, Iterable

from . import source_context

LIKE_LINES_MAX = 20_000

_SECTION = re.compile(r"\s*\[.*\]\s*(?:[#;].*)?$")
_TAG = re.compile(r"""<(/?)([^\s/>!?"'=<]+)((?:[^<>"']|"[^"]*"|'[^']*')*)>""")
_JSON_TOKEN = re.compile(r"""(?P<skip>\s+|//[^\n]*|/\*.*?\*/)|(?P<text>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|[^\s{}\[\]:,"'/]+)"""
                         r"""|(?P<mark>[{}\[\]:,])|(?P<other>.)""", re.DOTALL)
_BLOCK_TEXT = re.compile(r"[|>][+\-\d]{0,2}\s*(?:\s#.*)?$")
_PLAIN = re.compile(r".*?(?=:(?:\s|$)|\s#|$)")
_PLAIN_IN_BRACES = re.compile(r"[^,\[\]{}]+?(?=:(?:[\s,\[\]{}]|$)|\s#|[,\[\]{}]|$)")
_PROPERTY = re.compile(r"((?:\\.|[^\\\s=:])*)")
_ESCAPED = re.compile(r"\\(?:u([0-9A-Fa-f]{4})|(.))", re.DOTALL)
# In a file of several documents: which of them it is, and when Spring reads it.
_OF_THE_DOCUMENT = (("kind",), ("metadata", "name"), ("metadata", "namespace"), ("spring", "profiles"),
                    ("spring", "config", "activate"))
_SPRING_FILE = re.compile(r"(?:^|/)(?:application|bootstrap)[^/]*\.(?:ya?ml|properties)$")
# Their lines are carried out one after the other, or are a mixture of several languages: that is not read here.
_PROGRAM = re.compile(r"\.(?:sh|bash|zsh|ksh|csh|bat|cmd|ps1|psm1|rb|pl|pm|php\d?|phtml|jspx?|jspf|tagx?|aspx?|ascx|cshtml|vue|svelte|ftlh?|vm"
                      r"|html?|xhtml|c|cc|cpp|cxx|h|hpp|rs|swift|lua|r|sql|m|dart|ex|exs|clj|erl|vb|fs|hocon|tf|mk|awk|sed)$"
                      r"|(?:^|/)(?:dockerfile|containerfile|makefile|jenkinsfile|(?:application|reference)\.conf)[^/]*$")
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)|(?:(?<=\s)|^)/\*.*?(?:\*/|\Z)", re.DOTALL)


def digest(*parts) -> str:
    # In ASCII, so that what is no valid text (a lone surrogate) has a digest too.
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode("ascii")).hexdigest()


class Unreadable(Exception):
    """The structure of the file is not one that is read here."""


class Layout:
    """The lines of a file, by what gives them their meaning. ``path`` tells the format; a line is given counted from 0."""

    def __init__(self, path: str, lines: list[str]):
        self.lines = lines
        self._name = path.lower().replace("\\", "/")
        self._around: dict[int, str | None] = {}

    @functools.cached_property
    def whole(self) -> str:
        return digest(self.lines)

    @functools.cached_property
    def _reader(self):
        name, lines = self._name, self.lines
        try:
            if "meta-inf/services/" in name or name.endswith(".imports"):
                return _Entries()
            if name.endswith((".properties", ".factories", ".env")):
                return _Properties(lines, bool(_SPRING_FILE.search(name)))
            if name.endswith(".toml"):
                return _Tables(lines)
            if name.endswith((".ini", ".cfg", ".conf", ".cnf")) and any(map(_SECTION.match, lines)):
                return _Sections(lines)
            if name.endswith((".xml", ".xsd", ".wsdl", ".xslt", ".xsl")) or "".join(lines[:1]).lstrip("\ufeff \t").startswith("<?xml"):
                return _Elements(lines)
            if name.endswith(".json"):
                return _Members(lines)
            if name.endswith((".yml", ".yaml")):
                return _Keys(lines, bool(_SPRING_FILE.search(name)))
            if style := source_context.style_of(name):
                return source_context.Source(lines, style)
            return _Blocks(lines, name)
        except (Unreadable, source_context.Unreadable):
            return None

    def kept(self, at: int) -> dict:
        """By which ``holds`` finds the line again: digests of it, of what is around it (None if that cannot be read) and of
        the file, and how many lines of the file have the first two."""
        line, around = digest(self._text(at)), self._around_of(at)
        return {"line": line, "around": around, "times": self._times(line, around), "whole": self.whole}

    def place(self, at: int) -> list[str]:
        """What tells a line from others, and from itself with another meaning."""
        return [digest(self._text(at)), self._around_of(at) or self.whole]

    def holds(self, was: dict) -> str:
        """Whether a line that was ``kept`` is here: "same", "elsewhere" for only in another place, "gone", or "unknown"."""
        if was["whole"] == self.whole:
            return "same"
        like = self._like.get(was["line"], ())
        if not like:
            return "gone"
        if was["around"] is None or self._reader is None or len(like) > LIKE_LINES_MAX:
            return "unknown"
        return "same" if self._times(was["line"], was["around"]) >= was["times"] else "elsewhere"

    @functools.cached_property
    def _like(self) -> dict[str, list[int]]:
        found: dict[str, list[int]] = {}
        for at in range(len(self.lines)):
            found.setdefault(digest(self._text(at)), []).append(at)
        return found

    def _times(self, line: str, around: str | None) -> int:
        like = self._like[line]
        return sum(self._around_of(at) == around for at in like) if around is not None and len(like) <= LIKE_LINES_MAX else 1

    def _around_of(self, at: int) -> str | None:
        if at not in self._around:
            self._around[at] = None if self._reader is None else digest(self._reader.around(at))
        return self._around[at]

    def _text(self, at: int) -> str:
        """Of JSON without the comma that only says that more follows."""
        return re.sub(r",(\s*)$", r"\1", self.lines[at]) if self._name.endswith(".json") else self.lines[at]


class _Memo:
    def __init__(self):
        self._made: dict = {}

    def once(self, key, make: Callable):
        if key not in self._made:
            self._made[key] = make()
        return self._made[key]

    def beside(self, key, members: list[int], tell: Callable[[int], object], own: int | None) -> list[str] | None:
        """Of several that set the same: digests of those before and of those after the one it is of, as the last one counts."""
        if len(members) == 1 and own == members[0]:
            return None

        def read():
            told = [digest(tell(member)) for member in members]
            before, after = [""], [""]
            for one in told:
                before.append(digest(before[-1], one))
            for one in reversed(told):
                after.append(digest(after[-1], one))
            return {member: (before[n], after[len(told) - n - 1]) for n, member in enumerate(members)} | {None: (before[-1], "")}
        return list(self.once(("beside", key), read)[own])


class _Entries:
    """A file in which each line stands for itself."""

    @staticmethod
    def around(_at: int) -> list:
        return []


def _relaxed(key: str) -> tuple[str, ...]:
    """The parts of a key as Spring binds it: my.main-key[0], my.mainKey[0] and MY.MAIN_KEY[0] are one."""
    if key.startswith("["):
        return (key,)
    return tuple(part if part.startswith("[") else re.sub("[-_]", "", part).lower() for part in key.replace("[", ".[").split(".") if part)


def _of_the_document(path: tuple[str, ...], valued: bool) -> bool:
    return any(path[:len(told)] == told or valued and told[:len(path)] == path for told in _OF_THE_DOCUMENT)


# ---- properties, and files with sections -----------------------------------------------------------------

class _Properties(_Memo):
    """The logical lines, each of one line or of several that a backslash joins."""

    def __init__(self, lines: list[str], spring: bool):
        super().__init__()
        self.of: list[int] = []                                     # line -> its logical line
        self.logical: list[tuple[str, tuple | None, int]] = []      # text, key, document
        self.same: dict[tuple, list[int]] = {}
        self.about: dict[int, list[str]] = {}
        at = document = 0
        while at < len(lines):
            first, text = at, lines[at].lstrip()
            key = None
            if not text or text[0] in "#!":
                document += text.rstrip() in ("#---", "!---")
            else:
                while (len(text) - len(text.rstrip("\\"))) % 2 and at + 1 < len(lines):
                    at += 1
                    text = text[:-1] + lines[at].lstrip()
                named = _ESCAPED.sub(lambda m: chr(int(m[1], 16)) if m[1] else m[2], _PROPERTY.match(text.removeprefix("export "))[1])
                bound = _relaxed(named)
                key = bound if spring else (named,)
                self.same.setdefault(key, []).append(len(self.logical))
                if _of_the_document(bound, False):
                    self.about.setdefault(document, []).append(text)
            self.logical.append((text, key, document))
            self.of += [len(self.logical) - 1] * (at + 1 - first)
            at += 1

    def around(self, at: int) -> list:
        number = self.of[at]
        text, key, document = self.logical[number]
        return [] if key is None else [text, self.about.get(document), self.beside(key, self.same[key], self._tell, number)]

    def _tell(self, number: int) -> list:
        text, _, document = self.logical[number]
        return [text, self.about.get(document)]


class _Sections(_Memo):
    """Settings under the headers of their sections, a deeper line going on with the value before it."""

    def __init__(self, lines: list[str]):
        super().__init__()
        self.section: list[str | None] = []                 # line -> the name of its section
        self.start: list[int | None] = []                   # line -> the first line of its setting; None for a comment
        self.settings: dict[int, list[str]] = {}
        self.same: dict[tuple, list[int]] = {}
        section, setting, depth = None, None, 0
        for at, line in enumerate(lines):
            bare, indent = line.strip(), len(line.expandtabs()) - len(line.expandtabs().lstrip())
            start = None
            if _SECTION.match(line) and not (setting is not None and indent > depth):
                section, setting, start = re.sub(r"\s*[#;][^\]]*$", "", bare), None, at
            elif bare and bare[0] not in "#;":
                if setting is None or indent <= depth:
                    setting, depth = at, indent
                    self.same.setdefault((section, re.split(r"\s*[=:]\s*", bare, maxsplit=1)[0].lower()), []).append(at)
                self.settings.setdefault(setting, []).append(bare)
                start = setting
            self.section.append(section)
            self.start.append(start)

    def around(self, at: int) -> list:
        section, start = self.section[at], self.start[at]
        if start is None:
            return []
        if start not in self.settings:          # the header stands for its section
            return [self.once(("section", section), lambda: digest([
                self.settings[line] for line, of in enumerate(self.section) if of == section and line in self.settings]))]
        key = re.split(r"\s*[=:]\s*", self.settings[start][0], maxsplit=1)[0].lower()
        return [section, self.settings[start], self.beside((section, key), self.same[section, key], self.settings.__getitem__, start)]


class _Tables(_Memo):
    """TOML: a value may run over lines, and of [[tables]] of one name what is in them says which it is."""
    _TOKEN = re.compile(r'"""|\'\'\'|"(?:[^"\\]|\\.)*"|\'[^\']*\'|#.*|[\[\]{}]|[^"\'#\[\]{}]+|.')

    def __init__(self, lines: list[str]):
        super().__init__()
        self.start: list[int | None] = []                   # line -> the first line of its setting or its header
        self.settings: dict[int, list[str]] = {}
        self.table: list[int | None] = []                   # line -> the header it is under
        self.path: dict[int | None, tuple[str, ...]] = {None: ()}
        self.within: dict[int, list[int]] = {}              # header -> the [[headers]] that it is part of
        self.of: dict[int | None, list[int]] = {}           # header -> its settings
        arrays: dict[tuple[str, ...], int] = {}
        table, start, quote, depth = None, None, None, 0
        for at, line in enumerate(lines):
            goes_on = quote is not None or depth > 0
            if not goes_on:
                if header := re.fullmatch(r"\s*(\[\[?)\s*(.+?)\s*\]\]?\s*(?:#.*)?", line):
                    table = start = at
                    path = self.path[at] = self._parts(header[2])
                    self.within[at] = [arrays[path[:n]] for n in range(1, len(path)) if path[:n] in arrays]
                    if header[1] == "[[":
                        arrays = {of: number for of, number in arrays.items() if of[:len(path)] != path} | {path: at}
                        self.within[at].append(at)
                    self.table.append(table)
                    self.start.append(at)
                    continue
                if not line.strip() or line.lstrip()[0] == "#":
                    self.table.append(table)
                    self.start.append(None)
                    continue
                start = at
                self.of.setdefault(table, []).append(at)
            told = ""
            position = 0
            while position < len(line):
                if quote:
                    end = line.find(quote, position)
                    told += line[position:] if end < 0 else line[position:end + 3]
                    position, quote = (len(line), quote) if end < 0 else (end + 3, None)
                    continue
                token = self._TOKEN.match(line, position)[0]
                position += len(token)
                if token[0] == "#":
                    break
                quote = token if token in ('"""', "'''") else None
                depth += (token in ("[", "{")) - (token in ("]", "}"))
                told += token
            if depth < 0:
                raise Unreadable
            if told.strip() or quote:
                self.settings.setdefault(start, []).append(told if quote else told.strip())
            self.table.append(table)
            self.start.append(start)
        if quote or depth:
            raise Unreadable

    @staticmethod
    def _parts(name: str) -> tuple[str, ...]:
        return tuple(part.strip().strip("\"'") for part in re.findall(r"""(?:"[^"]*"|'[^']*'|[^."'])+""", name))

    def around(self, at: int) -> list:
        start, table = self.start[at], self.table[at]
        if start is None:
            return []
        parts = [self.path[table], [self.once(("table", one), lambda one=one: digest(self._settings_of(one)))
                                    for one in self.within.get(table, ())]]
        return [*parts, self.once(("table", at), lambda: digest(self._settings_of(at))) if start in self.path else self.settings[start]]

    def _settings_of(self, header: int) -> list:
        return [self.settings[start] for start in self.of.get(header, ())]


# ---- YAML and JSON ----------------------------------------------------------------------------------------

class _Keys(_Memo):
    """YAML by its indentation, with what quotes, braces and block texts hold taken as part of the line they begin in."""

    def __init__(self, lines: list[str], spring: bool):
        super().__init__()
        self.lines = [line.expandtabs() for line in lines]
        self.spring = spring
        count = len(lines)
        self.text: list[str | None] = [None] * count        # without the comment; None for a line that says nothing
        self.within: list[int | None] = [None] * count      # the line in which the text or the braces began that it goes on with
        self.key: list[str | None] = [None] * count
        self.item, self.valued = [False] * count, [False] * count
        self.aliases: dict[int, list[str]] = {}
        self.anchors: dict[str, list[int]] = {}
        self.document: list[int] = []
        self._read_lines()
        self._nest()
        self._read_paths()

    def _read_lines(self):
        opener, quote, block, depth, document = None, None, None, 0, 0
        for at, line in enumerate(self.lines):
            indent = len(line) - len(line.lstrip())
            if block is not None and (not line.strip() or indent > block):
                self.text[at], self.within[at] = line.rstrip(), opener
                self.document.append(document)
                continue
            block = None
            if quote is None and not depth:
                opener = at
                if re.match(r"(?:---|\.\.\.)(?:\s|$)", line):
                    if line[3:].split("#")[0].strip():
                        raise Unreadable
                    document += 1
                    self.document.append(document)
                    continue
            else:
                self.within[at] = opener
            self.document.append(document)
            if opener == at and re.match(r"\s*(?:\{\{|\{%|%|\?(?:\s|$))", line):
                raise Unreadable            # a template, a directive, or a key of several lines
            quote, depth, block = self._read_line(at, line, quote, depth)
        if quote or depth:
            raise Unreadable

    def _read_line(self, at: int, line: str, quote: str | None, depth: int) -> tuple[str | None, int, int | None]:
        """The tokens of a line from the state that the one before left, and the state after it."""
        position, column, dash, ends = 0, 0, None, len(line)
        only_dashes = quote is None and not depth
        while position < len(line):
            if quote:
                closing = re.compile(r'(?:[^"\\]|\\.)*"' if quote == '"' else r"(?:[^']|'')*'(?!')").match(line, position)
                if not closing:
                    self.text[at] = line
                    return quote, depth, None
                position, quote = closing.end(), None
                if not depth and self.key[at] is None and self.within[at] is None and (colon := re.compile(r"\s*:(?=\s|$)").match(line, position)):
                    self.key[at], position = line[column + 1:position - 1], colon.end()
                continue
            char = line[position]
            if char.isspace():
                position += 1
                continue
            if char == "#" and (position == 0 or line[position - 1].isspace()):
                ends = position
                break
            if only_dashes and char == "-" and line[position + 1:position + 2] in ("", " "):
                self.item[at], dash, position = True, position, position + 1
                continue
            if self.key[at] is not None:
                self.valued[at] = self.valued[at] or char not in "&!|>"
            elif only_dashes:
                column = position
            only_dashes = False
            if char in "\"'":
                quote, position = char, position + 1
                if self.key[at] is None and not depth:
                    column = position - 1
            elif char in "[{" or depth and char in "]}":
                depth, position = depth + (1 if char in "[{" else -1), position + 1
            elif depth and char in ",:":
                position += 1
            elif char in "&*!":
                token = re.compile(r"[^\s,\[\]{}]+").match(line, position)[0]
                position += len(token)
                if char == "*" and len(token) > 1:
                    self.aliases.setdefault(at, []).append(token[1:])
                elif char == "&":
                    self.anchors.setdefault(token[1:], []).append(at)
                only_dashes = self.key[at] is None and not depth
            elif not depth and char in "|>" and _BLOCK_TEXT.match(line, position):
                if self.key[at] is None and dash is None:
                    raise Unreadable
                self.text[at] = line.rstrip()
                return None, 0, dash if self.key[at] is None else column
            else:
                plain = (_PLAIN_IN_BRACES if depth else _PLAIN).match(line, position)
                position = max(plain.end() if plain else 0, position + 1)
                if not depth and self.key[at] is None and self.within[at] is None and line[position:position + 1] == ":":
                    self.key[at], position = line[column:position].strip(), position + 1
        if text := line[:ends].rstrip():
            self.text[at] = text
        return quote, depth, None

    def _nest(self):
        self.parent: list[int | None] = list(self.within)
        self.end = list(range(1, len(self.lines) + 1))
        self.children: dict[int, list[int]] = {}
        open_lines: list[int] = []
        depth_of = [len(line) - len(line.lstrip()) for line in self.lines]
        for at, text in enumerate(self.text):
            if self.within[at] is not None or text is None and self.document[at] == self.document[at - 1]:
                continue
            while open_lines and (text is None or depth_of[open_lines[-1]] > depth_of[at] or depth_of[open_lines[-1]] == depth_of[at]
                                  and not (self.item[at] and not self.item[open_lines[-1]])):
                self.end[open_lines.pop()] = at
            if text is not None:
                if open_lines:
                    self.parent[at] = open_lines[-1]
                    self.children.setdefault(open_lines[-1], []).append(at)
                open_lines.append(at)
        for at in open_lines:
            self.end[at] = len(self.lines)

    def _read_paths(self):
        self.path: list[tuple[str, ...] | None] = [None] * len(self.lines)      # None too where an item is on the way
        self.same: dict[tuple, list[int]] = {}
        self.about: dict[int, list[int]] = {}
        for at, key in enumerate(self.key):
            up = () if self.parent[at] is None else self.path[self.parent[at]]
            if key is None or up is None or self.item[at] or len(up) > 50:
                continue
            path = self.path[at] = (*up, *(_relaxed(key) if self.spring else (key,)))
            for length in range(len(up) + 1, len(path) + 1):    # "a.b: 1" sets something of "a" too
                self.same.setdefault((None if self.spring else self.document[at], path[:length]), []).append(at)
            if _of_the_document(tuple(part for one in path for part in _relaxed(one)), self.valued[at]):
                self.about.setdefault(self.document[at], []).append(at)

    def around(self, at: int) -> list:
        if self.text[at] is None:
            return []
        owner = at if self.within[at] is None else self.within[at]
        parts = [self._above(self.parent[owner]), self._about(self.document[at]), self._under(owner)]
        item = owner
        while item is not None and not self.item[item]:
            item = self.parent[item]
        if item is not None:
            parts.append(self._under(item))
        elif self.key[owner] is None and self.parent[owner] is not None:    # a text over several lines
            parts.append(self._under(self.parent[owner]))
        named = owner
        while named is not None and self.path[named] is None:
            named = self.parent[named]
        if named is not None:
            path, document = self.path[named], None if self.spring else self.document[named]
            members = self.once(("setting", document, path), lambda: sorted({*self.same[document, path], *(
                line for length in range(1, len(path)) for line in self.same.get((document, path[:length]), ())
                if self.valued[line] and self.path[line] == path[:length])}))
            parts.append(self.beside((document, path), members, lambda line: [self._under(line), self._about(self.document[line])], named))
        return parts

    def _about(self, document: int) -> list[str]:
        return self.once(("about", document), lambda: [self._under(line) for line in self.about.get(document, ())])

    def _above(self, at: int | None) -> str | None:
        """A digest of the line and all that it is under; of an item of a list with what is directly in it."""
        way = []
        while at is not None and ("above", at) not in self._made:
            way.append(at)
            at = self.parent[at]
        last = self._made["above", at] if at is not None else None
        for line in reversed(way):
            told = [self._told(line), *(self._told(one) for one in self.children.get(line, ()) if self.item[line])]
            last = self._made["above", line] = digest(told, last)
        return last

    def _under(self, at: int) -> str:
        """The line with what is under it."""
        def read():
            told = [self._told(line) for line in range(at, self.end[at]) if self.text[line] is not None]
            while told and not told[-1]:
                told.pop()
            return digest(told)
        if self.within[at] is not None:
            return self._under(self.within[at])
        return self.once(("under", at), read)

    def _told(self, at: int) -> str | list:
        """The text of a line, with that of the anchors it refers to."""
        if at not in self.aliases:
            return self.text[at]
        found = [self.text[at]]
        for name in self.aliases[at]:
            anchors = self.anchors.get(name, ())
            if before := bisect.bisect_right(anchors, at):
                key = "anchor", anchors[before - 1]
                if key not in self._made:
                    self._made[key] = "again"       # one that refers to itself ends here
                    self._made[key] = self._under(key[1])
                found.append(self._made[key])
        return found


class _Members(_Memo):
    """JSON by its objects and lists; comments are allowed, and several values one after the other."""

    def __init__(self, lines: list[str]):
        super().__init__()
        source = "\n".join(lines)
        self.offsets = _offsets(lines)
        self.lines = lines
        # Of each value: where it starts and ends, what it is in, its key, its text or bracket, and the values in it. The first
        # stands for the file.
        self.start, self.finish, self.over, self.key, self.told, self.inside = [-1], [len(source) + 1], [None], [None], ["["], [[]]
        self.comments: list[tuple[int, int]] = []
        open_values, key, last = [0], None, None
        for token in _JSON_TOKEN.finditer(source):
            kind, text, at = token.lastgroup, token[0], token.start()
            if kind == "skip":
                if text[0] == "/":
                    self.comments.append((at, token.end()))
                continue
            if kind == "other":
                raise Unreadable
            if text == ",":
                key = last = None
            elif text == ":":
                if last is None or last != len(self.start) - 1 or self.told[last] in ("{", "[") or self.told[open_values[-1]] != "{" \
                        or key is not None:
                    raise Unreadable
                key, started = self.told[last], self.start[last]
                self.inside[open_values[-1]].pop()
                for column in (self.start, self.finish, self.over, self.key, self.told, self.inside):
                    column.pop()
                last = None
            elif text in ("}", "]"):
                if len(open_values) == 1 or self.told[open_values[-1]] != {"}": "{", "]": "["}[text]:
                    raise Unreadable
                self.finish[open_values[-1]] = token.end()
                last, key = open_values.pop(), None
            else:
                number = len(self.start)
                self.inside[open_values[-1]].append(number)
                self.start.append(started if key is not None else at)
                self.finish.append(token.end())
                self.over.append(open_values[-1])
                self.key.append(key)
                self.told.append(self._plain(text))
                self.inside.append([])
                last = number
                if text in ("{", "["):
                    open_values.append(number)
                    key = last = None
        if len(open_values) > 1:
            raise Unreadable

    @staticmethod
    def _plain(text: str) -> str:
        try:
            return json.dumps(json.loads(text)) if text[0] == '"' else text
        except ValueError:
            return text

    def around(self, at: int) -> list:
        line = self.lines[at]
        first = self.offsets[at] + len(line) - len(line.lstrip())
        after = self.offsets[at] + len(re.sub(r",?\s*$", "", line))
        if any(start <= first < end for start, end in self.comments):
            return ["in a comment"]
        inner = bisect.bisect_left(self.start, first) - 1
        while self.finish[inner] < after or self.finish[inner] <= first or self.told[inner] not in ("{", "["):
            inner = self.over[inner]
        cited = self._overlapping(inner, first, after)
        return [self._above(inner), [[self.key[one], self._full(one), self._others(one)] for one in cited]]

    def _overlapping(self, value: int, first: int, after: int) -> list[int]:
        inside = self.inside[value]
        begin = bisect.bisect_right(inside, first, key=self.finish.__getitem__)
        return inside[begin:bisect.bisect_left(inside, after, key=self.start.__getitem__)]

    def _others(self, value: int) -> list[str] | None:
        """The members of the same key: which of them counts, the reader decides."""
        over = self.over[value]
        if self.key[value] is None:
            return None
        same = self.once(("keys", over), lambda: _grouped(self.inside[over], self.key.__getitem__))
        return self.beside((over, self.key[value]), same[self.key[value]], self._full, value)

    def _above(self, value: int) -> str:
        """A digest of the keys on the way to a value; what is in a list has none, and is told by what is directly in it."""
        way, at = [], value
        while at is not None and ("above", at) not in self._made:
            way.append(at)
            at = self.over[at]
        last = self._made["above", at] if at is not None else ""
        for one in reversed(way):
            listed = one and self.told[one] == "{" and self.key[one] is None and (self.over[one] or len(self.inside[0]) > 1)
            last = self._made["above", one] = digest(self.key[one], self.told[one], [
                [self.key[member], self.told[member]] for member in self.inside[one]] if listed else None, last)
        return last

    def _full(self, value: int) -> str:
        """A digest of a value with all that is in it."""
        waiting = [value]
        while waiting:
            one = waiting[-1]
            if ("full", one) not in self._made:
                missing = [member for member in self.inside[one] if ("full", member) not in self._made]
                if missing:
                    waiting += missing
                    continue
                self._made["full", one] = digest(self.told[one], [[self.key[member], self._made["full", member]] for member in self.inside[one]])
            waiting.pop()
        return self._made["full", value]


def _grouped(members: Iterable[int], key: Callable) -> dict:
    found: dict = {}
    for member in members:
        found.setdefault(key(member), []).append(member)
    return found


def _offsets(lines: list[str]) -> list[int]:
    found = [0]
    for line in lines:
        found.append(found[-1] + len(line) + 1)
    return found


# ---- XML --------------------------------------------------------------------------------------------------

class _Elements(_Memo):
    """The elements by where they start and end."""

    def __init__(self, lines: list[str]):
        super().__init__()
        self.lines, self.offsets = lines, _offsets(lines)
        source = "\n".join(lines)
        self.starts, self.ends, self.heads, self.over, self.inside, self.names = [], [], [], [], [], []
        self.pieces: list[tuple[int, str]] = []             # all but comments and the space between tags, by where it is
        self.comments: list[tuple[int, int]] = []
        self.entities: list[str] = []
        at, open_elements = 0, []
        while (tag_at := source.find("<", at)) >= 0:
            if source[at:tag_at].strip():
                self.pieces.append((at, source[at:tag_at]))
            at = tag_at
            for opening, closing in (("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>"), ("<!", ">")):
                if source.startswith(opening, at):
                    if opening == "<!" and 0 <= source.find("[", at) < source.find(">", at):
                        closing = "]>"      # a document type with declarations in it
                    end = source.find(closing, at + len(opening))
                    if end < 0:
                        raise Unreadable
                    end += len(closing)
                    if opening == "<!--":
                        self.comments.append((at, end))
                    else:
                        self.pieces.append((at, source[at:end]))
                        if opening == "<!" and "<!ENTITY" in source[at:end]:
                            self.entities.append(source[at:end])
                    at = end
                    break
            else:
                if not (tag := _TAG.match(source, at)):
                    raise Unreadable
                self.pieces.append((at, tag[0]))
                if tag[1]:
                    if not open_elements or self.names[open_elements[-1]] != tag[2]:
                        raise Unreadable
                    self.ends[open_elements.pop()] = tag.end()
                else:
                    number = len(self.starts)
                    self.starts.append(at)
                    self.heads.append(tag.end())
                    self.ends.append(tag.end())
                    self.names.append(tag[2])
                    self.over.append(open_elements[-1] if open_elements else None)
                    self.inside.append([])
                    if open_elements:
                        self.inside[open_elements[-1]].append(number)
                    if not tag[3].endswith("/"):
                        open_elements.append(number)
                at = tag.end()
        if not self.starts or open_elements or sum(over is None for over in self.over) > 1:
            raise Unreadable
        self.source = source

    def around(self, at: int) -> list:
        line = self.lines[at]
        first = self.offsets[at] + len(line) - len(line.lstrip())
        after = self.offsets[at] + len(line.rstrip())
        for start, end in self.comments[max(bisect.bisect_right(self.comments, (first, len(self.source))) - 1, 0):]:
            if start >= after:
                break
            if start <= first < end or start < after < end:
                return ["in a comment", self.source[start:end]]
        element = bisect.bisect_right(self.starts, first) - 1
        element = None if element < 0 else element
        while element is not None and (self.ends[element] < after or self.ends[element] <= first):
            element = self.over[element]
        if element is None:
            return []
        over = self.over[element]
        if over is None:        # the root itself, or several elements directly in it
            cited = [one for one in self.inside[element] if self.starts[one] < after and self.ends[one] > first]
            pieces = self.pieces[max(bisect.bisect_left(self.pieces, (first,)) - 1, 0):bisect.bisect_left(self.pieces, (after,))]
            return [self.entities, self._head(element), [[self._full(one), self._alike(one)] for one in cited], [text for _, text in pieces]]
        parts = [self.entities, self._full(element)]
        if self.over[over] is None:
            parts.append(self._alike(element))
        while self.over[over] is not None:
            parts.append(self.once(("element", over), lambda of=over: digest(self._head(of), [
                self._head(one) if self.inside[one] else self._full(one) for one in self.inside[of]])))
            over = self.over[over]
        return [*parts, self._head(over)]

    def _alike(self, element: int) -> list[str] | None:
        """Of what is directly in the root, and only a name with a value: the others that this one is to be read with. If there
        is nothing else in the root, all of them."""
        def plain(one: int) -> bool:
            return not self.inside[one] and self._head(one).strip("<>/ ") == self.names[one]
        if not plain(element):
            return None
        root = self.over[element]
        record = self.once("record", lambda: all(map(plain, self.inside[root])))
        members = self.once(("alike", None if record else self.names[element]), lambda: [
            one for one in self.inside[root] if record or plain(one) and self.names[one] == self.names[element]])
        return self.beside(("alike", None if record else self.names[element]), members, self._full, element)

    def _head(self, element: int) -> str:
        return self.source[self.starts[element]:self.heads[element]]

    def _full(self, element: int) -> str:
        """A digest of the element with what is in it, without comments and the space between tags."""
        first, after = (bisect.bisect_left(self.pieces, (at,)) for at in (self.starts[element], self.ends[element]))
        return self.once(("full", element), lambda: digest([text for _, text in self.pieces[first:after]]))


# ---- anything else, by its indentation ---------------------------------------------------------------------

class _Blocks(_Memo):
    """Lists, notes, and settings in a form of their own."""

    def __init__(self, lines: list[str], name: str):
        super().__init__()
        if _PROGRAM.search(name) or lines and lines[0].startswith("#!"):
            raise Unreadable
        self.lines = lines
        self.offsets = _offsets(lines)
        self.comments = [found.span() for found in _COMMENT.finditer("\n".join(lines))]
        self.told = [bool(line.strip()) and line.lstrip()[0] != "#" for line in lines]
        depth = [len(line.expandtabs()) - len(line.expandtabs().lstrip()) for line in lines]
        self.parent: list[int | None] = [None] * len(lines)
        self.end = list(range(1, len(lines) + 1))
        self.children: dict[int | None, list[int]] = {}
        open_lines: list[int] = []
        for at, told in enumerate(self.told):
            if not told:
                continue
            while open_lines and depth[open_lines[-1]] >= depth[at]:
                self.end[open_lines.pop()] = at
            if open_lines:
                self.parent[at] = open_lines[-1]
            self.children.setdefault(self.parent[at], []).append(at)
            open_lines.append(at)
        for at in open_lines:
            self.end[at] = len(lines)

    def around(self, at: int) -> list:
        first = self.offsets[at] + len(self.lines[at]) - len(self.lines[at].lstrip())
        comment = bisect.bisect_right(self.comments, (first, first)) - 1
        top = at
        while self.parent[top] is not None:
            top = self.parent[top]
        named = self.once("named", lambda: _grouped(self.children.get(None, ()), self._name_of))
        return [self._above(self.parent[at]), digest([self.lines[line] for line in range(at, self.end[at]) if self.told[line]]),
                self.told[at] and self.beside(self._name_of(top), named[self._name_of(top)], self.lines.__getitem__, top),
                comment >= 0 and self.comments[comment][0] < first < self.comments[comment][1]]

    def _name_of(self, at: int) -> str:
        """What the line sets, if it does: another at the top of the file that sets it too may be the one that counts."""
        found = re.match(r"\s*([\w.$-]+)\s*[=:]", self.lines[at])
        return found[1] if found else self.lines[at]

    def _above(self, at: int | None) -> str | None:
        """A digest of the lines that a line is under, each with what is directly under it."""
        way = []
        while at is not None and ("above", at) not in self._made:
            way.append(at)
            at = self.parent[at]
        last = self._made["above", at] if at is not None else None
        for line in reversed(way):
            last = self._made["above", line] = digest(self.lines[line], [self.lines[one] for one in self.children[line]], last)
        return last
