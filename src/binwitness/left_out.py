"""Whether a pattern of --exclude leaves out a place in an archive by any name that a scan may have had for it. A zip seldom says
in which encoding its names are: of two scans one may have a name as it is, and the other as what its bytes are in another."""
from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Callable, Iterator
from functools import lru_cache

from binwitness import zip_names

# How a piece of a place is to be taken: as it is, as one name in any encoding, as letters that are not of ASCII, whichever and
# however many (its text is what is of ASCII between them), and as a character that is there or is part of the letter before it.
_TEXT, _NAME, _LETTERS, _MAYBE = range(4)
# A mark that a name may have for a letter. One within a word is an underscore.
_MARK = re.compile(r"\?|_(?=_)|(?<=_)_|(?<![A-Za-z0-9])_(?![A-Za-z0-9])")
_LETTER = re.compile(r"[^\0-\x7f]|[_?]")
_ANY = "\ud800"
# The second byte of a letter can be one of ASCII. That of a backslash was taken for the end of a folder's name.
_RUN = re.compile(f"{_ANY}(?:[0-~/]?{_ANY})*([0-~/]?)")
_SECOND = [os.path.normcase(chr(code)) for code in range(0x2f, 0x7f)]


def may_leave_out(pattern: str, place: str) -> bool:
    """Whether the pattern has the place, or a folder or an archive that it is in. What is not in an archive has one name."""
    told, parts, pieces = _pattern(pattern), place.split("/"), _pieces(place)
    if all(kind in (_TEXT, _NAME) for kind, _ in pieces) and not all(any(word in _all_forms(part) for part in parts) for word in told.words):
        return False
    states = told.begin
    for kind, text in pieces:
        if (reached := _after(pattern, states, kind, text)) is None:
            return True
        states = reached
    return told.end in states


@lru_cache(maxsize=1 << 12)
def _pieces(place: str) -> list[tuple[int, str]]:
    archive, inside, rest = place.partition("!/")
    pieces, written, is_cut = [(_TEXT, archive + inside)], "", False
    for number, part in enumerate(parts := rest.split("/") if inside else [], 1):
        slash = "/" * (number < len(parts))
        # No encoding tells what a name is of which something is missing: a letter, or the end or the beginning of one.
        if part.isascii():
            is_open = bool(_MARK.search(part))
        else:
            is_open = not zip_names.is_known(part) and (is_cut or zip_names.may_be_cut(part) or "_" in part or "?" in part)
        if is_open:
            written += (_MARK if part.isascii() else _LETTER).sub(_ANY, part) + slash
        else:
            pieces += _with_letters(written)
            written = ""
            pieces += [(_TEXT, part + slash)] if part.isascii() else [(_NAME, part), (_TEXT, slash)]
        is_cut = is_open and zip_names.may_be_cut(part)
    return [(kind, text) for kind, text in (*pieces, *_with_letters(written)) if text or kind == _LETTERS]


def _with_letters(written: str) -> Iterator[tuple[int, str]]:
    at = 0
    for run in _RUN.finditer(written):
        yield from ((_TEXT, written[at:run.start()]), (_LETTERS, run[0].rstrip(run[1]).replace(_ANY, "")), (_MAYBE, run[1]))
        at = run.end()
    yield _TEXT, written[at:]


@lru_cache(maxsize=1 << 16)
def _after(pattern: str, states: frozenset[int], kind: int, text: str) -> frozenset[int] | None:
    """How far the pattern has got behind the piece; None if it ended with the name of a folder or an archive in it."""
    told = _pattern(pattern)
    if kind == _LETTERS:
        return told.after_letters(states, bool(text))
    found = states if kind == _MAYBE else frozenset()
    for one in _forms(text) if kind == _NAME else (text,):
        if (reached := told.after(states, one)) is None:
            return None
        found |= reached
    return found


@lru_cache(maxsize=1 << 16)
def _forms(name: str) -> frozenset[str]:
    """All that a scan may have for it: what it is, or may be in another encoding, and what that is taken for in turn."""
    found = {one.replace("\\", "/") for one in zip_names.forms(name).union(*map(zip_names.with_marks, zip_names.readings(name)))}
    # Two slashes are one in what is left of a path in some of what is written of it.
    return frozenset(found | {re.sub("/+", "/", one).rstrip("/") for one in found})


@lru_cache(maxsize=1 << 16)
def _all_forms(name: str) -> str:
    return os.path.normcase("\n".join(_forms(name) | {name}))


class _Pattern:
    """A pattern as fnmatch has it, to be held against a place of which not all is known. A state is how much of it is behind."""

    def __init__(self, pattern: str):
        pattern, at, literal = os.path.normcase(pattern), 0, ""
        self._is_star: list[bool] = []
        self._fits: list[Callable[[str], object]] = []
        self._fits_a_letter: list[bool] = []
        while at < len(pattern):
            end = at + 1
            if pattern[at] == "[":
                # A bracket that comes first is one of the characters.
                end = pattern.find("]", at + (3 if pattern.startswith("[!", at) else 2)) + 1 or end
            token, at = pattern[at:end], end
            if token == "*" and self._is_star and self._is_star[-1]:
                continue
            is_set, is_any = len(token) > 1, token in "*?"
            self._is_star.append(token == "*")
            self._fits.append(re.compile(fnmatch.translate(token)).match if is_set or is_any else token.__eq__)
            # A set that is told by what is not in it may have any.
            self._fits_a_letter.append(is_any or token[:2] == "[!" or not token.isascii() or any(map(self._fits[-1], "_?")))
            literal += "*" if is_set or is_any else token
        self._fits_a_second = [any(map(fits, _SECOND)) for fits in self._fits]
        # What a place has to have in the forms of its names: most patterns are told by it to be for others.
        self.words = re.findall(r"[^\W_]+", literal, re.ASCII)
        self.end = len(self._fits)
        self.begin = self._with_stars({0})

    def _with_stars(self, states: set[int]) -> frozenset[int]:
        for state in list(states):
            while state < self.end and self._is_star[state]:
                state += 1
                states.add(state)
        return frozenset(states)

    def _step(self, states: frozenset[int], fits: Callable[[int], object]) -> frozenset[int]:
        return self._with_stars({state + (not self._is_star[state]) for state in states if state < self.end and fits(state)})

    def after(self, states: frozenset[int], text: str) -> frozenset[int] | None:
        for at, character in enumerate(text):
            # An archive is left out by its name with and without what says that something is in it.
            if self.end in states and (character == "/" or character == "!" and text[at + 1:at + 2] in ("", "/")):
                return None
            character = os.path.normcase(character)
            states = self._step(states, lambda state: self._fits[state](character))
        return states

    def after_letters(self, states: frozenset[int], with_others: bool) -> frozenset[int] | None:
        """Behind any number of letters, each of one to four bytes, of which every second may be one of ASCII. ``with_others``: some
        have a character of ASCII between them, which comes behind that byte. Each may be the end of a name."""
        found, before = frozenset(), states
        while reached := self._step(before, self._fits_a_letter.__getitem__) - found:
            found |= reached
            second = self._step(reached, self._fits_a_second.__getitem__)
            before = reached | second | (self._step(second, self._fits_a_second.__getitem__) if with_others else frozenset())
        return None if self.end in found else found | self._step(found, self._fits_a_second.__getitem__)


_pattern = lru_cache(maxsize=1 << 10)(_Pattern)
