"""Python requirements as packages and lock files write them (PEP 508): the package, the range, and the condition under
which the requirement counts, judged by what is known of where the project runs."""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass

from binwitness.pypi import normalized
from binwitness.versions import pypi_accepts

_REQUIREMENT = re.compile(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[([^\]]*)\])?\s*(?=[(<>=!~@;]|$)(.*)", re.S)


def requirement(text) -> tuple[str, tuple[str, ...], str | None, str | None] | None:
    """(name, extras, range, condition): "*" for any version, None for the range of what comes from an address."""
    match = _REQUIREMENT.fullmatch(text) if isinstance(text, str) else None
    if not match:
        return None
    name, extras, rest = match.groups()
    by_address = rest.startswith("@")
    # An address may hold a ";" of its own: there the condition is set off by a space.
    stated, _, condition = rest.partition(" ;" if by_address else ";")
    wanted = re.sub(r"\s+", "", stated).removeprefix("(").removesuffix(")") or "*"
    return (normalized(name), tuple(normalized(e.strip()) for e in (extras or "").split(",") if e.strip()),
            None if by_address else wanted, condition.strip() or None)


@dataclass(frozen=True)
class Environment:
    """What is known of the Python a project runs with: the first and the last minor version it may be, None where that
    is open; whether it is on Windows; the extras that were asked for."""
    first: tuple[int, int] | None = None
    last: tuple[int, int] | None = None
    windows: bool | None = None
    extras: frozenset[str] = frozenset()

    @staticmethod
    @functools.lru_cache(maxsize=1 << 10)
    def of_range(stated) -> Environment:
        """By what a project says of the Python versions it is for (requires-python)."""
        known = [(2, 7), *((3, minor) for minor in range(100))]
        taken = [v for v in known if any(pypi_accepts(stated, f"{v[0]}.{v[1]}{patch}") for patch in ("", ".99"))]
        if not taken or taken == known:
            return Environment()
        return Environment(taken[0], None if taken[-1] == known[-1] else taken[-1])


_TOKEN = re.compile(r"""\s*(?:(?P<text>'[^']*'|"[^"]*")|(?P<sign>[()]|[<>=!~]=?=?|not\s+in\b)|(?P<word>[A-Za-z_][\w.]*))""")
_TURNED = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
_WINDOWS = {("sys_platform", "win32"), ("platform_system", "Windows"), ("os_name", "nt")}


@functools.lru_cache(maxsize=1 << 14)
def applies(condition: str | None, environment: Environment) -> bool | None:
    """Whether a requirement's condition holds; None where that is not known, or the condition cannot be read."""
    if not condition or not condition.strip():
        return True
    tokens, at, condition = [], 0, condition.rstrip()
    while at < len(condition):
        found = _TOKEN.match(condition, at)
        if not found:
            return None
        tokens.append((found.lastgroup, re.sub(r"\s+", " ", found[found.lastgroup])))
        at = found.end()
    tokens.reverse()
    try:
        held = _either(tokens, environment)
    except (IndexError, ValueError, RecursionError):
        return None
    return None if tokens else held


def _either(tokens: list, environment: Environment) -> bool | None:
    held = [_both(tokens, environment)]
    while tokens and tokens[-1] == ("word", "or"):
        tokens.pop()
        held.append(_both(tokens, environment))
    return True if True in held else None if None in held else False


def _both(tokens: list, environment: Environment) -> bool | None:
    held = [_comparison(tokens, environment)]
    while tokens and tokens[-1] == ("word", "and"):
        tokens.pop()
        held.append(_comparison(tokens, environment))
    return False if False in held else None if None in held else True


def _comparison(tokens: list, environment: Environment) -> bool | None:
    left = tokens.pop()
    if left == ("sign", "("):
        held = _either(tokens, environment)
        if tokens.pop() != ("sign", ")"):
            raise ValueError("a parenthesis is not closed")
        return held
    (_, operator), right = tokens.pop(), tokens.pop()
    if left[0] == "text" and right[0] == "word":
        left, right, operator = right, left, _TURNED.get(operator, operator if operator in ("==", "!=") else "")
    if left[0] != "word" or right[0] != "text":
        raise ValueError("not a comparison of a variable with a text")
    variable, value = left[1].replace(".", "_"), right[1][1:-1]
    if variable == "extra" and operator in ("==", "!="):
        return (normalized(value) in environment.extras) is (operator == "==")
    if variable in ("python_version", "python_full_version"):
        return _of_python(variable, operator, value, environment)
    if operator in ("==", "!=") and environment.windows is not None:
        if (variable, value) in _WINDOWS:
            return environment.windows is (operator == "==")
        if environment.windows and variable in {name for name, _ in _WINDOWS}:
            return operator == "!="
        if (variable, value) == ("os_name", "posix"):
            return operator == "=="
    return None


def _of_python(variable: str, operator: str, value: str, environment: Environment) -> bool | None:
    first, last = environment.first or (0, 0), environment.last or (1000, 0)
    if operator in ("in", "not in"):
        return (f"{first[0]}.{first[1]}" in value) is (operator == "in") if first == last else None
    stated = re.match(r"\s*(\d+(?:\.\d+)*)(\.\*)?", value)
    if not stated:
        return None
    wanted = tuple(int(n) for n in stated[1].split("."))
    if variable == "python_full_version":
        # Of the patch versions of a minor one, which is not known.
        first, last = (*first, 0), (*last, 1000)
    # 3.12 and 3.12.0 are one version.
    first, last = (bound + (0,) * (len(wanted) - len(bound)) for bound in (first, last))
    count = len(first)
    if operator in ("==", "!=", "~=") and (stated[2] or operator == "~="):
        part = wanted if stated[2] else wanted[:-1]
        begins = _within(first[:len(part)], last[:len(part)], part)
        if operator == "~=":
            later = _not(_before(first, last, (*wanted, *[0] * (count - len(wanted)))))
            return False if False in (begins, later) else None if None in (begins, later) else True
        return begins if operator == "==" else _not(begins)
    wanted += (0,) * (count - len(wanted))
    if operator in ("==", "==="):
        return _within(first, last, wanted)
    if operator == "!=":
        return _not(_within(first, last, wanted))
    if operator in ("<", ">="):
        earlier = _before(first, last, wanted)
        return earlier if operator == "<" else _not(earlier)
    if operator in (">", "<="):
        later = True if first > wanted else False if last <= wanted else None
        return later if operator == ">" else _not(later)
    return None


def _before(first: tuple, last: tuple, wanted: tuple) -> bool | None:
    return True if last < wanted else False if first >= wanted else None


def _within(first: tuple, last: tuple, wanted: tuple) -> bool | None:
    return True if first == last == wanted else None if first <= wanted <= last else False


def _not(held: bool | None) -> bool | None:
    return None if held is None else not held
