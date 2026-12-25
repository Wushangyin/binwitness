"""Version ordering for Maven, npm and Python, enough to evaluate advisory ranges such as ``>= 2.0, < 2.9.10.1``."""
from __future__ import annotations

import functools
import itertools
import re

# Ranks that compare as text; any other qualifier comes after them all, as "7-" and its name.
_MAVEN_QUALIFIERS = {"alpha": "0", "beta": "1", "milestone": "2", "rc": "3", "cr": "3", "snapshot": "4",
                     "": "5", "ga": "5", "final": "5", "release": "5", "sp": "6"}
_MAVEN_RELEASE = "5"
_MAVEN_STAGES = {name for name, rank in _MAVEN_QUALIFIERS.items() if rank < _MAVEN_RELEASE}
_MAVEN_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
# Stages Maven has no rank for and orders after the release, which projects nonetheless publish ahead of it:
# 2.0.0-preview, 21-ea, 4.0.0-dev-123. They change what counts as a release to move to, not the order.
_EARLY = {"pre", "preview", "dev", "ea", "eap", "next", "nightly", "canary", "experimental"}
_VARIANT = re.compile(r"(?:[.-](?:jre|jdk|java|hadoop)\d*|[-_][a-z]+)$", re.I)
# The commit that a plugin of Jenkins's is released from ends its version: 166.v0cc6208295b5, 1160.vf1f01a_a_ea_b_7f.
_JENKINS_COMMIT = re.compile(r"\.v(?:[0-9a-f]_?){5,12}(?![0-9a-z])")
# Each part of a Maven version may nest one level deeper: more characters than any real version has are not read.
_MAVEN_LENGTH = 200


def _number(digits: str) -> int:
    # Python refuses to read a number of more than 4300 digits.
    return int(digits[:4000])


# Upgrade advice compares every published version of a package with every bound of its advisories.
@functools.lru_cache(maxsize=1 << 16)
def maven_key(version: str) -> tuple:
    """The parts of a version as Maven's ComparableVersion (3.9) reads them: a number, a qualifier by its rank, and a
    tuple for what follows a hyphen or a change between digits and letters. ``2.0.1`` is ``(2, 0, 1)``, ``2.0-1`` is
    ``(2, (1,))``."""
    # Maven takes a tag's "v" for a qualifier, which puts v6.3 before 0.1; it is no part of the version.
    text = re.sub(r"^v(?=\d)", "", version.lower())[:_MAVEN_LENGTH]
    top: list = []
    current, nested = top, [top]

    def deeper():
        nonlocal current
        inner: list = []
        current.append(inner)
        nested.append(inner)
        current = inner

    def add(part: str, digits: bool, before_digit: bool = False):
        if digits:
            current.append(_number(part))
            return
        if before_digit:
            part = _MAVEN_SHORT.get(part, part)
        current.append(_MAVEN_QUALIFIERS.get(part, f"7-{part}"))

    start, digits = 0, False
    for index, character in enumerate(text):
        if character in ".-":
            if index == start:
                current.append(0)
            else:
                # Maven 3.9 nests a qualifier at the end of a version but not one before a dot, which puts 1.0.0.RC1
                # before 1.0.0.beta.2. A release marker is padding wherever it is.
                if not digits and current and _MAVEN_QUALIFIERS.get(text[start:index]) != _MAVEN_RELEASE:
                    deeper()
                add(text[start:index], digits)
            start = index + 1
            if character == "-":
                deeper()
        elif character.isdecimal():
            if not digits and index > start:
                if current:
                    deeper()
                add(text[start:index], False, before_digit=True)
                start = index
                deeper()
            digits = True
        else:
            if digits and index > start:
                add(text[start:index], True)
                start = index
                deeper()
            digits = False
    if start < len(text):
        if not digits and current:
            deeper()
        add(text[start:], digits)
    # Zeros and release markers at the end of a part, and before what is nested in it, are padding.
    for part in reversed(nested):
        for index in range(len(part) - 1, -1, -1):
            if part[index] in (0, _MAVEN_RELEASE, []):
                del part[index]
            elif not isinstance(part[index], list):
                break

    def frozen(part):
        return tuple(frozen(inner) for inner in part) if isinstance(part, list) else part
    return frozen(top)


def _maven_order(x, y) -> int:
    """Two parts at one position; None where a version has none there."""
    if x is None:
        return 0 if y is None else -_maven_order(y, None)
    if isinstance(x, int):
        y = 0 if y is None else y
        return (x > y) - (x < y) if isinstance(y, int) else 1
    if isinstance(x, str):
        y = _MAVEN_RELEASE if y is None else y
        return (x > y) - (x < y) if isinstance(y, str) else -1
    if isinstance(y, (int, str)):
        return -1 if isinstance(y, int) else 1
    for left, right in itertools.zip_longest(x, y or ()):
        if order := _maven_order(left, right):
            return order
    return 0


def _compare_maven(left: str, right: str) -> int:
    return _maven_order(maven_key(left), maven_key(right))


@functools.lru_cache(maxsize=1 << 16)
def npm_key(version: str):
    # A pre-release may lack its hyphen (1.0.0rc1), as in what was published before npm asked for one.
    match = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+)|([A-Za-z][0-9A-Za-z.-]*))?", version.strip())
    if not match:
        return None
    major, minor, patch = match.groups()[:3]
    pre = match[4] or match[5]
    pre_key = tuple((0, _number(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else None
    # A release sorts after any of its prereleases.
    return (_number(major), _number(minor or "0"), _number(patch or "0"), (1,) if pre_key is None else (0, pre_key))


_NPM_PART = r"[v=\s]*(\d+|[xX*])(?:\.(\d+|[xX*])(?:\.(\d+|[xX*])(?:-?([0-9A-Za-z][0-9A-Za-z.-]*|-[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?)?)?"
_NPM_HYPHEN = re.compile(rf"\s*{_NPM_PART}\s+-\s+{_NPM_PART}\s*")
_NPM_COMPARATOR = re.compile(rf"\s*(~>|[<>]=?|[~^=]?)\s*{_NPM_PART}(?=\s|$)")


def npm_range(wanted: str) -> str:
    """The range alone. "npm:other@^1.0": another package under this name; yarn also writes a plain range as "npm:^1.0"."""
    if not wanted.startswith("npm:"):
        return wanted
    name, _, version = wanted[5:].partition("@")
    return version or ("latest" if re.match(r"@|[a-z]", wanted[4:], re.I) else wanted[4:])


def npm_accepts(wanted: str | None, version: str) -> bool | None:
    """Whether npm takes ``version`` for a dependency declared as ``wanted``; None when that is not a range of
    versions (a tag, a URL, a folder) or not one read here."""
    key = npm_key(version)
    if not isinstance(wanted, str) or key is None:
        return None
    alternatives = [_npm_bounds(part) for part in npm_range(wanted).split("||")]
    if None in alternatives:
        return None
    return any(_npm_within(key, bounds) for bounds in alternatives)


def _npm_within(key: tuple, bounds: list[tuple[str, tuple]]) -> bool:
    tests = {">=": key.__ge__, ">": key.__gt__, "<": key.__lt__, "<=": key.__le__, "=": key.__eq__}
    if not all(tests[operator](bound) for operator, bound in bounds):
        return False
    # A pre-release is taken only where the range itself names one of the same version, or for "*", which is the latest.
    return not bounds or key[3][0] == 1 or any(bound[3][0] == 0 and bound[:3] == key[:3] for _, bound in bounds)


@functools.lru_cache(maxsize=1 << 14)
def _npm_bounds(part: str) -> list[tuple[str, tuple]] | None:
    """The comparisons a range without "||" stands for, as npm's semver reads it."""
    if hyphen := _NPM_HYPHEN.fullmatch(part):
        return _npm_comparison(">=", hyphen.groups()[:4]) + _npm_comparison("<=", hyphen.groups()[4:])
    bounds, at, part = [], 0, part.strip()
    while at < len(part):
        found = _NPM_COMPARATOR.match(part, at)
        if not found:
            return None
        bounds += _npm_comparison(found.group(1), found.groups()[1:])
        at = found.end()
    return bounds


def _npm_comparison(operator: str, stated: tuple) -> list[tuple[str, tuple]]:
    numbers = []
    for number in stated[:3]:
        if number is None or number in "xX*":
            break
        numbers.append(_number(number))
    known = len(numbers)
    low = (*numbers, *[0] * (3 - known), npm_key(f"0.0.0-{stated[3]}")[3] if known == 3 and stated[3] else (1,))

    def before(position: int) -> tuple:
        """The first version past those that share the numbers up to ``position``, its pre-releases included."""
        return (*numbers[:position], numbers[position] + 1, *[0] * (2 - position), (0, ((0, 0, ""),)))

    nothing = [("<", (0, 0, 0, (0, ((0, 0, ""),))))]
    if operator in ("^", "~", "~>"):
        if not known:
            return []
        last = min(1, known - 1) if operator != "^" else next((i for i, n in enumerate(numbers) if n), known - 1)
        return [(">=", low), ("<", before(last))]
    if operator in ("", "="):
        return [("=", low)] if known == 3 else [(">=", low), ("<", before(known - 1))] if known else []
    if not known:
        return nothing if operator in ("<", ">") else []
    if known < 3 and operator == ">":
        return [(">=", (*before(known - 1)[:3], (1,)))]
    if known < 3 and operator == "<=":
        return [("<", before(known - 1))]
    if known < 3 and operator == "<":
        return [("<", (*low[:3], (0, ((0, 0, ""),))))]
    return [(operator, low)]


_PEP440 = re.compile(r"""^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)
    (?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d+)?)?
    (?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?
    (?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\s*$""", re.I | re.X)


_MAVEN_INTERVAL = r"([\[(\]])\s*([^\s,()\[\]${}]*)\s*(?:(,)\s*([^\s,()\[\]${}]*)\s*)?([\])\[])"
_MAVEN_RANGE = re.compile(rf"\s*{_MAVEN_INTERVAL}(?:\s*,\s*{_MAVEN_INTERVAL})*\s*")


def maven_accepts(wanted: str, version: str) -> bool | None:
    """Whether ``version`` is in a range as Maven, Ivy and Gradle write it ("[1.0,2.0)", "1.2.+"); None when it is none."""
    if re.fullmatch(r"(?:[\w.-]*[.-])?\+", wanted):
        return version.startswith(wanted[:-1])
    if not _MAVEN_RANGE.fullmatch(wanted):
        return None
    inside = False
    for opening, low, comma, high, closing in re.findall(_MAVEN_INTERVAL, wanted):
        if not comma and not low:
            return None
        above = compare("maven", version, low) if low else 1
        below = compare("maven", version, high if comma else low) if high or not comma else -1
        inside |= (above > 0 or above == 0 and opening == "[") and (below < 0 or below == 0 and closing == "]")
    return inside


@functools.lru_cache(maxsize=1 << 16)
def pypi_key(version: str) -> tuple | None:
    """PEP 440's order; None for a version from before it. The local label (2.0.1+cu118: a build of 2.0.1) does not
    count: advisories and the registry name public versions, which PEP 440 matches whatever the label."""
    match = _PEP440.match(version)
    if not match:
        return None
    epoch, release, stage, stage_number, implicit, post, post_number, dev, dev_number = match.groups()
    numbers = [_number(n) for n in release.split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    after = _number(implicit or post_number or "0") if implicit or post else -1
    if stage:
        rank = (0, {"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(stage.lower(), 2), _number(stage_number or "0"))
    else:
        # A development release of the version itself (1.0.dev1) comes before its alphas.
        rank = (-1,) if dev and after < 0 else (1,)
    return _number(epoch or "0"), tuple(numbers), rank, after, (0, _number(dev_number or "0")) if dev else (1,)


_PYPI_COMPARATOR = re.compile(r"[\s,]*(~=|={2,3}|[!<>]=|[<>^~=]?)\s*(\*|v?\d[^\s,]*)(?=[\s,]|$)")


def pypi_accepts(wanted: str | None, version: str) -> bool | None:
    """Whether an installer takes ``version`` for a dependency declared as ``wanted``, by PEP 440 and poetry's
    additions to it (^1.2, ~1.2, 1.2.*, "||"); None when that is not a range of versions or not one read here."""
    key = pypi_key(version)
    if not isinstance(wanted, str) or key is None:
        return None
    alternatives = re.split(r"\|\|?", wanted.strip().removeprefix("(").removesuffix(")"))
    answers = {_pypi_within(key, version, part) for part in alternatives}
    return True if True in answers else None if None in answers else False


def _pypi_within(key: tuple, version: str, part: str) -> bool | None:
    held, at, part = [], 0, part.strip()
    early = _pypi_early(key)
    while at < len(part):
        found = _PYPI_COMPARATOR.match(part, at)
        if not found:
            return None
        operator, stated = found.groups()
        bound = pypi_key(stated.removesuffix(".*")) if stated != "*" else None
        if operator == "===":
            held.append(version.strip().lower() == stated.lower())
        elif bound is not None and "+" in stated and operator in ("", "=", "==", "!="):
            # Without a label the range takes every build of the version, with one that build alone.
            held.append((identity("pypi", version) == identity("pypi", stated)) is (operator != "!="))
            early = early and not _pypi_early(bound)
        elif bound is not None:
            held.append(_pypi_compares(key, operator, bound, stated))
            early = early and not _pypi_early(bound)
        elif stated != "*":
            return None
        at = found.end()
    if False in held:
        return False
    # Installers take a pre-release where they are told to, or where the range itself names one.
    return None if None in held or early else True


def _pypi_early(key: tuple) -> bool:
    return key[2] != (1,) or key[4] != (1,)


def _pypi_compares(key: tuple, operator: str, bound: tuple, stated: str) -> bool | None:
    numbers = [_number(n) for n in re.match(r"v?(?:\d+!)?(\d+(?:\.\d+)*)", stated).group(1).split(".")]

    def shares(count: int) -> bool:
        """Whether the version begins with the same numbers."""
        own = [*key[1], *[0] * count][:count]
        return key[0] == bound[0] and own == numbers[:count]

    if operator in ("", "=", "==", "!="):
        equal = shares(len(numbers)) if stated.endswith(".*") else key == bound
        return equal is (operator != "!=")
    if operator == "<":
        return key < bound and not (key[:2] == bound[:2] and key[3] == bound[3] and _pypi_early(key) and not _pypi_early(bound))
    if operator == ">":
        return key > bound and not (key[:3] == bound[:3] and key[3] >= 0 > bound[3])
    if operator in ("<=", ">="):
        return key <= bound if operator == "<=" else key >= bound
    if operator == "~=" and len(numbers) < 2:
        return None
    kept = {"~=": len(numbers) - 1, "~": min(2, len(numbers)),
            "^": next((i for i, n in enumerate(numbers) if n), len(numbers) - 1) + 1}[operator]
    return key >= bound and shares(kept)


_KEYS = {"npm": npm_key, "pypi": pypi_key}


def compare(ecosystem: str, left: str, right: str) -> int:
    if key := _KEYS.get(ecosystem.lower()):
        a, b = key(left), key(right)
        if a is not None and b is not None:
            return (a > b) - (a < b)
    return _compare_maven(left, right)


def identity(ecosystem: str, version: str):
    """What the spellings of one version have in common: PEP 440 writes one in many ways (0.14 and 0.14.0, 1.0-RC1 and
    1.0rc1). A local label makes another build of it, which :func:`compare` does not tell apart."""
    key = pypi_key(version) if ecosystem == "pypi" else None
    return (key, re.sub(r"[-_.]", ".", version.partition("+")[2]).lower()) if key else version


def in_range(ecosystem: str, version: str, expression: str) -> bool | None:
    """GitHub advisory range syntax: comma-separated ``<op> <version>`` terms, all of which must hold.
    None when the expression cannot be read."""
    terms = [t.strip() for t in expression.split(",") if t.strip()]
    if not terms:
        return None
    for term in terms:
        match = re.match(r"^(<=|>=|<|>|=)?\s*(\S+)$", term)
        if not match:
            return None
        operator, bound = match.group(1) or "=", match.group(2)
        order = compare(ecosystem, version, bound)
        if not {"<": order < 0, "<=": order <= 0, ">": order > 0, ">=": order >= 0, "=": order == 0}[operator]:
            return False
    return True


def prerelease(ecosystem: str, version: str) -> bool:
    """alpha, beta, milestone, release candidate, snapshot, or a preview by another name; npm: any
    prerelease tag; Python: a, b, rc or dev."""
    if ecosystem.lower() == "npm":
        key = npm_key(version)
        if key is not None:
            return key[3][0] == 0
    if ecosystem.lower() == "pypi":
        key = pypi_key(version)
        if key is not None:
            return key[2] != (1,) or key[4] != (1,)
    return any(word in _MAVEN_STAGES or word in _EARLY or (digit and word in _MAVEN_SHORT)
               for word, digit in re.findall(r"([a-z]+)(\d?)", _JENKINS_COMMIT.sub("", version.lower())))


def variant(ecosystem: str, version: str) -> str | None:
    """The suffix of a Maven version that names a build rather than a release stage: ``jre`` / ``android``
    for Guava, ``noneautotype`` for fastjson 1.2.83_noneautotype. Variants are parallel builds of one
    release, so 32.0.0-android is no upgrade for a 31.1-jre."""
    if ecosystem.lower() != "maven" or without_variant(version) == version:
        return None
    suffix = version[len(without_variant(version)) + 1:].lower()
    return None if suffix in _MAVEN_QUALIFIERS or suffix in _MAVEN_SHORT or suffix in _EARLY else suffix


def without_variant(version: str) -> str:
    # The commit that a plugin of Jenkins's is named by can end like one: 89.v2f0a_b_c_de.
    return version if any(commit.end() == len(version) for commit in _JENKINS_COMMIT.finditer(version)) else _VARIANT.sub("", version)


def java_build(version: str) -> int | None:
    """The Java that a Maven version says it was built for: 11 for mssql-jdbc 12.8.2.jre11."""
    match = re.search(r"[.-](?:jre|jdk|java)(\d+)$", version, re.I)
    return int(match.group(1)) if match else None
