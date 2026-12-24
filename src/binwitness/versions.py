"""Version ordering for Maven, npm and Python, enough to evaluate advisory ranges such as ``>= 2.0, < 2.9.10.1``."""
from __future__ import annotations

import functools
import re

_MAVEN_QUALIFIERS = {"alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4,
                     "snapshot": 5, "": 6, "ga": 6, "final": 6, "release": 6, "sp": 7}
# Stages Maven has no rank for and orders after the release, which projects nonetheless publish ahead of it:
# 2.0.0-preview, 21-ea, 4.0.0-dev-123. They change what counts as a release to move to, not the order.
_EARLY = {"pre", "preview", "dev", "ea", "eap", "next", "nightly", "canary", "experimental"}
_VARIANT = re.compile(r"(?:[.-](?:jre|jdk)\d*|[-_][a-z]+)$", re.I)


# Upgrade advice compares every published version of a package with every bound of its advisories.
@functools.lru_cache(maxsize=1 << 16)
def maven_key(version: str) -> tuple:
    """Approximation of Maven's ComparableVersion: numbers compare numerically, known qualifiers by rank,
    unknown qualifiers after releases (as Maven does) and lexically among themselves."""
    # A tag's "v" is no qualifier: v1.2.3 is 1.2.3.
    version = re.sub(r"^v(?=\d)", "", version.lower())
    key = []
    for match in re.finditer(r"\d+|[a-z]+", version):
        token = match.group()
        if token.isdigit():
            key.append((2, int(token), ""))
            continue
        # A release marker before another number must preserve its place: 1.0.Final.1 == 1.0.1.
        if token in ("final", "ga", "release"):
            continue
        # Zeros before a qualifier are padding as much as trailing ones: 1.0.0-rc1 == 1-rc1.
        while key and key[-1] == (2, 0, ""):
            key.pop()
        short_stage = token in ("a", "b", "m")
        if token in _MAVEN_QUALIFIERS and (not short_stage or version[match.end():match.end() + 1].isdigit()):
            key.append((1, _MAVEN_QUALIFIERS[token], ""))
        else:
            key.append((1, 8, token))
    while key and key[-1] == (2, 0, ""):
        key.pop()
    return tuple(key)


def _compare_maven(left: str, right: str) -> int:
    a, b = maven_key(left), maven_key(right)
    for index in range(max(len(a), len(b))):
        x = a[index] if index < len(a) else None
        y = b[index] if index < len(b) else None
        if x == y:
            continue
        # A missing component equals 0 / release: "1.0" vs "1.0.1" -> less; "1.0" vs "1.0-rc1" -> greater.
        x = x if x is not None else ((2, 0, "") if y[0] == 2 else (1, 6, ""))
        y = y if y is not None else ((2, 0, "") if x[0] == 2 else (1, 6, ""))
        if x == y:
            continue
        if x[0] != y[0]:
            # Numbers rank above qualifiers at the same position (1.1 > 1-rc).
            return 1 if x[0] > y[0] else -1
        return 1 if x[1:] > y[1:] else -1
    return 0


@functools.lru_cache(maxsize=1 << 16)
def npm_key(version: str):
    match = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?", version.strip())
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    pre_key = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else None
    # A release sorts after any of its prereleases.
    return (int(major), int(minor or 0), int(patch or 0), (1,) if pre_key is None else (0, pre_key))


_NPM_PART = r"[v=\s]*(\d+|[xX*])(?:\.(\d+|[xX*])(?:\.(\d+|[xX*])(?:-?([0-9A-Za-z][0-9A-Za-z.-]*|-[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?)?)?"
_NPM_HYPHEN = re.compile(rf"\s*{_NPM_PART}\s+-\s+{_NPM_PART}\s*")
_NPM_COMPARATOR = re.compile(rf"\s*(~>|[<>]=?|[~^=]?)\s*{_NPM_PART}(?=\s|$)")


def npm_accepts(wanted: str | None, version: str) -> bool | None:
    """Whether npm takes ``version`` for a dependency declared as ``wanted``; None when that is not a range of
    versions (a tag, a URL, a folder) or not one read here."""
    key = npm_key(version)
    if not isinstance(wanted, str) or key is None:
        return None
    if wanted.startswith("npm:"):
        # "npm:other@^1.0": another package under this name; yarn also writes a plain range as "npm:^1.0".
        wanted = wanted[4:]
        if "@" in wanted[1:]:
            wanted = wanted[1:].partition("@")[2]
    alternatives = [_npm_bounds(part) for part in wanted.split("||")]
    if None in alternatives:
        return None
    return any(_npm_within(key, bounds) for bounds in alternatives)


def _npm_within(key: tuple, bounds: list[tuple[str, tuple]]) -> bool:
    tests = {">=": key.__ge__, ">": key.__gt__, "<": key.__lt__, "<=": key.__le__, "=": key.__eq__}
    if not all(tests[operator](bound) for operator, bound in bounds):
        return False
    # A pre-release is taken only where the range itself names one of the same version.
    return key[3][0] == 1 or any(bound[3][0] == 0 and bound[:3] == key[:3] for _, bound in bounds)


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
        numbers.append(int(number))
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


@functools.lru_cache(maxsize=1 << 16)
def pypi_key(version: str) -> tuple | None:
    """PEP 440's order; None for a version from before it. The local label (2.0.1+cu118: a build of 2.0.1) does not
    count: advisories and the registry name public versions, which PEP 440 matches whatever the label."""
    match = _PEP440.match(version)
    if not match:
        return None
    epoch, release, stage, stage_number, implicit, post, post_number, dev, dev_number = match.groups()
    numbers = [int(n) for n in release.split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    after = int(implicit or post_number or 0) if implicit or post else -1
    if stage:
        rank = (0, {"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(stage.lower(), 2), int(stage_number or 0))
    else:
        # A development release of the version itself (1.0.dev1) comes before its alphas.
        rank = (-1,) if dev and after < 0 else (1,)
    return int(epoch or 0), tuple(numbers), rank, after, (0, int(dev_number or 0)) if dev else (1,)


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
    numbers = [int(n) for n in re.match(r"v?(?:\d+!)?(\d+(?:\.\d+)*)", stated).group(1).split(".")]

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
    return any(kind == 1 and (1 <= rank <= 5 or word in _EARLY) for kind, rank, word in maven_key(version))


def variant(ecosystem: str, version: str) -> str | None:
    """The suffix of a Maven version that names a build rather than a release stage: ``jre`` / ``android``
    for Guava, ``noneautotype`` for fastjson 1.2.83_noneautotype. Variants are parallel builds of one
    release, so 32.0.0-android is no upgrade for a 31.1-jre."""
    match = _VARIANT.search(version)
    if ecosystem.lower() != "maven" or not match:
        return None
    suffix = match.group()[1:].lower()
    return None if suffix in _MAVEN_QUALIFIERS or suffix in _EARLY else suffix


def without_variant(version: str) -> str:
    return _VARIANT.sub("", version)
