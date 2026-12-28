"""Risks that someone accepted: a text file with an entry for each vulnerability in one version of one component, with who
accepted it, why, and until when. A gate lets such a finding pass; an entry that is not right in every part ends the
command, as one that is quietly left out would be believed to work."""
from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from binwitness import pypi

REQUIRED = ("vulnerability", "component", "accepted-by", "reason", "until")
OPTIONAL = ("known-exploited",)
_VULNERABILITY = re.compile(r"(?!CVE-)[A-Z][A-Z0-9]*(?:-[A-Z0-9:.]+)+|CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
_DAY = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
_PURL = re.compile(r"pkg:([a-z][a-z0-9.+-]*)/(.+)", re.IGNORECASE)
_NOT_ONE_VERSION = re.compile(r"[*<>|,\s\[(]|^[~^]")
# (ecosystem, name, version), as the components of a result have them.
Component = tuple[str, str, str]


class Invalid(ValueError):
    """What is wrong with the file, each with its line."""

    def __init__(self, problems: list[str]):
        super().__init__("\n".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Acceptance:
    line: int
    vulnerability: str
    component: str
    accepted_by: str
    reason: str
    until: date
    known_exploited: bool
    named: Component

    @property
    def terms(self) -> tuple:
        return self.accepted_by, self.reason, self.until, self.known_exploited


def key_of(ecosystem: str, name: str, version: str) -> Component:
    return ecosystem, pypi.normalized(name) if ecosystem == "pypi" else name, version


def component_of(purl: str) -> Component:
    """Raises ValueError with what is wrong."""
    shape = _PURL.fullmatch(purl)
    if not shape:
        raise ValueError("is not a purl (pkg:maven/group/artifact@version, pkg:npm/name@version, pkg:pypi/name@version)")
    if re.search(r"[?#]", purl):
        raise ValueError("has more after its version: leave out what begins with ? or #")
    ecosystem, rest = shape[1].lower(), shape[2]
    # The @ of a scope may be written as it is, and has nothing before it.
    path, _, version = rest.rpartition("@")
    if not path or not version:
        raise ValueError("has no version: an entry is for one version of the component")
    parts = [urllib.parse.unquote(part) for part in path.split("/")]
    version = urllib.parse.unquote(version)
    if _NOT_ONE_VERSION.search(version):
        raise ValueError(f"has {version!r} for a version: an entry is for one version of the component, not for a range")
    if not all(parts) or ecosystem == "maven" and len(parts) != 2 or ecosystem == "pypi" and len(parts) != 1 or (
            ecosystem == "npm" and len(parts) != 1 + parts[0].startswith("@")):
        raise ValueError(f"is not the purl of a {ecosystem} package")
    return key_of(ecosystem, (":" if ecosystem == "maven" else "/").join(parts), version)


def load(path: Path) -> list[Acceptance]:
    """The entries of the file, each once. Raises Invalid with everything that is wrong in it."""
    try:
        lines = path.read_text("utf-8-sig").split("\n")
    except (OSError, ValueError) as error:
        raise Invalid([f"cannot read {path}: {error}"]) from None
    problems: list[tuple[int, str]] = []
    entries: list[tuple[int, dict[str, tuple[int, str]]]] = []
    entry: dict[str, tuple[int, str]] | None = None
    for number, text in enumerate(map(str.strip, lines), 1):
        if text.startswith("#"):
            continue
        if not text:
            entry = None
            continue
        if entry is None:
            entry = {}
            entries.append((number, entry))
        field, colon, value = text.partition(":")
        field, value = field.strip(), value.strip()
        if not colon:
            problems.append((number, "is not of the form `field: value`"))
        elif field not in REQUIRED + OPTIONAL:
            problems.append((number, f"has the field {field!r}, which is none of {', '.join(REQUIRED + OPTIONAL)}"))
        elif field in entry:
            problems.append((number, f"states {field!r} a second time in one entry (first in line {entry[field][0]}); an empty line "
                                     "goes between two entries"))
        else:
            # What cannot be seen, or says nothing ("-"), is no reason and no name.
            entry[field] = number, value if any(map(str.isalnum, value)) else ""
            if not entry[field][1]:
                problems.append((number, f"states nothing for {field!r}"))
    accepted = [one for start, fields in entries if (one := _read(start, fields, problems))]
    kept: dict[tuple[str, Component], Acceptance] = {}
    for one in accepted:
        first = kept.setdefault((one.vulnerability.upper(), one.named), one)
        if first.terms != one.terms:
            problems.append((one.line, contradiction(first, one)))
    if problems:
        raise Invalid([f"{path}, line {number}: {text}" for number, text in sorted(problems)])
    return list(kept.values())


def contradiction(first: Acceptance, second: Acceptance) -> str:
    return (f"accepts what the entry in line {first.line} accepts ({first.vulnerability} in {first.component}), and not in the same "
            "terms: keep one of the two")


def _read(start: int, fields: dict[str, tuple[int, str]], problems: list[tuple[int, str]]) -> Acceptance | None:
    before = len(problems)
    lacking = [name for name in REQUIRED if name not in fields]
    if lacking:
        problems.append((start, f"begins an entry without {', '.join(map(repr, lacking))}"))
    named = until = None
    for name, (number, value) in fields.items():
        if not value:
            continue
        if name == "vulnerability" and not _VULNERABILITY.fullmatch(value):
            problems.append((number, f"has {value!r} for a vulnerability, which is not one id (CVE-2026-12345, GHSA-xxxx-xxxx-xxxx)"))
        elif name == "component":
            try:
                named = component_of(value)
            except ValueError as error:
                problems.append((number, f"{value!r} {error}"))
        elif name == "until":
            day = _DAY.fullmatch(value)
            try:
                until = date(*map(int, day.groups())) if day else None
            except ValueError:
                pass
            if until is None:
                problems.append((number, f"has {value!r} for the last day, which is no day written as YYYY-MM-DD"))
        elif name == "known-exploited" and value not in ("yes", "no"):
            problems.append((number, f"has {value!r} for 'known-exploited', which is yes or no"))
    if len(problems) > before or not all(fields[name][1] for name in REQUIRED):
        return None
    stated = {name: value for name, (_, value) in fields.items()}
    return Acceptance(line=start, vulnerability=stated["vulnerability"], component=stated["component"], accepted_by=stated["accepted-by"],
                      reason=stated["reason"], until=until, known_exploited=stated.get("known-exploited") == "yes", named=named)
