"""What a result says nothing about, sorted by what that means. A lookup that was due and came to nothing makes a scan
INCOMPLETE, and some of these keep a gate from passing; what was looked at and could not be told is NOT KNOWN; what a scan
does not look at, or was told not to, is OUT OF SCOPE. The tables, the gate, the report and the manual have the same words for it.

A number of one kind is never added to one of another: the same file can be in both."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from binwitness import maven_names, registries, source_only, uncovered, vulns
from binwitness.localdb import OSV_DATASET
from binwitness.scan import lookup_failed
from binwitness.uncovered import counted, packages_of, shortened
from binwitness.wording import said

STOPS_A_GATE, INCOMPLETE_ALONE, NOT_KNOWN, OUT_OF_SCOPE = "stops-a-gate", "incomplete", "not-known", "out-of-scope"
TITLES = {
    STOPS_A_GATE: "INCOMPLETE, and a gate exits with 4 instead of 0",
    INCOMPLETE_ALONE: "INCOMPLETE, with no effect on a gate",
    NOT_KNOWN: "NOT KNOWN",
    OUT_OF_SCOPE: "OUT OF SCOPE",
}
INCOMPLETE = {
    "jars_not_looked_up": "{n} jars not looked up",
    "scripts_not_looked_up": "{n} scripts not looked up",
    "files_not_read": "{n} file(s) not read",
    "lockfiles_not_read": "{n} lock file(s) not read",
    "jar_files_not_compared": "{n} jars not compared with the published artifact",
    "vulnerabilities_not_checked": "vulnerabilities not checked for {n} components",
    "names_not_sent": "{n} packages not looked up: they are from hosts that are not known as public registries, or from files beside the "
                      "project, and their names are on no public list, so they were not sent (--public-npm or --public-pypi "
                      "NAME: it is public; --public-mirror HOST: it has public packages only; --first-party-npm or "
                      "--first-party-pypi PREFIX: they are your own)",
    "licenses_not_looked_up": "licenses not looked up for {n} components",
    "kev_catalog_unavailable": "CISA KEV catalog unavailable",
    "upgrade_versions_not_checked": "upgrade targets not checked for {n} components",
    "upgrade_advisories_not_read": "upgrade advisories not read for {n} components marked for removal",
    "dependencies_not_read": "dependencies not read for {n} jars",
    "requirements_not_looked_up": "what {n} package(s) of the requirements files bring in not looked up",
}
# What a gate cannot vouch for: components that the scan could not name, or could not look up.
UNCHECKED = ("jars_not_looked_up", "scripts_not_looked_up", "files_not_read", "lockfiles_not_read", "vulnerabilities_not_checked",
             "names_not_sent")
# The local datasets that such a lookup can do without a network.
_DATASETS = {**dict.fromkeys(("vulnerabilities_not_checked", "names_not_sent"), tuple(OSV_DATASET.values())), "kev_catalog_unavailable": ("kev",),
             **dict.fromkeys(("jars_not_looked_up", "jar_files_not_compared", "upgrade_versions_not_checked"), ("maven-hashes",))}
# The field of binwitness.json that lists them; the warnings say of the others what went wrong.
_FIELDS = {"jars_not_looked_up": "unidentified", "scripts_not_looked_up": "scripts_not_looked_up", "files_not_read": "not_read",
           "lockfiles_not_read": "not_read", "vulnerabilities_not_checked": "components", "names_not_sent": "kept_back",
           "licenses_not_looked_up": "components", "jar_files_not_compared": "components"}


@dataclass(frozen=True)
class Gap:
    kind: str
    name: str           # a key of INCOMPLETE, or what else it is
    text: str           # with a few of them
    count: int = 0
    what: str = ""      # the same with its number alone
    example: str = ""
    field: str = "warnings"         # of binwitness.json
    follows: str = ""   # what of it a reader would not take from the kind

    @property
    def in_short(self) -> str:
        """For a line of a log: how many, one of them, and where all of them are."""
        such_as = f"{': ' if self.count == 1 else ', such as '}{shortened(self.example)}" if self.example else ""
        return f"{self.what or self.text}{such_as} ({self.field}{f'; {self.follows}' if self.follows else ''})"

    def told(self) -> dict:
        return {"kind": self.kind, "name": self.name, "count": self.count, "text": self.in_short, "field": self.field}


# ---- what goes after a number that may be too small ----

def unchecked(result: dict) -> int:
    """The components whose vulnerabilities could not be looked up, or not all of them. Every version's results say it of each."""
    return sum(map(vulns.is_not_checked, result["components"]))


def not_checked(result: dict) -> str:
    """After a number of vulnerabilities. Nothing when all of it was looked up."""
    return "".join(f"; {part}" for part in missing_numbers(result))


def missing_numbers(result: dict) -> list[str]:
    return missing_from(unchecked(result), len(result["components"]), _counts(result))


def missing_from(number: int, components: int, incomplete: dict) -> list[str]:
    """What a number of vulnerabilities leaves out, of a result or of what a comparison kept of it."""
    out = [said("not checked for {number} of {components}", number=number, components=counted(components, "component"))] if number else []
    return out + [text] if (text := uncovered.what_was_not_opened(incomplete)) else out


def without_a_target(result: dict) -> str:
    """After a number of steps or targets."""
    return "".join(f"; {part}" for part in missing_targets(result))


def missing_targets(result: dict) -> list[str]:
    """What was not checked has none, nor has that whose advice could not be worked out."""
    apart = {purl for family in result.get("upgrade_families") or () if family["verdict"] == "unverified" for purl in family["members"]}
    number = sum(1 for item in result["components"] if vulns.is_not_checked(item) or item["purl"] in apart
                 or (item.get("upgrade") or {}).get("verdict") == "unverified")
    out = [said("not known for {of_components}", of_components=_of_components(result, number))] if number else []
    return out + [text] if (text := what_was_not_opened(result)) else out


def not_opened(result: dict) -> str:
    return uncovered.not_opened(_counts(result))


def what_was_not_opened(result: dict) -> str:
    return uncovered.what_was_not_opened(_counts(result))


def without_exploit_data(result: dict) -> bool:
    """A catalog without entries says as little of the findings as one that could not be read."""
    return bool(_counts(result).get("kev_catalog_unavailable")
                or (result.get("summary") or {}).get("kev_catalog_entries") == 0 and result["vulnerabilities"])


def without_a_license(result: dict) -> str:
    """After the numbers of licenses."""
    return f"; {missing}" if (missing := missing_licenses(result)) else ""


def missing_licenses(result: dict) -> str:
    """A name that was kept back has none looked up either, and is a gap of its own."""
    counts, components = _counts(result), result["components"]
    # Results of versions before 1.18.0 do not say of each whether it was looked up.
    number = max(sum(found.get("looked_up") is False and "not_asked" not in found for item in components if (found := item.get("license"))),
                 counts.get("licenses_not_looked_up", 0))
    return said("not looked up for {of_components}", of_components=_of_components(result, number)) if number else ""


def _counts(result: dict) -> dict:
    return (result.get("summary") or {}).get("incomplete") or {}


def _of_components(result: dict, number: int) -> str:
    return said("{number} of {components}", number=number, components=counted(len(result["components"]), "component"))


# ---- each of them ----

def gaps(result: dict) -> list[Gap]:
    """Lookups that failed or were not asked for, projects binwitness does not read, packages it has no version of, and jars it has no
    name for: with any of these, a table of the result ends in a row that says so."""
    out = [] if result["options"].get("vulnerabilities", True) else [
        Gap(OUT_OF_SCOPE, "vulnerabilities_turned_off", text := said("vulnerabilities not looked up (--no-vulns)"), what=text, field="options")]
    out += incomplete(result)
    files, folders = uncovered.projects_and_packages(result.get("not_covered") or {})
    for ecosystem, found_at in files.items():
        out.append(Gap(OUT_OF_SCOPE, "project_files",
                       said("{ecosystem} project files found, whose components are not in this result: {names}", ecosystem=ecosystem,
                            names=uncovered.first_few(found_at)), len(found_at),
                       said(("what {n} {ecosystem} project file asks for", "what {n} {ecosystem} project files ask for"), n=len(found_at),
                            ecosystem=ecosystem), found_at[0], "not_covered"))
    if folders:
        names = uncovered.names_without_metadata(folders)
        out.append(Gap(NOT_KNOWN, "packages_without_metadata", uncovered.without_metadata(folders), len(names),
                       said("{packages} without metadata", packages=packages_of("Python", len(names))), names[0], "not_covered"))
    for (ecosystem, asks), text in zip((result.get("missing_dependencies") or {}).items(), uncovered.missing_dependencies(result)):
        if not (names := sorted({name for asked in asks.values() for name in asked})):
            continue
        follows = uncovered.not_in_it(len(names))
        out.append(Gap(OUT_OF_SCOPE, "missing_dependencies", said("{text} ({follows})", text=text, follows=follows), len(names),
                       said("{packages} asked for and not found", packages=packages_of(ecosystem, len(names))), names[0], "missing_dependencies", follows))
    for ecosystem, source in source_only.of(result).items():
        out.append(Gap(NOT_KNOWN, "source_only", said("{what}, which import {names}", what=(what := source_only.what(ecosystem, source)),
                                                      names=uncovered.first_few(source_only.names(source))),
                       source_only.files(source), what, next(iter(source["folders"])), "source_only"))
    told = uncovered.without_version_by_field(result)
    for field, (number, what, names) in uncovered.nameless(result).items():
        out.append(Gap(OUT_OF_SCOPE if field == "outside_registry" else NOT_KNOWN, field, told[field], number, what, names[0], field))
    if scripts := uncovered.packed_alone(result):
        out.append(_at(scripts, NOT_KNOWN, "packed_scripts", said("{scripts} whose contents are not known", scripts=counted(len(scripts), "packed script"))))
    out += [Gap(OUT_OF_SCOPE, "taken_for_your_own", text, len(names), what, names[0], "kept_back")
            for text, what, names in registries.told_apart(result, registries.OWN)]
    out += [gap for gap in not_asked(result) if gap.name != BY_NAME]
    if unknown := [jar["locations"][0] for jar in result.get("unidentified") or [] if not lookup_failed(jar)]:
        out.append(_at(unknown, NOT_KNOWN, "unidentified", said("{jars} that could not be identified", jars=counted(len(unknown), "jar"))))
    return out


BY_NAME = "versions_not_asked"


def names_not_asked(result: dict) -> tuple[list[str], list[str]]:
    """The packages of :func:`not_asked`: by name, and those of which only a version was not sent, with it."""
    names, others = [], {}
    for entry in result.get("names_not_asked") or ():
        if entry.get("guessed"):
            continue
        if entry["why"] == maven_names.NAME:
            names.append(entry["name"])
        else:
            others.setdefault(entry["name"], {}).update(dict.fromkeys(entry["versions"]))
    return names, [f"{name} {', '.join(versions)}" for name, versions in others.items()]


def not_asked(result: dict) -> list[Gap]:
    """The Maven packages that nothing shows to be public. That they were not asked about is no lookup that failed: most of them are
    the deliverer's own, and no public service knows those."""
    names, others = names_not_asked(result)
    if not names and not others:
        return []
    out, as_of = [], result["summary"]["names_not_asked"]["public_as_of"]
    for name, listed, what, follows in (
            ("names_not_asked", names, said("{packages} not asked about: not on the public list of {as_of}, so not sent",
                                            packages=counted(len(names), "Maven package"), as_of=as_of),
             said("one that was published later is not on it either, and is looked up after binwitness db sync maven-hashes osv-maven")),
            (BY_NAME, others, said("{packages} asked about by name alone: no public list has the version, or the kind of file, so it was not sent",
                                   packages=counted(len(others), "public Maven package")), "")):
        if listed:
            text = said("{what}: {names}", what=what, names=uncovered.first_few(listed))
            out.append(Gap(OUT_OF_SCOPE, name, said("{text} ({follows})", text=text, follows=follows) if follows else text, len(listed), what,
                           listed[0], "names_not_asked", follows))
    return out


def incomplete(result: dict) -> list[Gap]:
    """What its line of the summary names, in the same order."""
    out, counts = [], (result.get("summary") or {}).get("incomplete")
    if counts is None and (number := unchecked(result)):
        counts = {"vulnerabilities_not_checked": number}
    if without_exploit_data(result):
        counts = {**(counts or {}), "kev_catalog_unavailable": 1}
    for name, number in (counts or {}).items():
        if not number:
            continue
        # A later version can have a lookup that this one does not know of.
        text = said(INCOMPLETE[name], n=number) if name in INCOMPLETE else said("{lookup}: {n}", lookup=name.replace("_", " "), n=number)
        out.append(Gap(STOPS_A_GATE if name in UNCHECKED else INCOMPLETE_ALONE, name, text, int(number), text, field=_FIELDS.get(name, "warnings"),
                       follows=to_install(result, [name])))
    return out


def to_install(result: dict, gaps: Iterable[str] = tuple(_DATASETS)) -> str:
    """The command that installs the datasets which would have closed these gaps, and which the scan did not have."""
    of_use = {dataset for gap in gaps for dataset in _DATASETS.get(gap, ())}
    lacking = [name for name in (result.get("summary") or {}).get("datasets_to_install") or () if name in of_use]
    return said("{command} installs data that this scan did not have", command=f"binwitness db sync {' '.join(lacking)}") if lacking else ""


OF_SCRIPTS = {"unmatched_scripts": "{scripts} that no published package was found to have",
              "unmatched_library_scripts": "{scripts} in published jars that no npm package was found to have, taken for the jars' own",
              "bundled_scripts": "{scripts} packed from several libraries, not all of them known"}


def others(result: dict) -> list[Gap]:
    """What the lines of the scripts and jars tell of as well. A result with nothing but these has always been one whose tables have no
    such row, which a program may go by. The vulnerabilities of a package that was asked about by name were all looked up."""
    out = [_at(there, NOT_KNOWN, field, said(text, scripts=counted(len(there), "script"))) for field, text in OF_SCRIPTS.items()
           if (there := after_a_look(result, field))]
    known = (result.get("summary") or {}).get("dependencies") or {}
    if number := known.get("not_known", 0) + (known.get("merged_libraries") or {}).get("not_known", 0):
        what = said(("what {n} jar depends on", "what {n} jars depend on"), n=number)
        out.append(Gap(NOT_KNOWN, "dependencies", what, number, what, field="components"))
    if images := result.get("images"):
        out.append(_at(images, OUT_OF_SCOPE, "images", said("the packages of the operating system in {images}", images=counted(len(images), "container image"))))
    return out + [gap for gap in not_asked(result) if gap.name == BY_NAME]


def after_a_look(result: dict, field: str) -> list[str]:
    """The scripts that a field lists, without those that nobody could be asked about."""
    not_asked = {*(result.get("scripts_not_looked_up") or ())}
    return [at for at in result.get(field) or () if at not in not_asked]


# What a comparison counts in the old scan and in the new one, by the field of a result that has it.
_COUNTED = {
    "unidentified": "jars that could not be identified",
    "packed_scripts": "packed scripts whose contents are not known",
    "unmatched_scripts": "scripts that no published package was found to have",
    "bundled_scripts": "scripts packed from several libraries, not all of them known",
    "scripts_without_version": "scripts of packages whose version could not be told",
    "unpinned_requirements": "requirements without an exact version",
    "packages_without_metadata": "Python packages without metadata",
    "source_only": "source files without what is built from them or a list of their packages",
}


def not_recognised(old: dict, new: dict) -> list[dict]:
    """How many of each kind neither registry nor file gives a name or contents to, before and now. None: that result is of a version
    that did not list them."""
    before, now = Counter(), Counter()
    for counted_in, result in ((before, old), (now, new)):
        for gap in [*gaps(result), *others(result)]:
            counted_in[gap.name] += gap.count
    return [{"kind": name, "what": what, "old": before.get(name, 0) if _lists(old, name) else None, "new": now.get(name, 0) if _lists(new, name) else None}
            for name, what in _COUNTED.items() if name in before or name in now]


def _lists(result: dict, name: str) -> bool:
    return ("not_covered" if name == "packages_without_metadata" else name) in result


def remark(gap: Gap) -> str:
    """What a gate makes of it that the kind does not say."""
    return " (a gate with --fail-on-kev exits with 4 for it)" if gap.name == "kev_catalog_unavailable" else ""


def _at(found_at: Sequence[str], kind: str, field: str, what: str) -> Gap:
    return Gap(kind, field, said("{what}: {names}", what=what, names=uncovered.first_few(found_at)), len(found_at), what, found_at[0], field)


def in_sections(found: Sequence[Gap], more: Iterable[str] = ()) -> str:
    """For the one cell that a table has for it. ``more``: what else the scan was told not to look for."""
    sections = []
    for kind, title in TITLES.items():
        texts = [gap.text + remark(gap) for gap in found if gap.kind == kind]
        texts += more if kind == OUT_OF_SCOPE else []
        if texts:
            sections.append(f"{title}: {'; '.join(texts)}")
    return ". ".join(sections)
