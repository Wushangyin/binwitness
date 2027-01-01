"""A scan's result as one page to hand on: report.html. What was not looked up comes first, since whoever reads that nothing was found
has to know where nobody looked; then what to change, in the order of the plan; then each vulnerability with what it rests on.

What it shows comes from the delivery and from advisories, and neither is trusted. All text gets into the page through :func:`_element`,
which escapes whatever was not made here (:class:`binwitness.wording.Markup`), and the page's own policy allows no script and loads nothing."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from urllib.parse import quote, urlsplit

from binwitness import __version__, cna, coverage, gate, nvd, outgoing, products, reachability, registries, source_only, uncovered, unplaced, upgrades, vulns
from binwitness.origins import usual_methods
from binwitness.output import brought_in_by, fixed_elsewhere, licenses_of, lower_of, named_as_fixed, step_notes, step_ways, what_of_it, why_no_license
from binwitness.plan import HOST, NOT_A_REPLACEMENT, fixed_under, headline, name_of, only_if, other_ways, plan, subject
from binwitness.reviews import REVIEWS_FILENAME, ReviewError, load_reviews
from binwitness.scan import dev_only, known_by_a_trace, lookup_failed, scopes_of, trace_only
from binwitness.vulns import SEVERITIES, SEVERITY_SOURCES, severity_word
from binwitness.wording import (ENGLISH, Language, Markup, Shown, Template, beside, escaped, said, stored, stored_list, stored_parts)

FILE_NAME = "report.html"
# How many of a long list the page names. How many there are in all is always said, and where the others are.
LISTED = 20
ADVISORIES = 8
PLACES = 3
KNOWN_BY = {
    "exact": "the file is a published one, byte for byte",
    "content": "every entry in the file is that of a published one",
    "declared": "the file itself, a lock file or the metadata of an installed package says so, and nothing else confirms it",
    "trace": "only version information in a file tells of it, and that file can be the library itself or what it was merged or packed into",
}
CONFIDENCE = {kind: kind for kind in KNOWN_BY}
# What says nothing of a vulnerability: which files are published ones.
_NOT_OF_VULNERABILITIES = {"maven-hashes"}
_ASKED_FOR_VULNERABILITIES = {urlsplit(url).hostname for url in (vulns.OSV, vulns.KEV, cna.RAW)}
NOT_PUBLISHED = {
    "differs": "differs from the published artifact of its name and version: what was changed in it is not known",
    "not-on-central": "gives itself coordinates that are not published: whether it is what it says was not confirmed",
    "unchecked": "was not compared with the published artifact",
    "not-asked": "gives itself coordinates that are on no public list, so nobody was asked whether they are published",
}
KINDS = {"file": "file", "directory": "directory"}
GATE = {gate.COUNTS: "failed", gate.CANNOT_TELL: "could not tell", gate.PASSES: "passed"}
TURNED_OFF = {
    "vulnerabilities": "Vulnerabilities were not looked up at all (--no-vulns).",
    "upgrades": "Which version to go to was not looked up (--no-upgrades).",
    "licenses": "Licenses were not looked up (--no-licenses).",
    "scan_js": "Scripts were not looked up (--no-js).",
}
NAMED_AS_OWN = {
    "first_party_groups": "What has a Maven group that starts with {prefixes} was not looked up: the user named it as the deliverer's own.",
    "first_party_jars": "What has a jar name that starts with {prefixes} was not looked up: the user named it as the deliverer's own.",
    "first_party_npm": "What has a npm name that starts with {prefixes} was not looked up: the user named it as the deliverer's own.",
    "first_party_pypi": "What has a Python name that starts with {prefixes} was not looked up: the user named it as the deliverer's own.",
}
MORE_PLACES = "and {n:,} more place", "and {n:,} more places"
MORE_COMPONENTS = "and {n:,} more component", "and {n:,} more components"
# Where the vulnerabilities are that a step leaves, by what is changed.
THERE = {"host": "in what is inside", "family": "in these artifacts", "product": "in this product", "component": "in this component"}
_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 52rem; padding: 4rem 1.5rem 6rem; background: #fff; color: #000;
  font: 1rem/1.6 Georgia, "Times New Roman", "Songti SC", SimSun, serif; }
h1 { margin: 0 0 .5rem; font-size: 1.9rem; font-weight: normal; line-height: 1.25; }
h2 { margin: 4.5rem 0 1rem; padding-top: 1rem; border-top: 1px solid #000; font-size: 1.4rem; font-weight: normal; line-height: 1.3; }
h3 { margin: 2.5rem 0 .75rem; font-size: 1.05rem; line-height: 1.4; }
h4 { margin: 0; font-size: 1rem; line-height: 1.5; }
p { margin: 0 0 1rem; }
a { color: inherit; text-decoration-thickness: 1px; text-underline-offset: .15em; }
code { font: .85em/1.5 ui-monospace, Consolas, Menlo, "DejaVu Sans Mono", monospace; unicode-bidi: isolate; }
h1, h2, h3, h4, p, li, dd, td, th, code { overflow-wrap: anywhere; }
table { width: 100%; margin: 0 0 1.5rem; border-collapse: collapse; table-layout: fixed; font-size: .9rem; line-height: 1.5; }
th, td { padding: .4rem .75rem .4rem 0; border-bottom: 1px solid #bbb; text-align: left; vertical-align: top; }
thead th { border-bottom-color: #000; }
th { font-weight: bold; }
.figures th { width: 14rem; font-weight: normal; }
.inputs th:nth-child(1) { width: 26%; } .inputs th:nth-child(2) { width: 13%; }
.nameless th:nth-child(1) { width: 45%; } .nameless th:nth-child(2) { width: 22%; }
.accepted th:nth-child(1), .accepted th:nth-child(3) { width: 16%; } .accepted th:nth-child(5) { width: 24%; }
.candidates th:nth-child(1) { width: 22%; } .candidates th:nth-child(2) { width: 26%; }
.unplaced th:nth-child(1), .unplaced th:nth-child(2) { width: 34%; }
.products th:nth-child(1) { width: 17%; } .products th:nth-child(2) { width: 13%; } .products th:nth-child(4) { width: 30%; }
.components th:nth-child(1) { width: 32%; } .components th:nth-child(2) { width: 17%; } .components th:nth-child(3) { width: 11%; }
.components th:nth-child(5) { width: 14%; }
.option { white-space: nowrap; }
ul { margin: 0 0 1rem; padding-left: 1.25rem; }
li { margin: 0 0 .25rem; }
li p { margin: 0; }
.entry { margin: 0; padding: 1.1rem 0 1.2rem; border-top: 1px solid #bbb; }
.entry > p { margin: .25rem 0 0; }
.within { margin-left: 2rem; }
dl { display: grid; grid-template-columns: 8.5rem minmax(0, 1fr); gap: .2rem 1rem; margin: .6rem 0 0; font-size: .9rem; line-height: 1.5; }
dt, dd { margin: 0; }
dd ul { margin: 0; padding: 0; list-style: none; }
dd p { margin: 0; }
footer { margin-top: 4.5rem; padding-top: 1rem; border-top: 1px solid #000; font-size: .9rem; }
@media (max-width: 36rem) {
  body { padding: 2rem 1rem 4rem; }
  dl { grid-template-columns: minmax(0, 1fr); gap: 0; }
  dd { margin-bottom: .5rem; }
  .figures th { width: 8rem; }
  table:not(.figures), table:not(.figures) :is(tbody, tr, td) { display: block; }
  table:not(.figures) thead { display: none; }
  table:not(.figures) tr { padding: .5rem 0; border-bottom: 1px solid #bbb; }
  table:not(.figures) td { padding: 0 0 .3rem; border: 0; }
  td[data-column]::before { content: attr(data-column); display: block; font-size: .8rem; }
}
@page { size: A4; margin: 20mm 18mm; @bottom-right { content: counter(page) " / " counter(pages); font: 9pt Georgia, serif; } }
@media print {
  body { max-width: none; padding: 0; font-size: 10.5pt; }
  h2, h3, h4 { break-after: avoid; break-inside: avoid; }
  tr, dt { break-inside: avoid; }
  li:not(:has(ul)) { break-inside: avoid; }
  thead { display: table-header-group; }
  p, dd { orphans: 3; widows: 3; }
}
"""


# ---- markup ------------------------------------------------------------------------------------------

_ATTRIBUTES = {"kind": "class", "column": "data-column"}
# A browser breaks a line at any hyphen of an option. A longer one could stand out of a narrow page.
_TEXT, _OPTION = re.compile(r">[^<]+"), re.compile(r"(?<![\w-])--[a-z][a-z-]{1,22}(?![\w-])")


def _element(name: str, *inside, **attributes: str) -> Markup:
    """``inside``: None is left out."""
    written = "".join(f' {_ATTRIBUTES.get(key, key)}="{escaped(value)}"' for key, value in attributes.items())
    return Markup(f"<{name}{written}>{''.join(escaped(one) for one in inside if one is not None)}</{name}>")


def _together(*parts) -> Markup:
    return Markup("".join(escaped(part) for part in parts if part is not None))


def _as_it_is(text) -> Shown:
    """For a name, a number, or what somebody else wrote: the same in any language."""
    return Shown(text)


def _code(text) -> Markup:
    return _element("code", _as_it_is(text))


def _link(text: str, to: str) -> Markup:
    return _element("a", text, href=to)


def _prose(text: str | None) -> Shown:
    """An advisory's text goes over several lines at times, where a line break means nothing."""
    return _as_it_is(" ".join((text or "").split()))


def _bullets(items: Iterable) -> Markup:
    return _element("ul", *(_element("li", item) for item in items))


def _facts(*rows: tuple[Shown, object]) -> Markup | None:
    kept = [(label, content) for label, content in rows if content is not None and content != ""]
    return _element("dl", *(part for label, content in kept for part in (_element("dt", label), _element("dd", content)))) if kept else None


def _table(kind: str, columns: Sequence[Shown], rows: Iterable[Sequence]) -> Markup:
    """``kind``: which widths the columns have. On a narrow page each cell says itself what it is."""
    return _element("table", _element("thead", _element("tr", *(_element("th", one) for one in columns))),
                    _element("tbody", *(_element("tr", *(_element("td", cell, column=name) for name, cell in zip(columns, row))) for row in rows)), kind=kind)


# ---- the page ----------------------------------------------------------------------------------------

class _Report:
    def __init__(self, result: dict, reviews: int | str, decided: dict | None, say: Language = ENGLISH):
        self.result, self.reviews, self.decided, self.say = result, reviews, decided, say
        self.options, self.summary = result["options"], result.get("summary") or {}
        self.components = {item["purl"]: item for item in result["components"]}
        self.found_at = {at for item in result["components"] for at in item["locations"]}
        self.looked_up = self.options.get("vulnerabilities", True)
        # No lookup came to anything, or there was nothing to look up but source code, so that no number of what was found says something.
        self.nothing_known = bool(self.components or source_only.of(result)) and not result["vulnerabilities"] and all(
            item.get("vulnerabilities_checked") is False for item in self.components.values())
        self.steps, self.without_advice = plan(result)
        scopes, by_a_trace = scopes_of(result), known_by_a_trace(result)
        self.development = {key for key, finding in result["vulnerabilities"].items() if dev_only(finding, scopes)}
        self.traced = {key for key, finding in result["vulnerabilities"].items() if trace_only(finding, by_a_trace)}
        self.findings = sorted(result["vulnerabilities"].items(), key=lambda pair: (
            not pair[1]["malicious"], pair[1]["kev_date_added"] is None, SEVERITIES.index(pair[1]["severity"]),
            pair[0] in self.development, pair[0] in self.traced, pair[0]))
        self.anchors = {key: f"v{number}" for number, (key, _) in enumerate(self.findings, 1)}
        self.steps_of = self._steps_by_finding()
        self.lower_than_the_target = self._lower_by_finding()
        self.accepted = {(found["id"], found["component"]): entry for entry in (decided or {}).get("acceptances", ())
                         if entry["state"] == "holds" for found in entry["findings"]}

    def _steps_by_finding(self) -> dict[tuple[str, str], list[int]]:
        """By the finding and the component, the numbers of the steps that say what comes of it."""
        numbers: dict[tuple[str, str], list[int]] = defaultdict(list)
        for number, step in enumerate(self.steps, 1):
            for one in step.get("bundled") or [step]:
                changed = one.get("members") or ([one["component"]] if one.get("component") else [])
                for ident in dict.fromkeys([*one["clears"], *one["remaining"], *(x["id"] for x in one.get("via_alias") or ())]):
                    for purl in changed:
                        numbers[ident, purl].append(number)
        return numbers

    def _lower_by_finding(self) -> dict[tuple[str, str], list[tuple[int, dict]]]:
        """The versions that a finding is fixed in, by its advisory, and that a step goes past; with the number of the step."""
        passed: dict[tuple[str, str], list[tuple[int, dict]]] = defaultdict(list)
        for number, step in enumerate(self.steps, 1):
            for one in step.get("bundled") or [step]:
                for lower in one.get("lower_fixed_versions") or ():
                    for purl in one.get("members") or [one["component"]]:
                        for ident in lower["named_for"]:
                            passed[ident, purl].append((number, lower))
        return passed

    def page(self) -> str:
        names = ", ".join(one["name"] for one in self.result["inputs"])
        policy = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode()
        head = _element("head", Markup('<meta charset="utf-8">'), Markup(
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'sha256-{policy}\'; '
            'base-uri \'none\'; form-action \'none\'">'), Markup('<meta name="viewport" content="width=device-width, initial-scale=1">'),
            Markup('<meta name="referrer" content="no-referrer">'), _element("title", self.say("Vulnerabilities and components: {names}", names=names)),
            Markup(f"<style>{_STYLE}</style>"))
        body = _element("body", self._opening(), self._not_known(), self._changes(), self._vulnerabilities(), self._inventory(), self._closing())
        body = _TEXT.sub(lambda text: _OPTION.sub(r'<span class="option">\g<0></span>', text[0]), body)
        return f'<!DOCTYPE html>\n<html lang="{self.say.tag}">\n{head}\n{body}\n</html>\n'.replace("><", ">\n<")

    # ---- what more than one section has ----

    def _paragraph(self, template: Template, **values) -> Markup:
        return _element("p", self.say(template, **values))

    def _title(self, template: str) -> Markup:
        return _element("h3", self.say(template))

    def _listed(self, texts: Sequence[str], rest_in: str) -> list[Markup]:
        """``rest_in``: the field of the result."""
        shown = [_code(text) for text in texts[:LISTED]]
        if len(texts) > LISTED:
            shown.append(self.say("and {n:,} more, under {field} in {file}", n=len(texts) - LISTED, field=_code(rest_in), file=_code("binwitness.json")))
        return shown

    def _places_in(self, locations: Sequence[str], rest_in: str) -> Markup:
        return _bullets(self._listed(locations, rest_in))

    def _names(self, names: Sequence[str], rest_in: str) -> Markup:
        return _element("p", self.say.joined(self._listed(names, rest_in)))

    def _numbers(self, pairs: Iterable[tuple[str, int]]) -> Shown:
        return self.say.joined([self.say("{n:,} {what}", n=n, what=what) for what, n in pairs if n])

    def _severity(self, entry: dict, exploited: bool) -> Shown:
        severity = severity_word(entry["severity"])
        return self.say("{severity}, known to be exploited", severity=severity) if exploited else self.say.part(severity)

    def _component(self, item: dict, name: Markup) -> Shown:
        return self.say("{component} (for development)", component=name) if item.get("scope") == "dev" else name

    def _step_link(self, number: int) -> Markup:
        return _link(self.say("step {n}", n=number), f"#s{number}")

    # ---- what it is about ----

    def _opening(self) -> Markup:
        say, result, components = self.say, self.result, self.summary.get("components") or {}
        finished = result.get("finished") or result.get("started") or ""
        section = _link(say("section 1"), "#not-known")
        rows = [(say("Components"), say.joined([self._with_numbers(len(self.components), sorted((components.get("by_ecosystem") or {}).items())),
                                                *filter(None, [coverage.what_was_not_opened(result)])], "; ")),
                (say("Vulnerabilities"), self._how_many()),
                (say("Not looked up or not known"), say("INCOMPLETE: not everything could be looked up or read; see {section}", section=section)
                 if self.summary.get("incomplete") else say("see {section}", section=section))]
        if self.looked_up:
            exploited = sum(1 for _, finding in self.findings if finding["kev_date_added"] is not None)
            rows[2:2] = [(say("Known to be exploited"), say("not known: the CISA KEV catalog could not be read") if coverage.without_exploit_data(result)
                          else self._as_far_as_known(exploited)),
                         (say("Malicious packages"), self._as_far_as_known(sum(1 for _, finding in self.findings if finding["malicious"])))]
            if self.options.get("upgrades") and self.nothing_known:
                rows.insert(4, (say("Changes to make"), self._as_far_as_known(0)))
            elif self.options.get("upgrades"):
                # None would read as nothing to change where no version could be checked.
                steps = [_link(say(("{n:,} step", "{n:,} steps"), n=len(self.steps)), "#changes")] if self.steps or not self.without_advice else []
                rows.insert(4, (say("Changes to make"), say.joined([*steps, *coverage.missing_targets(result)], "; ")))
            if dates := self._dates():
                sources = _link(say("each source with its date") if len(dates) > 1 else say("its source"), "#sources")
                rows.append((say("Vulnerability data"), say("of {first} to {last}: {sources} is at the end", first=dates[0], last=dates[-1], sources=sources)
                             if dates[-1] != dates[0] else say("of {date}: {sources} is at the end", date=dates[0], sources=sources)))
        if self.decided:
            rows.append((say("Gate"), self._gate()))
        if self.reviews:
            rows.append((say("Reviews"), say(
                "records that could not be read in {file}; what they conclude is not part of this report" if isinstance(self.reviews, str) else (
                    "{n:,} record in {file}; what they conclude is not part of this report",
                    "{n:,} records in {file}; what they conclude is not part of this report"), n=self.reviews, file=_code(REVIEWS_FILENAME))))
        return _together(
            _element("h1", say("Vulnerabilities and components")),
            _element("p", say.joined([_code(one["name"]) for one in result["inputs"]])),
            self._paragraph("Scanned {day} {time} UTC with binwitness {version}.", day=finished[:10], time=finished[11:16],
                            version=result["tool"].get("version", "")),
            self._paragraph("This page was written by binwitness {version}. What the scan did not record is not on it.", version=__version__)
            if result["tool"].get("version") != __version__ else None,
            _element("table", _element("tbody", *(_element("tr", _element("th", label), _element("td", content)) for label, content in rows)),
                     kind="figures"),
            _table("inputs", [say("What was scanned"), say("Size"), _as_it_is("SHA-256")], [
                [_code(one["name"]), say("{n:,} bytes", n=one["size"]) if one.get("size") is not None else self._kind(one),
                 _code(one["sha256"]) if one.get("sha256") else say("none: a directory") if one.get("type") == "directory" else None]
                for one in result["inputs"]]))

    def _kind(self, scanned: dict) -> Shown:
        kind = scanned.get("type", "")
        return self.say(KINDS[kind]) if kind in KINDS else _as_it_is(kind)

    def _dates(self) -> list[str]:
        """Of the sources that say what is vulnerable, the earliest first."""
        return sorted(str(date)[:10] for held in self._sources(True) for _, date in held if date)

    def _sources(self, of_vulnerabilities: bool) -> tuple[list[tuple], list[tuple]]:
        """The local copies and the services, each with the date of its data: those that say what is vulnerable, or the others."""
        sources = self.result.get("data_sources") or {}
        hosts = _ASKED_FOR_VULNERABILITIES | {urlsplit(mirror).hostname for origin, mirror in (self.options.get("mirrors") or {}).items()
                                              if urlsplit(origin).hostname in _ASKED_FOR_VULNERABILITIES}
        return ([(name, held.get("data_as_of")) for name, held in (sources.get("local") or {}).items() if (name not in _NOT_OF_VULNERABILITIES) is of_vulnerabilities],
                [(host, held.get("oldest")) for host, held in (sources.get("online") or {}).items() if (host in hosts) is of_vulnerabilities])

    def _with_numbers(self, number: int, pairs: Iterable[tuple[str, int]]) -> Shown:
        """``pairs``: how many of them are what."""
        of_each = [self.say("{name} {n:,}", name=name, n=n) for name, n in pairs if n]
        return self.say("{n:,} ({of_each})", n=number, of_each=of_each) if of_each else self.say("{n:,}", n=number)

    def _how_many(self) -> Shown:
        if not self.looked_up:
            return self.say("not looked up")
        return self._as_far_as_known(len(self.findings), [
            (severity_word(severity), sum(1 for _, finding in self.findings if finding["severity"] == severity)) for severity in SEVERITIES])

    def _as_far_as_known(self, number: int, pairs: Iterable[tuple[str, int]] = ()) -> Shown:
        return self.say.joined([self.say("not known") if self.nothing_known else self._with_numbers(number, pairs),
                                *coverage.missing_numbers(self.result)], "; ")

    def _gate(self) -> Shown:
        decided, switches = self.decided, self.decided["switches"]
        asked = " ".join([f"--fail-on {switches['fail_on']}"] * bool(switches["fail_on"]) + ["--fail-on-kev"] * bool(switches["fail_on_kev"])
                         + ["--fail-on-ignore-dev"] * bool(switches.get("fail_on_ignore_dev")))
        return self.say(("{outcome} on {day} ({asked}): {n:,} finding counted, {accepted:,} accepted; a vulnerability in several components is one for each",
                         "{outcome} on {day} ({asked}): {n:,} findings counted, {accepted:,} accepted; a vulnerability in several components is one for each"),
                        outcome=said(GATE[decided["exit_status"]]),
                        day=decided["day"], asked=asked, n=len(decided["counted"]), accepted=len(decided["not_counted"]["accepted"]))

    # ---- 1 ----

    def _not_known(self) -> Markup:
        return _together(
            _element("h2", self.say("1. What was not looked up, and what is not known"), id="not-known"),
            self._paragraph("Nothing in this section means that there is no vulnerability: it is where the scan did not look, or could not tell. "
                            "The same file can be in more than one of the lists."),
            self._not_looked_up(),
            self._title("The application itself"), self._application(),
            self._under(self._title("Components known by weaker evidence"), self._by_weaker_evidence()),
            self._under(self._title("Records that may concern these components"), self._candidates()),
            self._under(self._title("Advisories that name a project and not the module"), self._unplaced()),
            self._under(self._title("Whether the application can reach a flaw"), self._reach()),
            self._under(self._title("Warnings of the scan"), self._warnings()))

    @staticmethod
    def _under(title: Markup, content: Markup | None) -> Markup | None:
        return _together(title, content) if content else None

    def _not_looked_up(self) -> Markup:
        by_kind: dict[str, list[tuple]] = {kind: [] for kind in coverage.TITLES}
        for rows in (self._turned_off(), self._incomplete(), self._not_in_the_result(), self._nameless(), self._own()):
            for kind, told, names in rows:
                by_kind[kind].append((told, names))
        return _together(
            None if any(by_kind[kind] for kind in by_kind if kind != coverage.NOT_KNOWN)
            else self._paragraph("Every lookup that the scan made was answered, and none was turned off."),
            *(_together(self._title(title), _bullets(_together(told, names) for told, names in by_kind[kind]), self._unidentified() if kind == coverage.NOT_KNOWN else None)
              for kind, title in coverage.TITLES.items() if by_kind[kind]))

    def _turned_off(self) -> Iterator[tuple]:
        options = self.options
        for option, told in TURNED_OFF.items():
            if not options.get(option, True):
                yield coverage.OUT_OF_SCOPE, self.say(told), None
        if options.get("exclude"):
            yield (coverage.OUT_OF_SCOPE, self.say("Left out at the user's wish (--exclude): {patterns}.",
                                                   patterns=self.say.joined([_code(one) for one in options["exclude"]])), None)

    def _incomplete(self) -> Iterator[tuple]:
        """The lookups that were due and came to nothing."""
        result, found = self.result, coverage.incomplete(self.result)
        details = {
            "jars_not_looked_up": [jar["locations"][0] for jar in result.get("unidentified") or () if lookup_failed(jar)],
            "files_not_read": result.get("not_read"),
            "lockfiles_not_read": result.get("not_read"),
            "vulnerabilities_not_checked": [name_of(purl) for purl, item in self.components.items() if vulns.is_not_checked(item)],
            "names_not_sent": sorted({entry["package"] for entry in result.get("kept_back") or [] if entry["status"] == registries.NOT_CHECKED}),
            "scripts_not_looked_up": result.get("scripts_not_looked_up"),
        }
        if {"files_not_read", "lockfiles_not_read"} <= {gap.name for gap in found}:
            del details["files_not_read"]       # one list has both
        for gap in found:
            told, names = gap.what, details.get(gap.name)
            if gap.name == "scripts_not_looked_up" and len(names or ()) > gap.count:
                told = said("{what}, in {n:,} places", what=told, n=len(names))
            named = {*(names or ())} & self.found_at if gap.name == "scripts_not_looked_up" else ()
            if coverage.remark(gap):
                told = said("{what} (a gate with --fail-on-kev exits with 4 for it)", what=told)
            listed = self._names if gap.name in ("vulnerabilities_not_checked", "names_not_sent") else self._places_in
            yield gap.kind, self.say.joined([self.say.sentence(beside(filter(None, [told, gap.follows]))), *([self.say((
                "The file in {n:,} of these places tells the version of a component, which is in section 4.",
                "The files in {n:,} of these places tell the version of a component, which is in section 4."), n=len(named))] if named else [])], " "
            ), listed(names, gap.field) if names else None

    def _not_in_the_result(self) -> Iterator[tuple]:
        """What names packages that the scan has no version of, or did not look for."""
        say, result = self.say, self.result
        files, folders = uncovered.projects_and_packages(result.get("not_covered") or {})
        for ecosystem, found_at in files.items():
            yield (coverage.OUT_OF_SCOPE, say((
                "What {n:,} {ecosystem} project file asks for is not in this result, so its vulnerabilities are not either.",
                "What {n:,} {ecosystem} project files ask for is not in this result, so its vulnerabilities are not either."), n=len(found_at), ecosystem=ecosystem),
                self._places_in(uncovered.nearest_first(found_at), "not_covered"))
        if folders:
            yield coverage.NOT_KNOWN, say.sentence(uncovered.without_metadata(folders)), self._places_in(folders, "not_covered")
        for ecosystem, asks in (result.get("missing_dependencies") or {}).items():
            names = sorted({name for asked in asks.values() for name in asked})
            yield (coverage.OUT_OF_SCOPE, say((
                "{n:,} {ecosystem} package that a project asks for was not found in it: {follows}.",
                "{n:,} {ecosystem} packages that a project asks for were not found in it: {follows}."), n=len(names), ecosystem=ecosystem,
                follows=uncovered.not_in_it(len(names))), self._names(names, "missing_dependencies"))
        for ecosystem, source in source_only.of(result).items():
            yield (coverage.NOT_KNOWN, say((
                "{what}: of {n:,} package that they import, it is not known which version is used, nor what vulnerabilities that has. Where it is imported first:",
                "{what}: of {n:,} packages that they import, it is not known which versions are used, nor what vulnerabilities those have. Where each is "
                "imported first:"),
                what=say.sentence(source_only.what(ecosystem, source)).rstrip(".。"), n=len(source["imports"])),
                self._places_in([f"{name}: {source['imports'][name]['first']}" for name in source_only.names(source)], "source_only"))
        at_hand: dict[str, list[str]] = defaultdict(list)
        for entry in result.get("scripts_without_version") or ():
            at_hand[entry["package"]] += entry["locations"]
        for field, told in uncovered.without_version_by_field(result).items():
            yield (coverage.OUT_OF_SCOPE if field == "outside_registry" else coverage.NOT_KNOWN, say("{text}.", text=told),
                   self._places_in([self._with_others(f"{name}: {there[0]}", there) for name, there in sorted(at_hand.items())], field)
                   if field == "scripts_without_version" else None)

    def _own(self) -> Iterator[tuple]:
        """What was taken for the deliverer's own, or for no part of the delivery."""
        say, result, options = self.say, self.result, self.options
        for from_a_host in (True, False):
            own = [entry for entry in result.get("kept_back") or [] if entry["status"] == registries.OWN and bool(entry["hosts"]) is from_a_host]
            if own:
                names = sorted({entry["package"] for entry in own})
                hosts = beside(sorted({host for entry in own for host in entry["hosts"]}), ", ")
                yield (coverage.OUT_OF_SCOPE, say((
                    "{n:,} package from {hosts} was taken for the deliverer's own and not looked up: nothing from there is known as public.",
                    "{n:,} packages from {hosts} were taken for the deliverer's own and not looked up: nothing from there is known as public.")
                    if hosts else (
                    "{n:,} package from a folder of the project was taken for the deliverer's own and not looked up: no public list has the name.",
                    "{n:,} packages from a folder of the project were taken for the deliverer's own and not looked up: no public list has the name."),
                    n=len(names), hosts=hosts), self._names(names, "kept_back"))
        for gap in coverage.not_asked(result):
            names, others = coverage.names_not_asked(result)
            yield (gap.kind, say("{text}.", text=beside(filter(None, [gap.what, gap.follows]))),
                   self._names(names if gap.follows else others, gap.field))
        if first_party := result.get("first_party"):
            yield (coverage.OUT_OF_SCOPE, say((
                "{n:,} jar was taken for the deliverer's own code, for which there are no public advisories.",
                "{n:,} jars were taken for the deliverer's own code, for which there are no public advisories."), n=len(first_party)),
                self._places_in([one["locations"][0] for one in first_party], "first_party"))
        for option, told in NAMED_AS_OWN.items():
            if options.get(option):
                yield coverage.OUT_OF_SCOPE, say(told, prefixes=say.joined([_code(one) for one in options[option]], " or ")), None
        if number := (self.summary.get("scripts") or {}).get("project_files_not_looked_up"):
            yield (coverage.OUT_OF_SCOPE, say(("{n:,} script taken for the project's own source and not looked up.",
                                               "{n:,} scripts taken for the project's own source and not looked up."), n=number),
                   self._places_in(result.get("project_scripts") or [], "project_scripts"))
        if number := (self.summary.get("jars") or {}).get("skipped_java_runtime"):
            yield (coverage.OUT_OF_SCOPE, say(("{n:,} jar of a Java runtime was skipped.", "{n:,} jars of a Java runtime were skipped."), n=number), None)
        if caches := result.get("skipped_build_caches"):
            yield (coverage.OUT_OF_SCOPE, say(("{n:,} folder that a build tool keeps for itself was skipped.",
                                               "{n:,} folders that a build tool keeps for itself were skipped."), n=len(caches)),
                   self._places_in(sorted(caches), "skipped_build_caches"))

    def _application(self) -> Markup:
        say = self.say
        if named := self.result.get("products"):
            return _bullets(map(self._named, named))
        if told := products.told(self.result):
            return _together(_bullets(say("{text}.", text=text) for text in told), _element("p", say.sentence(said(products.HINT))))
        if not self.looked_up:
            return self._paragraph("Its vulnerabilities were not looked up.")
        if found := products.applications(self.result):
            return _bullets(say("{application}: what NVD's records say of it as a product was looked at; those that may concern it are in {file}.",
                                application=_code(one.label), file=_code("candidates.csv")) for one in found)
        return self._paragraph("As far as the scan can tell, what was delivered is libraries and no application of its own.")

    def _named(self, one: dict) -> Shown:
        """A product that the user named."""
        told = self.say("{product} was looked up as a product, by the version ranges in NVD's records: {n:,} of {records:,} cover this version",
                        product=_code(f"{one['product']} {one['version']}"), n=len(one["vulnerabilities"]), records=one["nvd_records"])
        if one["records_without_version"]:
            told = self.say("{text}, and {n:,} more state no version", text=told, n=len(one["records_without_version"]))
        if one["vulnerabilities"]:
            told = self.say("{text} ({link})", text=told, link=_link(self.say("listed apart"), "#products"))
        return self.say("{text}.", text=told)

    def _nameless(self) -> Iterator[tuple]:
        """What was looked up, or looked at, and has no name or no known contents."""
        say, result = self.say, self.result
        if number := sum(1 for jar in result.get("unidentified") or () if not lookup_failed(jar)):
            yield (coverage.NOT_KNOWN, say((
                "{n:,} jar could not be identified, so no vulnerability of it was looked up. Libraries that are recognised inside of one are "
                "components of their own. They are in the table below.",
                "{n:,} jars could not be identified, so no vulnerability of them was looked up. Libraries that are recognised inside of one are "
                "components of their own. They are in the table below."), n=number), None)
        gaps, dependencies = coverage.others(result), self._without_dependencies()
        for gap in gaps:
            if gap.name == coverage.BY_NAME:
                continue
            if gap.name == "dependencies":
                yield gap.kind, dependencies, None
                continue
            names = coverage.after_a_look(result, gap.field)
            yield gap.kind, say.sentence(gap.what), self._places_in(names, gap.field) if names else None
        if dependencies and not any(gap.name == "dependencies" for gap in gaps):
            yield coverage.NOT_KNOWN, dependencies, None
        if at := uncovered.packed_alone(result):
            yield (coverage.NOT_KNOWN, say(("{n:,} packed script whose contents nothing in the delivery tells.",
                                            "{n:,} packed scripts whose contents nothing in the delivery tells."), n=len(at)), self._places_in(at, "packed_scripts"))
        yield from ((coverage.NOT_KNOWN, say("{text}.", text=told), None) for told in uncovered.told_by_scripts(result))

    def _without_dependencies(self) -> Shown | None:
        """How the numbers go together that the section has for this: of those with nothing known, of those with a part, and of the lookups."""
        say, known = self.say, self.summary.get("dependencies") or {}
        gap = next((gap for gap in coverage.others(self.result) if gap.name == "dependencies"), None)
        partly = known.get("parents_not_read") or 0
        told = [*([say.sentence(gap.what)] if gap else []), *([say((
            "Of {n:,} jar or merged library, what a parent POM declares is not known.",
            "Of {n:,} jars or merged libraries, what a parent POM declares is not known."), n=partly)] if partly else [])]
        if len(told) > 1:
            told.append(say("One can be in both numbers."))
        if gap and (known.get("merged_libraries") or {}).get("not_known"):
            told.append(say("A library merged into a jar counts as a jar."))
        if told and (self.summary.get("incomplete") or {}).get("dependencies_not_read"):
            told.append(say("Those above whose dependencies could not be read are among these."))
        return say.joined(told, " ") if told else None

    def _unidentified(self) -> Markup | None:
        say, unknown = self.say, [jar for jar in self.result.get("unidentified") or () if not lookup_failed(jar)]
        return _table("nameless", [say("Jar"), say("Why"), say("What it says of itself")], [
            [self._places(jar["locations"]), say(stored(jar, "reason")), _as_it_is(jar["hint"]) if jar.get("hint") else say("nothing")]
            for jar in unknown]) if unknown else None

    def _by_weaker_evidence(self) -> Markup | None:
        rows, changed = [], defaultdict(list)
        for item in self.components.values():
            for file in item.get("files") or ():
                changed["not-asked" if file.get("not_asked") else file.get("published")].append(file["locations"][0])
        for kind, what in NOT_PUBLISHED.items():
            if there := changed.get(kind):
                rows.append((self.say(("{n:,} jar: each {what}.", "{n:,} jars: each {what}."), n=len(there), what=said(what)),
                             self._places_in(sorted(there), "components")))
        if traced := [name_of(purl) for purl, item in self.components.items() if item.get("confidence") == "trace"]:
            rows.append((self.say(("{n:,} component known by a trace alone: {what}.", "{n:,} components known by a trace alone: {what}."),
                                  n=len(traced), what=said(KNOWN_BY["trace"])), self._names(traced, "components")))
        return _bullets(_together(told, names) for told, names in rows) if rows else None

    def _candidates(self) -> Markup | None:
        say, found = self.say, self.summary.get("candidates")
        if not self.looked_up or found is None:
            return None
        if not found.get("checked"):
            return self._paragraph("NVD's records that no advisory ties to a package were not looked at: {reason}.",
                                   reason=stored(found, "not_checked") if found.get("not_checked") else str(found.get("not_checked")))
        number = found["components"]["without_link"]
        without = say(("{n:,} component could not be looked for there, since what NVD calls it is not known.",
                       "{n:,} components could not be looked for there, since what NVD calls them is not known."), n=number) if number else _as_it_is("")
        if not found["total"]:
            return _together(_element("p", say.joined([say(
                "Among NVD's records that no advisory ties to a package, none was found that may concern one of these."), without], " ")))
        severities = self._numbers((severity_word(name), n) for name, n in found["by_severity"].items())
        return _together(
            _element("p", say.joined([say((
                "{n:,} CVE record ({severities}) may concern a component, but no advisory ties it to the package, and nobody confirmed it. They are "
                "leads for a manual check, are not counted among the vulnerabilities, and are listed in {file}.",
                "{n:,} CVE records ({severities}) may concern a component, but no advisory ties them to the package, and nobody confirmed it. They are "
                "leads for a manual check, are not counted among the vulnerabilities, and are listed in {file}."),
                n=found["total"], severities=severities, file=_code("candidates.csv")), without], " ")),
            self._worst_candidates())

    def _unplaced(self) -> Markup | None:
        """The advisories on a delivered library's project that nothing places on one of its modules."""
        say, rows = self.say, self.result.get("unplaced_advisories") or []
        if not rows:
            return None
        number, more = sum(len(row["advisories"]) for row in rows), len(rows) - LISTED

        def advisories(row: dict) -> Shown:
            shown = [say("{id} ({severity})", id=one["id"], severity=self._severity(one, bool(one["kev_date_added"]))) for one in row["advisories"][:ADVISORIES]]
            rest = len(row["advisories"]) - ADVISORIES
            return say.joined(shown + ([say("and {n} more", n=rest)] if rest > 0 else []), "; ")

        def project(row: dict) -> Markup:
            return _bullets(say("{component} ({jar})", component=_code(p["name"]), jar=said(unplaced.JAR_SHORT[p["jar"]])) for p in row["packages"])

        def delivered(row: dict) -> Markup:
            names = ((_code(f"{c['name']} {c['version']}"), c["same_project"]) for c in sorted(row["components"], key=lambda c: not c["same_project"]))
            return _bullets(name if same else say("{component} (not known whether it is of that project)", component=name) for name, same in names)
        return _together(
            self._paragraph((
                "{n:,} CVE is attributed to a project that, going by the groupId, the delivery may hold modules of, and nothing tells which of its modules has the flaw. The "
                "vendor's advisory has to be read for each. They are not counted above.",
                "{n:,} CVEs are attributed to a project that, going by the groupId, the delivery may hold modules of, and nothing tells which of its modules has the flaw. The "
                "vendor's advisory has to be read for each. They are not counted above."), n=number),
            _table("unplaced", [say("Named by the advisory"), _as_it_is("CVE"), say("Delivered, going by the groupId")], [
                [project(row), advisories(row), delivered(row)] for row in rows[:LISTED]]),
            self._paragraph("and {n:,} more, in {file}", n=more, file=_code("binwitness.json")) if more > 0 else None)

    def _worst_candidates(self) -> Markup | None:
        say, found = self.say, sorted((self.result.get("candidates") or {}).values(), key=lambda one: (
            SEVERITIES.index(one["severity"]), not one.get("kev_date_added"), one["id"]))
        if not found:
            return None
        more = len(found) - LISTED
        return _together(
            _table("candidates", [_as_it_is("CVE"), say("Severity"), say("Component")], [
                [_as_it_is(one["id"]), self._severity(one, bool(one.get("kev_date_added"))),
                 self._places([name_of(purl) for purl in one["affects"]], MORE_COMPONENTS)] for one in found[:LISTED]]),
            self._paragraph("and {n:,} more, in {file}", n=more, file=_code("candidates.csv")) if more > 0 else None)

    def _reach(self) -> Markup | None:
        say = self.say
        if not self.looked_up or not self.findings:
            return None
        if not self.options.get("reachability"):
            return self._paragraph("It was not looked into (--no-reachability).") if "reachability" in self.options else None
        found = self.summary.get("reachability")
        if not found or not found.get("pairs"):
            return None
        short = reachability.NOT_ANALYSED_SHORT
        reasons = self._numbers((said(short[code]) if code in short else code, n) for code, n in found["not_analysed_by_reason"].items())
        told = say((
            "Of {pairs}, {n:,} has a potential path from the application's classes to those with the flaw, for {without:,} no path was found, and "
            "{not_analysed} could not be analysed",
            "Of {pairs}, {n:,} have a potential path from the application's classes to those with the flaw, for {without:,} no path was found, and "
            "{not_analysed} could not be analysed"), n=found["potential_path"], without=found["no_path_found"],
            pairs=said(("{n:,} pair of a vulnerability and a component it is in", "{n:,} pairs of a vulnerability and a component it is in"), n=found["pairs"]),
            not_analysed=said("{n:,}", n=found["not_analysed"]))
        return _element("p", say.joined([
            say("{text} ({reasons}).", text=told, reasons=reasons) if reasons else say("{text}.", text=told), *self._partly_searched(),
            say("A path is no proof that the flaw can be exploited, and no path found is no proof that it cannot: whether an attacker's input gets there, "
                "and whether privileges, configuration and environment allow it, was not judged.")], " "))

    def _partly_searched(self) -> list[Shown]:
        number = sum((there := affected.get("reachability") or {}).get("finding") == "no_path_found" and reachability.partly_searched(there)
                     for _, finding in self.findings for affected in finding["affects"].values())
        return [self.say((
            "Of those without a path, {n:,} was only partly searched: some fix commits could not be read, or some classes with the flaw or some "
            "applications were not searched. Section 3 says which.",
            "Of those without a path, {n:,} were only partly searched: some fix commits could not be read, or some classes with the flaw or some "
            "applications were not searched. Section 3 says which."), n=number)] if number else []

    def _warnings(self) -> Markup | None:
        if not self.result.get("warnings"):
            return None
        return _together(self._paragraph("In the words of the scan. Some say more on what is above."),
                         _bullets(_prose(self.say(warning)) for warning in stored_list(self.result, "warnings")))

    # ---- 2 ----

    def _changes(self) -> Markup:
        say, title = self.say, _element("h2", self.say("2. What to change"), id="changes")
        if not self.looked_up:
            return _together(title, self._paragraph("Not known: vulnerabilities were not looked up."))
        parts = [title]
        if self.nothing_known:
            parts.append(self._paragraph("Not known: no component could be checked for vulnerabilities."))
        elif not self.options.get("upgrades"):
            parts.append(self._paragraph("Not known: which version to go to was not looked up."))
        elif not self.steps and not self.without_advice:
            parts.append(self._paragraph("The result has no advice for the vulnerabilities in section 3." if self.findings
                                         else "No vulnerability was found that calls for a change. Section 1 says where nobody looked."))
        if self.steps:
            parts.append(self._paragraph(
                "In the order to take the steps in: malicious packages, then what is known to be exploited, then by severity. The versions "
                "were weighed by the advisories alone; whether the application works with them was not tried."))
            if any(lower_of(step) for step in self.steps):
                parts.append(self._paragraph(
                    "Some steps go past a version that an advisory names as fixed. “Not lower” says what is with that one, and {field} in {file} names "
                    "all of it.", field=_code("lower_fixed_versions"), file=_code("binwitness.json")))
            if self._is_in_several_steps():
                parts.append(self._paragraph(
                    "One vulnerability can be in several components, or in two versions of the same one. Each step says what it clears "
                    "in its own, so the numbers of the steps can add up to more than the vulnerabilities there are."))
            parts += [self._step(number, step) for number, step in enumerate(self.steps, 1)]
        if self.without_advice:
            parts += [self._title("Without advice"),
                      self._paragraph("For these no upgrade could be verified; each says why." if all(entry["reason"] for entry in self.without_advice)
                                      else "For these no upgrade could be verified."),
                      *(self._without_advice(entry) for entry in self.without_advice)]
        if entries := (self.decided or {}).get("acceptances"):
            parts += [_element("h3", say("Risks that were accepted")), self._acceptances(entries)]
        return _together(*parts)

    def _is_in_several_steps(self) -> bool:
        named = [ident for step in self.steps for ident in {*step["clears"], *step["remaining"]}]
        return len(named) > len(set(named))

    def _ids(self, idents: Iterable[str]) -> Shown:
        return self.say.joined([_link(_as_it_is(ident), f"#{self.anchors[ident]}") if ident in self.anchors else ident for ident in idents])

    def _numbered(self, idents: Sequence[str]) -> Shown:
        return self.say("{n:,}: {ids}", n=len(idents), ids=self._ids(idents))

    def _step(self, number: int, step: dict) -> Markup:
        say = self.say
        worst = [say("severity {severity}", severity=severity_word(step["worst_severity"]))] if step["worst_severity"] else []
        worst += [say("known to be exploited")] if step["known_exploited"] else []
        if step["with_potential_path"] is not None:
            worst.append(say("{n:,} with a potential path from the application", n=step["with_potential_path"]) if step["with_potential_path"]
                         else self._no_path(step))
        merged = dict.fromkeys(host for one in step.get("merged_into") or () for host in one["in"])
        within = what_of_it(step, name_of)
        condition = only_if(step)
        meaning = (say("Why", sense="of a step"), say(step["meaning"])) if step["action"] != HOST else (None, None)
        return _element(
            "section", _element("h4", say("{number}. {step}", number=number, step=say.opening(headline(step))), id=f"s{number}"),
            self._paragraph("To be done {condition}.", condition=condition) if condition else None,
            _facts((say("Worst"), say.joined(worst)),
                   (say("Clears"), self._numbered(step["clears"]) if step["clears"] else say("none")),
                   (say("Remains"), self._what_remains(step)),
                   (say("Brings in"), self._numbered(step["introduced"]) if step["introduced"] else None),
                   (say("Inside") if step["action"] == HOST else say("Artifacts"), _bullets(map(say.part, within)) if within else None),
                   meaning,
                   (say("Not lower"), _bullets(map(say.part, lower)) if (lower := lower_of(step)) else None),
                   *((say(label), say(told)) for label, told in other_ways(step)),
                   (say("Fixed elsewhere"), say.part(fixed_elsewhere(step) or "")),
                   (say("Merged into"), say.joined(map(name_of, merged))),
                   (say("Brought in by"), _bullets(map(say.part, ways)) if (ways := step_ways(step)) else None),
                   (say("To be known"), _bullets(map(say.part, notes)) if (notes := step_notes(step)) else None)), kind="entry within" if condition else "entry")

    def _no_path(self, step: dict) -> Shown:
        """For a step with no path to any flaw: how many of them that says nothing of, as it was not told for each component that has it."""
        if step["action"] == HOST:
            # Not the bundled ones alone: those inside that no upgrade could be verified for are not among them, and their findings remain.
            inside = [purl for purl, item in self.components.items() if step["host"] in upgrades.hosts_of(item, self.components)[0]]
        else:
            inside = step.get("members") or [step["component"]]
        told: dict[str, bool] = {}
        for ident in [*step["clears"], *step["remaining"], *(x["id"] for one in (step, *step.get("bundled", ())) for x in one.get("via_alias") or ())]:
            affects = (self.result["vulnerabilities"].get(ident) or {}).get("affects") or {}
            found = [affects[purl].get("reachability") or {} for purl in inside if purl in affects]
            told[ident] = all(there.get("finding") in ("potential_path", "no_path_found") for there in found)
        without = sum(not known for known in told.values())
        return self.say("no potential path from the application was found, and {n:,} of {of:,} could not be analysed", n=without, of=len(told)
                        ) if without else self.say("no potential path from the application was found")

    def _what_remains(self, step: dict) -> Shown:
        say, left = self.say, step["remaining"]
        there = said(THERE["host" if step["action"] == HOST else "family" if "family" in step else "product" if "product" in step else "component"])
        if not left:
            return say("none {there}", there=there)
        why = [say("{ids}: {reason}", ids=self._ids(one["ids"]), reason=one["reason"]) if one["ids"] else say.part(one["reason"])
               for one in step.get("why_remaining") or ()]
        if not why:
            return say("{n:,} {there}: {ids}", n=len(left), there=there, ids=self._ids(left))
        if others := [ident for ident in left if not any(ident in one["ids"] for one in step["why_remaining"])]:
            why.append(self._ids(others))
        return _together(self._paragraph("{n:,} {there}", n=len(left), there=there), _bullets(why))

    def _without_advice(self, entry: dict) -> Markup:
        say, versions = self.say, named_as_fixed(entry)
        return _element("section", _element("h4", say.part(subject(entry))), _facts(
            (say("Vulnerabilities"), self._numbered(entry["findings"])), (say("Why"), say.part(entry["reason"] or "")),
            (say("Fixed in"), say("{versions}, as the advisories say", versions=versions) if versions else None)), kind="entry")

    def _acceptances(self, entries: list[dict]) -> Markup:
        say = self.say

        def state(entry: dict) -> Shown:
            if entry["state"] == "holds":
                return say("until {date}", date=entry["until"])
            why = beside(gate.why_not(entry))
            return say("does not hold: {why}", why=why) if entry["state"] == "void" else say("not used: {why}", why=why)
        return _table("accepted", [say("Vulnerability"), say("Component"), say("Accepted by"), say("Because"), say("Holds")], [
            [_as_it_is(entry["vulnerability"]), _code(name_of(entry["component"])), _as_it_is(entry["accepted_by"]), _as_it_is(entry["reason"]), state(entry)]
            for entry in entries])

    # ---- 3 ----

    def _vulnerabilities(self) -> Markup:
        say, title = self.say, _element("h2", self.say("3. The vulnerabilities, and what each rests on"), id="vulnerabilities")
        if not self.looked_up:
            return _together(title, self._paragraph("They were not looked up."))
        parts = [title]
        if not self.findings:
            parts.append(self._paragraph("Not known: no component could be checked. Section 1 says why." if self.nothing_known
                                         else "None was found in what was looked up. Section 1 says what was not."))
        else:
            used = [kind for kind in KNOWN_BY if any(item.get("confidence") == kind for item in self.components.values())]
            parts += [self._paragraph("Each is there because an advisory names the package and covers the version. How the component is known says how sure "
                                      "the version is:"),
                      _bullets(say("{kind}: {meaning}", kind=_element("b", self._confidence(kind)), meaning=said(KNOWN_BY[kind])) for kind in used)]
            parts += [self._finding(key, finding) for key, finding in self.findings]
        if any(one["vulnerabilities"] for one in self.result.get("products") or ()):
            parts += [_element("h3", say("Of the products that the user named"), id="products"),
                      self._paragraph("Matched by the version ranges in NVD's records, which are wider than the flaw at times. They are not counted above."),
                      *(self._product(one) for one in self.result["products"] if one["vulnerabilities"])]
        return _together(*parts)

    def _confidence(self, kind: str) -> Shown:
        return self.say(CONFIDENCE[kind]) if kind in CONFIDENCE else _as_it_is(kind)

    def _finding(self, key: str, finding: dict) -> Markup:
        say, exploited, score = self.say, finding["kev_date_added"], finding.get("cvss_score")
        severity = severity_word(finding["severity"])
        told = [say("severity {severity}", severity=severity) if score is None else say("severity {severity} ({score})", severity=severity, score=score)]
        told += [say("a malicious package")] if finding["malicious"] else []
        if exploited is not None:
            told.append(say("known to be exploited (in CISA's catalog since {date})", date=exploited) if exploited else say("known to be exploited"))
        told += [say("only in development dependencies")] if key in self.development else []
        told += [say("only in components known by a trace")] if key in self.traced else []
        others = [ident for ident in dict.fromkeys(finding["aliases"]) if ident != key and ident not in (finding.get("osv_ids") or ())]
        source = finding.get("severity_source")
        by_score = say("the rating follows the word of an advisory: by the score it would be {severity}", severity=severity_word(vulns.rating(score))
                       ) if source == "advisory" and score is not None and vulns.rating(score) != finding["severity"] else None
        return _element(
            "section", _element("h4", say("{what}: {told}", what=key, told=say.joined(told)), id=self.anchors[key]),
            _element("p", say("{summary}", summary=_prose(finding["summary"]))) if finding.get("summary") else None,
            _facts((say("Also known as"), say.joined(others)),
                   (say("Advisory"), say.joined([_link(_as_it_is(ident), f"https://osv.dev/vulnerability/{quote(ident, safe='')}") for ident in finding.get("osv_ids") or ()])),
                   (say("Published"), _as_it_is((finding.get("published") or "")[:10])),
                   (say("Severity from"), say.joined(filter(None, (say(source, sense="of a severity") if source in SEVERITY_SOURCES else source,
                                                                   finding.get("cvss_vector"), by_score))))),
            *(self._affected(key, purl, affected) for purl, affected in finding["affects"].items()), kind="entry")

    def _affected(self, key: str, purl: str, affected: dict) -> Markup:
        say, item = self.say, self.components.get(purl) or {}
        accepted = self.accepted.get((key, purl))
        lower = [say("{step} goes past {version}: {reasons}", step=self._step_link(number), version=one["version"],
                     reasons=beside(upgrades.lower_reason(why, uncovered.first_few) for why in one["why"]))
                 for number, one in self.lower_than_the_target.get((key, purl), ())]
        return _facts(
            (say("Component"), self._component(item, _code(name_of(purl)))),
            (say("Found in"), self._places(item.get("locations") or [])),
            # What is said of several files of one component has the same beginning in each.
            (say("Known by"), say("{kind}: {meaning}", kind=_element("b", self._confidence(item["confidence"])), meaning=stored_parts(item["evidence"], "method", usual_methods()))
             if item else None),
            (say("Brought in by"), _bullets(map(say.part, ways)) if (ways := brought_in_by(item)) else None),
            (say("Fixed in"), self._fixed_in(key, purl, affected, item)),
            (say("Why later"), _bullets(lower) if lower else None),
            (say("Reached"), self._reached(affected.get("reachability"))),
            (say("Accepted"), say("by {who} until {date}: {reason}", who=accepted["accepted_by"], date=accepted["until"], reason=accepted["reason"])
             if accepted else None))

    def _fixed_in(self, key: str, purl: str, affected: dict, item: dict) -> Shown:
        say, others = self.say, fixed_under(item, key)
        if affected["fixed"]:
            fixed = say.joined(affected["fixed"])
        else:
            fixed = say(NOT_A_REPLACEMENT, others=others) if others else say("no fixed version is named")
        if affected.get("via"):
            fixed = say("{fixed} (from the advisory of {name})", fixed=fixed, name=affected["via"])
        steps = self.steps_of.get((key, purl))
        return say("{fixed}; see {steps}", fixed=fixed, steps=say.joined(map(self._step_link, steps))) if steps else fixed

    def _places(self, locations: Sequence[str], more_of: Template = MORE_PLACES) -> Markup | None:
        if not locations:
            return None
        more = len(locations) - PLACES
        return _bullets([*map(_code, locations[:PLACES]), *([self.say(more_of, n=more)] if more > 0 else [])])

    def _with_others(self, place: str | Markup, locations: Sequence[str]) -> Shown:
        """One of the places, and how many more there are."""
        return self.say(("{place} and {n:,} more place", "{place} and {n:,} more places"), place=place, n=len(locations) - 1
                        ) if len(locations) > 1 else self.say.part(place)

    def _reached(self, found: dict | None) -> Shown | None:
        if not found:
            return None
        if found["finding"] != "potential_path":
            return self.say(reachability.outcome(found))
        return self.say("a potential path, confirmed by bytecode: {chain}" if found["evidence"] == "bytecode"
                        else "a potential path, in part inferred: {chain}", chain=self.say.joined([_code(step["class"]) for step in found["chain"]], " → "))

    def _product(self, one: dict) -> Markup:
        say = self.say

        def told(entry: dict) -> Shown:
            return say(beside([*map(nvd.range_text, entry["versions"]), *(said(products.FLAGS[flag]) for flag in entry["flags"])]))
        return _together(_element("h4", _as_it_is(f"{one['product']} {one['version']}")), _table(
            "products", [_as_it_is("CVE"), say("Severity"), say("What it is"), say("NVD's range")], [
                [_as_it_is(entry["id"]), self._severity(entry, entry["kev_date_added"] is not None), _prose(entry["description"]), told(entry)]
                for entry in one["vulnerabilities"]]))

    # ---- 4 ----

    def _inventory(self) -> Markup:
        say, title = self.say, _element("h2", self.say("4. The components"), id="components")
        if not self.components:
            return _together(title, self._paragraph("None was found."))

        def vulnerable(item: dict) -> Shown:
            if not self.looked_up:
                return say("not looked up")
            number = len(item["vulnerabilities"])
            if item.get("vulnerabilities_checked") is not False:
                return say("{n:,}", n=number)
            if number:
                return say("{n:,} known, not all looked up", n=number)
            return say("not asked") if vulns.is_not_asked(item) else say("not looked up")

        by_ecosystem: dict[str, list[dict]] = defaultdict(list)
        for item in self.components.values():
            by_ecosystem[item["ecosystem"]].append(item)
        parts = [title]
        for ecosystem, items in by_ecosystem.items():
            parts += [_element("h3", say("{what}: {n:,}", what=ecosystem, n=len(items))), _table(
                "components", [say("Component"), say("License"), say("Known by"), say("Found in"), say("Vulnerabilities")], [
                    [self._component(item, _code(f"{item['name']} {item['version']}")), say.part(licenses_of(item) or why_no_license(item, self.result)),
                     self._confidence(item["confidence"]), self._with_others(_code(item["locations"][0]), item["locations"]), vulnerable(item)]
                    for item in items])]
        return _together(*parts)

    def _closing(self) -> Markup:
        def data(of_vulnerabilities: bool) -> Markup | None:
            # Of today or from the cache: the day tells.
            local, online = ([said("{name} of {date}", name=name, date=str(date or "?")[:10]) for name, date in held] for held in self._sources(of_vulnerabilities))
            parts = ([said("local copies {sources}", sources=beside(local, ", "))] if local else []) + (
                [said("answers from {sources}", sources=beside(online, ", "))] if online else [])
            return _element("p", self.say(
                "Data on vulnerabilities: {sources}." if of_vulnerabilities else "Other data: {sources}.", sources=beside(parts))) if parts else None
        return _element(
            "footer", self._paragraph(
                "Written by binwitness {version} from {file}, which has all of this and more: where each component was found, the hashes of its files, and "
                "what the advisories say of each version.", version=__version__, file=_code("binwitness.json")),
            self._sent(), data(True), data(False), id="sources")

    def _sent(self) -> Markup | None:
        say, asked = self.say, self.summary.get("requests")
        if asked is None:
            return None
        questions, held, unanswered = asked["questions"], asked.get("not_sent"), asked.get("without_an_answer", 0)
        if not questions:
            told = say("The scan sent nothing to services on the network")
            if not held:
                return self._paragraph("{text}.", text=told)
        else:
            told = say("The scan sent {names} to {services} on the network", names=said(("{n:,} name", "{n:,} names"), n=asked["names"]),
                       services=said(("{n:,} service", "{n:,} services"), n=asked["services"]))
        if questions and unanswered:
            told = say(("{text} in {n:,} request, without a usable answer", "{text} in {n:,} requests, all of them without a usable answer")
                       if unanswered == questions or questions == 1 else "{text} in {n:,} requests, {unanswered} of them without a usable answer",
                       text=told, n=questions, unanswered=unanswered)
        file = _code(outgoing.FILE_NAME)
        return self._paragraph("{text}; {file} has each request, and the {n:,} that were held back, with the reason.", text=told, file=file, n=held) if held \
            else self._paragraph("{text}; {file} has each request.", text=told, file=file)


# ---- from and to a directory -------------------------------------------------------------------------

def _decided(directory: Path, result: dict) -> dict | None:
    """What a gate said of this very scan; what it said of another that was in the directory is none of it."""
    try:
        outcome = json.loads((directory / gate.FILE_NAME).read_text("utf-8"))
        known, said = gate.of_a_scan(result), outcome["scan"]
        # What a gate of version 1.17.0 wrote of the scan has fewer counts.
        same = said["identity"] == known["identity"] and {**known, **said} == known
        return outcome if same and outcome["acceptances"] is not None else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def write(result: dict, directory: Path, out: Path, say: Language = ENGLISH) -> Path:
    """``directory``: where the result is, with what was written beside it."""
    try:
        reviews: int | str = len(load_reviews(directory))
    except ReviewError:
        reviews = "records that could not be read"
    path = out / FILE_NAME
    path.write_text(_Report(result, reviews, _decided(directory, result), say).page(), "utf-8")
    return path
