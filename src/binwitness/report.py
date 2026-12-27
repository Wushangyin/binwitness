"""A scan's result as one page to hand on: report.html. What was not looked up comes first, since whoever reads that nothing was found
has to know where nobody looked; then what to change, in the order of the plan; then each vulnerability with what it rests on.

What it shows comes from the delivery and from advisories, and neither is trusted. All text gets into the page through :func:`_element`,
which escapes whatever was not made here, and the page's own policy allows no script and loads nothing."""
from __future__ import annotations

import base64
import hashlib
import html
import json
import unicodedata
from collections import defaultdict
from collections.abc import Iterable, Sequence
from pathlib import Path
from urllib.parse import quote, urlsplit

from binwitness import __version__, cna, gate, outgoing, products, reachability, registries, uncovered, vulns
from binwitness.output import INCOMPLETE, brought_in_by, fixed_elsewhere, step_notes, step_ways, what_of_it
from binwitness.plan import HOST, headline, name_of, plan, subject, target_text
from binwitness.reviews import REVIEWS_FILENAME, ReviewError, load_reviews
from binwitness.scan import dev_only, known_by_a_trace, lookup_failed, scopes_of, trace_only
from binwitness.vulns import SEVERITIES

FILE_NAME = "report.html"
# How many of a long list the page names. How many there are in all is always said, and where the others are.
LISTED = 20
PLACES = 3
KNOWN_BY = {
    "exact": "the file is a published one, byte for byte",
    "content": "every entry in the file is that of a published one",
    "declared": "the file itself, a lock file or the metadata of an installed package says so, and nothing else confirms it",
    "trace": "nothing is left of it but a version number, in what it was merged or packed into",
}
# What says nothing of a vulnerability: which files are published ones.
_NOT_OF_VULNERABILITIES = {"maven-hashes"}
_ASKED_FOR_VULNERABILITIES = {urlsplit(url).hostname for url in (vulns.OSV, vulns.KEV, cna.RAW)}
NOT_PUBLISHED = {
    "differs": "differs from the published artifact of its name and version: what was changed in it is not known",
    "not-on-central": "gives itself coordinates that are not published: whether it is what it says was not confirmed",
    "unchecked": "was not compared with the published artifact",
}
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
.products th:nth-child(1) { width: 17%; } .products th:nth-child(2) { width: 13%; } .products th:nth-child(4) { width: 30%; }
.components th:nth-child(1) { width: 32%; } .components th:nth-child(2) { width: 17%; } .components th:nth-child(3) { width: 11%; }
.components th:nth-child(5) { width: 14%; }
ul { margin: 0 0 1rem; padding-left: 1.25rem; }
li { margin: 0 0 .25rem; }
li p { margin: 0; }
.entry { margin: 0; padding: 1.1rem 0 1.2rem; border-top: 1px solid #bbb; }
.entry > p { margin: .25rem 0 0; }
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

class _Markup(str):
    """What was made here. Any other text is escaped on its way into an element."""


def _visible(text: str) -> str:
    """What has no shape of its own, or turns the text around it, as what it is: a file name can hold it to look like another."""
    if text.isprintable():
        return text
    return "".join((f"\\u{ord(c):04x}" if ord(c) < 0x10000 else f"\\U{ord(c):08x}")
                   if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") else c for c in text)


def _escaped(content) -> str:
    return content if isinstance(content, _Markup) else html.escape(_visible(str(content)))


_ATTRIBUTES = {"kind": "class", "column": "data-column"}


def _element(name: str, *inside, **attributes: str) -> _Markup:
    """``inside``: None is left out."""
    written = "".join(f' {_ATTRIBUTES.get(key, key)}="{_escaped(value)}"' for key, value in attributes.items())
    return _Markup(f"<{name}{written}>{''.join(_escaped(one) for one in inside if one is not None)}</{name}>")


def _together(*parts) -> _Markup:
    return _Markup("".join(_escaped(part) for part in parts if part is not None))


def _joined(parts: Iterable, between: str = ", ") -> _Markup:
    return _Markup(_escaped(between).join(_escaped(part) for part in parts))


def _code(text) -> _Markup:
    return _element("code", text)


def _prose(text: str | None) -> str:
    """An advisory's text goes over several lines at times, where a line break means nothing."""
    return " ".join((text or "").split())


def _bullets(items: Iterable) -> _Markup:
    return _element("ul", *(_element("li", item) for item in items))


def _listed(texts: Sequence[str], rest_in: str) -> list[_Markup]:
    shown = [_code(text) for text in texts[:LISTED]]
    if len(texts) > LISTED:
        shown.append(_together(f"and {len(texts) - LISTED:,} more, in ", _code(rest_in)))
    return shown


def _places_in(locations: Sequence[str], rest_in: str) -> _Markup:
    return _bullets(_listed(locations, rest_in))


def _names(names: Sequence[str], rest_in: str) -> _Markup:
    return _element("p", _joined(_listed(names, rest_in)))


def _facts(*rows: tuple[str, object]) -> _Markup | None:
    kept = [(label, content) for label, content in rows if content is not None and content != ""]
    return _element("dl", *(part for label, content in kept for part in (_element("dt", label), _element("dd", content)))) if kept else None


def _table(kind: str, columns: Sequence[str], rows: Iterable[Sequence]) -> _Markup:
    """``kind``: which widths the columns have. On a narrow page each cell says itself what it is."""
    return _element("table", _element("thead", _element("tr", *(_element("th", one) for one in columns))),
                    _element("tbody", *(_element("tr", *(_element("td", cell, column=name) for name, cell in zip(columns, row))) for row in rows)), kind=kind)


def _count(number: int, one: str, many: str | None = None) -> str:
    return f"{number:,} {one if number == 1 else many or one + 's'}"


def _numbers(pairs: Iterable[tuple[str, int]]) -> str:
    return ", ".join(f"{n:,} {name}" for name, n in pairs if n)


# ---- the page ----------------------------------------------------------------------------------------

class _Report:
    def __init__(self, result: dict, reviews: int | str, decided: dict | None):
        self.result, self.reviews, self.decided = result, reviews, decided
        self.options, self.summary = result["options"], result.get("summary") or {}
        self.components = {item["purl"]: item for item in result["components"]}
        self.looked_up = self.options.get("vulnerabilities", True)
        self.unchecked = sum(1 for item in self.components.values() if item.get("vulnerabilities_checked") is False)
        # No lookup came to anything, so that no number of what was found says something.
        self.nothing_known = bool(self.components) and self.unchecked == len(self.components) and not result["vulnerabilities"]
        self.steps, self.without_advice = plan(result)
        scopes, by_a_trace = scopes_of(result), known_by_a_trace(result)
        self.development = {key for key, finding in result["vulnerabilities"].items() if dev_only(finding, scopes)}
        self.traced = {key for key, finding in result["vulnerabilities"].items() if trace_only(finding, by_a_trace)}
        self.findings = sorted(result["vulnerabilities"].items(), key=lambda pair: (
            not pair[1]["malicious"], pair[1]["kev_date_added"] is None, SEVERITIES.index(pair[1]["severity"]),
            pair[0] in self.development, pair[0] in self.traced, pair[0]))
        self.anchors = {key: f"v{number}" for number, (key, _) in enumerate(self.findings, 1)}
        self.steps_of = self._steps_by_finding()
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

    def page(self) -> str:
        names = ", ".join(one["name"] for one in self.result["inputs"])
        policy = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode()
        head = _element("head", _Markup('<meta charset="utf-8">'), _Markup(
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'sha256-{policy}\'; '
            'base-uri \'none\'; form-action \'none\'">'), _Markup('<meta name="viewport" content="width=device-width, initial-scale=1">'),
            _Markup('<meta name="referrer" content="no-referrer">'), _element("title", f"Vulnerabilities and components: {names}"),
            _Markup(f"<style>{_STYLE}</style>"))
        body = _element("body", self._opening(), self._not_known(), self._changes(), self._vulnerabilities(), self._inventory(), self._closing())
        return f'<!DOCTYPE html>\n<html lang="en">\n{head}\n{body}\n</html>\n'.replace("><", ">\n<")

    # ---- what it is about ----

    def _opening(self) -> _Markup:
        result, components = self.result, self.summary.get("components") or {}
        finished = result.get("finished") or result.get("started") or ""
        rows = [("Components", _together(f"{len(self.components):,}", self._in_brackets(sorted((components.get("by_ecosystem") or {}).items())))),
                ("Vulnerabilities", self._how_many()),
                ("Not looked up or not known", _together("INCOMPLETE: not everything could be looked up or read; " if self.summary.get("incomplete") else "",
                                                         "see ", _element("a", "section 1", href="#not-known")))]
        if self.looked_up:
            exploited = sum(1 for _, finding in self.findings if finding["kev_date_added"] is not None)
            no_list = (self.summary.get("incomplete") or {}).get("kev_catalog_unavailable")
            rows[2:2] = [("Known to be exploited", "not known: the CISA KEV catalog could not be read" if no_list else self._as_far_as_known(exploited)),
                         ("Malicious packages", self._as_far_as_known(sum(1 for _, finding in self.findings if finding["malicious"])))]
            if self.options.get("upgrades") and self.nothing_known:
                rows.insert(4, ("Changes to make", self._as_far_as_known(0)))
            elif self.options.get("upgrades"):
                unknown = f"not known for {_count(len(self.without_advice), 'component')}" if self.without_advice else None
                rows.insert(4, ("Changes to make", _together(_element("a", _count(len(self.steps), "step"), href="#changes") if self.steps or not unknown else None,
                                                             "; " if self.steps and unknown else None, unknown)))
            if dates := self._dates():
                rows.append(("Vulnerability data", _together(f"of {dates[0]}" + (f" to {dates[-1]}" if dates[-1] != dates[0] else "") + ": ", _element(
                    "a", "each source with its date" if len(dates) > 1 else "its source", href="#sources"), " is at the end")))
        if self.decided:
            rows.append(("Gate", self._gate()))
        if self.reviews:
            rows.append(("Reviews", _together(self.reviews if isinstance(self.reviews, str) else _count(self.reviews, "record"), " in ",
                                              _code(REVIEWS_FILENAME), "; what they conclude is not part of this report")))
        return _together(
            _element("h1", "Vulnerabilities and components"),
            _element("p", _joined(_code(one["name"]) for one in result["inputs"])),
            _element("p", f"Scanned {finished[:10]} {finished[11:16]} UTC with binwitness {result['tool'].get('version', '')}."),
            _element("table", _element("tbody", *(_element("tr", _element("th", label), _element("td", content)) for label, content in rows)),
                     kind="figures"),
            _table("inputs", ["What was scanned", "Size", "SHA-256"], [
                [_code(one["name"]), f"{one['size']:,} bytes" if one.get("size") is not None else one.get("type", ""),
                 _code(one["sha256"]) if one.get("sha256") else "none: a directory" if one.get("type") == "directory" else ""] for one in result["inputs"]]))

    def _dates(self) -> list[str]:
        """Of the sources that say what is vulnerable, as :meth:`_closing` has them, the earliest first."""
        sources = self.result.get("data_sources") or {}
        told = [held.get("data_as_of") for name, held in (sources.get("local") or {}).items() if name not in _NOT_OF_VULNERABILITIES]
        hosts = _ASKED_FOR_VULNERABILITIES | {urlsplit(mirror).hostname for origin, mirror in (self.options.get("mirrors") or {}).items()
                                              if urlsplit(origin).hostname in _ASKED_FOR_VULNERABILITIES}
        told += [held.get("oldest") for host, held in (sources.get("online") or {}).items() if host in hosts]
        return sorted(str(date)[:10] for date in told if date)

    @staticmethod
    def _in_brackets(pairs: Iterable[tuple[str, int]]) -> str:
        return f" ({text})" if (text := ", ".join(f"{name} {n:,}" for name, n in pairs if n)) else ""

    def _how_many(self) -> str:
        if not self.looked_up:
            return "not looked up"
        return self._as_far_as_known(len(self.findings), self._in_brackets(
            (severity.lower(), sum(1 for _, finding in self.findings if finding["severity"] == severity)) for severity in SEVERITIES))

    def _as_far_as_known(self, number: int, more: str = "") -> str:
        if self.nothing_known:
            return "not known: no component could be checked"
        return f"{number:,}{more}" + (f"; not checked for {_count(self.unchecked, 'component')}" if self.unchecked else "")

    def _gate(self) -> str:
        decided, switches = self.decided, self.decided["switches"]
        asked = " ".join([f"--fail-on {switches['fail_on']}"] * bool(switches["fail_on"]) + ["--fail-on-kev"] * bool(switches["fail_on_kev"])
                         + ["--fail-on-ignore-dev"] * bool(switches.get("fail_on_ignore_dev")))
        said = {gate.COUNTS: "failed", gate.CANNOT_TELL: "could not tell", gate.PASSES: "passed"}[decided["exit_status"]]
        return (f"{said} on {decided['day']} ({asked}): {_count(len(decided['counted']), 'finding')} counted, "
                f"{len(decided['not_counted']['accepted']):,} accepted")

    # ---- 1 ----

    def _not_known(self) -> _Markup:
        return _together(
            _element("h2", "1. What was not looked up, and what is not known", id="not-known"),
            _element("p", "Nothing in this section means that there is no vulnerability: it is where the scan did not look, or could not tell."),
            _element("h3", "Not looked up"), self._not_looked_up(),
            _element("h3", "The application itself"), self._application(),
            self._under("Files without a known name or version", self._nameless()),
            self._under("Records that may concern these components", self._candidates()),
            self._under("Whether the application can reach a flaw", self._reach()),
            self._under("Warnings of the scan", self._warnings()))

    @staticmethod
    def _under(title: str, content: _Markup | None) -> _Markup | None:
        return _together(_element("h3", title), content) if content else None

    def _not_looked_up(self) -> _Markup:
        result, options, rows = self.result, self.options, []
        for option, default, text in (("vulnerabilities", True, "Vulnerabilities were not looked up at all (--no-vulns)."),
                                      ("upgrades", True, "Which version to go to was not looked up (--no-upgrades)."),
                                      ("licenses", True, "Licenses were not looked up (--no-licenses)."),
                                      ("scan_js", True, "Scripts were not looked up (--no-js).")):
            if not options.get(option, default):
                rows.append((text, None))
        kept_back = result.get("kept_back") or []
        details = {
            "jars_not_looked_up": [jar["locations"][0] for jar in result.get("unidentified") or () if lookup_failed(jar)],
            "files_not_read": result.get("not_read"),
            "lockfiles_not_read": result.get("not_read"),
            "vulnerabilities_not_checked": [name_of(purl) for purl, item in self.components.items() if item.get("vulnerabilities_checked") is False],
            "names_not_sent": sorted({entry["package"] for entry in kept_back if entry["status"] == registries.NOT_CHECKED}),
            "scripts_not_looked_up": result.get("scripts_not_looked_up"),
        }
        incomplete = self.summary.get("incomplete") or {}
        if incomplete.get("files_not_read") and incomplete.get("lockfiles_not_read"):
            del details["files_not_read"]       # one list has both
        fields = {"jars_not_looked_up": "unidentified", "files_not_read": "not_read", "lockfiles_not_read": "not_read",
                  "vulnerabilities_not_checked": "components", "names_not_sent": "kept_back", "scripts_not_looked_up": "scripts_not_looked_up"}
        by_name = ("vulnerabilities_not_checked", "names_not_sent")
        for name, number in incomplete.items():
            text = INCOMPLETE.get(name, name.replace("_", " ") + ": {n}").format(n=number)
            if name == "scripts_not_looked_up" and len(details[name] or ()) > number:
                text += f", in {len(details[name]):,} places"
            rows.append((text[0].upper() + text[1:] + ".", (_names if name in by_name else _places_in)(details[name], fields[name])
                         if details.get(name) else None))
        files, folders = uncovered.projects_and_packages(result.get("not_covered") or {})
        for ecosystem, found_at in files.items():
            rows.append((f"What {_count(len(found_at), f'{ecosystem} project file')} ask{'s' if len(found_at) == 1 else ''} for is not in this result, "
                         "so its vulnerabilities are not either.", _places_in(uncovered.nearest_first(found_at), "not_covered")))
        if folders:
            text = uncovered.without_metadata(folders)
            rows.append((f"{text[0].upper()}{text[1:]}.", _places_in(folders, "not_covered")))
        for ecosystem, asks in (result.get("missing_dependencies") or {}).items():
            names = sorted({name for asked in asks.values() for name in asked})
            rows.append((f"{_count(len(names), f'{ecosystem} package')} that a project asks for {'was' if len(names) == 1 else 'were'} not found in it.",
                         _names(names, "missing_dependencies")))
        at_hand: dict[str, list[str]] = defaultdict(list)
        for entry in result.get("scripts_without_version") or ():
            at_hand[entry["package"]] += entry["locations"]
        for field, text in uncovered.without_version_by_field(result).items():
            rows.append((f"{text}.", _places_in([f"{name}: {there[0]}{self._and_more(there)}" for name, there in sorted(at_hand.items())], field)
                         if field == "scripts_without_version" else None))
        for from_a_host in (True, False):
            own = [entry for entry in kept_back if entry["status"] == registries.OWN and bool(entry["hosts"]) is from_a_host]
            if own:
                names = sorted({entry["package"] for entry in own})
                hosts = ", ".join(sorted({host for entry in own for host in entry["hosts"]}))
                rows.append((f"{_count(len(names), 'package')} from {hosts or 'a folder of the project'} "
                             f"{'was' if len(names) == 1 else 'were'} taken for the deliverer's own and not looked up: "
                             f"{'nothing from there is known as public' if hosts else 'no public list has the name'}.", _names(names, "kept_back")))
        if first_party := result.get("first_party"):
            rows.append((f"{_count(len(first_party), 'jar')} {'was' if len(first_party) == 1 else 'were'} taken for the deliverer's own code, for which "
                         "there are no public advisories.", _places_in([one["locations"][0] for one in first_party], "first_party")))
        named = {"Maven group": "first_party_groups", "jar name": "first_party_jars", "npm name": "first_party_npm", "Python name": "first_party_pypi"}
        for what, option in named.items():
            if options.get(option):
                rows.append((_together(f"What has a {what} that starts with ", _joined((_code(one) for one in options[option]), " or "),
                                       " was not looked up: the user named it as the deliverer's own."), None))
        if options.get("exclude"):
            rows.append((_together("Left out at the user's wish (--exclude): ", _joined(_code(one) for one in options["exclude"]), "."), None))
        if not rows:
            return _element("p", "Every lookup that the scan made was answered, and none was turned off.")
        return _bullets(_together(text, names) for text, names in rows)

    def _application(self) -> _Markup:
        if named := self.result.get("products"):
            return _bullets(_together(
                _code(f"{one['product']} {one['version']}"), " was looked up as a product, by the version ranges in NVD's records: "
                f"{len(one['vulnerabilities']):,} of {one['nvd_records']:,} cover this version",
                f", and {len(one['records_without_version']):,} more state no version" if one["records_without_version"] else "",
                _together(" (", _element("a", "listed apart", href="#products"), ")") if one["vulnerabilities"] else "", ".") for one in named)
        if told := products.told(self.result):
            return _together(_bullets(f"{text}." for text in told), _element("p", f"{products.HINT[0].upper()}{products.HINT[1:]}."))
        if not self.looked_up:
            return _element("p", "Its vulnerabilities were not looked up.")
        if found := products.applications(self.result):
            return _together(_bullets(_together(_code(one.label), ": what NVD's records say of it as a product was looked at; those that may concern it are in ",
                                                _code("candidates.csv"), ".") for one in found))
        return _element("p", "As far as the scan can tell, what was delivered is libraries and no application of its own.")

    def _nameless(self) -> _Markup | None:
        result, scripts, parts = self.result, self.summary.get("scripts") or {}, []
        if unknown := [jar for jar in result.get("unidentified") or () if not lookup_failed(jar)]:
            parts += [_element("p", f"{_count(len(unknown), 'jar')} could not be identified, so no vulnerability of {'it' if len(unknown) == 1 else 'them'} "
                                    "was looked up. Libraries that are recognised inside of one are components of their own."),
                      _table("nameless", ["Jar", "Why", "What it says of itself"], [
                          [self._places(jar["locations"]), jar["reason"], jar.get("hint") or "nothing"] for jar in unknown])]
        changed: dict[str, list[str]] = defaultdict(list)
        for item in self.components.values():
            for file in item.get("files") or ():
                changed[file.get("published")].append(file["locations"][0])
        rows = [(f"{_count(len(there), 'jar')}: each {NOT_PUBLISHED[kind]}.", _places_in(sorted(there), "components"))
                for kind in NOT_PUBLISHED if (there := changed.get(kind))]
        if traced := [name_of(purl) for purl, item in self.components.items() if item.get("confidence") == "trace"]:
            rows.append((f"{_count(len(traced), 'component')} known by a trace alone: {KNOWN_BY['trace']}.", _names(traced, "components")))
        if at := result.get("bundled_scripts"):
            rows.append((f"{_count(len(at), 'script')} packed from several libraries: which libraries is not known in full.", _places_in(at, "bundled_scripts")))
        if at := uncovered.packed_alone(result):
            rows.append((f"{_count(len(at), 'packed script')} whose contents nothing in the delivery tells.", _places_in(at, "packed_scripts")))
        not_asked = {*(result.get("scripts_not_looked_up") or ())}
        if at := [at for at in result.get("unmatched_scripts") or () if at not in not_asked]:
            rows.append((f"{_count(len(at), 'script')} that no published package was found to have.", _places_in(at, "unmatched_scripts")))
        rows += [(f"{text}.", None) for text in uncovered.told_by_scripts(result)]
        if number := scripts.get("project_files_not_looked_up"):
            rows.append((f"{_count(number, 'script')} taken for the project's own source and not looked up.",
                         _places_in(result.get("project_scripts") or [], "project_scripts")))
        if rows:
            parts.append(_bullets(_together(text, names) for text, names in rows))
        return _together(*parts) if parts else None

    def _candidates(self) -> _Markup | None:
        found = self.summary.get("candidates")
        if not self.looked_up or found is None:
            return None
        if not found.get("checked"):
            return _element("p", f"NVD's records that no advisory ties to a package were not looked at: {found.get('not_checked')}.")
        counts = found["components"]
        without = (f"{_count(counts['without_link'], 'component')} could not be looked for there, since what NVD calls "
                   f"{'it' if counts['without_link'] == 1 else 'them'} is not known.") if counts["without_link"] else ""
        if not found["total"]:
            return _element("p", f"Among NVD's records that no advisory ties to a package, none was found that may concern one of these. {without}")
        severities = _numbers((name.lower(), n) for name, n in found["by_severity"].items())
        return _together(
            _element("p", f"{_count(found['total'], 'CVE record')} ({severities}) may concern a component, but no advisory ties "
                          f"{'it' if found['total'] == 1 else 'them'} to the package, and nobody confirmed it. They are leads for a manual check, are not "
                          "counted among the vulnerabilities, and are listed in ", _code("candidates.csv"), f". {without}"),
            self._worst_candidates())

    def _worst_candidates(self) -> _Markup | None:
        found = sorted((self.result.get("candidates") or {}).values(), key=lambda one: (
            SEVERITIES.index(one["severity"]), not one.get("kev_date_added"), one["id"]))
        if not found:
            return None
        more = len(found) - LISTED
        return _together(
            _table("candidates", ["CVE", "Severity", "Component"], [
                [one["id"], one["severity"].lower() + (", known to be exploited" if one.get("kev_date_added") else ""),
                 self._places([name_of(purl) for purl in one["affects"]], "component")] for one in found[:LISTED]]),
            _element("p", f"and {more:,} more, in ", _code("candidates.csv")) if more > 0 else None)

    def _reach(self) -> _Markup | None:
        if not self.looked_up or not self.findings:
            return None
        if not self.options.get("reachability"):
            return _element("p", "It was not looked into (--no-reachability).") if "reachability" in self.options else None
        found = self.summary.get("reachability")
        if not found or not found.get("pairs"):
            return None
        reasons = _numbers((reachability.NOT_ANALYSED_SHORT.get(code, code), n) for code, n in found["not_analysed_by_reason"].items())
        return _element("p", f"Of {_count(found['pairs'], 'pair')} of a vulnerability and a component it is in, {found['potential_path']:,} "
                             f"{'has' if found['potential_path'] == 1 else 'have'} a potential path from the application's classes to those with the flaw, for "
                             f"{found['no_path_found']:,} no path was found, and {found['not_analysed']:,} could not be analysed"
                             + (f" ({reasons})" if reasons else "") + ". A path is no proof that the flaw can be exploited, and no path found is no proof that "
                             "it cannot: whether an attacker's input gets there, and whether privileges, configuration and environment allow it, was not judged.")

    def _warnings(self) -> _Markup | None:
        warnings = self.result.get("warnings")
        return _together(_element("p", "In the words of the scan. Some say more on what is above."), _bullets(map(_prose, warnings))) if warnings else None

    # ---- 2 ----

    def _changes(self) -> _Markup:
        parts = [_element("h2", "2. What to change", id="changes")]
        if not self.looked_up:
            return _together(*parts, _element("p", "Not known: vulnerabilities were not looked up."))
        if self.nothing_known:
            parts.append(_element("p", "Not known: no component could be checked for vulnerabilities."))
        elif not self.options.get("upgrades"):
            parts.append(_element("p", "Not known: which version to go to was not looked up."))
        elif not self.steps and not self.without_advice:
            parts.append(_element("p", "No vulnerability was found that calls for a change. Section 1 says where nobody looked." if not self.findings
                                  else "The result has no advice for the vulnerabilities in section 3."))
        if self.steps:
            parts.append(_element("p", "In the order to take the steps in: malicious packages, then what is known to be exploited, then by severity. The versions "
                                       "were weighed by the advisories alone; whether the application works with them was not tried."))
            if self._is_in_several_steps():
                parts.append(_element("p", "One vulnerability can be in several components, or in two versions of the same one. Each step says what it clears "
                                           "in its own, so the numbers of the steps add up to more than the vulnerabilities there are."))
            parts += [self._step(number, step) for number, step in enumerate(self.steps, 1)]
        if self.without_advice:
            parts += [_element("h3", "Without advice"), _element("p", "For these the version list or the advisories could not be read, so no version was checked."),
                      *(self._without_advice(entry) for entry in self.without_advice)]
        if entries := (self.decided or {}).get("acceptances"):
            parts += [_element("h3", "Risks that were accepted"), self._acceptances(entries)]
        return _together(*parts)

    def _is_in_several_steps(self) -> bool:
        named = [ident for step in self.steps for ident in {*step["clears"], *step["remaining"]}]
        return len(named) > len(set(named))

    def _ids(self, idents: Iterable[str]) -> _Markup:
        return _joined(_element("a", ident, href=f"#{self.anchors[ident]}") if ident in self.anchors else ident for ident in idents)

    def _step(self, number: int, step: dict) -> _Markup:
        text = headline(step)
        severity = (step["worst_severity"] or "").lower()
        worst = [f"severity {severity}"] if severity else []
        worst += ["known to be exploited"] if step["known_exploited"] else []
        if step["with_potential_path"] is not None:
            worst.append(f"{step['with_potential_path']:,} with a potential path from the application")
        why = [_together(self._ids(one["ids"]), f": {one['reason']}") if one["ids"] else one["reason"] for one in step.get("why_remaining") or ()]
        if why and (others := [ident for ident in step["remaining"] if not any(ident in one["ids"] for one in step["why_remaining"])]):
            why.append(self._ids(others))
        merged = dict.fromkeys(host for one in step.get("merged_into") or () for host in one["in"])
        within = what_of_it(step, name_of)
        there = "in what is inside" if step["action"] == HOST else "in these artifacts" if "family" in step else (
            "in this product" if "product" in step else "in this component")
        return _element(
            "section", _element("h4", f"{number}. {text[0].upper()}{text[1:]}", id=f"s{number}"),
            _facts(("Worst", ", ".join(worst)),
                   ("Clears", _together(f"{len(step['clears']):,}: ", self._ids(step["clears"])) if step["clears"] else "none"),
                   ("Remains", (_together(f"{len(step['remaining']):,} {there}: ", self._ids(step["remaining"])) if not why else
                                _together(_element("p", f"{len(step['remaining']):,} {there}"), _bullets(why))) if step["remaining"] else f"none {there}"),
                   ("Brings in", _together(f"{len(step['introduced']):,}: ", self._ids(step["introduced"])) if step["introduced"] else None),
                   ("Inside" if step["action"] == HOST else "Artifacts", _bullets(within) if within else None),
                   ("Why", step["meaning"] if step["action"] != HOST else None),
                   ("On the same line", self._other_way(step.get("same_line"))),
                   ("As one family", self._other_way(step.get("with_all_members"))),
                   ("Fixed elsewhere", fixed_elsewhere(step)),
                   ("Merged into", ", ".join(map(name_of, merged))),
                   ("Brought in by", _bullets(ways) if (ways := step_ways(step)) else None),
                   ("To be known", _bullets(notes) if (notes := step_notes(step)) else None)), kind="entry")

    @staticmethod
    def _other_way(found: dict | None) -> str | None:
        """Another version than the step's, by numbers alone: upgrades.csv names what remains with it."""
        if not found:
            return None
        brought = f", {len(found['introduced']):,} brought in" if found.get("introduced") else ""
        return f"{target_text(found)} would clear {len(found['clears']):,}, and {len(found['remaining']):,} would remain{brought}"

    def _without_advice(self, entry: dict) -> _Markup:
        return _element("section", _element("h4", subject(entry)), _facts(
            ("Vulnerabilities", _together(f"{len(entry['findings']):,}: ", self._ids(entry["findings"]))), ("Why", entry["reason"]),
            ("Fixed in", ", ".join(entry.get("osv_fixed") or ()) and f"{', '.join(entry['osv_fixed'])}, as the advisories say")), kind="entry")

    def _acceptances(self, entries: list[dict]) -> _Markup:
        def state(entry):
            if entry["state"] == "holds":
                return f"until {entry['until']}"
            return f"{'does not hold' if entry['state'] == 'void' else 'not used'}: {'; '.join(why['text'] for why in entry['why'])}"
        return _table("accepted", ["Vulnerability", "Component", "Accepted by", "Because", "Holds"], [
            [entry["vulnerability"], _code(name_of(entry["component"])), entry["accepted_by"], entry["reason"], state(entry)] for entry in entries])

    # ---- 3 ----

    def _vulnerabilities(self) -> _Markup:
        parts = [_element("h2", "3. The vulnerabilities, and what each rests on", id="vulnerabilities")]
        if not self.looked_up:
            return _together(*parts, _element("p", "They were not looked up."))
        if not self.findings:
            parts.append(_element("p", "Not known: no component could be checked. Section 1 says why." if self.nothing_known
                                  else "None was found in what was looked up. Section 1 says what was not."))
        else:
            used = [kind for kind in KNOWN_BY if any(item.get("confidence") == kind for item in self.components.values())]
            parts += [_element("p", "Each is there because an advisory names the package and covers the version. How the component is known says how sure the "
                                    "version is:"),
                      _bullets(_together(_element("b", kind), f": {KNOWN_BY[kind]}") for kind in used)]
            parts += [self._finding(key, finding) for key, finding in self.findings]
        if any(one["vulnerabilities"] for one in self.result.get("products") or ()):
            parts += [_element("h3", "Of the products that the user named", id="products"),
                      _element("p", "Matched by the version ranges in NVD's records, which are wider than the flaw at times. They are not counted above."),
                      *(self._product(one) for one in self.result["products"] if one["vulnerabilities"])]
        return _together(*parts)

    def _finding(self, key: str, finding: dict) -> _Markup:
        exploited = finding["kev_date_added"]
        score = f" ({finding['cvss_score']})" if finding.get("cvss_score") is not None else ""
        said = [f"severity {finding['severity'].lower()}{score}"]
        said += ["a malicious package"] if finding["malicious"] else []
        said += [f"known to be exploited{f' since {exploited}' if exploited else ''}"] if exploited is not None else []
        said += ["only in development dependencies"] if key in self.development else []
        said += ["only in components known by a trace"] if key in self.traced else []
        others = [ident for ident in dict.fromkeys(finding["aliases"]) if ident != key and ident not in (finding.get("osv_ids") or ())]
        advisories = _joined(_element("a", ident, href=f"https://osv.dev/vulnerability/{quote(ident, safe='')}") for ident in finding.get("osv_ids") or ())
        return _element(
            "section", _element("h4", f"{key}: {', '.join(said)}", id=self.anchors[key]),
            _element("p", _prose(finding["summary"])) if finding.get("summary") else None,
            _facts(("Also known as", ", ".join(others)), ("Advisory", advisories), ("Published", (finding.get("published") or "")[:10]),
                   ("Severity from", ", ".join(filter(None, (finding.get("severity_source"), finding.get("cvss_vector")))))),
            *(self._affected(key, purl, affected) for purl, affected in finding["affects"].items()), kind="entry")

    def _affected(self, key: str, purl: str, affected: dict) -> _Markup:
        item = self.components.get(purl) or {}
        steps = self.steps_of.get((key, purl))
        accepted = self.accepted.get((key, purl))
        fixed = ", ".join(affected["fixed"]) or "no fixed version is named"
        if affected.get("via"):
            fixed += f" (from the advisory of {affected['via']})"
        return _facts(
            ("Component", _together(_code(name_of(purl)), " (for development)" if item.get("scope") == "dev" else "")),
            ("Found in", self._places(item.get("locations") or [])),
            # What is said of several files of one component has the same beginning in each.
            ("Known by", _together(_element("b", item["confidence"]), ": ", "; ".join(dict.fromkeys(
                part for one in item["evidence"] for part in one["method"].split("; ")))) if item else None),
            ("Brought in by", _bullets(ways) if (ways := brought_in_by(item)) else None),
            ("Fixed in", _together(fixed, *(("; see ", _joined((_element("a", f"step {n}", href=f"#s{n}") for n in steps))) if steps else ()))),
            ("Reached", self._reached(affected.get("reachability"))),
            ("Accepted", f"by {accepted['accepted_by']} until {accepted['until']}: {accepted['reason']}" if accepted else None))

    @staticmethod
    def _places(locations: Sequence[str], what: str = "place") -> _Markup | None:
        if not locations:
            return None
        more = len(locations) - PLACES
        return _bullets([*map(_code, locations[:PLACES]), *([f"and {_count(more, f'more {what}')}"] if more > 0 else [])])

    @staticmethod
    def _and_more(locations: Sequence[str]) -> str:
        return f" and {_count(len(locations) - 1, 'more place')}" if len(locations) > 1 else ""

    @staticmethod
    def _reached(found: dict | None) -> str | _Markup | None:
        if not found:
            return None
        if found["finding"] != "potential_path":
            return reachability.outcome(found)
        chain = _joined((_code(step["class"]) for step in found["chain"]), " → ")
        return _together(f"a potential path, {'confirmed by bytecode' if found['evidence'] == 'bytecode' else 'in part inferred'}: ", chain)

    def _product(self, one: dict) -> _Markup:
        return _together(_element("h4", f"{one['product']} {one['version']}"), _table("products", ["CVE", "Severity", "What it is", "NVD's range"], [
            [entry["id"], entry["severity"].lower() + (", known to be exploited" if entry["kev_date_added"] is not None else ""), _prose(entry["description"]),
             "; ".join([*entry["versions"], *(products.FLAGS[flag] for flag in entry["flags"])])] for entry in one["vulnerabilities"]]))

    # ---- 4 ----

    def _inventory(self) -> _Markup:
        parts = [_element("h2", "4. The components", id="components")]
        if not self.components:
            return _together(*parts, _element("p", "None was found."))

        def vulnerable(item):
            if not self.looked_up:
                return "not looked up"
            number = f"{len(item['vulnerabilities']):,}"
            if item.get("vulnerabilities_checked") is False:
                return f"{number} known, not all looked up" if item["vulnerabilities"] else "not looked up"
            return number

        def licensed(item):
            license_ = item.get("license") or {}
            return "; ".join(license_.get("expressions") or license_.get("names") or ()) or ("not known" if self.options.get("licenses", True) else "not looked up")
        by_ecosystem: dict[str, list[dict]] = defaultdict(list)
        for item in self.components.values():
            by_ecosystem[item["ecosystem"]].append(item)
        for ecosystem, items in by_ecosystem.items():
            parts += [_element("h3", f"{ecosystem}: {len(items):,}"), _table("components", ["Component", "License", "Known by", "Found in", "Vulnerabilities"], [
                [_together(_code(f"{item['name']} {item['version']}"), " (for development)" if item.get("scope") == "dev" else ""), licensed(item),
                 item["confidence"], _together(_code(item["locations"][0]), self._and_more(item["locations"])), vulnerable(item)] for item in items])]
        return _together(*parts)

    def _closing(self) -> _Markup:
        sources = self.result.get("data_sources") or {}
        local = [f"{name} of {str(held.get('data_as_of') or '?')[:10]}" for name, held in (sources.get("local") or {}).items()]
        # Of today or from the cache: the day tells.
        online = [f"{host} of {str(held.get('oldest') or '?')[:10]}" for host, held in (sources.get("online") or {}).items()]
        return _element(
            "footer", _element("p", f"Written by binwitness {__version__} from ", _code("binwitness.json"), ", which has all of this and more: where each component "
                               "was found, the hashes of its files, and what the advisories say of each version."),
            self._sent(),
            _element("p", "Data: ", "; ".join(filter(None, (", ".join(local) and f"local copies {', '.join(local)}", ", ".join(online) and
                                                            f"answers from {', '.join(online)}"))), ".") if local or online else None, id="sources")

    def _sent(self) -> _Markup | None:
        asked = self.summary.get("requests")
        if asked is None:
            return None
        if not asked["questions"]:
            return _element("p", "The scan sent nothing to services on the network.")
        return _element("p", f"The scan sent {_count(asked['names'], 'name')} to {_count(asked['services'], 'service')} on the network; ",
                        _code(outgoing.FILE_NAME), " has each request.")


# ---- from and to a directory -------------------------------------------------------------------------

def _decided(directory: Path, result: dict) -> dict | None:
    """What a gate said of this very scan; what it said of another that was in the directory is none of it."""
    try:
        outcome = json.loads((directory / gate.FILE_NAME).read_text("utf-8"))
        return outcome if outcome["scan"] == gate.of_a_scan(result) and outcome["acceptances"] is not None else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def write(result: dict, directory: Path, out: Path) -> Path:
    """``directory``: where the result is, with what was written beside it."""
    try:
        reviews: int | str = len(load_reviews(directory))
    except ReviewError:
        reviews = "records that could not be read"
    path = out / FILE_NAME
    path.write_text(_Report(result, reviews, _decided(directory, result)).page(), "utf-8")
    return path
