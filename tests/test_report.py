"""report.html: that it says what binwitness.json has, that nothing in a delivery gets to be markup, and that it needs nothing else."""
import base64
import hashlib
import json
import re
from collections import Counter
from html.parser import HTMLParser
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from binwitness import cli, gate, report, upgrades
from binwitness.output import INCOMPLETE
from binwitness.plan import HOST, plan
import test_comparison
from test_masked_names import scanned, with_candidate, written
from test_upgrade import advisory
from test_plan import BUILD, OUTER, delivery, flaw, lib, outer

HOSTILE = "<script>alert(1)</script>\"'><img src=x onerror=alert(1)>&lt;b&gt;</style></title>--><!--=1+1"
TAGS = {"html", "head", "meta", "title", "style", "body", "h1", "h2", "h3", "h4", "p", "table", "thead", "tbody", "tr", "th", "td", "ul", "li", "dl", "dt", "dd",
        "a", "b", "code", "section", "footer"}
ATTRIBUTES = {"lang", "charset", "http-equiv", "content", "name", "class", "id", "href", "data-column"}


class Page(HTMLParser):
    """What a browser would make of it: each element with its attributes, and the text under each heading."""
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.tags, self.open, self.others = [], [], []
        self.said = {"": []}            # by the last heading above it
        self.rows, self.heading = [], ""
        self.feed(text)
        self.close()
        assert not self.open

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag != "meta":
            self.open.append(tag)
        if tag in ("h1", "h2", "h3", "h4"):
            self.heading = ""
        if tag == "tr":
            self.rows.append((self.heading, []))
        if tag in ("td", "th"):
            self.rows[-1][1].append("")

    def handle_endtag(self, tag):
        assert self.open.pop() == tag
        if tag in ("p", "li", "dd", "dt", "td", "th"):
            self.said.setdefault(self.heading, []).append("\n")

    def handle_data(self, data):
        if self.open and self.open[-1] in ("h1", "h2", "h3", "h4"):
            self.heading += data
            self.said.setdefault(self.heading, [])
        elif self.open and self.open[-1] != "style" and data.strip():
            self.said.setdefault(self.heading, []).append(data)
            if "tr" in self.open:
                self.rows[-1][1][-1] += data

    def handle_comment(self, data):
        self.others.append(data)

    handle_pi = unknown_decl = handle_comment

    def under(self, heading):
        """The text below the headings that start so."""
        return " ".join("".join(" ".join(parts).split("\n")) for name, parts in self.said.items() if name.startswith(heading))

    @property
    def figures(self):
        return {row[0]: row[1] for heading, row in self.rows if heading == "Vulnerabilities and components" and len(row) == 2}

    @property
    def text(self):
        return " ".join([*self.said, *(self.under(name) for name in self.said)])


def whole(result):
    """With what every scan writes and the small results of the other tests leave out."""
    for item in result["components"]:
        for name, value in {"evidence": [{"method": "listed in package-lock v3"}], "confidence": "declared", "locations": [f"release/{item['name']}"], "contained_in": []}.items():
            item.setdefault(name, value)
        for file in item["files"]:
            file.setdefault("locations", item["locations"])
        item.setdefault("vulnerabilities", [key for key, found in result["vulnerabilities"].items() if item["purl"] in found["affects"]])
    for number, jar in enumerate(result.setdefault("unidentified", [])):
        jar.update({"locations": [f"release/{number}.jar"], "sha1": f"{number:040}", "reason": "nobody knows it", **jar})
    return {**test_comparison.result([]), "first_party": [], "scripts_without_version": [], **result}


def small(*arguments, **options):
    return whole(test_comparison.result(*arguments, **options))


def page_of(result, reviews=0, decided=None):
    return Page(report._Report(json.loads(json.dumps(result)), reviews, decided).page())


@pytest.fixture(scope="module")
def full(tmp_path_factory):
    """A result with something of all kinds; whatever its owner named has "zqx" in it."""
    place = tmp_path_factory.mktemp("full")
    out, result = scanned(place, [written("zip", place)], online=True)
    with_candidate(out, result)
    result["summary"]["candidates"]["by_severity"] = {"HIGH": 1}
    result["products"] = [{"product": "zqxvendor:zqxapp", "version": "1.0", "nvd_records": 3, "records_without_version": ["CVE-2098-1"], "vulnerabilities": [
        {"id": "CVE-2098-2", "severity": "HIGH", "kev_date_added": "", "description": "In zqxapp\nand more", "versions": ["before zqx2"], "flags": []}]}]
    return result


def marked(result, text):
    """``text`` wherever a name of the owner's was, in keys and in values alike."""
    in_purls = re.sub(r'pkg:[^"\s,;:)]*', lambda purl: purl[0].replace("zqx", quote(text, safe="")), json.dumps(result))
    return json.loads(in_purls.replace("zqx", json.dumps(text)[1:-1]))


def test_nothing_from_a_delivery_or_an_advisory_is_markup(full):
    clean, page = page_of(full), page_of(marked(full, HOSTILE))
    assert {tag for tag, _ in page.tags} <= TAGS and not page.others
    assert Counter(tag for tag, _ in page.tags) == Counter(tag for tag, _ in clean.tags)
    assert {name for _, attributes in page.tags for name in attributes} <= ATTRIBUTES
    for tag, attributes in page.tags:
        assert re.fullmatch(r"(#[\w-]+|https://osv\.dev/vulnerability/[\w.%-]+)", attributes.get("href", "#x")), attributes
        assert re.fullmatch(r"[\w-]+", attributes.get("id", "x")) and re.fullmatch(r"[a-z]+", attributes.get("class", "x"))
    assert clean.text.count("zqx") > 200
    # In the purls that a warning or a reason names, it is written as in an address.
    assert page.text.count(HOSTILE) + page.text.count(quote(HOSTILE, safe="")) == clean.text.count("zqx")


def test_an_advisory_that_is_hostile_is_no_markup_either():
    ident = f"CVE-2026-1{HOSTILE}"
    hostile = small(["npm:lib@1.0.0"], [(ident, "HIGH", ["npm:lib@1.0.0"], {
        "summary": HOSTILE, "aliases": [HOSTILE, "javascript:alert(1)"], "osv_ids": ["javascript:alert(1)", f"GHSA-1{HOSTILE}"], "cvss_vector": HOSTILE,
        "severity_source": HOSTILE, "kev_date_added": HOSTILE, "published": HOSTILE})])
    hostile["components"][0]["evidence"] = [{"method": HOSTILE}]
    hostile["warnings"] = [HOSTILE]
    hostile["vulnerabilities"][ident]["affects"]["pkg:npm/lib@1.0.0"] = {"fixed": [HOSTILE], "via": HOSTILE}
    page = page_of(hostile)
    assert {tag for tag, _ in page.tags} <= TAGS and {name for _, attributes in page.tags for name in attributes} <= ATTRIBUTES and not page.others
    assert [attributes["href"] for tag, attributes in page.tags if tag == "a" and "osv.dev" in attributes["href"]] == [
        "https://osv.dev/vulnerability/javascript%3Aalert%281%29", "https://osv.dev/vulnerability/GHSA-1" + report.quote(HOSTILE, safe="")]


@pytest.mark.parametrize("hidden, shown", [
    ("safe\u202egnp.jar", "safe\\u202egnp.jar"), ("a\ud800b", "a\\ud800b"), ("a\x00\x1b[2Jb", "a\\u0000\\u001b[2Jb"), ("a\u200bb", "a\\u200bb"),
    ("a\nb", "a\\u000ab"), ("a\u2028b", "a\\u2028b"), ("a\U000e0041b", "a\\U000e0041b"), ("合同 é", "合同 é")])
def test_what_cannot_be_seen_in_a_file_name_is_shown(tmp_path, hidden, shown):
    held = small([])
    held["unmatched_scripts"] = [f"release/{hidden}"]
    path = report.write(held, tmp_path, tmp_path)
    assert f"<code>release/{shown}</code>" in path.read_text("utf-8")


def test_it_needs_nothing_but_itself(full):
    text = report._Report(full, 0, None).page()
    page = Page(text)
    style = re.search(r"<style>(.*?)</style>", text, re.DOTALL)[1]
    policy, = [attributes["content"] for tag, attributes in page.tags if attributes.get("http-equiv") == "Content-Security-Policy"]
    # With a style whose hash is another one the page would have none.
    assert f"'sha256-{base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()}'" in policy
    assert "default-src 'none'" in policy and "script" not in policy and "unsafe" not in policy
    assert not re.search(r"@import|url\(", style)
    assert not re.search(r"#(?!(?:000|bbb|fff)\b)[0-9a-f]{3,8}\b|\brgb|\bhsl", style)          # black and white
    assert all(attributes["href"].startswith("https://osv.dev/") for tag, attributes in page.tags if "://" in attributes.get("href", ""))
    anchors = [attributes["id"] for _, attributes in page.tags if "id" in attributes]
    assert len(anchors) == len(set(anchors)) and {a["href"][1:] for _, a in page.tags if a.get("href", "").startswith("#")} <= set(anchors)


def test_its_numbers_are_those_of_the_result(full):
    page, findings, components = page_of(full), full["vulnerabilities"], full["components"]
    figures = page.figures
    assert figures["Components"].startswith(f"{len(components)} (") and figures["Vulnerabilities"].startswith(f"{len(findings)} (")
    for severity, number in Counter(found["severity"] for found in findings.values()).items():
        assert f"{severity.lower()} {number}" in figures["Vulnerabilities"]
    assert sum(1 for tag, attributes in page.tags if re.fullmatch(r"v\d+", attributes.get("id", ""))) == len(findings)
    listed = [row for heading, row in page.rows if len(row) == 5 and row[0] != "Component"]
    # The table is by ecosystem; the numbers in it are those that each component has.
    checked = {True: lambda item: str(len(item["vulnerabilities"])),
               False: lambda item: f"{len(item['vulnerabilities'])} known, not all looked up" if item["vulnerabilities"] else "not looked up"}
    assert Counter((row[0].removesuffix(" (for development)"), row[4]) for row in listed) == Counter(
        (f"{item['name']} {item['version']}", checked[item.get("vulnerabilities_checked") is not False](item)) for item in components)


def test_each_vulnerability_has_every_component_that_it_is_in_and_what_it_rests_on(full):
    page = page_of(full)
    for key, found in full["vulnerabilities"].items():
        said = page.under(f"{key}: ")
        for purl, affected in found["affects"].items():
            component = next(c for c in full["components"] if c["purl"] == purl)
            assert f"{component['name']} {component['version']}" in said and component["locations"][0] in said
            assert all(version in said for version in affected["fixed"]) and f"{component['confidence']} :" in said
        assert found["summary"] in said and all(ident in said for ident in found["osv_ids"])


def test_what_was_not_looked_up_comes_first_and_is_never_called_none():
    held = small(["npm:lib@1.0.0"], vulnerabilities=False, upgrades=False, licenses=False, scan_js=False)
    page = page_of(held)
    assert [name[:2] for name in page.said if re.match(r"\d\. ", name)] == ["1.", "2.", "3.", "4."]
    assert page.figures["Vulnerabilities"] == "not looked up"
    assert not {"Changes to make", "Known to be exploited", "Malicious packages"} & set(page.figures)
    for switch in ("--no-vulns", "--no-upgrades", "--no-licenses", "--no-js"):
        assert switch in page.under("Not looked up")
    assert "Not known: vulnerabilities were not looked up." in page.under("2. ") and "They were not looked up." in page.under("3. ")
    assert [row[1:] for _, row in page.rows if len(row) == 5][1:] == [["not looked up", "declared", "lib-1.0.0.tgz", "not looked up"]]
    assert "None was found" not in page.text and "Every lookup" not in page.text


def test_without_advice_on_versions_no_step_is_named():
    held = small(["npm:lib@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:lib@1.0.0"])], upgrades=False)
    page = page_of(held)
    assert "which version to go to was not looked up" in page.under("2. ") and "Changes to make" not in page.figures


@pytest.mark.parametrize("name", INCOMPLETE)
def test_every_kind_of_failed_lookup_is_said_at_the_top_and_in_the_first_section(name):
    page = page_of(small(["npm:lib@1.0.0?"], incomplete={name: 3}))
    text = INCOMPLETE[name].format(n=3)
    assert page.figures["Not looked up or not known"].startswith("INCOMPLETE")
    assert text[1:] in page.under("Not looked up")
    assert "Every lookup" not in page.text
    assert ("could not be read" in page.figures["Known to be exploited"]) is (name == "kev_catalog_unavailable")


def test_a_component_whose_vulnerabilities_were_not_checked_is_named_and_not_called_clean():
    page = page_of(small(["npm:lib@1.0.0?", "npm:other@2.0.0"], incomplete={"vulnerabilities_not_checked": 1}))
    assert page.figures["Vulnerabilities"] == "0; not checked for 1 component"
    assert "lib 1.0.0" in page.under("Not looked up") and "other" not in page.under("Not looked up")
    assert {row[0]: row[4] for _, row in page.rows if len(row) == 5} == {"Component": "Vulnerabilities", "lib 1.0.0": "not looked up", "other 2.0.0": "0"}


def test_nothing_missing_is_said_only_when_nothing_is():
    page = page_of(small(["npm:lib@1.0.0"], upgrades=True))
    assert "Every lookup that the scan made was answered, and none was turned off." in page.under("Not looked up")
    assert not page.figures["Not looked up or not known"].startswith("INCOMPLETE")
    assert "None was found in what was looked up. Section 1 says what was not." in page.under("3. ")


def test_where_no_lookup_came_to_anything_no_number_says_that_there_is_nothing():
    unchecked = small([LIB + "?", "npm:other@2.0.0?"], upgrades=True)
    page = page_of(unchecked)
    for row in ("Vulnerabilities", "Known to be exploited", "Malicious packages", "Changes to make"):
        assert page.figures[row] == "not known: no component could be checked"
    assert "Not known: no component could be checked" in page.under("2. ") and "Not known: no component could be checked" in page.under("3. ")
    assert "was found" not in page.under("2. ") + page.under("3. ")
    partly = page_of(small([LIB, "npm:other@2.0.0?"], upgrades=True))
    for row in ("Vulnerabilities", "Known to be exploited", "Malicious packages"):
        assert partly.figures[row] == "0; not checked for 1 component"


def test_a_finding_that_needed_no_lookup_is_counted_where_none_came_to_anything():
    page = page_of(small([LIB + "?"], [("MAL-1", "CRITICAL", [LIB + "?"])], upgrades=True))
    assert page.figures["Vulnerabilities"].startswith("1 (critical 1)") and "Not known" not in page.under("3. ")


def test_packages_of_the_deliverers_are_told_by_where_they_are_from():
    held = small([LIB])
    held["kept_back"] = [{"ecosystem": "npm", "package": name, "version": "1", "status": "own", "hosts": hosts, "locations": []}
                         for name, hosts in (("corp-one", []), ("corp-two", ["npm.corp.example"]), ("corp-three", ["npm.corp.example"]))]
    said = " ".join(page_of(held).text.split())
    assert "1 package from a folder of the project was taken" in said and "2 packages from npm.corp.example were taken" in said


def test_an_answer_from_the_cache_is_not_said_to_have_been_asked_for():
    result = small([LIB])
    result["data_sources"] = {"online": {"api.osv.dev": {"oldest": "2026-05-01T10:00:00+00:00", "newest": "2026-05-02T10:00:00+00:00"}}, "local": {}}
    result["summary"]["requests"] = {"services": 0, "names": 0, "questions": 0, "from_cache": 3}
    text = page_of(result).text
    assert "The scan sent nothing to services on the network." in text and "answers from api.osv.dev of 2026-05-01" in text and "asked online" not in text


def test_a_long_list_says_how_many_there_are_and_where_the_rest_is():
    held = small([])
    held["unmatched_scripts"] = [f"app/{number}.js" for number in range(25)]
    said = page_of(held).under("Files without a known name or version")
    assert "25 scripts that no published package was found to have." in said and "app/19.js" in said and "app/20.js" not in said
    assert "and 5 more, in unmatched_scripts" in " ".join(said.split())


def test_the_products_that_the_user_named_are_told_apart_from_the_vulnerabilities(full):
    page = page_of(full)
    assert "zqxvendor:zqxapp 1.0" in page.under("The application itself") and "1 of 3 cover this version, and 1 more state no version" in " ".join(
        page.under("The application itself").split()).replace(" ,", ",")
    assert ["CVE-2098-2", "high, known to be exploited", "In zqxapp and more", "before zqx2"] in [row for _, row in page.rows]
    two = json.loads(json.dumps(full))
    two["products"].insert(0, {**two["products"][0], "product": "zqxvendor:zqxother", "vulnerabilities": []})
    assert "zqxvendor:zqxapp 1.0" in page_of(two).said and "zqxvendor:zqxother 1.0" not in page_of(two).said
    without = json.loads(json.dumps(full))
    without["products"][0]["vulnerabilities"] = []
    assert not any(name.startswith("Of the products") for name in page_of(without).said)


# --- what to change -------------------------------------------------------------------------------------------

def test_every_step_of_the_plan_is_in_it_in_its_order(tmp_path):
    records = [flaw("CVE-1", "core", "1.1"), flaw("CVE-2", "web", "1.3"), flaw("CVE-3", "one", "4.1", severity="CRITICAL"), flaw("CVE-4", "two"),
               flaw("CVE-5", "unlisted", "9.1", severity="LOW"), flaw("CVE-6", "three", "1.1", severity="LOW")]
    held = whole(delivery(tmp_path, records, {"core": ["1.0", "1.1", "1.3"], "web": ["1.0", "1.1", "1.3"], "one": ["3.0", "4.1"], "two": ["2.0"], "three": ["1.0", "1.1"]}, [
        lib("core", "CVE-1"), lib("web", "CVE-2"), lib("one", "CVE-3", version="3.0"), lib("two", "CVE-4", version="2.0", inside=[OUTER]), outer(),
        lib("three", "CVE-6", inside=[BUILD]), lib("unlisted", "CVE-5", version="9.0")], known={"CVE-2": "2026-01-02"}))
    (steps, without_advice), page = plan(held), page_of(held)
    assert len(steps) == 4 and len(without_advice) == 1
    assert page.figures["Changes to make"] == "4 steps; not known for 1 component"
    headings = [name for name in page.said if re.match(r"\d+\. ", name)]
    begin = headings.index("2. What to change") + 1
    for number, (step, heading) in enumerate(zip(steps, headings[begin:]), 1):
        said = " ".join(page.under(heading).split())
        assert heading.startswith(f"{number}. ") and f"severity {step['worst_severity'].lower()}" in said
        assert not step.get("target") or step["target"] in heading
        assert ("known to be exploited" in said) == step["known_exploited"]
        for label, idents in (("Clears", step["clears"]), ("Remains", step["remaining"])):
            assert f"{label} {len(idents) or 'none'}" in said and all(ident in said for ident in idents)
        place = "in what is inside" if step["action"] == HOST else "in these artifacts" if "family" in step else "in this component"
        assert f"Remains {len(step['remaining']) or 'none'} {place}" in said
    assert "CVE-5" in page.under("org.example:unlisted 9.0") and "maven-metadata.xml" in page.under("org.example:unlisted 9.0")
    links = {(attributes["href"]) for tag, attributes in page.tags if tag == "a"}
    assert {f"#s{number}" for number in range(1, 5)} <= links and {f"#v{number}" for number in range(1, 7)} <= links


def test_what_remains_beside_that_which_could_not_be_checked_is_named_too(tmp_path):
    held = whole(delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one"), flaw("CVE-3", "two")], {"one": ["1.0", "1.1"]}, [
        lib("one", "CVE-1", "CVE-2", inside=[OUTER]), lib("two", "CVE-3", version="2.0", inside=[OUTER]), outer()]))
    [step], page = plan(held)[0], page_of(held)
    assert step["remaining"] == ["CVE-2", "CVE-3"] and [why["ids"] for why in step["why_remaining"]] == [["CVE-3"]]
    said = " ".join(page.under("1. ").split())
    assert "CVE-2" in said[said.index("Remains"):]


def test_that_no_version_could_be_checked_is_not_said_to_be_nothing_to_change(tmp_path):
    held = whole(delivery(tmp_path, [flaw("CVE-5", "unlisted", "9.1")], {}, [lib("unlisted", "CVE-5", version="9.0")]))
    page = page_of(held)
    assert page.figures["Changes to make"] == "not known for 1 component" and "no version was checked" in page.under("Without advice")
    nothing = page_of(whole(delivery(tmp_path, [], {}, [lib("clean")])))
    assert nothing.figures["Changes to make"] == "0 steps" and "Section 1 says where nobody looked" in nothing.under("2. ")


# --- what is beside the result --------------------------------------------------------------------------------

LIB = "npm:lib@1.0.0"
CVE = "CVE-2026-1000"


@pytest.fixture
def beside(tmp_path):
    held = small([LIB], [(CVE, "HIGH", [LIB])], upgrades=False)
    held["summary"]["kev_catalog_entries"] = 1
    folder = tmp_path / "result"
    folder.mkdir()
    (folder / "binwitness.json").write_text(json.dumps(held), "utf-8")
    return SimpleNamespace(folder=folder, result=held, page=lambda: Page(report.write(held, folder, tmp_path).read_text("utf-8")))


def decided(result, **more):
    entry = {"vulnerability": CVE, "component": "pkg:npm/lib@1.0.0", "accepted_by": "Security <team>", "reason": "never given input", "until": "2099-01-01",
             "state": "holds", "why": [], "findings": [{"id": CVE, "component": "pkg:npm/lib@1.0.0"}]}
    return {"scan": gate.of_a_scan(result), "day": "2026-06-15", "switches": {"fail_on": "high", "fail_on_kev": True}, "exit_status": 0, "counted": [],
            "not_counted": {"accepted": [{}]}, "acceptances": [entry], **more}


def test_what_a_gate_said_of_this_scan_is_in_it(beside):
    (beside.folder / "gate.json").write_text(json.dumps(decided(beside.result)), "utf-8")
    page = beside.page()
    assert page.figures["Gate"] == "passed on 2026-06-15 (--fail-on high --fail-on-kev): 0 findings counted, 1 accepted"
    assert "by Security <team> until 2099-01-01: never given input" in page.under(CVE)


def test_the_gate_is_named_with_all_that_it_was_asked(beside):
    outcome = gate.evaluate(gate.Switches("high", ignore_dev=True), beside.result)
    (beside.folder / "gate.json").write_text(json.dumps(outcome), "utf-8")
    assert "(--fail-on high --fail-on-ignore-dev): " in beside.page().figures["Gate"]


@pytest.mark.parametrize("other", [{"scan": {"finished": "2020-01-01"}}, {"acceptances": None}, {"scan": None}])
def test_what_a_gate_said_of_another_scan_is_not(beside, other):
    (beside.folder / "gate.json").write_text(json.dumps(decided(beside.result, **other)), "utf-8")
    page = beside.page()
    assert "Gate" not in page.figures and "Accepted" not in page.under(CVE)


def test_what_a_gate_said_of_a_scan_that_only_looks_the_same_is_not(beside):
    # The same input again within a second, with as many findings in as many components.
    (beside.folder / "gate.json").write_text(json.dumps(decided(beside.result | {"identity": "the-first"})), "utf-8")
    (beside.folder / "binwitness.json").write_text(json.dumps(beside.result | {"identity": "the-second"}), "utf-8")
    beside.result["identity"] = "the-second"
    assert "Gate" not in beside.page().figures


@pytest.mark.parametrize("text", ["", "[]", "{}", "null", "\x00"])
def test_a_file_of_the_gate_that_is_broken_is_left_out(beside, text):
    (beside.folder / "gate.json").write_text(text, "utf-8")
    assert "Gate" not in beside.page().figures


@pytest.mark.parametrize("upgrades", [True, False])
def test_an_acceptance_that_does_not_hold_says_why_and_is_not_beside_the_vulnerability(beside, upgrades):
    entry = {**decided(beside.result)["acceptances"][0], "state": "void", "why": [{"code": "expired", "text": "it ended on 2026-01-01"}]}
    # What was accepted is shown whether or not there is a change to name.
    beside.result["options"]["upgrades"] = upgrades
    (beside.folder / "gate.json").write_text(json.dumps(decided(beside.result, acceptances=[entry], exit_status=gate.COUNTS, counted=[{}])), "utf-8")
    page = beside.page()
    assert page.figures["Gate"].startswith("failed on") and "Accepted" not in page.under(CVE)
    assert [CVE, "lib 1.0.0", "Security <team>", "never given input", "does not hold: it ended on 2026-01-01"] in [row for _, row in page.rows]


def review(**more):
    return {"id": "R1", "time": "2026-06-01T00:00:00Z", "finding": CVE, "component": "pkg:npm/lib@1.0.0", "question": "call", "verdict": "no", "reason": "zqxjudged",
            "evidence": [], **more}


def test_reviews_are_counted_and_not_repeated(beside, monkeypatch):
    monkeypatch.setattr(report, "load_reviews", lambda directory: [review(), review(id="R2")])
    page = beside.page()
    assert page.figures["Reviews"] == "2 records in reviews.json; what they conclude is not part of this report" and "zqxjudged" not in page.text


def test_reviews_that_cannot_be_read_are_said_to_be_there(beside):
    (beside.folder / "reviews.json").write_text("{", "utf-8")
    assert beside.page().figures["Reviews"].startswith("records that could not be read in reviews.json")


# --- the command ----------------------------------------------------------------------------------------------

def test_the_command_writes_it_beside_the_result_or_where_it_is_told_to(beside, tmp_path, capsys):
    assert cli.main(["report", str(beside.folder)]) == 0
    first = (beside.folder / "report.html").read_bytes()
    assert str(beside.folder / "report.html") in capsys.readouterr().err
    elsewhere = tmp_path / "new" / "place"
    assert cli.main(["report", str(beside.folder / "binwitness.json"), "-o", str(elsewhere)]) == 0
    assert (elsewhere / "report.html").read_bytes() == first
    assert sorted(path.name for path in beside.folder.iterdir()) == ["binwitness.json", "report.html"]


@pytest.mark.parametrize("content", [None, "{", '{"format": "something else"}'])
def test_what_is_no_result_is_refused(tmp_path, content):
    if content is not None:
        (tmp_path / "binwitness.json").write_text(content, "utf-8")
    with pytest.raises(SystemExit) as stop:
        cli.main(["report", str(tmp_path)])
    assert stop.value.code == 2 and not (tmp_path / "report.html").exists()


def test_a_result_of_which_nothing_can_be_written_is_read_all_the_same(beside, tmp_path, monkeypatch):
    from binwitness import reviews
    (beside.folder / "reviews.json").write_text(json.dumps({"format": reviews.REVIEWS_FORMAT, "reviews": []}), "utf-8")
    monkeypatch.setattr(reviews, "_thread_lock_for", lambda path: (_ for _ in ()).throw(PermissionError(13, "read-only")))
    assert cli.main(["report", str(beside.folder), "-o", str(tmp_path / "out")]) == 0


def test_the_next_scan_does_not_take_it_for_a_part_of_the_delivery(beside, tmp_path):
    from binwitness.scanned_files import WRITTEN
    assert report.FILE_NAME in WRITTEN


def test_a_text_cannot_leave_an_attribute():
    assert report._element("a", "x", title='" onclick="run()') == '<a title="&quot; onclick=&quot;run()">x</a>'


def test_the_scripts_that_were_not_looked_up_are_named_and_are_not_said_to_have_no_package():
    held = small([], incomplete={"scripts_not_looked_up": 2})
    held |= {"scripts_not_looked_up": ["app/a.js", "app/b.js", "app/old/b.js"], "unmatched_scripts": ["app/a.js", "app/b.js", "app/c.js", "app/old/b.js"]}
    page = page_of(held)
    said = page.under("Not looked up")
    assert "2 scripts not looked up, in 3 places." in said and all(at in said for at in held["scripts_not_looked_up"])
    nameless = page.under("Files without a known name or version")
    assert "1 script that no published package was found to have" in nameless and "app/c.js" in nameless and "app/a.js" not in nameless
    held["scripts_not_looked_up"] = [f"app/{number:02}.js" for number in range(25)]
    held["summary"]["incomplete"]["scripts_not_looked_up"] = 25
    said = page_of(held).under("Not looked up")
    assert "25 scripts not looked up." in said and "app/19.js" in said and "app/20.js" not in said and "and 5 more, in  scripts_not_looked_up" in said
    del held["scripts_not_looked_up"]       # of a version before 1.17.0
    assert "25 scripts not looked up." in page_of(held).under("Not looked up")


def candidate(ident, severity, *purls, exploited=None):
    return {"id": ident, "severity": severity, "kev_date_added": exploited, "affects": {purl: {} for purl in purls}}


def with_candidates(entries):
    held = small(["maven:org.example:lib@1.0"])
    severities = Counter(entry["severity"] for entry in entries)
    held["candidates"] = {entry["id"]: entry for entry in entries}
    held["summary"]["candidates"] = {"checked": True, "total": len(entries), "pairs": len(entries), "by_severity": dict(severities),
                                     "components": {"with_link": 1, "without_link": 0, "not_checked": 0}}
    return held


def test_the_records_that_may_concern_a_component_are_named_the_worst_first():
    lib_, inner = "pkg:maven/org.example/lib@1.0", [f"pkg:maven/org.example/inner{number}@1.0" for number in range(5)]
    entries = [candidate("CVE-2020-3", "MEDIUM", lib_), candidate("CVE-2020-2", "CRITICAL", lib_, *inner), candidate("CVE-2020-1", "UNKNOWN", lib_),
               candidate("CVE-2020-5", "HIGH", lib_), candidate("CVE-2020-6", "HIGH", lib_, exploited="2021-01-01")]
    page = page_of(with_candidates(entries))
    rows = [row for heading, row in page.rows if heading == "Records that may concern these components"]
    assert [row[:2] for row in rows] == [
        ["CVE", "Severity"], ["CVE-2020-2", "critical"], ["CVE-2020-6", "high, known to be exploited"], ["CVE-2020-5", "high"], ["CVE-2020-3", "medium"],
        ["CVE-2020-1", "unknown"]]
    assert "org.example:lib 1.0" in rows[1][2] and "and 3 more components" in rows[1][2] and "inner3" not in rows[1][2]
    said = page.under("Records that may concern")
    assert "nobody confirmed it" in said and "not counted among the vulnerabilities" in said and "more, in" not in said
    assert page.figures["Vulnerabilities"].startswith("0")
    many = page_of(with_candidates([candidate(f"CVE-2020-{number}", "LOW", lib_) for number in range(100, 134)] + [candidate("CVE-2020-9", "HIGH", lib_)]))
    listed = [row[0] for heading, row in many.rows if heading == "Records that may concern these components"][1:]
    assert listed == ["CVE-2020-9", *(f"CVE-2020-{number}" for number in range(100, 119))] and "and 15 more, in  candidates.csv" in many.under("Records that may")


def test_what_is_said_of_several_files_of_a_component_is_said_once():
    held = small(["npm:lib@1.0.0"], [("CVE-1", "HIGH", ["npm:lib@1.0.0"], {})])
    held["components"][0]["evidence"] = [{"method": "from the banner comment; npm has no such version; in a.js"}, {"method": "from the banner comment; npm has no such version; in b.js"},
                                         {"method": "npm has no such version"}]
    assert "from the banner comment; npm has no such version; in a.js; in b.js \n" in " ".join(page_of(held).said[next(
        heading for heading in page_of(held).said if heading.startswith("CVE-1"))])


def test_below_one_a_later_line_is_not_called_a_later_major_line():
    held = small(["npm:small@0.18.0", "npm:grown@0.18.0"], [("CVE-1", "HIGH", ["npm:small@0.18.0"], {}), ("CVE-2", "HIGH", ["npm:grown@0.18.0"], {})])
    for item, ident, target in zip(held["components"], ("CVE-1", "CVE-2"), ("0.36.0", "1.2.0")):
        item["upgrade"] = upgrades.advise("npm", item["name"], "0.18.0", [advisory(ident, "0", target, ecosystem="npm", name=item["name"])],
                                          upgrades.Listing(["0.18.0", target]))
    held["options"]["upgrades"] = True
    steps, page = plan(held)[0], page_of(held)
    assert [(step["verdict"], step["target"]) for step in steps] == [("upgrade-across-major", "1.2.0"), ("upgrade-across-major", "0.36.0")]
    first, second = page.under("2. Upgrade"), page.under("1. Upgrade")
    assert first.count("below 1.0 a new minor release may change the API") == 2 and "later major line" not in first
    assert second.count("later major line") == 2 and "below 1.0" not in second
    # A later release of the same line is what it always was.
    assert upgrades.meaning_of("upgrade", "npm", "0.18.0", "0.18.3") == upgrades.VERDICT_TEXT["upgrade"]
    assert upgrades.meaning_of("no-published-fix", "npm", "0.18.0", None) == upgrades.VERDICT_TEXT["no-published-fix"]


@pytest.mark.parametrize("idents", [("CVE-1", "CVE-1"), ("CVE-1", "CVE-2")])
def test_that_a_vulnerability_is_in_two_steps_is_said_where_it_is_so(tmp_path, idents):
    advisories = {"CVE-1": flaw("CVE-1", "one", "3.1" if idents[1] == "CVE-1" else "2.0"), "CVE-2": flaw("CVE-2", "one", "3.1", start="2.0")}
    held = whole(delivery(tmp_path, [advisories[ident] for ident in sorted({*idents})], {"one": ["1.0", "2.0", "3.1"]}, [
        lib("one", ident, version=version) for ident, version in zip(idents, ("1.0", "2.0"))]))
    assert len(plan(held)[0]) == 2
    assert ("add up to more than the vulnerabilities there are" in page_of(held).under("2. ")) is (idents[0] == idents[1])


def test_it_is_said_as_well_of_one_that_no_step_clears(tmp_path):
    held = whole(delivery(tmp_path, [flaw("CVE-1", "one", "9.9")], {"one": ["1.0", "2.0"]}, [lib("one", "CVE-1", version=version) for version in ("1.0", "2.0")]))
    assert [(step["clears"], step["remaining"]) for step in plan(held)[0]] == [([], ["CVE-1"])] * 2
    assert "add up to more than the vulnerabilities there are" in page_of(held).under("2. ")


@pytest.mark.parametrize("local, online, told", [
    ({"osv-npm": "2026-12-25T18:45:06.01", "maven-hashes": "2026-01-01", "spring": "2026-12-17"}, {}, "of 2026-12-17 to 2026-12-25: each source with its date is at the end"),
    ({"kev": "2026-12-23T00:00:00Z"}, {"api.osv.dev": "2026-12-20T00:00:00+00:00", "registry.npmjs.org": "2025-01-01T00:00:00+00:00"},
     "of 2026-12-20 to 2026-12-23: each source with its date is at the end"),
    ({}, {"api.osv.dev": "2026-12-20T00:00:00+00:00"}, "of 2026-12-20: its source is at the end"),
    ({"maven-hashes": "2026-01-01"}, {"registry.npmjs.org": "2025-01-01T00:00:00+00:00"}, None),
    ({"nvd": None}, {}, None)])
def test_how_old_the_data_is_is_said_at_the_beginning(local, online, told):
    held = small(["npm:lib@1.0.0"])
    held["data_sources"] = {"local": {name: {"data_as_of": date} for name, date in local.items()}, "online": {host: {"oldest": date, "newest": "2026-12-27"} for host, date in online.items()}}
    page = page_of(held)
    assert page.figures.get("Vulnerability data") == told
    assert ("#sources" in [attributes.get("href") for tag, attributes in page.tags if tag == "a"]) is (told is not None)
    assert ("sources" in [attributes.get("id") for _, attributes in page.tags])
    held["options"]["vulnerabilities"] = False
    assert "Vulnerability data" not in page_of(held).figures


def test_the_mirror_of_a_source_is_the_source():
    held = small(["npm:lib@1.0.0"])
    held["options"]["mirrors"] = {"https://api.osv.dev": "https://mirror.corp.example/osv", "https://registry.npmjs.org": "https://npm.corp.example"}
    held["data_sources"] = {"online": {"mirror.corp.example": {"oldest": "2026-12-20"}, "npm.corp.example": {"oldest": "2025-01-01"}}}
    assert page_of(held).figures["Vulnerability data"].startswith("of 2026-12-20:")
