"""The steps to take, in their order, as the table, the summary and the MCP server have them; and what the advice behind them says of
families that one member has left, of other coordinates and of what is merged into a build."""
import csv
import io
import json

import pytest

from binwitness import output, plan as plan_of, products, upgrades
from binwitness.mcp_server import Config, Service
from binwitness.net import Net
from binwitness.nvd import Match
from binwitness.output import UPGRADE_COLUMNS, upgrades_csv, write_all
from binwitness.plan import HOST, PRODUCT_TEXT, crossing, crossing_text, plan, step_text, subject, upgrade_text

from helpers import ScriptedTransport, make_class, make_zip
from test_localdb import never
from test_nvd import world  # noqa: F401 (a fixture)
from test_products import of_pom, scan_of
from test_upgrade import FORBIDDEN, Store, item, metadata, on_lines, pom, record

OUTER = "pkg:maven/org.host/host@2.0"
BUILD = "shop.jar"


def purl(name, version="1.0"):
    return f"pkg:maven/org.example/{name}@{version}"


def flaw(ident, name, fixed=None, start="0", severity="HIGH"):
    return record(ident, f"org.example:{name}", [{"introduced": start}, *([{"fixed": fixed}] if fixed else [])], severity)


def lib(name, *findings, version="1.0", inside=(), **extra):
    found = item(f"org.example:{name}", version, findings, **({"contained_in": list(inside), "files": []} if inside else {}))
    return found | extra


def outer(name="org.host:host", version="2.0", published="identical", **extra):
    return item(name, version, files=[{"published": published}], **extra)


def delivery(tmp_path, records, versions, items, known=(), paths=(), **more):
    """A result with the advice for ``items``. ``versions``: those published of each artifact; ``known``: the findings in KEV, with the day;
    ``paths``: by finding and component, what the reachability search said."""
    by_id = {r["id"]: r for r in records}
    table = {}
    for one in items:
        for ident in one["vulnerabilities"]:
            entry = table.setdefault(ident, {
                "id": ident, "aliases": [], "severity": by_id[ident]["database_specific"]["severity"] if ident in by_id else "HIGH",
                "malicious": False, "kev_date_added": dict(known).get(ident), "affects": {}})
            fixed = [event["fixed"] for affected in by_id.get(ident, {}).get("affected", ()) if affected["package"]["name"] == one["name"]
                     for ranges in affected["ranges"] for event in ranges["events"] if "fixed" in event]
            entry["affects"][one["purl"]] = {"fixed": fixed}
            if (ident, one["purl"]) in dict(paths):
                entry["affects"][one["purl"]]["reachability"] = {"finding": dict(paths)[ident, one["purl"]]}
    families = []
    central = ScriptedTransport({**{f"/{name}/maven-metadata.xml": metadata(*listed) for name, listed in versions.items()}, ".pom": pom()})
    upgrades.attach(Net(cache_dir=tmp_path / f"cache{len(list(tmp_path.iterdir()))}", transport=central, sleep=lambda seconds: None),
                    Store(records, {}), items, table, families=families)
    return {"options": {"upgrades": True, "vulnerabilities": True}, "components": items, "vulnerabilities": table,
            "upgrade_families": families, "summary": {}, **more}


def rows_of(result, tmp_path):
    path = tmp_path / "upgrades.csv"
    upgrades_csv(result, path)
    rows = list(csv.reader(io.StringIO(path.read_text("utf-8-sig"))))
    assert rows[0] == UPGRADE_COLUMNS and {len(row) for row in rows} == {len(UPGRADE_COLUMNS)}
    return [dict(zip(UPGRADE_COLUMNS, row)) for row in rows[1:]]


# ---- the order ------------------------------------------------------------------------------------------------

def test_what_is_exploited_comes_first_and_then_the_worst(tmp_path):
    records = [flaw("CVE-1", "low", "1.1", severity="LOW"), flaw("CVE-2", "critical", "1.1", severity="CRITICAL"),
               flaw("CVE-3", "exploited", "1.1", severity="MEDIUM"), flaw("CVE-4", "high", "1.1")]
    result = delivery(tmp_path, records, dict.fromkeys(("low", "critical", "exploited", "high"), ["1.0", "1.1"]),
                      [lib("low", "CVE-1"), lib("critical", "CVE-2", version="1.0.0"), lib("exploited", "CVE-3", version="1.0-1"),
                       lib("high", "CVE-4", version="1.0.Final")],
                      # The catalog has it, and not since when.
                      known={"CVE-3": ""})
    steps, not_checked = plan(result)
    assert [step["worst_severity"] for step in steps] == ["MEDIUM", "CRITICAL", "HIGH", "LOW"] and not_checked == []
    assert [step["known_exploited"] for step in steps] == [True, False, False, False]
    assert [step["worst_severity"] for step in plan(result, 1)[0]] == ["CRITICAL", "HIGH"]
    assert [row["known exploited (CISA KEV)"] for row in rows_of(result, tmp_path)] == ["yes", "", "", ""]
    assert "known exploited" in step_text(steps[0]) and "known exploited" not in step_text(steps[1])


def test_a_malicious_package_comes_before_all_that_is_exploited(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1", severity="CRITICAL")], {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1")], known={"CVE-1": "2026-01-02"})
    bad = lib("bad", version="6.6") | {"vulnerabilities": ["MAL-1"], "upgrade": {
        "verdict": "remove-malicious", "target": None, "clears": [], "remaining": ["MAL-1"], "introduced": [], "caveats": []}}
    result["components"].append(bad)
    result["vulnerabilities"]["MAL-1"] = result["vulnerabilities"]["CVE-1"] | {
        "id": "MAL-1", "severity": "UNKNOWN", "malicious": True, "kev_date_added": None, "affects": {bad["purl"]: {"fixed": []}}}
    assert [(step["action"], step["component"]) for step in plan(result)[0]] == [("remove", bad["purl"]), ("upgrade", purl("one"))]


def test_no_steps_are_given_where_no_advice_was_asked_for(tmp_path):
    result = delivery(tmp_path, [], {}, [], products=[named_product(advised("5.1", a=within(before="7.0")), "CRITICAL")])
    assert len(plan(result)[0]) == 1
    result["options"]["upgrades"] = False
    assert plan(result) == ([], []) and [row["action"] for row in rows_of(result, tmp_path)] == ["INCOMPLETE"]


def test_how_many_have_a_potential_path_is_said_only_where_one_was_looked_for(tmp_path):
    records = [flaw(f"CVE-{n}", "one", "1.1") for n in (1, 2, 3)] + [flaw("CVE-4", "two", "1.1")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"], "two": ["2.0", "2.1"]},
                      [lib("one", "CVE-1", "CVE-2", "CVE-3"), lib("two", "CVE-4", version="1.0.0")],
                      paths={("CVE-1", purl("one")): "potential_path", ("CVE-2", purl("one")): "no_path_found",
                             ("CVE-3", purl("one")): "not_analysed", ("CVE-4", purl("two", "1.0.0")): "not_analysed"})
    counts = {step["component"]: step["with_potential_path"] for step in plan(result)[0]}
    assert counts == {purl("one"): 1, purl("two", "1.0.0"): None}
    assert [row["findings with a potential path"] for row in rows_of(result, tmp_path)] == ["1", ""]
    result["vulnerabilities"]["CVE-1"]["affects"][purl("one")]["reachability"]["finding"] = "no_path_found"
    assert plan(result)[0][0]["with_potential_path"] == 0 and rows_of(result, tmp_path)[0]["findings with a potential path"] == "0"


# ---- the version to go to ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("ecosystem, version, target, expected, text", [
    ("maven", "5.3.4", "5.3.39", None, ""),
    ("maven", "5.3.4", None, None, ""),
    ("maven", "5.3.4", "6.2.19", {"from": "5.x", "to": "6.x", "majors": 1}, "5.x to 6.x, 1 major version later"),
    ("maven", "10.0", "12.1", {"from": "10.x", "to": "12.x", "majors": 2}, "10.x to 12.x, 2 major versions later"),
    # Of npm and Python each 0.y is a line, and there is no major version between two of them.
    ("npm", "0.21.1", "0.30.2", {"from": "0.21.x", "to": "0.30.x", "majors": 0}, "0.21.x to 0.30.x"),
    ("maven", "0.21.1", "0.30.2", None, ""),
    ("npm", "0.21.1", "1.2.0", {"from": "0.21.x", "to": "1.x", "majors": 1}, "0.21.x to 1.x, 1 major version later"),
    ("maven", "20040616", "2.1.3", {"from": "calendar versions", "to": "2.x", "majors": None}, "calendar versions to 2.x"),
    ("pypi", "2024.1", "1!1.0", {"from": "calendar versions", "to": "1!1.x", "majors": None}, "calendar versions to 1!1.x"),
])
def test_how_far_a_target_is_away_is_told_by_its_release_lines(ecosystem, version, target, expected, text):
    assert crossing(ecosystem, version, target) == expected
    assert crossing_text(crossing(ecosystem, version, target)) == text


def test_the_way_that_stays_on_the_line_stands_beside_the_one_that_leaves_it(tmp_path):
    records = [flaw("CVE-1", "one", "1.5"), flaw("CVE-2", "one", "3.0"), flaw("CVE-3", "one", "1.9", start="1.4", severity="LOW")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.5", "3.0"]}, [lib("one", "CVE-1", "CVE-2")])
    [step], _ = plan(result)
    assert (step["target"], step["crosses"]["majors"], step["same_line"]["target"]) == ("3.0", 2, "1.5")
    [row] = rows_of(result, tmp_path)
    assert (row["target version"], row["release lines crossed"]) == ("3.0", "1.x to 3.x, 2 major versions later")
    assert row["without leaving the release line"] == "1.5 (clears 1, 1 remain: CVE-2, 1 brought in: CVE-3)"
    assert step_text(step) == "upgrade org.example:one 1.0 to 3.0 (1.x to 3.x, 2 major versions later); clears 2; high"


def test_why_a_finding_remains_is_told_for_each(tmp_path):
    records = [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one", "1.1.5"), flaw("CVE-3", "one"),
               # Its fix is on a line that brings in more than it leaves out.
               # Another range of it ends below the version in use.
               flaw("CVE-4", "one", "2.0"), *(flaw(f"CVE-{n}", "one", start="2.0") for n in (7, 8)),
               # OSV named it for the version in use, and its range as it is read here does not have that version.
               flaw("CVE-5", "one", "0.9")]
    records[5 - 2]["affected"][0]["ranges"][0]["events"][:0] = [{"introduced": "0"}, {"fixed": "0.5"}]
    records[5 - 2]["affected"][0]["ranges"][0]["events"][2]["introduced"] = "0.7"
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1", "2.0"]}, [lib("one", *(f"CVE-{n}" for n in range(1, 6)))])
    [step], _ = plan(result)
    assert (step["target"], step["clears"], step["remaining"]) == ("1.1", ["CVE-1"], ["CVE-2", "CVE-3", "CVE-4", "CVE-5"])
    assert {ident: why["reason"] for why in step["why_remaining"] for ident in why["ids"]} == {
        "CVE-2": "the fixed version named, 1.1.5, was not published", "CVE-3": "no fixed version is named",
        "CVE-4": "fixed in 2.0, and no version that could be taken leaves out more in all", "CVE-5": "its version range could not be read"}
    [row] = rows_of(result, tmp_path)
    assert (row["clears"], row["remain"], row["findings that remain"]) == ("1", "4", "CVE-2 CVE-3 CVE-4 CVE-5")
    assert "CVE-2: the fixed version named, 1.1.5, was not published; " in row["why they remain"]
    assert "clears 1, 4 remain" in step_text(step)
    # The local index is behind the registry, and proves of nothing that it was not published.
    result["components"][0]["upgrade"]["caveats"].append(upgrades.caveat("local-version-list", as_of="2026-10-01"))
    [step], _ = plan(result)
    assert {why["reason"] for why in step["why_remaining"] if why["ids"] == ["CVE-2"]} == {
        "the fixed version named, 1.1.5, is not in the local hash index, which does not tell whether it was published"}


def test_what_one_member_has_a_fix_for_is_no_reason_why_another_keeps_it(tmp_path):
    both = flaw("CVE-1", "core", "1.1")
    both["affected"] += flaw("CVE-1", "web")["affected"]
    listed = ["1.0", "1.1"]
    result = delivery(tmp_path, [both, flaw("CVE-2", "core", "1.1")], {"core": listed, "web": listed}, [lib("core", "CVE-1", "CVE-2"), lib("web", "CVE-1")])
    [step], _ = plan(result)
    [why] = step["why_remaining"]
    assert (step["target"], why["ids"]) == ("1.1", ["CVE-1"]) and why["reason"].startswith("no fixed version is named for these coordinates")


def test_a_line_that_no_advisory_names_is_why_a_finding_remains(tmp_path):
    records = [on_lines("CVE-1", ("9.0", "9.0.99"), ("10.1.0", "10.1.35")), flaw("CVE-2", "one", "10.0.0")]
    result = delivery(tmp_path, records, {"one": ["9.0", "10.0.27"]}, [lib("one", "CVE-1", "CVE-2", version="9.0")])
    [step], _ = plan(result)
    assert (step["target"], step["why_remaining"]) == ("10.0.27", [{"reason": "nothing says that the target has the fix", "ids": ["CVE-1"]}])


# ---- other coordinates ------------------------------------------------------------------------------------------

def also_fixed(ident, name, *others, fixed=None):
    """An advisory of ``name``, and of others that each have a fixed version."""
    found = flaw(ident, name, fixed)
    for package, version in others:
        found["affected"] += record(ident, package, [{"introduced": "0"}, {"fixed": version}])["affected"]
    return found


def test_that_an_advisory_names_a_fix_under_other_coordinates_is_said(tmp_path):
    records = [also_fixed("CVE-1", "one", ("org.new:one", "2.1.3")), also_fixed("CVE-2", "one", ("org.new:one", "2.0.3"), ("org.fork:one", "7"), fixed="1.1")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1", "CVE-2")])
    [step], _ = plan(result)
    # Of what the target clears it is not said: that is done without them.
    assert (step["target"], step["fixed_elsewhere"]) == ("1.1", [{"package": "org.new:one", "fixed": {"CVE-1": ["2.1.3"]}}])
    [text] = [text for text in step["caveats"] if "other coordinates" in text]
    assert "org.new:one (CVE-1: 2.1.3)" in text and "org.fork" not in text and "They are not the target" in text
    [row] = rows_of(result, tmp_path)
    assert row["fixed under other coordinates"] == "org.new:one (CVE-1: 2.1.3)" and row["new coordinates"] == ""
    # Nothing to go to at all: then it is the only thing to go by.
    result = delivery(tmp_path, records, {"one": ["1.0"]}, [lib("one", "CVE-1", "CVE-2")])
    [step], _ = plan(result)
    assert step["action"] == "replace or remove" and [one["package"] for one in step["fixed_elsewhere"]] == ["org.new:one", "org.fork:one"]
    # One that has a fix of its own remains nowhere.
    result = delivery(tmp_path, records[1:], {"one": ["1.0", "1.1"]}, [lib("one", "CVE-2")])
    assert "fixed_elsewhere" not in plan(result)[0][0]


def test_many_other_coordinates_are_put_together_and_cut_only_where_they_are_a_note():
    alike = [{"package": f"org.new:p{n}", "fixed": {"CVE-1": ["2.0", "3.0"]}} for n in range(3)]
    unlike = [{"package": f"org.other:p{n}", "fixed": {"CVE-2": [f"{n}.0"]}} for n in range(4)]
    text = upgrades.elsewhere_text([*alike, *unlike], most=3)
    assert text == ("org.new:p0, org.new:p1, org.new:p2 (CVE-1: 2.0, 3.0); org.other:p0 (CVE-2: 0.0); org.other:p1 (CVE-2: 1.0); and 2 more")
    whole = upgrades.elsewhere_text([*alike, *unlike])
    assert "more" not in whole and whole.endswith("org.other:p3 (CVE-2: 3.0)")
    assert "more" not in upgrades.elsewhere_text([*alike, *unlike[:2]], most=3)


def test_the_table_has_the_other_coordinates_of_a_member_of_a_family(tmp_path):
    records = [flaw("CVE-1", "core", "1.1"), also_fixed("CVE-2", "web", ("org.new:web", "4.2"))]
    result = delivery(tmp_path, records, {"core": ["1.0", "1.1"], "web": ["1.0", "1.1"]}, [lib("core", "CVE-1"), lib("web", "CVE-2")])
    [row] = rows_of(result, tmp_path)
    assert (row["what to change"], row["fixed under other coordinates"]) == ("org.example@1.0", "org.new:web (CVE-2: 4.2)")


# ---- families ---------------------------------------------------------------------------------------------------

def test_what_a_member_has_from_other_coordinates_of_its_file_is_a_finding_of_the_family(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.1")], {"core": ["1.0", "1.1"], "web": ["1.0", "1.1"]}, [lib("core", "CVE-1"), lib("web")])
    web = next(one for one in result["components"] if one["purl"] == purl("web"))
    via = {"id": "CVE-2", "via": "org.example:alias", "fixed": ["1.4"]}
    web["upgrade"] = {"verdict": "unverified", "target": None, "clears": [], "remaining": [], "introduced": [], "caveats": [], "via_alias": [via],
                      "reason": "every finding comes from another coordinate of the same file"}
    web["vulnerabilities"] = ["CVE-2"]
    result["vulnerabilities"]["CVE-2"] = {**result["vulnerabilities"]["CVE-1"], "id": "CVE-2", "severity": "CRITICAL", "kev_date_added": "2026-01-01",
                                          "affects": {web["purl"]: {"via": "org.example:alias", "fixed": ["1.4"]}}}
    [step], _ = plan(result)
    assert (step["family"], step["target"], step["clears"], step["via_alias"]) == ("org.example@1.0", "1.1", ["CVE-1"], [via])
    assert (step["worst_severity"], step["known_exploited"]) == ("CRITICAL", True)
    [row] = rows_of(result, tmp_path)
    assert row["worst severity"] == "critical" and "CVE-2 comes from the advisory of org.example:alias (fixed: 1.4)" in row["notes"]
    # The same where the family has no advice.
    [family] = result["upgrade_families"]
    family |= {"verdict": "unverified", "target": None, "clears": [], "remaining": ["CVE-1"], "reason": "the version list could not be read"}
    _, [entry] = plan(result)
    assert (entry["family"], entry["findings"], entry["via_alias"], entry["worst_severity"]) == ("org.example@1.0", ["CVE-1", "CVE-2"], [via], "CRITICAL")


def solr(tmp_path, *extra, versions=None, records=()):
    """core and web, which go on to 1.4, and an old one that ended at 1.1."""
    records = [flaw("CVE-1", "core", "1.1"), flaw("CVE-2", "web", "1.3"), *records]
    listed = {"core": ["1.0", "1.1", "1.2", "1.3", "1.4"], "web": ["1.0", "1.1", "1.2", "1.3", "1.4"], "old": ["1.0", "1.1"], **(versions or {})}
    return delivery(tmp_path, records, listed, [lib("core", "CVE-1"), lib("web", "CVE-2"), lib("old"), *extra])


def test_a_family_goes_on_without_the_member_that_has_ended(tmp_path):
    result = solr(tmp_path)
    [family] = result["upgrade_families"]
    assert (family["verdict"], family["target"], family["remaining"]) == ("upgrade", "1.3", [])
    assert family["left_behind"] == [{"component": purl("old"), "last_version": "1.1"}] and purl("old") not in family["members"]
    assert family["with_all_members"] == {"target": "1.1", "clears": ["CVE-1"], "remaining": ["CVE-2"], "introduced": [], "worst_severity_left": "HIGH", "unrated_left": 0}
    [text] = [c["text"] for c in family["caveats"] if c["code"] == "without-some-members"]
    assert "is 1.1, with 1 finding left" in text and purl("old") in text
    steps, _ = plan(result)
    assert [(step["action"], subject(step)) for step in steps] == [
        ("upgrade", "org.example@1.0 (2 artifacts)"), ("replace or remove", "org.example:old 1.0")]
    assert (steps[1]["verdict"], steps[1]["worst_severity"], steps[1]["target"]) == ("left-behind", None, None)
    assert "its last release is 1.1" in steps[1]["caveats"][0] and "to 1.3" in steps[1]["caveats"][0]
    first, second = rows_of(result, tmp_path)
    assert first["with the whole family"] == "1.1 (clears 1, 1 remain: CVE-2)"
    assert f"{purl('old')} (left behind: last release 1.1)" in first["what of it"] and f"{purl('core')} (alone it would need 1.1)" in first["what of it"]
    assert (second["step"], second["action"], second["what to change"], second["verdict"]) == ("2", "replace or remove", purl("old"), "left-behind")


def test_what_is_left_behind_follows_its_family_though_others_are_as_bad(tmp_path):
    result = solr(tmp_path, lib("aaa", "CVE-8", version="7.0"), lib("zzz", "CVE-9", version="8.0"),
                  versions={"aaa": ["7.0", "7.1"], "zzz": ["8.0", "8.1"]}, records=[flaw("CVE-8", "aaa", "7.1"), flaw("CVE-9", "zzz", "8.1", severity="CRITICAL")])
    assert [subject(step) for step in plan(result)[0]] == [
        "org.example:zzz 8.0", "org.example@1.0 (2 artifacts)", "org.example:old 1.0", "org.example:aaa 7.0"]


def test_a_member_that_is_left_behind_with_findings_keeps_the_advice_of_its_own(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.3"), flaw("CVE-2", "old", "1.1", severity="LOW")],
                      {"core": ["1.0", "1.1", "1.3"], "web": ["1.0", "1.1", "1.3"], "old": ["1.0", "1.1"]},
                      [lib("core", "CVE-1"), lib("web"), lib("old", "CVE-2")])
    [old] = [c for c in result["components"] if c["name"] == "org.example:old"]
    assert old["upgrade"]["target"] == "1.1" and "upgrade_family" not in old
    assert [c["code"] for c in old["upgrade"]["caveats"] if c["code"] == "left-behind"] == ["left-behind"]
    assert upgrade_text(old["upgrade"]) == "upgrade 1.1 (left behind by org.example@1.0)"
    # What it is rid of by itself does not hold the others back, however bad.
    worse = delivery(tmp_path, [flaw("CVE-1", "core", "1.3", severity="LOW"), flaw("CVE-2", "old", "1.1")],
                     {"core": ["1.0", "1.1", "1.3"], "web": ["1.0", "1.1", "1.3"], "old": ["1.0", "1.1"]},
                     [lib("core", "CVE-1"), lib("web"), lib("old", "CVE-2")])
    assert worse["upgrade_families"][0]["target"] == "1.3"
    steps, _ = plan(result)
    assert [(subject(step), step["target"], step["verdict"]) for step in steps] == [
        ("org.example@1.0 (2 artifacts)", "1.3", "upgrade"), ("org.example:old 1.0", "1.1", "upgrade")]


def test_as_few_are_left_behind_as_it_takes(tmp_path):
    names = ("core", "web", "early", "late")
    listed = {"core": ["1.0", "1.1", "1.2", "1.3"], "web": ["1.0", "1.1", "1.2", "1.3"], "early": ["1.0"], "late": ["1.0", "1.1"]}
    [family] = delivery(tmp_path, [flaw("CVE-1", "core", "1.1")], listed, [lib(name, *(["CVE-1"] if name == "core" else [])) for name in names])["upgrade_families"]
    assert (family["target"], [one["component"] for one in family["left_behind"]]) == ("1.1", [purl("early")])
    assert "with_all_members" not in family and "No version that all of them share is better" in family["caveats"][-1]["text"]
    [family] = delivery(tmp_path, [flaw("CVE-1", "core", "1.3")], listed, [lib(name, *(["CVE-1"] if name == "core" else [])) for name in names])["upgrade_families"]
    assert (family["target"], [one["component"] for one in family["left_behind"]]) == ("1.3", [purl("early"), purl("late")])


def test_a_family_stays_together_where_going_apart_is_no_better(tmp_path):
    """The one that has ended has the finding that remains; or an advisory without a fix holds them all."""
    listed = {"core": ["1.0", "1.1", "1.2"], "web": ["1.0", "1.1", "1.2"], "old": ["1.0", "1.1"]}
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.1"), flaw("CVE-2", "old")], listed, [lib("core", "CVE-1"), lib("web"), lib("old", "CVE-2")])
    [family] = result["upgrade_families"]
    assert (family["target"], family["remaining"]) == ("1.1", ["CVE-2"]) and "left_behind" not in family
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.1"), flaw("CVE-2", "core")], listed, [lib("core", "CVE-1", "CVE-2"), lib("web"), lib("old")])
    [family] = result["upgrade_families"]
    assert (family["target"], family["remaining"]) == ("1.1", ["CVE-2"]) and "left_behind" not in family


def test_what_the_ended_member_alone_has_no_fix_for_is_not_why_the_others_stay(tmp_path):
    listed = {"core": ["1.0", "1.1", "1.2"], "web": ["1.0", "1.1", "1.2"], "old": ["1.0", "1.1"]}
    shared = flaw("CVE-1", "core", "1.2")
    shared["affected"] += flaw("CVE-1", "old")["affected"]
    result = delivery(tmp_path, [shared], listed, [lib("core", "CVE-1"), lib("web"), lib("old", "CVE-1")])
    [family] = result["upgrade_families"]
    assert (family["verdict"], family["target"], [one["component"] for one in family["left_behind"]]) == ("upgrade", "1.2", [purl("old")])
    assert [(step["action"], subject(step), step["clears"], step["remaining"]) for step in plan(result)[0]] == [
        ("upgrade", "org.example@1.0 (2 artifacts)", ["CVE-1"], []), ("replace or remove", "org.example:old 1.0", [], ["CVE-1"])]
    # As many findings in as many of the artifacts: nothing is won by going apart.
    shared = flaw("CVE-1", "core", "1.2")
    shared["affected"] += flaw("CVE-1", "old")["affected"]
    other = flaw("CVE-2", "core")
    other["affected"] += flaw("CVE-2", "web", start="1.2")["affected"]
    result = delivery(tmp_path, [shared, other], listed, [lib("core", "CVE-1", "CVE-2"), lib("web"), lib("old", "CVE-1")])
    [family] = result["upgrade_families"]
    assert (family["verdict"], family["remaining"]) == ("no-published-fix", ["CVE-1", "CVE-2"]) and "left_behind" not in family
    # Fewer findings are fewer, in however many of the artifacts.
    new = flaw("CVE-3", "core", start="1.2")
    new["affected"] += flaw("CVE-3", "web", start="1.2")["affected"] + flaw("CVE-3", "api", start="1.2")["affected"]
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.2"), flaw("CVE-2", "core", "1.2"), new], listed | {"api": listed["core"]},
                      [lib("core", "CVE-1", "CVE-2"), lib("web"), lib("api"), lib("old")])
    [family] = result["upgrade_families"]
    assert (family["target"], family["introduced"], len(family["left_behind"])) == ("1.2", ["CVE-3"], 1)


# ---- what is merged into something ------------------------------------------------------------------------------

def test_what_is_in_a_published_artifact_changes_with_it_and_what_is_in_a_build_changes_there(tmp_path):
    records = [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "two", "2.1")]
    listed = {"one": ["1.0", "1.1"], "two": ["2.0", "2.1"]}

    def steps_of(*inside, of_two=(OUTER,)):
        return plan(delivery(tmp_path, records, listed, [lib("one", "CVE-1", inside=inside), lib("two", "CVE-2", version="2.0", inside=of_two), outer()]))[0]

    [host] = steps_of(OUTER)
    assert (host["action"], host["host"], [step["component"] for step in host["bundled"]]) == (HOST, OUTER, [purl("one"), purl("two", "2.0")])
    assert (host["clears"], host["remaining"], host["worst_severity"]) == (["CVE-1", "CVE-2"], [], "HIGH")
    assert step_text(host).startswith("change the host org.host:host 2.0: org.example:one 1.0, org.example:two 2.0 inside; clears 2")
    in_build, host = steps_of(BUILD)
    assert (in_build["action"], in_build["target"], in_build["merged_into"]) == ("upgrade", "1.1", [{"component": purl("one"), "in": [BUILD]}])
    assert f"merged into {BUILD}, of which no published release is known" in in_build["caveats"][0]
    assert step_text(in_build).startswith("upgrade org.example:one 1.0 in shop.jar to 1.1;") and len(host["bundled"]) == 1
    # Each of those inside a host says for itself why it goes to a later version than one that is named as fixed.
    later = [{"version": "1.1", "named_for": ["CVE-1"], "why": [{"code": "not-published"}]}]
    assert output.lower_of({"bundled": [{"component": purl("one"), "lower_fixed_versions": later}, {"component": purl("two", "2.0")}]}) == [
        "org.example:one 1.0 to 1.1: not published"]
    # In both, it takes both.
    in_build, host = steps_of(BUILD, OUTER)
    assert in_build["component"] == purl("one") and in_build["merged_into"][0]["in"] == [BUILD] and len(host["bundled"]) == 2


def test_what_one_part_of_a_host_keeps_or_brings_in_is_not_cleared_by_another(tmp_path):
    shared = flaw("CVE-1", "one", "1.1")
    shared["affected"] += flaw("CVE-1", "two")["affected"]
    back = flaw("CVE-2", "one", start="1.1", severity="LOW")
    back["affected"] += flaw("CVE-2", "three", "3.1", severity="LOW")["affected"]
    records = [shared, back, flaw("CVE-3", "one", start="1.1", severity="LOW"), flaw("CVE-4", "three", "3.1")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"], "two": ["2.0"], "three": ["3.0", "3.1"]}, [
        lib("one", "CVE-1", inside=[OUTER]), lib("two", "CVE-1", version="2.0", inside=[OUTER]),
        lib("three", "CVE-2", "CVE-4", version="3.0", inside=[OUTER]), outer()])
    [host], _ = plan(result)
    assert (host["clears"], host["remaining"], host["introduced"]) == (["CVE-4"], ["CVE-1", "CVE-2"], ["CVE-3"])


def test_a_member_that_is_in_a_published_artifact_too_changes_there_as_well(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.1")], {"core": ["1.0", "1.1"], "web": ["1.0", "1.1"]},
                      [lib("core", "CVE-1", inside=[OUTER, BUILD]), lib("web", inside=[BUILD]), outer()])
    assert [subject(step) for step in plan(result)[0]] == ["org.example@1.0 (2 artifacts)", "org.host:host 2.0"]


def test_what_could_not_be_checked_inside_a_host_is_not_cleared_with_it(tmp_path):
    shared = flaw("CVE-1", "one", "1.1")
    shared["affected"] += flaw("CVE-1", "two")["affected"]
    records = [shared, flaw("CVE-2", "one", "1.1"), flaw("CVE-3", "two", severity="CRITICAL")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"]}, [
        lib("one", "CVE-1", "CVE-2", inside=[OUTER]), lib("two", "CVE-1", "CVE-3", version="2.0", inside=[OUTER]), outer()])
    [host], not_checked = plan(result)
    assert [(entry["component"], entry["findings"]) for entry in not_checked] == [(purl("two", "2.0"), ["CVE-3", "CVE-1"])]
    assert (host["clears"], host["remaining"], host["introduced"], host["worst_severity"]) == (["CVE-2"], ["CVE-3", "CVE-1"], [], "CRITICAL")
    assert host["why_remaining"] == [{"reason": "no version of org.example:two 2.0, which is inside as well, could be checked", "ids": ["CVE-3", "CVE-1"]}]
    [row, unchecked] = rows_of(result, tmp_path)
    assert (row["clears"], row["remain"], unchecked["action"]) == ("1", "2", "not checked")
    assert row["why they remain"] == "CVE-3 CVE-1: no version of org.example:two 2.0, which is inside as well, could be checked"


def test_a_potential_path_to_what_could_not_be_checked_counts_for_the_host(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-3", "two")], {"one": ["1.0", "1.1"]}, [
        lib("one", "CVE-1", inside=[OUTER]), lib("two", "CVE-3", version="2.0", inside=[OUTER]), outer()],
        paths={("CVE-1", purl("one")): "no_path_found", ("CVE-3", purl("two", "2.0")): "potential_path"}.items())
    [host], _ = plan(result)
    assert host["with_potential_path"] == 1


def test_the_table_has_a_row_for_the_host_with_what_is_in_it(tmp_path):
    records = [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "two"), flaw("CVE-3", "one", "9", start="1.1", severity="LOW")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"], "two": ["2.0"]}, [
        lib("one", "CVE-1", inside=[OUTER]), lib("two", "CVE-2", version="2.0", inside=[OUTER]), outer()])
    [row] = rows_of(result, tmp_path)
    assert (row["action"], row["what to change"], row["clears"], row["remain"], row["brings in"]) == (HOST, OUTER, "1", "1", "1")
    assert (row["findings that remain"], row["findings brought in"]) == ("CVE-2", "CVE-3")
    assert "upgrade org.example:one 1.0 to 1.1" in row["what of it"] and "replace or remove org.example:two 2.0" in row["what of it"]
    assert "the change has to come from a release of the host" in row["notes"]


def test_a_family_that_is_merged_into_a_build_moves_as_one(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.1")], {"core": ["1.0", "1.1"], "web": ["1.0", "1.1"]},
                      [lib("core", "CVE-1", inside=[BUILD]), lib("web", inside=[BUILD])])
    [step], _ = plan(result)
    assert (step["family"], step["target"]) == ("org.example@1.0", "1.1")
    assert step["merged_into"] == [{"component": purl("core"), "in": [BUILD]}, {"component": purl("web"), "in": [BUILD]}]
    assert f"merged into {BUILD}, of which" in step["caveats"][0]
    [row] = rows_of(result, tmp_path)
    assert row["merged into"] == BUILD and step_text(step).startswith("upgrade org.example@1.0 (2 artifacts) in shop.jar to 1.1")


# ---- the table --------------------------------------------------------------------------------------------------

def test_the_table_is_the_plan_row_by_row(tmp_path):
    records = [flaw("CVE-1", "core", "1.1"), flaw("CVE-2", "web", "1.3"), flaw("CVE-3", "one", "4.1", severity="CRITICAL"), flaw("CVE-4", "two"),
               flaw("CVE-5", "unlisted", "9.1", severity="LOW")]
    result = delivery(tmp_path, records, {"core": ["1.0", "1.1", "1.3"], "web": ["1.0", "1.1", "1.3"], "one": ["3.0", "4.1"], "two": ["2.0"]}, [
        lib("core", "CVE-1"), lib("web", "CVE-2"), lib("one", "CVE-3", version="3.0"), lib("two", "CVE-4", version="2.0", inside=[OUTER]), outer(),
        lib("unlisted", "CVE-5", version="9.0")])
    steps, not_checked = plan(result)
    rows = rows_of(result, tmp_path)
    assert len(steps) == 3 and len(not_checked) == 1 and len(rows) == 4
    for number, (step, row) in enumerate(zip(steps, rows), 1):
        assert row["step"] == str(number) and row["action"] == step["action"]
        assert row["what to change"] == (step.get("family") or step.get("host") or step["component"])
        assert row["target version"] == (step.get("target") or "")
        assert row["findings cleared"].split() == step["clears"] and row["findings that remain"].split() == step["remaining"]
        assert row["worst severity"] == step["worst_severity"].lower()
    last = rows[-1]
    assert (last["step"], last["action"], last["what to change"]) == ("", "not checked", purl("unlisted", "9.0"))
    assert last["findings that remain"] == "CVE-5" and last["why they remain"] == "CVE-5: no repository publishes a version list (maven-metadata.xml) for it"
    assert last["worst severity"] == "low" and last["target version"] == ""


@pytest.mark.parametrize("options, said", [
    ({"upgrades": False, "vulnerabilities": True}, "OUT OF SCOPE: upgrade targets not looked for"),
    ({"upgrades": False, "vulnerabilities": False}, "OUT OF SCOPE: vulnerabilities not looked up (--no-vulns)")])
def test_an_empty_table_says_why_it_is_empty(tmp_path, options, said):
    [row] = rows_of({"options": options, "components": [], "vulnerabilities": {}, "summary": {}}, tmp_path)
    assert {column: cell for column, cell in row.items() if cell} == {"action": "INCOMPLETE", "notes": said}
    assert rows_of({"options": {"upgrades": True, "vulnerabilities": True}, "components": [], "vulnerabilities": {}, "summary": {}}, tmp_path) == []


def test_a_name_that_a_spreadsheet_would_take_for_a_formula_is_none(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1")], {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1", inside=["=cmd|calc.jar", "@x.jar"])])
    [row] = rows_of(result, tmp_path)
    assert not any(cell.startswith(("=", "+", "-", "@")) for cell in row.values()) and "=cmd|calc.jar" in row["merged into"]


def test_a_result_of_an_earlier_version_has_a_table_too(tmp_path):
    """Without what 1.17.0 writes into the advice; and with the hosts' note as it was."""
    result = solr(tmp_path)
    for family in result["upgrade_families"]:
        family.pop("left_behind"), family.pop("with_all_members")
    result["components"].append(lib("one", version="5.0", inside=[BUILD]) | {"vulnerabilities": ["CVE-1"], "upgrade": {
        "verdict": "partial", "target": "5.1", "clears": [], "remaining": ["CVE-1"], "introduced": [], "caveats": []}})
    result["products"] = [{"product": "acme:shop", "version": "1", "vulnerabilities": [{"id": "CVE-9", "severity": "HIGH", "kev_date_added": None}]}]
    assert [subject(step) for step in plan(result)[0]] == ["org.example@1.0 (2 artifacts)", "org.example:one 5.0"]
    assert len(rows_of(result, tmp_path)) == 2


# ---- the summary ------------------------------------------------------------------------------------------------

def test_the_summary_shows_the_first_steps_and_how_many_there_are(tmp_path):
    def lines(many):
        names = [f"lib{n:02}" for n in range(many)]
        return output._step_lines(delivery(tmp_path, [flaw(f"CVE-{name}", name, f"{n + 1}.1") for n, name in enumerate(names)],
                                           {name: [f"{n + 1}.0", f"{n + 1}.1"] for n, name in enumerate(names)},
                                           [lib(name, f"CVE-{name}", version=f"{n + 1}.0") for n, name in enumerate(names)]))
    assert lines(0) == []
    assert lines(1)[0] == "in order     1 step (upgrades.csv has them in full)"
    exactly = lines(20)
    assert exactly[0] == "in order     20 steps (upgrades.csv has them in full)" and len(exactly) == 21 and " 20. upgrade org.example:lib19" in exactly[-1]
    more = lines(23)
    assert more[0] == "in order     23 steps, the first 20 of them (upgrades.csv has them in full)" and more[-1] == "             and 3 more"
    assert len(more) == 22


# ---- products that the user names ---------------------------------------------------------------------------------

def within(start=None, before=None, last=None, after=None, version="*"):
    return Match(**{**dict.fromkeys(Match.__dataclass_fields__, ""), "vendor": "acme", "product": "shop", "version": version, "update": "*", "target": "*",
                    "conditional": False, "start_including": start, "start_excluding": after, "end_including": last, "end_excluding": before})


def advised(version, **ranges):
    return products._upgrade(version, {f"CVE-{name}": ("HIGH", of_it if isinstance(of_it, list) else [of_it]) for name, of_it in ranges.items()})


def test_a_product_goes_to_the_first_version_that_no_range_covers():
    block = advised("5.1", a=within(before="5.4"), b=within("5.0", before="5.6"), c=within("5.6", before="5.7"))
    assert (block["verdict"], block["target"], block["clears"], block["introduced"]) == ("upgrade", "5.7", ["CVE-a", "CVE-b"], [])
    assert "later_than" not in block and "why_remaining" not in block and "named_by_itself" not in block


def test_a_range_that_ends_with_a_version_is_left_by_any_later_one():
    block = advised("5.1", a=within(before="5.4"), b=within(last="5.6"))
    assert (block["verdict"], block["target"], block["later_than"], block["clears"]) == ("upgrade", None, "5.6", ["CVE-a", "CVE-b"])
    # The version in use is the last one, or a record begins right after it.
    assert advised("5.6", b=within(last="5.6"))["later_than"] == "5.6"
    block = advised("5.6", b=within(last="5.6"), c=within(after="5.6", last="5.8"))
    assert (block["later_than"], block["introduced"]) == ("5.8", [])
    # One that is named is taken where it does as well.
    assert advised("5.1", a=within(before="5.8"), b=within(last="5.6"))["target"] == "5.8"
    block = advised("5.1", b=within(last="5.6"), c=within("5.7", before="5.8"))
    assert (block["target"], block.get("later_than"), block["clears"]) == ("5.8", None, ["CVE-b"])


def test_a_product_that_has_to_leave_its_line_has_the_nearer_way_beside_it():
    block = advised("7.1", a=within(before="7.5"), b=within(before="9.2"))
    assert (block["verdict"], block["target"], block["same_line"]["target"]) == ("upgrade-across-major", "9.2", "7.5")
    assert (block["same_line"]["clears"], block["same_line"]["remaining"]) == (["CVE-a"], ["CVE-b"])


def test_why_a_product_keeps_a_record_is_said():
    block = advised("5.1", a=within(before="5.4"), b=within(), c=[within("5.0", before="5.9"), within("5.4", before="5.9")],
                    d=within("5.5"), e=within("5.5"), f=within("5.5"))
    assert (block["verdict"], block["target"], block["remaining"]) == ("partial", "5.4", ["CVE-b", "CVE-c"])
    assert {ident: why["reason"] for why in block["why_remaining"] for ident in why["ids"]} == {
        "CVE-b": "NVD names no version that has the fix",
        "CVE-c": "NVD's range ends before 5.9, and no version that it names is in fewer of them in all"}
    block = advised("5.1", a=within(before="5.4"), c=within("5.0", last="5.9"), d=within("5.5"), e=within("5.5"))
    assert (block["target"], block["why_remaining"]) == ("5.4", [
        {"reason": "NVD's range ends with 5.9, and which version has the fix is not said", "ids": ["CVE-c"]}])
    block = advised("5.1", a=within())
    assert (block["verdict"], block["target"], block["remaining"]) == ("not-known", None, ["CVE-a"])
    # A pre-release that a range ends before is none to go to from a release.
    assert advised("5.1", a=within(before="5.4-beta1"))["verdict"] == "not-known"
    assert advised("5.4-alpha1", a=within(before="5.4-beta1"))["target"] == "5.4-beta1"


def test_a_line_that_nvds_ranges_pass_over_is_not_taken_for_fixed():
    old = [within("9.0", before="9.0.99"), within("11.0", before="11.0.3")]
    block = advised("9.0.73", a=old, b=within("9.0", before="10.0.5"))
    assert (block["target"], block["remaining"]) == ("11.0.3", [])
    # It is the best there is all the same, where the next line has more; a record of other lines says nothing of the version in use.
    block = advised("9.0.73", a=old, b=within("9.0", before="10.0.5"), c=within("9.0", before="10.0.5"), d=within("11.0"), e=within("11.0"), f=within("11.0"),
                    g=[within("8.0", before="8.9"), within("11.0", before="11.0.3")])
    assert (block["target"], block["remaining"], block["introduced"]) == ("10.0.5", ["CVE-a"], [])
    assert [why["reason"] for why in block["why_remaining"]] == ["NVD's ranges name nothing on the release line of the target, and do before and after it"]


def test_a_record_that_goes_on_later_on_the_line_is_not_left_by_the_next_release():
    block = advised("5.6.0", a=[within(last="5.6.0"), within("5.6.1")])
    assert (block["verdict"], block["clears"], block["remaining"]) == ("not-known", [], ["CVE-a"])
    # What else goes away with it is worth it.
    block = advised("5.6.0", a=[within(last="5.6.0"), within("5.6.1")], b=within(last="5.6.0"))
    assert (block["later_than"], block["clears"], block["remaining"]) == ("5.6.0", ["CVE-b"], ["CVE-a"])
    assert block["why_remaining"] == [{"ids": ["CVE-a"], "reason": "another of NVD's ranges begins later on the same release line, and which version "
                                                                   "has the fix is not said"}]
    # The later one has an end, or is of another line.
    assert advised("5.6.0", a=[within(last="5.6.0"), within("5.6.1", before="5.6.4")])["target"] == "5.6.4"
    assert advised("5.6.0", a=[within(last="5.6.0"), within("6.0", last="6.0.2")])["later_than"] == "5.6.0"


def test_a_record_that_begins_after_the_version_in_use_is_brought_in_by_nothing_that_is_later():
    """That a record which has nothing of the version in use begins with the next release is not known of the one to go to."""
    block = advised("5.6.0", a=within(last="5.6.0"), c=within("5.6.1"))
    assert (block["later_than"], block["clears"], block["introduced"]) == ("5.6.0", ["CVE-a"], [])


def test_a_record_that_names_the_very_version_is_counted():
    block = advised("14.1", a=within(version="14.1"), b=within(version="14.1"), c=within(last="14.1"))
    assert (block["later_than"], block["named_by_itself"], len(block["clears"])) == ("14.1", 2, 3)


def named_product(block, *severities):
    return {"product": "acme:shop", "version": "5.1", "upgrade": block, "vulnerabilities": [
        {"id": f"CVE-{name}", "severity": severity, "kev_date_added": None} for name, severity in zip("abc", severities)]}


def test_a_product_that_the_user_named_is_a_step_among_the_others(tmp_path):
    records = [flaw("CVE-1", "one", "1.1")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1")],
                      products=[named_product(advised("5.1", a=within(before="7.0"), b=within(last="7.3")), "CRITICAL", "LOW")])
    step, other = plan(result)[0]
    assert (step["product"], step["target"], step["later_than"], step["worst_severity"]) == ("acme:shop", None, "7.3", "CRITICAL")
    assert step["meaning"] == PRODUCT_TEXT["upgrade-across-major"] and step["crosses"]["to"] == "7.x" and other["component"] == purl("one")
    assert step_text(step) == "upgrade acme:shop 5.1 to a version later than 7.3 (5.x to 7.x, 2 major versions later); clears 2; critical"
    row, _ = rows_of(result, tmp_path)
    assert (row["what to change"], row["version in use"], row["target version"]) == ("acme:shop", "5.1", "a version later than 7.3")
    assert "take the first release after it" in row["notes"] and "whether such a version was published" in row["notes"]
    result["products"] = [named_product(advised("5.1", a=within()), "LOW")]
    _, step = plan(result)[0]
    assert (step["action"], step["verdict"], step["caveats"]) == ("ask the publisher", "not-known", [])
    assert [subject(step) for step in plan(result, 1)[0]] == ["org.example:one 1.0"]
    result["products"] = [named_product(advised("14.1", a=within(version="14.1"), b=within(last="14.1")), "LOW", "LOW")]
    assert "1 of the records names this very version" in plan(result)[0][1]["caveats"][1]


def test_what_is_said_of_a_step_never_vouches_for_a_version():
    from binwitness import plan as planning
    for text in (planning.LEFT_BEHIND_TEXT, *PRODUCT_TEXT.values(), planning.PRODUCT_CAVEAT, *planning.ITSELF_CAVEAT, planning.LATER_CAVEAT):
        assert not FORBIDDEN.search(text)


# ---- over MCP ---------------------------------------------------------------------------------------------------

@pytest.fixture
def shaded(tmp_path, world):  # noqa: F811
    """A library merged into an application, whose file has a name of its own, with the advice for it; and a product named."""
    own = {"com/mercury/App.class": make_class("com/mercury/App"), "org/example/Lib.class": make_class("org/example/Lib"),
           **of_pom("org.example", "lib", "0.4"), **of_pom("org.other", "thing", "1.0")}
    result = scan_of(tmp_path, {"mercury-secret.jar": make_zip(own)}, world, products=("example:lib:0.4",))
    [found] = [c for c in result["components"] if c["name"] == "org.example:lib"]
    upgrades.attach(Net(cache_dir=tmp_path / "other", offline=True, transport=ScriptedTransport({})),
                    Store([record("GHSA-l1", "org.example:lib", [{"introduced": "0"}, {"fixed": "0.5"}])], {"org.example:lib": ["0.4", "0.5"]}),
                    [found], result["vulnerabilities"])
    result["options"]["upgrades"] = True
    return result


@pytest.mark.parametrize("access", ["library", "masked", "full"])
def test_the_file_that_something_is_merged_into_is_named_where_names_are_shown(tmp_path, shaded, access):
    write_all(shaded, tmp_path / "out")
    service = Service(Config(results=tmp_path / "results", lookup="local", code_access=access),
                      net=Net(cache_dir=tmp_path / "cache", offline=True, transport=never))
    answer = service.upgrade_plan(service.open_result(str(tmp_path / "out"))["scan_id"])
    step = next(step for step in answer["plan"] if step.get("component") == "pkg:maven/org.example/lib@0.4")
    assert step["target"] == "0.5" and step["merged_into"][0]["component"] == step["component"]
    assert ("mercury" in json.dumps(answer)) == (access != "masked")
    [host] = step["merged_into"][0]["in"]
    assert host in step["caveats"][0]
    # What NVD says of what the user named is shown as it is.
    [product] = [step for step in answer["plan"] if "product" in step]
    assert product["product"] == "example:lib" and product["caveats"] == plan(shaded)[0][answer["plan"].index(product)]["caveats"]


def test_a_product_that_is_called_as_the_application_s_file_is_named_in_its_step(tmp_path, shaded):
    """The user gave the name, and NVD has it: a token in its place would say less than the overview does."""
    shaded["products"][0]["product"] = "mercury:mercury-secret.jar"
    write_all(shaded, tmp_path / "out")
    service = Service(Config(results=tmp_path / "results", lookup="local", code_access="masked"),
                      net=Net(cache_dir=tmp_path / "cache", offline=True, transport=never))
    answer = service.upgrade_plan(service.open_result(str(tmp_path / "out"))["scan_id"])
    [step] = [step for step in answer["plan"] if "product" in step]
    assert step["product"] == "mercury:mercury-secret.jar"


def test_the_plan_over_mcp_is_that_of_the_table(tmp_path, shaded):
    write_all(shaded, tmp_path / "out")
    service = Service(Config(results=tmp_path / "results", lookup="local", code_access="full"),
                      net=Net(cache_dir=tmp_path / "cache", offline=True, transport=never))
    scan_id = service.open_result(str(tmp_path / "out"))["scan_id"]
    saved = json.loads((tmp_path / "out" / "binwitness.json").read_text("utf-8"))
    whole = plan(saved)[0]
    assert len(whole) == 2
    # Page by page as well.
    assert [service.upgrade_plan(scan_id, offset=n, limit=1)["plan"][0] for n in range(len(whole))] == whole == service.upgrade_plan(scan_id)["plan"]
    rows = list(csv.DictReader(io.StringIO((tmp_path / "out" / "upgrades.csv").read_text("utf-8-sig"))))
    assert [row["findings cleared"].split() for row in rows if row["step"]] == [step["clears"] for step in whole]


# ---- what else could be done, and what a step rests on ---------------------------------------------------------------

def shown(result):
    """The lines of the summary that have the steps."""
    return output._step_lines(result)[1:]


def test_a_smaller_choice_says_for_whom_it_is_and_what_it_leaves(tmp_path):
    records = [flaw("CVE-1", "one", "1.5"), flaw("CVE-2", "one", "3.0"), flaw("CVE-3", "one", "1.9", start="1.4", severity="LOW")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.5", "3.0"]}, [lib("one", "CVE-1", "CVE-2")])
    step, other = shown(result)
    assert step.startswith("              1. upgrade org.example:one 1.0 to 3.0")
    assert other == ("                 or on the same line: 1.5 for this component: clears 1, 1 remains (CVE-2), 1 brought in (CVE-3), "
                     "the worst left is high; compatibility not assessed")
    versions = ["1.0", "1.5", "3.0"]
    family = delivery(tmp_path, [flaw("CVE-1", "one", "1.5"), flaw("CVE-2", "two", "3.0", severity="MEDIUM")], {"one": versions, "two": versions},
                      [lib("one", "CVE-1"), lib("two", "CVE-2")])
    assert [family["upgrade_families"][0]["same_line"][key] for key in ("target", "worst_severity_left", "unrated_left")] == ["1.5", "MEDIUM", 0]
    family = solr(tmp_path)
    assert shown(family)[1] == ("                 or as one family: 1.1 for all 3 artifacts, with the 1 that would be left behind: clears 1, 1 remains (CVE-2), "
                                "the worst left is high; compatibility not assessed")


def test_a_smaller_choice_of_an_earlier_result_has_the_worst_that_is_left_where_that_is_known(tmp_path):
    records = [flaw("CVE-1", "one", "1.5"), flaw("CVE-2", "one", "3.0"), flaw("CVE-3", "one", "1.9", start="1.4", severity="LOW")]
    result = delivery(tmp_path, records[:2], {"one": ["1.0", "1.5", "3.0"]}, [lib("one", "CVE-1", "CVE-2")])
    del result["components"][0]["upgrade"]["same_line"]["worst_severity_left"]
    assert "the worst left is high" in shown(result)[1]
    # Of what it would bring in, that result has the id alone.
    result = delivery(tmp_path, records, {"one": ["1.0", "1.5", "3.0"]}, [lib("one", "CVE-1", "CVE-2")])
    del result["components"][0]["upgrade"]["same_line"]["worst_severity_left"]
    assert "the worst severity left is not known" in shown(result)[1]


@pytest.mark.parametrize("left, said", [
    ({"worst_severity_left": "LOW", "unrated_left": 2}, "the worst left is low, and the severity of 2 is not known"),
    ({"worst_severity_left": "UNKNOWN", "unrated_left": 1}, "the severity of what is left is not known"),
    ({"worst_severity_left": "HIGH", "unrated_left": 0}, "the worst left is high")])
def test_a_smaller_choice_says_how_bad_what_it_leaves_is(left, said):
    found = {"target": "1.5", "clears": ["CVE-1"], "remaining": ["CVE-2", "CVE-3", "CVE-4"], "introduced": [], **left}
    [(_, text)] = output.other_ways({"component": "a", "same_line": found}, " ".join)
    assert text == f"1.5 for this component: clears 1, 3 remain (CVE-2 CVE-3 CVE-4), {said}; compatibility not assessed"


def test_a_step_is_needed_for_each_of_the_versions_that_leave_it_behind():
    """The artifact ended at 1.1: at the version of the family's own line it is left behind as much as at the target."""
    family = {"target": "2.0-jre", "alternatives": ["2.0-android"], "same_line": {"target": "1.3"}}
    assert plan_of._that_leave_behind(family, "1.1") == ["2.0-jre", "2.0-android", "1.3"]
    assert plan_of._that_leave_behind(family, "1.4") == ["2.0-jre", "2.0-android"]
    step = {"only_if": {"step": 3, "family": "org.example@1.0", "targets": ["2.0", "1.3"]}}
    assert plan_of.only_if(step) == "only if step 3 goes to 2.0 or 1.3" and plan_of.only_if({}) == ""


def test_a_smaller_choice_that_leaves_nothing_says_so():
    [(label, text)] = output.other_ways({"component": "a", "same_line": {"target": "1.5", "clears": ["CVE-1"], "remaining": [], "introduced": []}}, " ".join)
    assert (label, text) == ("On the same line", "1.5 for this component: clears 1, nothing remains; compatibility not assessed")


def test_a_smaller_choice_that_only_brings_something_in_says_how_bad_that_is():
    found = {"target": "1.5", "clears": ["CVE-1"], "remaining": [], "introduced": ["CVE-9"], "worst_severity_left": "LOW", "unrated_left": 0}
    [(_, text)] = output.other_ways({"component": "a", "same_line": found}, " ".join)
    assert text == "1.5 for this component: clears 1, 1 brought in (CVE-9), the worst left is low; compatibility not assessed"


@pytest.mark.parametrize("step, whom", [
    ({"product": "acme:shop"}, "this product"), ({"family": "org.example@1.0", "members": ["a"]}, "this artifact"),
    ({"family": "org.example@1.0", "members": ["a", "b"]}, "these 2 artifacts")])
def test_what_a_smaller_choice_is_for_is_named(step, whom):
    found = {"target": "1.5", "clears": ["CVE-1"], "remaining": [], "introduced": []}
    [(_, text)] = output.other_ways({**step, "same_line": found}, " ".join)
    assert text.startswith(f"1.5 for {whom}: ")


def test_the_nearer_way_of_a_product_says_how_bad_what_it_leaves_is(tmp_path):
    block = advised("7.1", a=within(before="7.5"), b=within(before="9.2"))
    result = delivery(tmp_path, [], {}, [], products=[named_product(block, "CRITICAL", "MEDIUM")])
    assert shown(result)[1].endswith("7.5 for this product: clears 1, 1 remains (CVE-b), the worst left is medium; compatibility not assessed")


def test_a_step_that_the_target_of_another_calls_for_stands_below_it_with_its_own_number(tmp_path):
    result = solr(tmp_path, lib("aaa", "CVE-8", version="7.0"), versions={"aaa": ["7.0", "7.1"]}, records=[flaw("CVE-8", "aaa", "7.1")])
    steps, _ = plan(result)
    assert [step.get("only_if") for step in steps] == [None, {"step": 1, "family": "org.example@1.0", "targets": ["1.3"]}, None]
    lines = shown(result)
    assert lines[2].startswith("                  2. only if step 1 goes to 1.3: replace or remove org.example:old 1.0")
    assert lines[3].startswith("              3. upgrade org.example:aaa 7.0 to 7.1")
    rows = rows_of(result, tmp_path)
    assert [(row["step"], row["only if"]) for row in rows] == [("1", ""), ("2", "only if step 1 goes to 1.3"), ("3", "")]
    # With findings of its own there is something to do whatever becomes of the others.
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.3"), flaw("CVE-2", "old", "1.1", severity="LOW")],
                      {"core": ["1.0", "1.1", "1.3"], "web": ["1.0", "1.1", "1.3"], "old": ["1.0", "1.1"]},
                      [lib("core", "CVE-1"), lib("web"), lib("old", "CVE-2")])
    assert not any("only_if" in step for step in plan(result)[0])


def test_the_table_says_why_no_lower_version_will_do(tmp_path):
    records = [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one", "1.2")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1", "1.2"]}, [lib("one", "CVE-1", "CVE-2")])
    [row] = rows_of(result, tmp_path)
    assert row["why not a lower fixed version"] == "1.1: still has CVE-2" and UPGRADE_COLUMNS[-2:] == ["why not a lower fixed version", "only if"]
    # A result of an earlier version did not keep it, which is no reason.
    del result["components"][0]["upgrade"]["lower_fixed_versions"]
    assert rows_of(result, tmp_path)[0]["why not a lower fixed version"] == ""
    # And of what moves as a family.
    versions = ["1.0", "1.1", "1.2"]
    result = delivery(tmp_path, [*records, flaw("CVE-3", "two", "1.1")], {"one": versions, "two": versions}, [lib("one", "CVE-1", "CVE-2"), lib("two", "CVE-3")])
    [row] = rows_of(result, tmp_path)
    assert (row["what to change"], row["why not a lower fixed version"]) == ("org.example@1.0", "1.1: still has CVE-2")


def test_a_version_of_other_coordinates_is_no_replacement_that_was_checked(tmp_path):
    result = delivery(tmp_path, [also_fixed("CVE-1", "one", ("org.other:two", "2.5"))], {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1")])
    [step], _ = plan(result)
    [why] = step["why_remaining"]
    assert why["reason"].startswith("no fixed version is named for these coordinates, but one for others (org.other:two 2.5); ")
    assert why["reason"].endswith("whether that can take the place of this one was not checked")


def test_a_host_that_is_upgraded_is_scanned_again(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1")], {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1", inside=[OUTER]), outer()])
    [row] = rows_of(result, tmp_path)
    assert "An upgrade of the host does not by itself fix what is inside: scan the release that you take" in " ".join(row.values())
