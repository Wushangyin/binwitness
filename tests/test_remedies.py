"""What to do about one finding in one component, as whoever reads the log of a gate is told it."""
import json

import pytest

from binwitness import gate, remedies
from binwitness.comparison import compare_results
from binwitness.plan import HOST, LEFT_BEHIND, plan

from test_plan import BUILD, OUTER, delivery, flaw, lib, outer, purl, solr


def told(result, ident, component, **options):
    [entry] = remedies.Remedies(result, **options).of(ident, component)
    assert set(entry) - {"host"} == {"component", "code", "step", "target", "text"} and entry["component"] == component
    return entry


def test_the_step_that_clears_it(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "two", "2.1", severity="CRITICAL")],
                      {"one": ["1.0", "1.1"], "two": ["2.0", "2.1"]}, [lib("one", "CVE-1"), lib("two", "CVE-2", version="2.0")])
    entry = told(result, "CVE-1", purl("one"))
    assert (entry["code"], entry["step"], entry["target"]) == (remedies.CLEARED, 2, "1.1")
    assert entry["text"] == "upgrade org.example:one 1.0 to 1.1, which clears it (step 2 of upgrades.csv)"
    assert "(step 2 of upgrades.csv of the new scan)" in told(result, "CVE-1", purl("one"), table="upgrades.csv of the new scan")["text"]


def test_the_table_that_a_gate_names_is_that_of_the_scan_it_judges(tmp_path):
    new = delivery(tmp_path, [flaw("CVE-1", "one", "1.1")], {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1")]) | {
        "finished": "2026-06-01T00:00:00+00:00", "inputs": [{"name": "release"}], "tool": {"version": "1.18.0"}, "unidentified": [], "warnings": []}
    new["components"][0]["locations"] = ["release/one-1.0.jar"]
    new["vulnerabilities"]["CVE-1"] |= {"osv_ids": ["CVE-1"], "summary": "", "published": "", "dev_only": False}
    old = {**new, "components": [], "vulnerabilities": {}}
    for before, compared, table in ((None, None, "upgrades.csv"), (old, compare_results(old, new), "upgrades.csv of the new scan")):
        [row] = gate.evaluate(gate.Switches("high"), new, before, compared)["counted"]
        assert [entry["text"] for entry in row["what_to_do"]] == [f"upgrade org.example:one 1.0 to 1.1, which clears it (step 1 of {table})"]


def test_a_fixed_version_that_brings_in_something_else_is_not_the_advice(tmp_path):
    """1.1 is the version that the advisory names, and it has worse."""
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one", "1.2", start="1.1", severity="CRITICAL"),
                                 flaw("CVE-3", "one", start="1.2", severity="LOW")], {"one": ["1.0", "1.1", "1.2"]}, [lib("one", "CVE-1")])
    entry = told(result, "CVE-1", purl("one"))
    assert entry["target"] == "1.2" and "which clears it and brings in CVE-3 (step 1" in entry["text"] and "1.1" not in entry["text"]


def test_what_stays_whatever_is_done(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one"), flaw("CVE-3", "none")],
                      {"one": ["1.0", "1.1"], "none": ["3.0", "3.1"]}, [lib("one", "CVE-1", "CVE-2"), lib("none", "CVE-3", version="3.0")])
    stays, no_fix = told(result, "CVE-2", purl("one")), told(result, "CVE-3", purl("none", "3.0"))
    assert (stays["code"], stays["target"]) == (remedies.STAYS, None)
    assert stays["text"].startswith("the finding is still there at the version to upgrade to, 1.1: no fixed version is named")
    assert (no_fix["code"], no_fix["target"]) == (remedies.NO_FIX, None)
    assert no_fix["text"].startswith("no version of org.example:none is better: no fixed version is named; replace or remove it (step ")


def test_why_one_stays_is_not_why_another_does(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one"), flaw("CVE-3", "one", "9.9")], {"one": ["1.0", "1.1"]},
                      [lib("one", "CVE-1", "CVE-2", "CVE-3")])
    texts = {ident: told(result, ident, purl("one"))["text"] for ident in ("CVE-2", "CVE-3")}
    assert "no fixed version is named" in texts["CVE-2"] and "9.9" not in texts["CVE-2"]
    assert "the fixed version named, 9.9, was not published" in texts["CVE-3"] and "no fixed version" not in texts["CVE-3"]


def test_a_host_takes_what_has_moved_by_its_new_name(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "none")], {"one": ["1.0", "1.1"], "none": ["1.0"]},
                      [lib("one", "CVE-1", inside=[OUTER]), lib("none", "CVE-2", inside=[OUTER]), outer()])
    for component in result["components"][:2]:
        component["upgrade"] |= {"verdict": "relocated", "target_package": f"org.moved:{component['name'].partition(':')[2]}"}
    assert "take a release of that with org.moved:one 1.1 inside" in told(result, "CVE-1", purl("one"))["text"]
    assert "no version of org.moved:none is better" in told(result, "CVE-2", purl("none"))["text"]


def test_a_member_of_a_family_is_told_what_becomes_of_itself(tmp_path):
    """CVE-1 is gone from one of them at the target, and is still in the other."""
    shared = flaw("CVE-1", "core", "1.1")
    shared["affected"] += flaw("CVE-1", "web")["affected"]
    result = delivery(tmp_path, [shared, flaw("CVE-2", "web", "1.1")], {"core": ["1.0", "1.1"], "web": ["1.0", "1.1"]},
                      [lib("core", "CVE-1"), lib("web", "CVE-1", "CVE-2")])
    assert [told(result, "CVE-1", purl(name))["code"] for name in ("core", "web")] == [remedies.CLEARED, remedies.STAYS]
    assert told(result, "CVE-1", purl("core"))["text"].startswith("upgrade org.example@1.0 (2 artifacts) to 1.1")


def test_what_is_packed_into_a_host_goes_with_it(tmp_path):
    records = [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "none")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"], "none": ["1.0"]},
                      [lib("one", "CVE-1", inside=[OUTER]), lib("none", "CVE-2", inside=[OUTER]), outer()])
    entry, no_fix = told(result, "CVE-1", purl("one")), told(result, "CVE-2", purl("none"))
    assert (entry["code"], entry["host"], entry["target"]) == (remedies.IN_A_HOST, OUTER, "1.1")
    assert entry["text"].startswith("it is packed into org.host:host 2.0: take a release of that with org.example:one 1.1 inside, and scan that release (step 1")
    assert (no_fix["code"], no_fix["host"]) == (remedies.NO_FIX, OUTER) and "replace or remove that" in no_fix["text"]


def test_what_is_in_a_build_and_in_a_host_takes_both(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1")], {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1", inside=[BUILD, OUTER]), outer()])
    entries = remedies.Remedies(result).of("CVE-1", purl("one"))
    assert {entry["code"] for entry in entries} == {remedies.CLEARED, remedies.IN_A_HOST} and len({entry["step"] for entry in entries}) == 2
    assert remedies.in_words(entries).count("; and ") == 1


def test_a_malicious_package_is_removed(tmp_path):
    result = delivery(tmp_path, [flaw("MAL-1", "one")], {"one": ["1.0", "1.1"]}, [lib("one", "MAL-1")])
    entry = told(result, "MAL-1", purl("one"))
    assert (entry["code"], entry["target"]) == (remedies.REMOVE, None) and entry["text"].startswith("a malicious package: remove it (step 1")
    result = delivery(tmp_path, [flaw("MAL-1", "one")], {"one": ["1.0", "1.1"]}, [lib("one", "MAL-1", inside=[OUTER]), outer()])
    assert "it is packed into org.host:host 2.0, which has to go as well unless it has a release without it" in told(result, "MAL-1", purl("one"))["text"]


def test_who_leaves_a_component_behind_is_said_with_its_own_step(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "core", "1.3"), flaw("CVE-2", "old", "1.1", severity="LOW")],
                      {"core": ["1.0", "1.1", "1.3"], "web": ["1.0", "1.1", "1.3"], "old": ["1.0", "1.1"]},
                      [lib("core", "CVE-1"), lib("web"), lib("old", "CVE-2")])
    assert told(result, "CVE-2", purl("old"))["text"].endswith("(step 2 of upgrades.csv; step 1 leaves it behind)")
    # Whatever else is to be said of its own step.
    result["components"][2]["upgrade"]["caveats"].insert(0, {"code": "relocation-unchecked", "text": "whether it has moved was not checked"})
    assert told(result, "CVE-2", purl("old"))["text"].endswith("; step 1 leaves it behind)")
    assert "leaves it behind" not in told(result, "CVE-1", purl("core"))["text"]


def test_a_finding_of_other_coordinates_of_the_file(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one", "1.1")], {"one": ["1.0", "1.1"]}, [lib("one", "CVE-1", "CVE-2")])
    result["components"][0]["upgrade"]["via_alias"] = [{"id": "CVE-1", "via": "org.other:one", "fixed": ["1.4"]}, {"id": "CVE-2", "via": "org.other:one", "fixed": []}]
    entry = told(result, "CVE-1", purl("one"))
    assert (entry["code"], entry["step"], entry["target"]) == (remedies.ANOTHER_COORDINATE, None, None)
    assert "known only for org.other:one" in entry["text"] and "(fixed there in 1.4)" in entry["text"]
    assert "(no fixed version is named)" in told(result, "CVE-2", purl("one"))["text"]


def test_what_was_not_looked_for_or_could_not_be_told_is_no_advice(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1")], {}, [lib("one", "CVE-1")])
    entry = told(result, "CVE-1", purl("one"))
    assert (entry["code"], entry["step"]) == (remedies.NOT_VERIFIED, None) and entry["text"].startswith("not known: no version could be checked (")
    result["options"]["upgrades"] = False
    entry = told(result, "CVE-1", purl("one"))
    assert (entry["code"], entry["text"]) == (remedies.NOT_LOOKED_FOR, "not looked for (--no-upgrades)")


@pytest.mark.parametrize("make", [solr, lambda path: delivery(path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one")], {"one": ["1.0", "1.1"]}, [
    lib("one", "CVE-1", "CVE-2", inside=[BUILD, OUTER]), outer()])])
def test_every_entry_leads_to_the_step_that_it_names(tmp_path, make):
    result = make(tmp_path)
    steps, to_do = plan(result)[0], remedies.Remedies(result)
    entries = [(ident, purl_, entry) for ident, finding in result["vulnerabilities"].items() for purl_ in finding["affects"] for entry in to_do.of(ident, purl_)]
    assert entries
    for ident, purl_, entry in entries:
        step = steps[entry["step"] - 1]
        assert purl_ in (step.get("component"), *step.get("members", ()), *(part["component"] for part in step.get("bundled", ())))
        assert (ident in step["clears"]) is (entry["target"] is not None)


def test_a_step_for_the_host_does_not_hide_that_the_build_has_no_advice(tmp_path):
    """The versions of the other member could not be read, so the family that is merged into the build has none; its copy in the host has."""
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "two", "1.1")], {"one": ["1.0", "1.1"]},
                      [lib("one", "CVE-1", inside=[BUILD, OUTER]), lib("two", "CVE-2", inside=[BUILD]), outer()])
    assert [family["verdict"] for family in result["upgrade_families"]] == ["unverified"]
    entries = remedies.Remedies(result).of("CVE-1", purl("one"))
    assert [entry["code"] for entry in entries] == [remedies.IN_A_HOST, remedies.NOT_VERIFIED]


def test_why_a_finding_stays_is_told_of_the_member_that_keeps_it(tmp_path):
    """The version that is fixed for one member says nothing of the other, for which none is named."""
    both = flaw("CVE-1", "core", "1.1")
    both["affected"] += flaw("CVE-1", "web")["affected"]
    result = delivery(tmp_path, [both, flaw("CVE-2", "core", "1.1")], {"core": ["1.0", "1.1"], "web": ["1.0", "1.1"]},
                      [lib("core", "CVE-1", "CVE-2"), lib("web", "CVE-1")])
    [step] = plan(result)[0]
    assert (step["target"], step["remaining"]) == ("1.1", ["CVE-1"])
    [why] = step["why_remaining"]
    assert why["reason"].startswith("no fixed version is named for these coordinates, but one for others (org.example:core 1.1)")
    entry = told(result, "CVE-1", purl("web"))
    assert entry["code"] == remedies.STAYS and entry["text"].startswith("the finding is still there at the version to upgrade to, 1.1: no fixed version is named for these")
    assert told(result, "CVE-1", purl("core"))["code"] == remedies.CLEARED


def test_the_reason_for_one_member_does_not_name_the_fixed_version_of_another(tmp_path):
    """Both members keep the finding: for one of them a fixed version is named that is not there, for the other none."""
    both = flaw("CVE-1", "core", "1.9")
    both["affected"] += flaw("CVE-1", "web")["affected"]
    result = delivery(tmp_path, [both, flaw("CVE-2", "core", "1.1")], {"core": ["1.0", "1.1"], "web": ["1.0", "1.1"]},
                      [lib("core", "CVE-1", "CVE-2"), lib("web", "CVE-1")])
    assert "the fixed version named, 1.9, was not published" in told(result, "CVE-1", purl("core"))["text"]
    assert "was not published" not in told(result, "CVE-1", purl("web"))["text"]


# ---- in short, for the line of a log ----------------------------------------------------------------------------

def in_short(result, ident, component):
    return remedies.in_short(remedies.Remedies(result).of(ident, component))


def test_what_to_do_in_short_leaves_out_the_reasons(tmp_path):
    records = [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one"), flaw("CVE-3", "none")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"], "none": ["3.0"]}, [lib("one", "CVE-1", "CVE-2"), lib("none", "CVE-3", version="3.0")])
    by_step = {ident: told(result, ident, name)["step"] for ident, name in (("CVE-1", purl("one")), ("CVE-3", purl("none", "3.0")))}
    assert in_short(result, "CVE-1", purl("one")) == f"upgrade org.example:one 1.0 to 1.1, which clears it (step {by_step['CVE-1']})"
    assert in_short(result, "CVE-2", purl("one")) == f"the finding is still there at the version to upgrade to, 1.1 (step {by_step['CVE-1']})"
    assert in_short(result, "CVE-3", purl("none", "3.0")) == f"no version of org.example:none is better; replace or remove it (step {by_step['CVE-3']})"
    result["components"][0]["upgrade"]["via_alias"] = [{"id": "CVE-1", "via": "org.other:one", "fixed": ["1.4"]}]
    assert in_short(result, "CVE-1", purl("one")) == (
        "the finding is known only for org.other:one, which the same file is published as (fixed there in 1.4); versions of this one were not checked")


def test_that_nothing_is_known_is_as_short_as_that(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1")], {}, [lib("one", "CVE-1")])
    assert in_short(result, "CVE-1", purl("one")) == "not known"
    # Said once, for however many reasons.
    to_do = remedies.Remedies(result)
    to_do.reasons[purl("one")] = ["the first", "the second"]
    assert remedies.in_words(to_do.of("CVE-1", purl("one"))).count("not known") == 2 and remedies.in_short(to_do.of("CVE-1", purl("one"))) == "not known"
    del result["components"][0]["upgrade"]
    assert told(result, "CVE-1", purl("one"))["text"] == "not known: upgrades.csv has no step for it" and in_short(result, "CVE-1", purl("one")) == "not known"


def test_what_to_do_in_short_about_what_is_packed_into_another(tmp_path):
    records = [flaw("CVE-1", "one", "1.1"), flaw("CVE-2", "one"), flaw("CVE-3", "none")]
    result = delivery(tmp_path, records, {"one": ["1.0", "1.1"], "none": ["1.0"]},
                      [lib("one", "CVE-1", "CVE-2", inside=[OUTER]), lib("none", "CVE-3", inside=[OUTER]), outer()])
    assert in_short(result, "CVE-1", purl("one")) == (
        "it is packed into org.host:host 2.0: take a release of that with org.example:one 1.1 inside (step 1)")
    assert in_short(result, "CVE-2", purl("one")) == "it is packed into org.host:host 2.0, and the finding is still there at the version to upgrade to, 1.1 (step 1)"
    assert in_short(result, "CVE-3", purl("none")) == (
        "it is packed into org.host:host 2.0, and no version of org.example:none is better; replace or remove that (step 1)")


def test_what_to_do_in_short_has_every_place_that_is_to_be_changed(tmp_path):
    other = "pkg:maven/org.host/second@3.0"
    result = delivery(tmp_path, [flaw("CVE-1", "one", "1.1")], {"one": ["1.0", "1.1"]},
                      [lib("one", "CVE-1", inside=[BUILD, OUTER, other]), outer(), outer("org.host:second", "3.0")])
    said = in_short(result, "CVE-1", purl("one"))
    assert "upgrade org.example:one 1.0 in shop.jar to 1.1" in said and "org.host:host 2.0: take" in said and "org.host:second 3.0: take" in said
    assert said.count("; and ") == 2 and len(remedies.Remedies(result).of("CVE-1", purl("one"))) == 3


def test_the_files_have_nothing_of_the_short_text(tmp_path):
    result = delivery(tmp_path, [flaw("CVE-1", "one")], {"one": ["1.0"]}, [lib("one", "CVE-1", inside=[OUTER]), outer()])
    [entry] = remedies.Remedies(result).of("CVE-1", purl("one"))
    assert json.loads(json.dumps(entry)) == entry and set(entry) == {"component", "code", "step", "target", "text", "host"}


LONG, HOST_NAME = "one-" + "x" * 110, "host-" + "y" * 110
NEW, HOST_VERSION = "1.1.0-of-the-new-line", "2.0.7-of-the-host"
WITHIN = f"it is packed into org.host:{HOST_NAME} {HOST_VERSION}"
# By code: whether it is packed into another, the finding, and what the line has to say with everything that is to be changed.
CASES = {
    remedies.CLEARED: (False, flaw("CVE-1", LONG, NEW), f"upgrade org.example:{LONG} 1.0 to {NEW}, which clears it"),
    remedies.IN_A_HOST: (True, flaw("CVE-1", LONG, NEW), f"{WITHIN}: take a release of that with org.example:{LONG} {NEW} inside"),
    remedies.STAYS: (True, flaw("CVE-1", LONG), f"{WITHIN}, and the finding is still there at the version to upgrade to, {NEW}"),
    remedies.NO_FIX: (True, flaw("CVE-1", LONG), f"{WITHIN}, and no version of org.example:{LONG} is better; replace or remove that"),
    remedies.REMOVE: (True, flaw("MAL-1", LONG), f"a malicious package: remove it; {WITHIN}, which has to go as well unless it has a release without it"),
    remedies.ANOTHER_COORDINATE: (False, flaw("CVE-1", LONG, NEW),
                                  f"the finding is known only for org.other:{LONG}, which the same file is published as (fixed there in {NEW}); versions of this one were not checked"),
    remedies.NOT_VERIFIED: (False, flaw("CVE-1", LONG, NEW), "not known"),
    remedies.NOT_LOOKED_FOR: (False, flaw("CVE-1", LONG, NEW), "not looked for (--no-upgrades)"),
}


@pytest.mark.parametrize("code", CASES)
def test_a_line_of_the_log_names_all_that_is_to_be_changed_however_long_the_names_are(tmp_path, code):
    """Whoever has only the log of a build has to be able to do it."""
    assert set(CASES) == {value for name, value in vars(remedies).items() if name.isupper() and value not in (HOST, LEFT_BEHIND)}
    inside, record, expected = CASES[code]
    ident, host = record["id"], f"pkg:maven/org.host/{HOST_NAME}@{HOST_VERSION}"
    records, found = [record], [ident]
    if code == remedies.STAYS:      # something else is what the upgrade is for
        records, found = [record, flaw("CVE-2", LONG, NEW, severity="LOW")], [ident, "CVE-2"]
    versions = {} if code == remedies.NOT_VERIFIED else {LONG: ["1.0"] if code == remedies.NO_FIX else ["1.0", NEW]}
    result = delivery(tmp_path, records, versions, [lib(LONG, *found, **({"inside": [host]} if inside else {}))] + (
        [outer(f"org.host:{HOST_NAME}", HOST_VERSION)] if inside else [])) | {
        "finished": "2026-06-01T00:00:00+00:00", "inputs": [{"name": "release"}], "tool": {"version": "1.18.0"}, "unidentified": [], "warnings": []}
    for item in result["components"]:
        item["locations"] = ["release/one.jar"]
    for name, finding in result["vulnerabilities"].items():
        finding |= {"osv_ids": [name], "summary": "", "published": "", "dev_only": False, "malicious": name.startswith("MAL-")}
    if code == remedies.ANOTHER_COORDINATE:
        result["components"][0]["upgrade"]["via_alias"] = [{"id": ident, "via": f"org.other:{LONG}", "fixed": [NEW]}]
    result["options"]["upgrades"] = code != remedies.NOT_LOOKED_FOR
    switches = gate.Switches("high")
    outcome = gate.evaluate(switches, result)
    [row] = [row for row in outcome["counted"] if row["id"] == ident]
    assert [entry["code"] for entry in row["what_to_do"]] == [code]
    [line] = [line for line in gate.told(switches, outcome, tmp_path) if ident in line]
    [in_full] = [line for line in gate.told(switches, outcome) if ident in line]
    assert purl(LONG) in line and f"what to do: {expected}" in line
    assert row["what_to_do"][0]["text"] in in_full and len(line) <= len(in_full)
    assert ("in full in gate.json" in line) is (line != in_full)
    if code in (remedies.STAYS, remedies.NO_FIX):
        assert "no fixed version is named" in in_full and "no fixed version is named" not in line and len(in_full) > gate.LONGEST
