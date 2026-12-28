"""That a number which may be too small says so beside it, and that what was not looked up, what could not be told and what is not looked at
have the same words everywhere."""
import csv
import json
import re

import pytest

from binwitness import cli, coverage, gate, output, reachability, registries, uncovered
from binwitness.mcp_server import Config, Service
from binwitness.net import Net, NetError

from helpers import ScriptedTransport, make_image
from test_cli import npm_scan
from test_comparison import result
from test_gate import HIGH, found, scan


def of_kind(document, kind):
    return [gap.name for gap in [*coverage.gaps(document), *coverage.others(document)] if gap.kind == kind]


# ---- beside a number ----

@pytest.mark.parametrize("components, incomplete, said", [
    (["npm:a@1.0.0"], {}, ""),
    (["npm:a@1.0.0", "npm:b@1.0.0?"], {}, "; not checked for 1 of 2 components"),
    (["npm:a@1.0.0"], {"jars_not_looked_up": 1, "scripts_not_looked_up": 2, "files_not_read": 1, "lockfiles_not_read": 3},
     "; not looked up or read: 1 jar, 2 scripts, 1 file, 3 lock files"),
    (["npm:a@1.0.0?"], {"requirements_not_looked_up": 1}, "; not checked for 1 of 1 component; not looked up or read: what 1 package of the requirements files brings in"),
    # What has no part in how many findings there are is no reason to doubt their number.
    (["npm:a@1.0.0"], {"licenses_not_looked_up": 5, "kev_catalog_unavailable": 1, "upgrade_versions_not_checked": 3, "jar_files_not_compared": 2}, "")])
def test_what_goes_after_a_number_of_vulnerabilities(components, incomplete, said):
    assert coverage.not_checked(result(components, incomplete=incomplete)) == said


def test_steps_are_not_known_for_what_was_not_checked_or_has_no_version_list():
    document = result(["npm:a@1.0.0", "npm:b@1.0.0?", "npm:c@1.0.0", "npm:d@1.0.0"])
    assert coverage.without_a_target(result(["npm:a@1.0.0"])) == ""
    document["components"][2]["upgrade"] = {"verdict": "unverified"}
    assert coverage.without_a_target(document) == "; not known for 2 of 4 components"
    # A member of a family whose versions could not be read has none either, and is counted once.
    document["upgrade_families"] = [{"verdict": "unverified", "members": ["pkg:npm/c@1.0.0", "pkg:npm/d@1.0.0"]}]
    assert coverage.without_a_target(document) == "; not known for 3 of 4 components"


def number_after(text, words):
    [there] = re.findall(rf"^{words}.*$", text, re.M)
    return there


def test_the_summary_of_a_scan_that_could_not_look_up_everything(tmp_path, capsys, monkeypatch):
    """Of the same delivery twice: with the dataset of its packages, and without."""
    arguments = npm_scan(tmp_path, {"GHSA-a": ("HIGH", ["server"])}, {"server": False, "other": False})
    assert cli.main(arguments) == 0
    whole = capsys.readouterr().out
    assert number_after(whole, "vulns") == "vulns        1 distinct: high 1"
    # The process still has the dataset open, so that Windows does not let it be moved away.
    (tmp_path / "empty").mkdir()
    assert cli.main([*arguments, "--db", str(tmp_path / "empty"), "-o", str(tmp_path / "less")]) == 0
    less = capsys.readouterr().out
    assert number_after(less, "vulns").startswith("vulns        0 distinct") and "; not checked for 2 of 2 components" in number_after(less, "vulns")
    assert "vulnerabilities not checked for 2 components" in number_after(less, "INCOMPLETE")
    assert cli.main(["report", str(tmp_path / "less"), "-o", str(tmp_path / "page")]) == 0
    assert "not checked for 2 of 2 components" in (tmp_path / "page" / "report.html").read_text("utf-8")


def test_every_line_of_the_summary_says_what_its_number_is_without(tmp_path, capsys):
    cli.main(npm_scan(tmp_path, {"GHSA-a": ("HIGH", ["server"])}, {"server": False, "other": False}))
    document = json.loads((tmp_path / "out" / "binwitness.json").read_text("utf-8"))
    document["summary"]["incomplete"] = {"jars_not_looked_up": 1, "scripts_not_looked_up": 2, "jar_files_not_compared": 4, "kev_catalog_unavailable": 1}
    document["summary"]["jars"] |= {"distinct_files": 9, "unidentified": 3, "differ_from_published": 5}
    document["summary"]["scripts"] |= {"unmatched": 7}
    document["scripts_not_looked_up"] = ["a.js", "b.js", "c/a.js"]
    document["components"][0] |= {"license": {"family": "unknown", "source": None, "looked_up": True}}
    # A plan of one step, for the one component that has advice.
    advised = next(item for item in document["components"] if item.get("upgrade"))
    advised["upgrade"] = {"verdict": "upgrade", "target": "2.0.0", "clears": ["GHSA-a"], "remaining": [], "introduced": [], "caveats": []}
    next(item for item in document["components"] if item is not advised)["vulnerabilities_checked"] = False
    document["summary"]["upgrades"]["by_verdict"] = {"upgrade": 1}
    said = output.render_summary(document)
    not_read = "; not looked up or read: 1 jar, 2 scripts"
    unchecked = "; not checked for 1 of 2 components"
    without_target = "; not known for 1 of 2 components"
    for words, number, without in (("components", "declared 2)", not_read), ("vulns", "high 1", "; known exploited: not known" + unchecked + not_read),
                                   ("upgrades", "on the same line 1", without_target + not_read), ("in order", "in full)", without_target + not_read),
                                   ("licenses", "unknown 2", "; not looked up for 1 of 2 components")):
        assert number_after(said, words).endswith(number + without)
    assert number_after(said, "jars").endswith("; not looked up: 1 of the unidentified")
    # The line counts places; one script is in two of them.
    assert number_after(said, "scripts").endswith("unmatched 7; not looked up: 3 of the unmatched (2 different)")
    assert "declare coordinates not published on Maven Central; not compared: 4" in said
    # The field where there is one that lists them; the catalog is told of in the warnings alone.
    assert number_after(said, "INCOMPLETE").endswith(" (see warnings, and in binwitness.json unidentified, scripts_not_looked_up, components)")
    document["scripts_not_looked_up"].pop()
    assert number_after(output.render_summary(document), "scripts").endswith("; not looked up: 2 of the unmatched")
    for name in ("incomplete", "scripts"):
        document["summary"][name] = dict.fromkeys(document["summary"][name], 0)
    document["scripts_not_looked_up"], document["components"] = [], [advised]
    whole = output.render_summary(document)
    assert "not looked up" not in whole.partition("candidates")[0] and "not compared" not in whole and "not known" not in number_after(whole, "vulns")


def test_a_line_names_one_and_counts_the_others():
    folders = [f"release/{site}/{name}/" for site in ("a", "b", "c", "d") for name in ("one", "two")]
    assert uncovered.one_of(["a.js"]) == "a.js" and uncovered.one_of(["a.js", "b.js", "c.js"]) == "a.js and 2 more"
    assert uncovered.without_metadata(folders, uncovered.one_of) == "2 Python packages without metadata in release/a and 3 more: one and 1 more"
    asked = {"missing_dependencies": {"npm": {"release/app": dict.fromkeys("dcba")}}}
    assert uncovered.missing_dependencies(asked, uncovered.one_of) == ["4 npm packages asked for and not found: a and 3 more"]
    # A name that is too long by itself keeps its two ends.
    name = uncovered.shortened(f"release/{'x' * 500}.jar")
    assert len(name) <= uncovered.LONGEST_PATH and name.startswith("xxx") and name.endswith("x.jar") and "..." in name


def test_the_row_for_what_is_not_in_a_table_is_there_for_what_a_scan_could_not_do(tmp_path):
    def row(document):
        output.upgrades_csv(document, tmp_path / "upgrades.csv")
        with (tmp_path / "upgrades.csv").open(encoding="utf-8-sig", newline="") as handle:
            return [each["notes"] for each in csv.DictReader(handle) if "INCOMPLETE" in each.values()]
    document = result(["npm:a@1.0.0"], upgrades=True) | {"unmatched_scripts": ["release/app.js"]}
    document["components"][0]["contained_in"] = []
    # A script that nobody published is no lack of the scan's, and has no row by itself.
    assert of_kind(document, coverage.NOT_KNOWN) == ["unmatched_scripts"] and row(document) == []
    document["summary"]["incomplete"] = {"files_not_read": 1}
    [told] = row(document)
    assert "1 file(s) not read" in told and "release/app.js" in told


# ---- the four kinds ----

def test_every_count_of_a_scan_has_its_words_and_its_kind():
    document = result(["npm:a@1.0.0"], incomplete={name: 2 for name in coverage.INCOMPLETE})
    told = coverage.incomplete(document)
    assert [gap.name for gap in told] == list(coverage.INCOMPLETE) and not any("{n}" in gap.text for gap in told)
    assert {gap.name for gap in told if gap.kind == coverage.STOPS_A_GATE} == set(coverage.UNCHECKED)
    assert {gap.kind for gap in told} == {coverage.STOPS_A_GATE, coverage.INCOMPLETE_ALONE}
    # One that a later version counts is told as well.
    [gap] = coverage.incomplete(result(["npm:a@1.0.0"], incomplete={"moons_not_seen": 3}))
    assert (gap.kind, gap.text) == (coverage.INCOMPLETE_ALONE, "moons not seen: 3")


def test_a_result_without_the_counts_is_counted_by_its_components():
    document = result(["npm:a@1.0.0?", "npm:b@1.0.0"])
    del document["summary"]["incomplete"]
    assert [(gap.name, gap.count) for gap in coverage.incomplete(document)] == [("vulnerabilities_not_checked", 1)]


def test_what_could_not_be_told_is_apart_from_what_was_not_looked_at():
    document = result(["npm:a@1.0.0"], unidentified=["x.jar"], vulnerabilities=False,
                      incomplete={"jars_not_looked_up": 1, "licenses_not_looked_up": 1})
    document["not_covered"] = {"Go": ["release/go.mod"]}
    assert of_kind(document, coverage.STOPS_A_GATE) == ["jars_not_looked_up"] and of_kind(document, coverage.INCOMPLETE_ALONE) == ["licenses_not_looked_up"]
    assert "unidentified" in of_kind(document, coverage.NOT_KNOWN) and "vulnerabilities_turned_off" in of_kind(document, coverage.OUT_OF_SCOPE)
    cell = coverage.in_sections(coverage.gaps(document), ["licenses not looked for (--no-licenses)"])
    at = [cell.index(title + ": ") for title in coverage.TITLES.values()]
    assert at == sorted(at) and cell.startswith("INCOMPLETE, and a gate exits with 4 instead of 0: 1 jars not looked up. INCOMPLETE, with no effect on a gate: ")
    assert cell.endswith("licenses not looked for (--no-licenses)")


def test_each_of_them_has_the_kind_that_the_manual_gives_it():
    document = result(["npm:a@1.0.0"], unidentified=["x.jar", "y.jar"])
    # That nobody could be asked about a jar is counted as a lookup that failed, and is not told a second time.
    document["unidentified"][1]["reason"] = "registry lookup failed: HTTP 500"
    document |= {
        "not_covered": {"Python": ["release/site/own/", "release/app/setup.py"]}, "outside_registry": [{"package": "corp-tools"}],
        "scripts_without_version": [{"package": "jquery", "locations": ["a.js"]}], "unpinned_requirements": [{"file": "app/requirements.txt", "requirements": ["six"]}],
        "missing_dependencies": {"npm": {"release/app": ["express"]}},
        "kept_back": [{"status": registries.OWN, "ecosystem": "npm", "hosts": ["npm.corp.example"], "package": f"corp-{name}"} for name in "hgfedcba"]}
    document["summary"]["dependencies"] = {"not_known": 1, "merged_libraries": {"not_known": 2}}
    found = {gap.name: gap for gap in [*coverage.gaps(document), *coverage.others(document)]}
    assert {name: (gap.kind, gap.count) for name, gap in found.items()} == {
        "unidentified": (coverage.NOT_KNOWN, 1), "packages_without_metadata": (coverage.NOT_KNOWN, 1), "scripts_without_version": (coverage.NOT_KNOWN, 1),
        "unpinned_requirements": (coverage.NOT_KNOWN, 1), "dependencies": (coverage.NOT_KNOWN, 3),
        "project_files": (coverage.OUT_OF_SCOPE, 1), "missing_dependencies": (coverage.OUT_OF_SCOPE, 1), "outside_registry": (coverage.OUT_OF_SCOPE, 1),
        "taken_for_your_own": (coverage.OUT_OF_SCOPE, 8)}
    assert found["taken_for_your_own"].example == "corp-a" and found["dependencies"].what == "what 3 jars depend on"


def test_a_component_of_which_a_result_says_nothing_is_not_said_to_be_unchecked():
    """As in the result of a scan that was told to look for no vulnerabilities."""
    document = result(["npm:a@1.0.0"], vulnerabilities=False)
    del document["components"][0]["vulnerabilities_checked"]
    assert coverage.unchecked(document) == 0 and coverage.not_checked(document) == ""


def test_the_catalog_of_what_is_exploited_matters_to_one_switch_of_a_gate():
    document = result(["npm:a@1.0.0"], incomplete={"kev_catalog_unavailable": 1})
    assert "CISA KEV catalog unavailable (a gate with --fail-on-kev exits with 4 for it)" in coverage.in_sections(coverage.gaps(document))


def test_a_line_of_a_log_has_one_example_and_says_where_all_of_them_are():
    names = [f"release/{'deep/' * 60}{n}.jar" for n in range(5)]
    document = result(["npm:a@1.0.0"], unidentified=["x"])
    document["unidentified"] = [{"filename": "x.jar", "locations": [name], "reason": "no registry has this file"} for name in names]
    [gap] = [gap for gap in coverage.gaps(document) if gap.name == "unidentified"]
    # A path by its end, which has the name.
    assert gap.in_short.startswith("5 jars that could not be identified, such as .../deep/") and gap.in_short.endswith("/deep/0.jar (unidentified)")
    assert len(gap.in_short) < 200 and "1.jar" not in gap.in_short
    assert gap.told() == {"kind": "not-known", "name": "unidentified", "count": 5, "text": gap.in_short, "field": "unidentified"}


def test_the_table_the_gate_and_the_report_have_the_same_words(tmp_path, capsys):
    """And the verdict stands last in the log."""
    document = scan(unidentified=["x.jar"], incomplete={"vulnerabilities_not_checked": 1, "licenses_not_looked_up": 1}, findings=[found()])
    for name in ("old", "new"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "binwitness.json").write_text(json.dumps(document), "utf-8")
    status = cli.main(["compare", str(tmp_path / "old"), str(tmp_path / "new"), "-o", str(tmp_path / "out"), *HIGH])
    said = capsys.readouterr().err
    outcome = json.loads((tmp_path / "out" / "gate.json").read_text("utf-8"))
    kinds = {gap["kind"] for gap in outcome["gaps"]}
    assert kinds == {coverage.STOPS_A_GATE, coverage.INCOMPLETE_ALONE, coverage.NOT_KNOWN} and status == outcome["exit_status"]
    assert f"{coverage.TITLES[coverage.NOT_KNOWN]}: 1 jar that could not be identified: release/x.jar (unidentified)" in said
    assert all(coverage.TITLES[kind] in coverage.in_sections(coverage.gaps(document)) for kind in kinds)
    # What kept it from passing ends the log.
    assert status == 4 and said.splitlines()[-1].endswith("vulnerabilities not checked for 1 components (INCOMPLETE; listed in binwitness.json under components)")
    assert "licenses" not in said


def test_a_gate_lists_all_that_is_not_there_and_names_what_stops_it_in_one_order():
    document = scan(incomplete={"vulnerabilities_not_checked": 1, "files_not_read": 2, "jars_not_looked_up": 3}) | {"unmatched_scripts": ["release/app.js"]}
    outcome = gate.evaluate(gate.Switches("high"), document)
    assert "unmatched_scripts" in {gap["name"] for gap in outcome["gaps"]}
    # Each under the kind it is of, and nothing twice.
    of_kinds = gate.evaluate(gate.Switches("high"), scan() | {"unmatched_scripts": ["release/app.js"], "not_covered": {"PHP": ["release/composer.json"]}})
    [line] = [line for line in gate.told(gate.Switches("high"), of_kinds) if "that leaves out" in line]
    assert line.partition("that leaves out ")[2] == (
        f"{coverage.TITLES[coverage.NOT_KNOWN]}: 1 script that no published package was found to have: release/app.js (unmatched_scripts); "
        f"{coverage.TITLES[coverage.OUT_OF_SCOPE]}: what 1 PHP project file asks for: release/composer.json (not_covered)")
    [question] = outcome["cannot_tell"]
    assert question["text"].endswith("could not check everything: 3 jars not looked up, 2 file(s) not read, vulnerabilities not checked for 1 components")


# ---- before and now ----

def test_what_neither_scan_could_tell_is_counted_in_both():
    old, new = result(["npm:a@1.0.0"], unidentified=["x.jar"]), result(["npm:a@1.0.0"], unidentified=["x.jar", "y.jar"])
    new["unmatched_scripts"] = ["app.js"]
    rows = {row["kind"]: (row["old"], row["new"]) for row in coverage.not_recognised(old, new)}
    # The older one is of a version that did not list the scripts, which is not the same as none.
    assert rows == {"unidentified": (1, 2), "unmatched_scripts": (None, 1)}
    assert {row["kind"]: (row["old"], row["new"]) for row in coverage.not_recognised(new, old)} == {"unidentified": (2, 1), "unmatched_scripts": (1, None)}
    # The packages without metadata are listed in a field of another name.
    old["not_covered"], new["not_covered"] = {}, {"Python": ["release/site/own/"]}
    assert {row["kind"]: (row["old"], row["new"]) for row in coverage.not_recognised(old, new)}["packages_without_metadata"] == (0, 1)
    old["unmatched_scripts"] = []
    assert {row["kind"]: row["old"] for row in coverage.not_recognised(old, new)}["unmatched_scripts"] == 0
    assert coverage.not_recognised(result([]), result([])) == []


# ---- a search that was not of everything ----

@pytest.mark.parametrize("reach, expected", [
    ({"finding": "no_path_found", "targets_searched": 3, "targets_total": 3}, False),
    ({"finding": "no_path_found"}, False),
    ({"finding": "no_path_found", "targets_searched": 2, "targets_total": 3}, True),
    ({"finding": "no_path_found", "targets_searched": 3, "targets_total": 3, "fix_incomplete": True}, True),
    ({"finding": "no_path_found", "applications": {"not_searched": [{"application": "a.war", "reason_code": "target_shadowed"}]}}, True),
    # One without code of its own runs nothing.
    ({"finding": "no_path_found", "applications": {"not_searched": [{"application": "a.ear", "reason_code": "no_application_code"}]}}, False)])
def test_no_path_found_says_whether_all_of_it_was_searched(reach, expected):
    assert reachability.partly_searched(reach) is expected
    finding = {"affects": {"pkg:npm/a@1.0.0": {"fixed": [], "reachability": {"reason_code": None, **reach}}}}
    assert ("only partly searched" in output._reach_tag(finding)) is expected
    # Of another component, which was not analysed, it is not what "no path found" rests on.
    finding["affects"]["pkg:npm/b@1.0.0"] = {"fixed": [], "reachability": {"finding": "not_analysed", "reason_code": "no_fix_read", "fix_incomplete": True}}
    assert ("only partly searched" in output._reach_tag(finding)) is expected


# ---- nobody there ----

def test_without_a_network_the_advice_is_given_once_and_last(tmp_path):
    def nowhere(*_):
        raise ConnectionRefusedError(111, "Connection refused")
    said = []
    net = Net(cache_dir=tmp_path, transport=nowhere, sleep=lambda seconds: None, on_no_answer=said.append)
    net.tell_if_nobody_answered()
    # Nobody was asked.
    assert said == []
    with pytest.raises(NetError):
        net.get("https://a.example/1")
    net.tell_if_nobody_answered(), net.tell_if_nobody_answered()
    assert said == [True]
    answered = Net(cache_dir=tmp_path / "other", transport=ScriptedTransport({"a.example": b"there"}), sleep=lambda seconds: None, on_no_answer=said.append)
    answered.get("https://a.example/1")
    answered.tell_if_nobody_answered()
    assert said == [True]


# ---- counts that say nothing, and those of other versions ----

def test_the_command_for_a_missing_dataset_is_beside_what_it_would_have_answered():
    document = result(["npm:a@1.0.0?", "pypi:b@1.0?"], incomplete={"vulnerabilities_not_checked": 2, "licenses_not_looked_up": 2, "kev_catalog_unavailable": 1})
    document["summary"]["datasets_to_install"] = ["osv-npm", "osv-pypi", "kev"]
    told = {gap.name: gap.follows for gap in coverage.incomplete(document)}
    assert told == {"vulnerabilities_not_checked": "binwitness db sync osv-npm osv-pypi installs data that this scan did not have", "licenses_not_looked_up": "",
                    "kev_catalog_unavailable": "binwitness db sync kev installs data that this scan did not have"}
    [why] = [one["text"] for one in gate.evaluate(gate.Switches(severity="high"), document)["cannot_tell"]]
    assert why == ("the scan could not check everything: vulnerabilities not checked for 2 components "
                   "(binwitness db sync osv-npm osv-pypi installs data that this scan did not have)")


def test_of_an_image_it_is_said_that_the_packages_of_its_system_were_not_looked_at(tmp_path, capsys):
    """In no table: a program may go by their having no last row where all was looked up."""
    image, out = tmp_path / "app.tar", tmp_path / "out"
    image.write_bytes(make_image([{"etc/os-release": "ID=debian", "srv/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/server": {"version": "1.0.0"}}})}], tag="shop:1"))
    arguments = npm_scan(tmp_path, {}, {"server": False})
    folder = arguments[1]
    assert cli.main([arguments[0], str(image), *arguments[2:], "--fail-on", "high"]) == 0
    printed = capsys.readouterr()
    said = "the packages of the operating system in 1 container image: app.tar!/<shop:1>"
    assert f"\nOUT OF SCOPE {said} (Trivy and Syft read them)\n" in printed.out and f"OUT OF SCOPE: {said} (images)" in printed.err
    document = json.loads((out / "binwitness.json").read_text("utf-8"))
    assert document["images"] == ["app.tar!/<shop:1>"] and [item["name"] for item in document["components"]] == ["server"]
    assert "images" not in {gap.name for gap in coverage.gaps(document)} and "OUT OF SCOPE" not in (out / "components.csv").read_text("utf-8-sig")
    service = Service(Config(results=tmp_path / "results", lookup="local"), net=Net(cache_dir=tmp_path / "c", offline=True))
    assert service.overview(service.open_result(str(out))["scan_id"])["coverage"]["container_images"] == 1
    assert cli.main(["report", str(out)]) == 0
    assert "The packages of the operating system in 1 container image" in (out / "report.html").read_text("utf-8")
    assert cli.main([arguments[0], folder, *arguments[2:]]) == 0
    assert "OUT OF SCOPE" not in capsys.readouterr().out and json.loads((out / "binwitness.json").read_text("utf-8"))["images"] == []


def test_a_count_of_none_is_no_gap():
    document = scan(incomplete={"files_not_read": 0, "licenses_not_looked_up": 0})
    assert coverage.incomplete(document) == [] and coverage.not_checked(document) == ""
    assert gate.evaluate(gate.Switches("high"), document)["exit_status"] == 0


def test_a_catalog_without_entries_says_nothing_of_the_findings(tmp_path, capsys):
    document = scan(findings=[found()])
    document["summary"]["kev_catalog_entries"] = 0
    assert of_kind(document, coverage.INCOMPLETE_ALONE) == ["kev_catalog_unavailable"]
    # Nothing was looked up in it for a delivery without findings.
    assert coverage.gaps(scan() | {"summary": {"kev_catalog_entries": 0}}) == []


def test_a_name_that_was_not_sent_has_no_license_looked_up_either():
    document = result(["npm:a@1.0.0", "npm:b@1.0.0", "npm:c@1.0.0"], incomplete={"licenses_not_looked_up": 1, "names_not_sent": 1})
    assert coverage.without_a_license(document) == "; not looked up for 1 of 3 components"      # a result of an older version
    for item, looked_up in zip(document["components"], (True, False, False)):
        item["license"] = {"family": "unknown", "source": None, "looked_up": looked_up}
    assert coverage.without_a_license(document) == "; not looked up for 2 of 3 components"
    assert coverage.without_a_license(result(["npm:a@1.0.0"])) == ""


def test_scripts_of_one_package_are_counted_one_by_one():
    document = result([]) | {"scripts_without_version": [{"package": "jquery", "locations": ["a.js", "b/a.js"]}, {"package": "vue", "locations": ["v.js"]}]}
    [gap] = coverage.gaps(document)
    assert (gap.count, gap.what) == (3, "3 scripts of packages whose version could not be told") and gap.text.endswith("jquery, vue")


def test_what_an_older_result_has_only_a_part_of_is_not_counted():
    # Before 1.9.1 only the packed scripts that a bundler left its marks in were listed.
    old = result([]) | {"bundled_scripts": ["release/js/all.js"]}
    rows = {row["kind"]: (row["old"], row["new"]) for row in coverage.not_recognised(old, old | {"packed_scripts": {}, "bundled_scripts": []})}
    assert rows["packed_scripts"] == (None, 0)


def test_every_number_of_the_log_says_what_it_is_without(tmp_path, capsys):
    """Of a delivery with a lock file that cannot be read, and a package whose dataset is not there."""
    arguments = npm_scan(tmp_path, {"GHSA-a": ("HIGH", ["server"])}, {"server": False})
    (tmp_path / "app" / "requirements.txt").write_text("six==1.16.0\n", "utf-8")
    (tmp_path / "app" / "other").mkdir()
    (tmp_path / "app" / "other" / "package-lock.json").write_text("{", "utf-8")
    assert cli.main(arguments) == 0
    said = capsys.readouterr().err
    assert number_after(said, "vulnerabilities: ").endswith(
        "1 distinct across 1 components; not checked for 1 of 2; not looked up or read: 1 lock file")
    assert number_after(said, "upgrade advice: ").endswith("; not known for 2 of 2 components; not looked up or read: 1 lock file")
