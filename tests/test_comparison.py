"""Two scans compared: what a new delivery fixed, what it left and what it brought."""
import csv
import json

import pytest

from binwitness import cli
from binwitness.comparison import compare_results, render

from test_cli import npm_scan


def result(components, findings=(), finished="2026-06-01T00:00:00+00:00", unidentified=(), incomplete=None, **options):
    """A scan result: ``components`` as "npm:name@version" (a "?" after it: its vulnerabilities were not checked),
    ``findings`` as (id, severity, [components], {field: value})."""
    listed = []
    for text in components:
        name, version = text.rstrip("?").removeprefix("npm:").rsplit("@", 1)
        listed.append({"purl": f"pkg:npm/{name}@{version}", "ecosystem": "npm", "name": name, "version": version,
                       "scope": "runtime", "files": [], "locations": [f"{name}-{version}.tgz"],
                       "vulnerabilities_checked": not text.endswith("?")})
    table = {}
    for id_, severity, affected, *more in findings:
        table[id_] = {"id": id_, "aliases": [], "osv_ids": [id_], "severity": severity, "summary": f"flaw {id_}",
                      "published": "2026-01-01T00:00:00Z", "malicious": False, "kev_date_added": None, "dev_only": False,
                      "affects": {"pkg:npm/" + a.removeprefix("npm:"): {"fixed": []} for a in affected},
                      **(more[0] if more else {})}
    return {"tool": {"name": "binwitness", "version": "1.5.0"}, "finished": finished,
            "inputs": [{"name": "release", "type": "directory"}],
            "options": {"vulnerabilities": True, "exclude": [], "offline": False, "lookup": "auto", **options},
            "summary": {"incomplete": incomplete or {}}, "components": listed, "vulnerabilities": table,
            "unidentified": [{"filename": name} for name in unidentified], "warnings": []}


def told(old, new):
    return {(f["id"], f["package"]): (f["status"], f["reason"]) for f in compare_results(old, new)["findings"]}


def test_a_finding_gone_with_its_version_or_its_component_is_fixed():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"]), ("CVE-2026-2", "LOW", ["npm:b@1.0.0"])])
    new = result(["npm:a@1.1.0"])
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "version-changed"), ("CVE-2026-2", "b"): ("fixed", "component-removed")}
    first, _ = compare_results(old, new)["findings"]
    assert (first["old_versions"], first["new_versions"]) == (["1.0.0"], ["1.1.0"])


def test_a_finding_still_there_tells_an_upgrade_that_fell_short_from_none():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:b@1.0.0"])])
    new = result(["npm:a@1.0.0", "npm:b@1.0.5"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:b@1.0.5"])])
    assert told(old, new) == {("CVE-2026-1", "a"): ("remaining", "same-version"),
                              ("CVE-2026-1", "b"): ("remaining", "still-affected-at-new-version")}


def test_several_versions_of_a_package_are_told_apart_in_the_summary():
    old = result(["npm:a@1.0.0", "npm:a@1.1.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:a@1.1.0"])])
    new = result(["npm:a@1.2.0", "npm:a@1.3.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.2.0", "npm:a@1.3.0"])])
    assert "a 1.0.0, 1.1.0 -> 1.2.0, 1.3.0\n" in render(compare_results(old, new)) + "\n"


def test_one_of_two_affected_versions_gone_is_not_fixed():
    old = result(["npm:a@1.0.0", "npm:a@2.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:a@2.0.0"])])
    new = result(["npm:a@2.0.0", "npm:a@3.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@2.0.0"])])
    compared, = compare_results(old, new)["findings"]
    assert (compared["status"], compared["reason"]) == ("remaining", "same-version")
    assert (compared["old_versions"], compared["new_versions"]) == (["1.0.0", "2.0.0"], ["2.0.0"])


def test_a_finding_gone_while_its_version_stays_is_not_called_fixed():
    # The advisory was withdrawn or corrected, or the scans read different data: the delivery changed nothing.
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    assert told(old, result(["npm:a@1.0.0"])) == {("CVE-2026-1", "a"): ("no-longer-reported", "same-version")}
    # The version that had it is still there beside a newer one.
    assert told(old, result(["npm:a@1.0.0", "npm:a@2.0.0"])) == {("CVE-2026-1", "a"): ("no-longer-reported", "same-version")}


def test_what_the_new_scan_did_not_check_is_not_called_fixed():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"]), ("CVE-2026-2", "HIGH", ["npm:b@1.0.0"])])
    assert told(old, result(["npm:a@1.1.0?", "npm:b@1.1.0"])) == {
        ("CVE-2026-1", "a"): ("unconfirmed", "not-checked"), ("CVE-2026-2", "b"): ("fixed", "version-changed")}
    # Neither is it the advisories that changed when they were not asked.
    assert told(old, result(["npm:a@1.0.0?", "npm:b@1.1.0"]))["CVE-2026-1", "a"] == ("unconfirmed", "not-checked")
    # A component that is gone may be one of the files the new scan could not look up.
    assert told(old, result(["npm:b@1.1.0"], incomplete={"jars_not_looked_up": 2})) == {
        ("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up"), ("CVE-2026-2", "b"): ("fixed", "version-changed")}


def test_a_component_whose_jar_is_there_unidentified_is_not_called_removed():
    # Rebuilt without its coordinates, the library is still delivered.
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    old["components"][0]["files"] = [{"sha1": "0" * 40, "locations": ["app.war!/WEB-INF/lib/a-1.0.0.jar"]}]
    assert told(old, result([], unidentified=["a-1.0.0.jar"])) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}
    assert told(old, result([], unidentified=["a.jar"])) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}
    assert told(old, result([], unidentified=["other.jar"])) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}
    # A library inside another's jar has no file of its own.
    old["components"][0].update(files=[], locations=["app.war!/WEB-INF/lib/host-2.0.jar"])
    assert told(old, result([], unidentified=["host-2.1.jar"])) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}


def python(document):
    """The same result with Python packages for npm's."""
    return json.loads(json.dumps(document).replace("pkg:npm/", "pkg:pypi/").replace('"npm"', '"pypi"'))


def test_a_component_the_new_delivery_names_without_a_version_is_not_called_removed():
    old = result(["npm:a-b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a-b@1.0.0"])])
    new = result([])
    new["unpinned_requirements"] = [{"file": "requirements.txt", "requirements": ["A_b[x]>=1.0", "c"]}]
    assert told(python(old), python(new)) == {("CVE-2026-1", "a-b"): ("unconfirmed", "version-not-stated")}
    assert told(old, new) == {("CVE-2026-1", "a-b"): ("fixed", "component-removed")}
    new = result([])
    new["scripts_without_version"] = [{"package": "a-b", "locations": ["static/a-b.js"]}]
    assert told(old, new) == {("CVE-2026-1", "a-b"): ("unconfirmed", "version-not-stated")}


def test_a_component_gone_with_a_file_that_was_not_read_is_not_called_removed():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    assert told(old, result([], incomplete={"lockfiles_not_read": 1})) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    # A project that states its versions nowhere any more: what it installs is not known.
    new = result([])
    new["not_covered"] = {"Python": ["app/pyproject.toml"]}
    assert told(python(old), python(new)) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}


@pytest.mark.parametrize("ecosystem, kind, at", [("npm", "npm", "web/package.json"), ("maven", "Java", "api/pom.xml")])
def test_a_component_gone_with_the_build_or_the_lock_file_of_its_project_is_not_called_removed(ecosystem, kind, at):
    old, new = (json.loads(json.dumps(document).replace("pkg:npm/", f"pkg:{ecosystem}/").replace('"npm"', f'"{ecosystem}"'))
                for document in (result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result([])))
    new["not_covered"] = {kind: [at]}
    assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    old["not_covered"] = {kind: [at]}
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}


@pytest.mark.parametrize("before, after, reason", [
    ({}, {"exclude": ["*/lib/*"]}, "scanned-differently"), ({"scan_js": True}, {"scan_js": False}, "scanned-differently"),
    ({}, {"first_party_npm": ["a"]}, "scanned-differently"), ({}, {"first_party_groups": ["a"]}, "component-removed"),
    ({"exclude": ["*/lib/*"]}, {}, "component-removed"), ({"exclude": ["*/lib/*"]}, {"exclude": ["*/lib/*"]}, "component-removed")])
def test_a_component_the_new_scan_was_told_to_leave_out_is_not_called_removed(before, after, reason):
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])], **before)
    (status, told_reason), = told(old, result([], **after)).values()
    assert told_reason == reason and status == ("fixed" if reason == "component-removed" else "unconfirmed")


def test_a_version_written_another_way_is_no_change_of_the_component():
    old = python(result(["npm:a@0.14", "npm:b@2.0.1+cu117", "npm:c@1.0"]))
    new = python(result(["npm:a@0.14.0", "npm:b@2.0.1+cu118", "npm:c@1.1"]))
    assert [c["package"] for c in compare_results(old, new)["components"]["changed"]] == ["b", "c"]
    # npm has one way to write a version.
    assert [c["package"] for c in compare_results(result(["npm:a@1.0.0"]), result(["npm:a@1.0.0+1"]))[
        "components"]["changed"]] == ["a"]


def test_two_spellings_of_a_version_are_one():
    old = python(result(["npm:a@3.2.0"], [("CVE-2026-1", "HIGH", ["npm:a@3.2.0"])]))
    assert told(old, python(result(["npm:a@3.2"]))) == {("CVE-2026-1", "a"): ("no-longer-reported", "same-version")}
    new = python(result(["npm:a@3.2"], [("CVE-2026-1", "HIGH", ["npm:a@3.2"]), ("CVE-2026-2", "HIGH", ["npm:a@3.2"])]))
    assert told(old, new) == {("CVE-2026-1", "a"): ("remaining", "same-version"),
                              ("CVE-2026-2", "a"): ("new", "advisory-data-changed")}


def test_a_new_finding_says_whether_the_delivery_or_the_advisories_brought_it():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0", "npm:c@1.0.0", "npm:d@1.0.0?"])
    new = result(["npm:a@1.0.0", "npm:b@2.0.0", "npm:c@1.0.0", "npm:d@1.0.0", "npm:e@1.0.0"], [
        ("CVE-2026-1", "HIGH", ["npm:a@1.0.0"], {"published": "2026-07-01T00:00:00Z"}),
        ("CVE-2026-2", "HIGH", ["npm:b@2.0.0"]), ("CVE-2026-3", "HIGH", ["npm:c@1.0.0"]),
        ("CVE-2026-4", "HIGH", ["npm:d@1.0.0"]), ("CVE-2026-5", "HIGH", ["npm:e@1.0.0"])], finished="2026-08-01T00:00:00+00:00")
    assert told(old, new) == {
        ("CVE-2026-1", "a"): ("new", "published-since"), ("CVE-2026-2", "b"): ("new", "version-changed"),
        ("CVE-2026-3", "c"): ("new", "advisory-data-changed"), ("CVE-2026-4", "d"): ("new", "not-checked-before"),
        ("CVE-2026-5", "e"): ("new", "new-component")}


def test_an_advisory_given_its_cve_since_is_the_same_finding():
    old = result(["npm:a@1.0.0"], [("GHSA-aaaa-bbbb-cccc", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:a@1.0.0"], [("CVE-2026-1", "CRITICAL", ["npm:a@1.0.0"], {"aliases": ["GHSA-aaaa-bbbb-cccc"]})])
    compared, = compare_results(old, new)["findings"]
    assert (compared["id"], compared["severity"], compared["status"]) == ("CVE-2026-1", "CRITICAL", "remaining")
    # Two advisories that turned out to be one, each of another version.
    old = result(["npm:a@1.0.0", "npm:a@2.0.0"], [("GHSA-aaaa-bbbb-cccc", "HIGH", ["npm:a@1.0.0"]), ("PYSEC-1", "HIGH", ["npm:a@2.0.0"])])
    new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"], {"aliases": ["GHSA-aaaa-bbbb-cccc", "PYSEC-1"]})])
    compared, = compare_results(old, new)["findings"]
    assert (compared["reason"], compared["old_versions"]) == ("same-version", ["1.0.0", "2.0.0"])


def test_results_of_earlier_versions_tell_development_dependencies_by_their_scope():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    del old["vulnerabilities"]["CVE-2026-1"]["dev_only"]
    old["components"][0]["scope"] = "dev"
    compared, = compare_results(old, result([]))["findings"]
    assert compared["dev_only"] is True


def test_the_same_vulnerability_under_another_package_is_pointed_out():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:a-next@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a-next@1.0.0"])])
    found = {f["package"]: f for f in compare_results(old, new)["findings"]}
    assert (found["a"]["status"], found["a"]["same_vulnerability_in"]) == ("fixed", ["pkg:npm/a-next@1.0.0"])
    assert (found["a-next"]["status"], found["a-next"]["same_vulnerability_in"]) == ("new", [])
    assert "1 of them still in the delivery in another package" in render(compare_results(old, new))
    assert "in another package" not in render(compare_results(old, result([])))


def test_scans_run_differently_are_said_to_be():
    old, new = result(["npm:a@1.0.0"]), result(["npm:a@1.0.0"], exclude=["*/lib/*"])
    assert any("exclude" in note for note in compare_results(old, new)["notes"])
    assert any("offline" in note for note in compare_results(old, result(["npm:a@1.0.0"], offline=True))["notes"])
    assert compare_results(old, old)["notes"] == []


def test_a_scan_without_the_vulnerability_lookup_is_refused():
    with pytest.raises(ValueError, match="--no-vulns"):
        compare_results(result([]), result([], vulnerabilities=False))


def test_the_command_reads_two_results_and_writes_both_tables(tmp_path, capsys):
    folders = []
    for name, records, packages in (
            ("first", {"GHSA-a": ("CRITICAL", ["server"]), "GHSA-b": ("LOW", ["left"])}, {"server": False, "left": False}),
            ("second", {"GHSA-a": ("CRITICAL", ["server"]), "GHSA-c": ("HIGH", ["fresh"])}, {"server": False, "fresh": False})):
        (tmp_path / name).mkdir()
        assert cli.main(npm_scan(tmp_path / name, records, packages)) == 0
        folders.append(tmp_path / name / "out")
    capsys.readouterr()
    assert cli.main(["compare", str(folders[0]), str(folders[1] / "binwitness.json"), "-o", str(tmp_path / "compared")]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line for line in lines if line.startswith("fixed")] == ["fixed        1: low 1 (component removed 1)"]
    assert [line for line in lines if line.startswith("remaining")] == ["remaining    1: critical 1 (same version 1)"]
    assert [line for line in lines if line.startswith("new")][-1] == "new          1: high 1 (new component 1)"
    assert "  critical GHSA-a               server 1.0.0" in lines
    written = json.loads((tmp_path / "compared" / "comparison.json").read_text("utf-8"))
    assert written["summary"]["remaining"]["total"] == 1
    with (tmp_path / "compared" / "comparison.csv").open(encoding="utf-8-sig", newline="") as handle:
        assert {(row["status"], row["id"]) for row in csv.DictReader(handle)} == {
            ("remaining", "GHSA-a"), ("fixed", "GHSA-b"), ("new", "GHSA-c")}


@pytest.mark.parametrize("content, message", [
    ("[]", "not a binwitness result"), ('{"tool": "binwitness", "components": []}', "not a binwitness result"),
    ('{"tool": {"name": "binwitness", "version": "1.5.0"}, "components": []}', "not a binwitness result"),
    ("{", "cannot read"), (None, "not found")])
def test_a_file_that_is_no_result_is_refused(tmp_path, capsys, content, message):
    path = tmp_path / "binwitness.json"
    if content is not None:
        path.write_text(content)
    with pytest.raises(SystemExit) as stop:
        cli.main(["compare", str(path), str(path)])
    assert stop.value.code == 2 and message in capsys.readouterr().err
