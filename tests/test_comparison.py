"""Two scans compared: what a new delivery fixed, what it left and what it brought."""
import csv
import hashlib
import json
import posixpath

import pytest

from binwitness import cli, comparison
from binwitness.comparison import compare_results, render
from binwitness.scan import OFFLINE_UNKNOWN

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
            "unidentified": [{"filename": name, "locations": [f"release/{name}"], "reason": "no registry has this file"} for name in unidentified], "warnings": []}


def told(old, new):
    return {(f["id"], f["package"]): (f["status"], f["reason"]) for f in compare_results(old, new)["findings"]}


def test_a_finding_gone_with_its_version_or_its_component_is_fixed():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"]), ("CVE-2026-2", "LOW", ["npm:b@1.0.0"])])
    new = result(["npm:a@1.1.0"])
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "version-changed"), ("CVE-2026-2", "b"): ("fixed", "component-removed")}
    first, _ = compare_results(old, new)["findings"]
    assert (first["old_versions"], first["new_versions"]) == (["1.0.0"], ["1.1.0"])


def test_an_unidentified_jar_that_is_gone_does_not_make_up_for_a_new_one_elsewhere():
    def scan(*components, unidentified):
        made = result(components, unidentified=["a.jar"])
        made["unidentified"][0]["locations"] = [unidentified]
        for item in made["components"]:
            item["locations"] = ["release/one/a-1.0.0.jar" if item["version"] == "1.0.0" else "release/two/a-2.0.0.jar"]
        return made
    old = scan("npm:a@1.0.0", unidentified="release/two/a.jar")
    old["vulnerabilities"] = result([], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])["vulnerabilities"]
    new = scan("npm:a@2.0.0", unidentified="release/one/a.jar")
    assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}


def test_an_unidentified_jar_that_was_there_before_counts_only_against_a_package_that_is_gone():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])], unidentified=["a-patched.jar", "a.jar"])
    # Replaced where it was: the other file named so was no part of the finding.
    assert told(old, result(["npm:a@1.1.0"], unidentified=["a.jar"])) == {("CVE-2026-1", "a"): ("fixed", "version-changed")}
    # Not listed at all any more: what is left under the name may be it.
    assert told(old, result([], unidentified=["a.jar"])) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}
    # One more than there was may be the old version.
    assert told(old, result(["npm:a@1.1.0"], unidentified=["a.jar", "a-1.0.0.jar"])) == {
        ("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}


def test_a_finding_still_there_tells_an_upgrade_that_fell_short_from_none():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:b@1.0.0"])])
    new = result(["npm:a@1.0.0", "npm:b@1.0.5"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:b@1.0.5"])])
    assert told(old, new) == {("CVE-2026-1", "a"): ("remaining", "same-version"),
                              ("CVE-2026-1", "b"): ("remaining", "still-affected-at-new-version")}


def test_several_versions_of_a_package_are_told_apart_in_the_summary():
    old = result(["npm:a@1.0.0", "npm:a@1.1.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0", "npm:a@1.1.0"])])
    new = result(["npm:a@1.2.0", "npm:a@1.3.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.2.0", "npm:a@1.3.0"])])
    assert "a 1.0.0, 1.1.0 -> 1.2.0, 1.3.0\n" in render(compare_results(old, new)) + "\n"


def test_what_to_do_is_told_of_each_version_that_still_has_a_finding(tmp_path):
    found = [("CVE-2026-1", "HIGH", ["npm:a@1.2.0", "npm:a@1.3.0"]), ("CVE-2026-2", "HIGH", ["npm:a@1.3.0"])]
    compared = compare_results(result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:a@1.2.0", "npm:a@1.3.0"], found))
    rows = {row["id"]: row for row in compared["findings"]}
    assert {ident: (row["status"], [entry["component"] for entry in row["what_to_do"]]) for ident, row in rows.items()} == {
        "CVE-2026-1": ("remaining", ["pkg:npm/a@1.2.0", "pkg:npm/a@1.3.0"]), "CVE-2026-2": ("new", ["pkg:npm/a@1.3.0"])}
    comparison.write(compared, tmp_path)
    with (tmp_path / "comparison.csv").open(encoding="utf-8-sig", newline="") as handle:
        cells = {row["id"]: row["what to do"] for row in csv.DictReader(handle)}
    # Of one version there is nothing to tell apart.
    assert [cells["CVE-2026-1"].count(f"pkg:npm/a@{version}: ") for version in ("1.2.0", "1.3.0")] == [1, 1] and "pkg:npm" not in cells["CVE-2026-2"]


def test_each_scan_says_what_its_numbers_are_without():
    """What was not opened may hold components as well; what was not checked is of the findings alone."""
    old = result(["npm:a@1.0.0", "npm:b@1.0.0?"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])], incomplete={"vulnerabilities_not_checked": 1})
    new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])], incomplete={"jars_not_looked_up": 2})
    lines = {line[:12].rstrip(): line for line in render(compare_results(old, new)).splitlines()}
    assert lines["old scan"].endswith("; not checked for 1 of 2 components") and lines["new scan"].endswith("; not looked up or read: 2 jars")
    assert lines["components"].endswith("0 added; in the new scan not looked up or read: 2 jars")
    assert lines["remaining"].endswith("; in the old scan not checked for 1 of 2 components; in the new scan not looked up or read: 2 jars")


def test_how_many_have_no_name_is_told_before_and_now():
    def said(old, new):
        lines = render(compare_results(result([]) | old, result([]) | new)).splitlines()
        return [line for line in lines if line.startswith("not known") or "a build that splits its files" in line]
    scripts, jars = "scripts that no published package was found to have ", "jars that could not be identified "
    [line, why] = said({"unmatched_scripts": ["a.js"]}, {"unmatched_scripts": ["a.js", "b.js"]})
    assert line == f"not known    {scripts}1 -> 2" and why.startswith("             scripts are counted by where they are")
    assert said({"unmatched_scripts": ["a.js"]}, {"unmatched_scripts": ["b.js"]}) == [f"not known    {scripts}1 -> 1"]
    # A version that did not list them did not count none.
    assert said({}, {"unmatched_scripts": ["b.js"]})[0] == f"not known    {scripts}? -> 1"
    jar = {"filename": "x.jar", "locations": ["x.jar"], "reason": "no registry has this file"}
    assert said({}, {"unidentified": [jar]}) == [f"not known    {jars}0 -> 1"] and said({}, {}) == []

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
    assert told(old, result(["npm:b@1.1.0"], incomplete={"scripts_not_looked_up": 2})) == {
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


def java(document):
    """The same result with Maven's packages for npm's."""
    return json.loads(json.dumps(document).replace("pkg:npm/", "pkg:maven/").replace('"npm"', '"maven"'))


def digest(name):
    return hashlib.sha1(name.encode()).hexdigest()


A = {"components": ["npm:a@1.0.0"], "findings": [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]}
REMOVED, NOT_LOOKED_UP, UNNAMED = ({("CVE-2026-1", "a"): what} for what in (
    ("fixed", "component-removed"), ("unconfirmed", "files-not-looked-up"), ("unconfirmed", "file-unidentified")))


def with_jars(jars, components=(), findings=()):
    """A scan that looked up none of ``jars``: content -> its place, its places, or the fields of its entry."""
    made = java(result(list(components), findings))
    for content, at in jars.items():
        more = at if isinstance(at, dict) else {"locations": [at] if isinstance(at, str) else at}
        made["unidentified"].append({"filename": f"{content}.jar", "sha1": digest(content), "reason": OFFLINE_UNKNOWN, **more})
    made["summary"]["incomplete"] = {"jars_not_looked_up": len(jars)} if jars else {}
    return made


def test_a_jar_that_was_not_looked_up_holds_back_a_removal_only_if_it_is_a_new_one():
    own = {"own": "release/own.jar"}
    old = with_jars(own, **A)
    # The same file as before, byte for byte, is not where the component went; another one may be.
    assert told(old, with_jars(own)) == told(old, with_jars({"own": "release/lib/renamed.jar"})) == REMOVED
    assert told(old, with_jars(own | {"other": "release/other.jar"})) == NOT_LOOKED_UP
    assert told(with_jars({}, **A), with_jars(own)) == NOT_LOOKED_UP
    # It had a name then, by a lookup that this scan could not make.
    named = with_jars({}, ["npm:a@1.0.0", "npm:own@1.0.0"], A["findings"])
    named["components"][1]["files"] = [{"sha1": digest("own"), "locations": ["release/own.jar"]}]
    assert told(named, with_jars(own)) == REMOVED
    # Of scripts that is not known, and a jar has no npm package in it.
    new = with_jars(own)
    for scan in (old, new):
        scan["summary"]["incomplete"] |= {"scripts_not_looked_up": 1}
    assert told(old, new) == REMOVED
    assert told(*(json.loads(json.dumps(one).replace("pkg:maven/", "pkg:npm/").replace('"maven"', '"npm"')) for one in (old, new))) == NOT_LOOKED_UP
    # A result that has the number and not all of the files does not tell which they are.
    short = with_jars(own)
    short["summary"]["incomplete"]["jars_not_looked_up"] = 2
    assert told(old, short) == NOT_LOOKED_UP


COLLECTIONS = {"manifest": {"Implementation-Title": "Commons Collections"}}


@pytest.mark.parametrize("before, after", [
    # Neither the name of a file nor what it says of itself tells what is in it now.
    ({"old": "release/shop-core-1.0.jar"}, {"new": "release/shop-core-1.1.jar"}),
    ({"old": "release/shop-core.jar"}, {"new": "release/shop-core.jar"}),
    ({"old": "release/worker-2.0-linux-32.jar"}, {"new": "release/worker-2.1-linux-64.jar"}),
    ({"old": COLLECTIONS | {"locations": ["release/plugin-3.2.2.jar"]}}, {"new": COLLECTIONS | {"locations": ["release/plugin-3.2.1.jar"]}}),
    # One file that was there twice, and two that are not the same now.
    ({"old": ["release/shop-1.0.jar", "release/shop-2.0.jar"]}, {"new": "release/shop-1.1.jar", "more": "release/shop-2.1.jar"}),
    ({"old": "release/shop-core-1.0.jar"}, {"old": "release/shop-core-1.0.jar", "new": "release/shop-core-1.1.jar"})])
def test_another_build_of_a_jar_without_a_name_leaves_open_where_a_component_went(before, after):
    assert told(with_jars(before, **A), with_jars(after)) == NOT_LOOKED_UP


def test_a_jar_that_was_named_as_ones_own_is_known_by_its_digest_as_well():
    own = {"filename": "own-1.0.jar", "sha1": digest("own"), "locations": ["release/own-1.0.jar"]}
    old = with_jars({}, **A) | {"first_party": [own]}
    assert told(old, with_jars({"own": "release/own-1.0.jar"})) == told(old, with_jars({}) | {"first_party": [own | {"sha1": digest("new")}]}) == REMOVED
    assert told(old, with_jars({"new": "release/own-1.1.jar"})) == NOT_LOOKED_UP


def test_a_named_jar_whose_place_an_unknown_one_takes_does_not_vouch_for_it():
    old = with_jars({}, ["npm:a@1.0.0", "npm:shop-core@1.0"], A["findings"])
    old["components"][1]["files"] = [{"sha1": digest("old"), "locations": ["release/shop-core-1.0.jar"]}]
    assert told(old, with_jars({"new": "release/shop-core-1.1.jar"})) == NOT_LOOKED_UP


@pytest.mark.parametrize("missing", ["", None, "<masked>", "0" * 39])
@pytest.mark.parametrize("of", ["old", "old component", "new"])
def test_a_jar_without_a_digest_leaves_open_where_a_component_went(missing, of):
    before, after = with_jars({"own": "release/own.jar"}, **A), with_jars({"own": "release/own.jar"})
    before["components"][0]["files"] = [{"sha1": digest("a"), "locations": ["release/a-1.0.0.jar"]}]
    assert told(before, after) == REMOVED
    {"old": before["unidentified"], "old component": before["components"][0]["files"], "new": after["unidentified"]}[of][0]["sha1"] = missing
    assert told(before, after) == NOT_LOOKED_UP


def test_a_jar_without_a_place_leaves_open_where_a_component_went():
    before = with_jars({"old": "release/shop-core-1.0.jar"}, **A)
    before["components"][0] |= {"files": [{"sha1": digest("a"), "locations": []}], "locations": []}
    assert told(before, with_jars({"new": {"locations": []}})) == told(before, with_jars({"new": {}})) == NOT_LOOKED_UP


def test_a_library_merged_into_a_jar_that_is_there_under_another_name_is_not_called_removed():
    old = with_jars({}, **A)
    old["components"][0].update(files=[], locations=["release/host-2.0.jar"])
    host = {"filename": "host-2.0.jar", "sha1": digest("host"), "locations": ["release/host-2.0.jar"], "reason": "nobody knows it"}
    renamed = host | {"filename": "tool.jar", "locations": ["release/lib/tool.jar"]}
    for listed in ({"unidentified": [host]}, {"first_party": [host]}, {"components": [*old["components"], {
            **old["components"][0], "purl": "pkg:maven/host@2.0", "name": "host", "version": "2.0", "files": [{"sha1": digest("host"), "locations": host["locations"]}]}]}):
        assert told(old | listed, with_jars({}) | {"unidentified": [renamed]}) == UNNAMED
        assert told(old | listed, with_jars({}) | {"unidentified": [renamed | {"sha1": digest("another")}]}) == REMOVED


def test_a_file_that_is_there_as_ones_own_is_not_called_removed():
    # The scan takes a file for one's own by any of its names, and lists all its places there.
    old = with_jars({}, **A)
    old["components"][0].update(files=[{"sha1": digest("a"), "locations": ["release/a-1.0.0.jar"]}], locations=["release/a-1.0.0.jar"])
    def own(content):
        return with_jars({}) | {"first_party": [{"filename": "own-copy.jar", "sha1": digest(content), "locations": ["release/a-1.0.0.jar", "release/own-copy.jar"]}]}
    assert told(old, own("a")) == {("CVE-2026-1", "a"): ("unconfirmed", "not-checked")}
    assert told(old, own("another")) == REMOVED


@pytest.mark.parametrize("contents", [("host", "another"), ("another", "host")])
def test_an_archive_with_two_files_of_one_name_leaves_open_which_of_them_held_a_library(contents):
    old = with_jars({content: "release.zip!/lib/host.jar" for content in contents}, **A)
    library = old["components"][0]
    library.update(files=[], locations=["release.zip!/lib/host.jar"])
    host, another = (with_jars({content: "release.zip!/worker.jar"}) for content in ("host", "another"))
    # Results of versions before 1.17.0 do not say which jar a library was merged into.
    assert told(old, host) == told(old, another) == UNNAMED
    library["merged_copies"] = [{"jar": digest("host")}]
    assert told(old, host) == UNNAMED
    assert told(old, another) == REMOVED
    # Nor is the other file of its name the library where it is a file itself.
    del library["merged_copies"]
    library["files"] = [{"sha1": digest("host"), "locations": library["locations"]}]
    old["unidentified"] = [jar for jar in old["unidentified"] if jar["sha1"] != digest("host")]
    assert told(old, another) == REMOVED


def python(document):
    """The same result with Python packages for npm's."""
    return json.loads(json.dumps(document).replace("pkg:npm/", "pkg:pypi/").replace('"npm"', '"pypi"'))


def test_a_component_the_new_delivery_names_without_a_version_is_not_called_removed():
    old = result(["npm:a-b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a-b@1.0.0"])])
    new = result([])
    new["unpinned_requirements"] = [{"file": "requirements.txt", "requirements": ["A_b[x]>=1.0", "c"]}]
    assert told(python(old), python(new)) == {("CVE-2026-1", "a-b"): ("unconfirmed", "version-not-stated")}
    other = result([]) | {"unpinned_requirements": [{"file": "requirements.txt", "requirements": ["a-b-extras>=1.0", "c"]}]}
    assert told(python(old), python(other)) == {("CVE-2026-1", "a-b"): ("fixed", "component-removed")}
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
    # Neither scan covered another project.
    old["not_covered"] = {kind: [at]}
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}


POM, LIBRARIES = "app/pom.xml", "app/lib/"


@pytest.mark.parametrize("kind, project, gone_from, beside, beside_now, reason", [
    # What stated a part of it is gone.
    ("npm", "web/package.json", "web/node_modules/a/package.json", None, None, "files-not-looked-up"),
    ("npm", "web/package.json", "web/node_modules/a/package.json", "web/node_modules/b/package.json", "web/node_modules/b/package.json", "component-removed"),
    ("npm", "package.json", "web/package-lock.json", None, None, "component-removed"),      # another project's
    ("Python", "app/setup.py", "app/requirements/base.txt", None, None, "files-not-looked-up"),
    ("Python", "app/setup.py", "app/requirements/base.txt", "app/requirements/dev.txt", "app/requirements/dev.txt", "files-not-looked-up"),
    # A file of some of its versions that has one less does not say that the project asks for one less.
    ("Python", "app/setup.py", "app/requirements/base.txt", "app/requirements/base.txt", "app/requirements/base.txt", "files-not-looked-up"),
    ("Python", "app/setup.py", "app/uv.lock", "app/uv.lock", "app/uv.lock", "files-not-looked-up"),
    ("Python", "app/setup.py", "app/venv/lib/python3.12/site-packages/a.dist-info/METADATA", "app/venv/lib/python3.12/site-packages/b.dist-info/METADATA",
     "app/venv/lib/python3.12/site-packages/b.dist-info/METADATA", "component-removed"),
    ("Python", "app/setup.py", "app/requirements/prod/base.txt", None, None, "files-not-looked-up"),
    ("Python", "app/setup.py", "app/requirements/prod/base.txt", "app/requirements/dev/base.txt", "app/requirements/dev/base.txt", "files-not-looked-up"),
    ("Python", "app/setup.py", "job/requirements/prod/base.txt", None, None, "component-removed"),
    ("Python", "app/setup.py", "job/requirements.txt", None, None, "component-removed"),
    ("Java", POM, LIBRARIES + "a-1.0.0.jar", None, None, "files-not-looked-up"),
    ("Java", POM, LIBRARIES + "a-1.0.0.jar", LIBRARIES + "b-1.0.0.jar", LIBRARIES + "b-1.1.0.jar", "component-removed"),
    ("Java", POM, LIBRARIES + "a-1.0.0.jar", LIBRARIES + "b-1.0.0.jar", "other/b-1.0.0.jar", "files-not-looked-up"),
    ("Java", POM, "other/a-1.0.0.jar", None, None, "component-removed")])
def test_a_component_gone_from_a_project_that_neither_scan_covered(kind, project, gone_from, beside, beside_now, reason):
    """What stated some of its versions may be all that is gone."""
    listed = {"npm": "npm", "Java": "maven", "Python": "pypi"}[kind]
    scans = [result(["npm:a@1.0.0", "npm:b@1.0.0"][:2 if beside else 1], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]),
             result(["npm:b@1.0.0"] if beside_now else [])]
    for scan, places in zip(scans, ([gone_from, beside], [beside_now]), strict=True):
        for item, at in zip(scan["components"], places):
            item["ecosystem"], item["locations"] = listed, [f"release/{at}"]
        scan["not_covered"] = {kind: [f"release/{project}"]}
    assert told(*scans)["CVE-2026-1", "a"][1] == reason
    # At another version elsewhere, which says nothing of this one.
    for scan in scans:
        scan["components"].append({**result(["npm:a@2.0.0"])["components"][0], "ecosystem": listed, "locations": ["release/x/y/requirements.txt"]})
    assert told(*scans)["CVE-2026-1", "a"][1] == ("version-changed" if reason == "component-removed" else reason)


@pytest.mark.parametrize("bundle, others, reason", [
    ("web/dist/app.js", [], "only-in-packed-scripts"), ("shop.war!/static/js/app.4f3a21bc.js", [], "only-in-packed-scripts"),
    # What is known of the project that it was packed for, or of the library that it came in, is known of it.
    ("web/dist/app.js", [("npm", "web/yarn.lock")], "component-removed"), ("web/dist/app.js", [("npm", "web/node_modules/b/package.json")], "component-removed"),
    ("web/dist/app.js", [("npm", "web/node_modules.asar!/b/package.json")], "component-removed"),
    ("web/dist/app.js", [("npm", "web/dist/b.js")], "only-in-packed-scripts"), ("static/app.js", [("npm", "admin/yarn.lock")], "only-in-packed-scripts"),
    ("web/dist/app.js", [("pypi", "web/requirements.txt")], "only-in-packed-scripts"),
    ("lib/ui-1.0.jar!/META-INF/ui.js", [("maven", "lib/ui-1.0.jar")], "component-removed"),
    # An application is no library, though it has coordinates as well.
    ("app.jar!/BOOT-INF/classes/static/app.js", [("maven", "app.jar")], "only-in-packed-scripts"),
    ("app.jar!/static/app.js", [("maven", "app.jar"), ("maven", "app.jar!/lib/ui-1.0.jar")], "only-in-packed-scripts"),
    ("app.jar!/BOOT-INF/classes/static/app.js", [("maven", "app.jar!/BOOT-INF/lib/ui-1.0.jar")], "only-in-packed-scripts")])
def test_a_package_whose_lock_file_gave_way_to_packed_scripts_is_not_called_removed(bundle, others, reason):
    """Nobody can tell what is in them, and the lock file that did is gone."""
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result([f"npm:b{n}@1.0.0" for n in range(len(others))])
    for item, (ecosystem, at) in zip(new["components"], others):
        item["ecosystem"], item["locations"] = ecosystem, [f"release/{at}"]
        if ecosystem == "maven":
            item["files"] = [{"filename": at.rpartition("/")[2], "sha1": at, "published": "identical", "locations": item["locations"]}]
    new["bundled_scripts"] = [f"release/{bundle}"]
    for at in ("web/package-lock.json", "web/node_modules/a/package.json"):
        old["components"][0]["locations"] = [f"release/{at}"]
        if others and others[0][1].startswith("web/node_modules") or at.startswith("web/package"):
            assert told(old, new)["CVE-2026-1", "a"][1] == reason
    # A lock file above both that has never heard of it says nothing of either.
    new["components"].append({**result(["npm:prettier@3.0.0"])["components"][0], "locations": ["release/package-lock.json"]})
    old["components"][0]["locations"] = ["release/web/package-lock.json"]
    assert told(old, new)["CVE-2026-1", "a"][1] == reason
    # They hold no packages of Python.
    assert told(python(old), python(new))["CVE-2026-1", "a"][1] == "component-removed"
    # A script says for itself what it is, and a lock file that was read again what is in it.
    old["components"][0]["locations"], old["bundled_scripts"] = ["release/web/a.js"], new["bundled_scripts"]
    assert told(old, new)["CVE-2026-1", "a"] == ("fixed", "component-removed")
    old["components"][0]["locations"] = ["release/api/package-lock.json"]
    new["components"].append({**result(["npm:c@1.0.0"])["components"][0], "locations": ["release/api/package-lock.json"]})
    assert told(old, new)["CVE-2026-1", "a"] == ("fixed", "component-removed")


def test_scripts_that_no_bundler_marked_may_have_a_package_in_them_too():
    """What webpack 5 makes for production is a script like any other that was minified."""
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    old["components"][0]["locations"] = ["release/client/yarn.lock"]
    old |= {"unmatched_scripts": ["release/static/vendor/main.js"], "packed_scripts": {"release/static/vendor/main.js": "aa"}}
    new = result([]) | {"unmatched_scripts": ["release/static/vendor/main.js"], "packed_scripts": {"release/static/vendor/main.js": "aa"}}
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "only-in-packed-scripts")
    # One that is written by hand holds what can be read in it.
    assert told(old, new | {"packed_scripts": {}})["CVE-2026-1", "a"] == FIXED[:1] + ("component-removed",)


@pytest.mark.parametrize("packed_before, packed, also_now, reason", [
    # Merged into a new one, or into one that was there and is another now.
    ({}, {"js/all.min.js": "bb"}, [], "only-in-packed-scripts"), ({"js/all.min.js": "aa"}, {"js/all.min.js": "bb"}, [], "only-in-packed-scripts"),
    ({"js/app.1a2b3c4d.js": "aa"}, {"js/app.5e6f7a8b.js": "bb"}, [], "only-in-packed-scripts"),
    ({"js/all.min.js": "aa"}, {"js/all.min.js": "aa"}, [], "component-removed"), ({"js/all.min.js": "aa"}, {"dist/all.min.js": "aa"}, [], "component-removed"),
    ({}, {}, [], "component-removed"),
    # Packed from what a lock file lists, or in somebody's library.
    ({}, {"web/dist/app.js": "bb"}, ["b web/yarn.lock"], "component-removed"),
    # One for one: a newer copy in another folder is what became of it, and so is one that is installed.
    ({}, {"js/all.min.js": "bb"}, ["a lib/a-2.0.0/a.min.js"], "version-changed"), ({}, {"js/all.min.js": "bb"}, ["a web/package-lock.json"], "version-changed"),
    ({}, {"js/all.min.js": "bb"}, ["b lib/b-2.0.0/b.min.js"], "only-in-packed-scripts")])
def test_a_script_that_is_gone_may_have_been_merged_into_a_packed_one(packed_before, packed, also_now, reason):
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result([f"npm:{each.split()[0]}@2.0.0" for each in also_now])
    for item, at in zip(old["components"] + new["components"], ["js/a.min.js", *(each.split()[1] for each in also_now)], strict=True):
        item["locations"] = [f"release/{at}"]
    for made, scripts in ((old, packed_before), (new, packed)):
        made["unmatched_scripts"], made["packed_scripts"] = [f"release/{at}" for at in scripts], {f"release/{at}": held for at, held in scripts.items()}
    status = "unconfirmed" if reason == "only-in-packed-scripts" else "fixed"
    assert told(old, new)["CVE-2026-1", "a"] == (status, reason)
    # A result of an earlier version does not say what they held then: that of one with its hash in its name is known.
    del old["packed_scripts"]
    if packed and not also_now:
        status, reason = "unconfirmed", "only-in-packed-scripts"
    assert told(old, new)["CVE-2026-1", "a"] == (status, reason)
    if packed == {"js/app.5e6f7a8b.js": "bb"}:
        old["unmatched_scripts"] = ["release/js/app.5e6f7a8b.js"]
        assert told(old, new)["CVE-2026-1", "a"] == ("fixed", "component-removed")


@pytest.mark.parametrize("beside, packed, reason", [
    # A lock file that listed another version of it all along is not what became of the script.
    ({"admin/package-lock.json": "a@2.0.0"}, "public/js/all.min.js", "only-in-packed-scripts"),
    # One above both lists what its project installs, which a script that lay in it never was.
    ({"package-lock.json": "b@1.0.0"}, "public/js/all.min.js", "only-in-packed-scripts"),
    ({"package-lock.json": "b@1.0.0"}, "dist/app.min.js", "only-in-packed-scripts"),
    # Of another project than the one it lay in.
    ({"admin/package-lock.json": "b@1.0.0"}, "admin/dist/app.min.js", "component-removed")])
def test_a_lock_file_that_was_there_does_not_speak_for_a_script_that_was_merged(beside, packed, reason):
    old = result(["npm:a@1.0.0", *(f"npm:{each}" for each in beside.values())], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result([f"npm:{each}" for each in beside.values()])
    for item, at in zip(old["components"] + new["components"], ["public/js/a.min.js", *beside, *beside], strict=True):
        item["locations"] = [f"release/{at}"]
    old["packed_scripts"], new["packed_scripts"], new["unmatched_scripts"] = {}, {f"release/{packed}": "bb"}, [f"release/{packed}"]
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


def test_a_second_copy_that_is_gone_is_not_made_up_for_by_the_upgrade_of_the_first():
    old, new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:a@2.0.0"])
    old["components"][0]["locations"] = ["release/js/a.min.js", "release/admin/js/a.min.js"]
    new["components"][0]["locations"] = ["release/js/a.min.js"]
    new |= {"bundled_scripts": ["release/admin/js/all.js"], "packed_scripts": {"release/admin/js/all.js": "bb"}}
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "only-in-packed-scripts")


@pytest.mark.parametrize("gone_from, scripts, beside, reason", [
    # Scripts of the project that has no lock file any more, wherever a lock file above it is.
    ("web/package-lock.json", ["web/dist/app.js"], [], "only-in-packed-scripts"),
    ("apps/web/package-lock.json", ["apps/web/dist/app.js"], [], "only-in-packed-scripts"),
    ("web/package-lock.json", ["frontend/dist/app.js"], [], "only-in-packed-scripts"),       # renamed, for all that is known
    # A project of its own often builds into a folder of the one above it.
    ("web/package-lock.json", ["public/app.js"], [], "only-in-packed-scripts"), ("web/package-lock.json", ["public/web/app.js"], [], "only-in-packed-scripts"),
    ("web/package-lock.json", ["docs/dist/app.js"], ["docs/x.js"], "only-in-packed-scripts"),
    # And as well into one of another beside it, with a lock file of its own.
    ("web/package-lock.json", ["docs/dist/app.js"], ["docs/yarn.lock"], "only-in-packed-scripts"),
    ("package-lock.json", ["web/dist/app.js"], [], "component-removed"),     # read again, without it
    ("web/package-lock.json", ["web/dist/app.js", "docs/dist/app.js"], ["web/package-lock.json"], "component-removed")])
def test_a_lock_file_above_speaks_for_the_packed_scripts_that_are_its_own(gone_from, scripts, beside, reason):
    old = result(["npm:a@1.0.0", "npm:prettier@3.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:prettier@3.0.0", "npm:b@1.0.0"])
    for scan, places in ((old, [[gone_from], ["package-lock.json"], beside + ["public/b.js"]]), (new, [["package-lock.json"], beside + ["public/b.js"]])):
        for item, at in zip(scan["components"], places, strict=True):
            item["locations"] = [f"release/{each}" for each in at]
    new["bundled_scripts"] = [f"release/{at}" for at in scripts]
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


@pytest.mark.parametrize("published, reason", [
    *((as_it_was, "component-removed") for as_it_was in ("identical", "repackaged", "inside-published")),
    *((anybodys, "only-in-packed-scripts") for anybodys in ("differs", "not-on-central", "snapshot", "unchecked"))])
def test_a_jar_that_nobody_published_is_not_taken_for_a_library_with_scripts_of_its_own(published, reason):
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    old["components"][0]["locations"] = ["release/web/yarn.lock"]
    new = delivered(("ui", "1.0", "release/app/ui.jar", "a"), ("log", "1.0", "release/lib/log.jar", "b")) | {
        "bundled_scripts": ["release/app/ui.jar!/META-INF/resources/main.js"]}
    new["components"][0]["files"][0]["published"], new["components"][1]["files"][0]["published"] = published, "identical"
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


def test_an_application_with_its_libraries_unpacked_into_it_is_not_one_of_them():
    """Quarkus and Maven's shade plugin put all into one jar: what they merged is said to be in that."""
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    old["components"][0]["locations"] = ["release/ui/package-lock.json"]
    new = delivered(("log", "1.0", "release/app.jar", "b")) | {"bundled_scripts": ["release/app.jar!/META-INF/resources/static/js/main.js"]}
    new["components"][0] |= {"files": [], "contained_in": ["app.jar"]}
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "only-in-packed-scripts")


@pytest.mark.parametrize("packed_before, packed, reason", [
    # A front end is often built into the folder that the server beside it serves.
    ([], ["server/public/app.js"], "only-in-packed-scripts"), (["server/dist/main.js"], ["server/dist/main.js", "server/public/app.js"], "only-in-packed-scripts"),
    # Or into the top one, with the lock file of something else.
    ([], ["app.js"], "only-in-packed-scripts"), ([], ["public/app.js"], "only-in-packed-scripts"),
    # As it was all along, when what it was built into is delivered without it.
    (["server/public/app.js"], ["server/public/app.js"], "only-in-packed-scripts"),
    # What was packed there beside what it was built into itself was of the server's.
    (["client/dist/app.js", "server/public/app.1a2b3c4d.js"], ["server/public/app.5e6f7a8b.js"], "component-removed"),
    (["client/dist/app.js", "server/dist/main.js"], ["server/dist/main.js", "server/public/app.js"], "only-in-packed-scripts"),
    ([], [], "component-removed")])
def test_a_project_that_is_gone_may_be_packed_into_the_one_beside_it(packed_before, packed, reason):
    old = result(["npm:a@1.0.0", "npm:b@1.0.0", "npm:c@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:b@1.0.0", "npm:c@1.0.0"])
    for scan, places, scripts in ((old, ["client", "server", ""], packed_before), (new, ["server", ""], packed)):
        for item, folder in zip(scan["components"], places, strict=True):
            item["locations"] = [f"release/{folder}/package-lock.json".replace("//", "/")]
        scan["bundled_scripts"], scan["packed_scripts"] = [f"release/{at}" for at in scripts], {f"release/{at}": at for at in scripts}
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


INTO_THE_SERVER = "server/public/app.js"
STATIC = "backend/demo.jar!/BOOT-INF/classes/static/"


@pytest.mark.parametrize("gone_from, beside, packed, more, reason", [
    # The top one, which is always there, and one of which something else is left.
    ("package-lock.json", ["server/package-lock.json"], INTO_THE_SERVER, {}, "only-in-packed-scripts"),
    ("web/package-lock.json", ["server/package-lock.json"], INTO_THE_SERVER, {"project_scripts": ["release/web/src/main.js"]}, "only-in-packed-scripts"),
    ("app/package-lock.json", ["app/server/package-lock.json"], "app/" + INTO_THE_SERVER, {}, "only-in-packed-scripts"),
    ("package-lock.json", [STATIC + "node_modules/b/package.json"], STATIC + "assets/app.js", {}, "only-in-packed-scripts"),
    # Another lock file tells what it has now: its own, or one that is said to be for it.
    ("web/package-lock.json", ["server/package-lock.json", "web/yarn.lock"], INTO_THE_SERVER, {}, "component-removed"),
    ("web/package-lock.json", ["server/package-lock.json", "package-lock.json"], INTO_THE_SERVER,
     {"covered_from_elsewhere": {"npm": ["release/web/package.json"]}}, "component-removed"),
    ("web/package-lock.json", ["server/package-lock.json", "package-lock.json"], INTO_THE_SERVER,
     {"covered_from_elsewhere": {"npm": ["release/web/admin/package.json"]}}, "only-in-packed-scripts")])
def test_a_project_without_its_lock_file_may_be_packed_into_another_though_its_folder_is_there(gone_from, beside, packed, more, reason):
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:b@1.0.0"]) | {"bundled_scripts": [f"release/{packed}"], "packed_scripts": {f"release/{packed}": "bb"}} | more
    old["components"][0]["locations"], old["components"][1]["locations"] = [f"release/{gone_from}"], [f"release/{beside[0]}"]
    new["components"][0]["locations"] = [f"release/{at}" for at in beside]
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


@pytest.mark.parametrize("was, now, packed, reason", [
    # What the workspace's own lock file told, or one a level up, is told by one for each now, or for the one that is left.
    ("package-lock.json", ["web/package-lock.json", "admin/package-lock.json"], ["web/dist/app.js", "admin/dist/app.js"], None),
    ("package-lock.json", ["web/package-lock.json"], ["web/dist/app.js"], None), ("app/yarn.lock", ["app/web/node_modules/b/package.json"], ["app/web/dist/app.js"], None),
    # Not of what is built into another project, or into a folder with none.
    ("package-lock.json", ["web/package-lock.json"], ["web/dist/app.js", "admin/dist/app.js"], "only-in-packed-scripts"),
    ("web/package-lock.json", ["app/package-lock.json"], ["app/dist/app.js"], "only-in-packed-scripts"),
    ("web/package-lock.json", ["package-lock.json"], ["web/dist/app.js"], "only-in-packed-scripts")])
@pytest.mark.parametrize("also_now, otherwise", [([], "component-removed"), (["a"], "version-changed")])
def test_a_lock_file_that_gave_way_to_those_of_the_projects_below_it_is_not_missed(was, now, packed, reason, also_now, otherwise):
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:b@1.0.0", *(f"npm:{name}@2.0.0" for name in also_now)])
    for item in old["components"]:
        item["locations"] = [f"release/{was}"]
    for item in new["components"]:
        item["locations"] = [f"release/{at}" for at in now]
    for scan, held in ((old, "aa"), (new, "bb")):
        scan["bundled_scripts"], scan["packed_scripts"] = [f"release/{at}" for at in packed], {f"release/{at}": held for at in packed}
    assert told(old, new)["CVE-2026-1", "a"][1] == (reason or otherwise)


@pytest.mark.parametrize("packed_before, packed, web_now, reason", [
    # Only the server of a workspace is delivered now, with what the front end was built into: as it was, or built again.
    ({"web/dist/app.js": "aa"}, {"server/public/app.js": "aa"}, None, "only-in-packed-scripts"),
    ({"web/dist/app.js": "aa"}, {"server/public/app.js": "bb"}, None, "only-in-packed-scripts"),
    ({}, {"server/public/app.js": "bb"}, None, "only-in-packed-scripts"), ({"dist/app.js": "aa"}, {"server/public/app.js": "bb"}, None, "only-in-packed-scripts"),
    # It was built into there before as well.
    ({"server/public/app.js": "aa"}, {"server/public/app.js": "aa"}, None, "only-in-packed-scripts"),
    ({"server/public/app.js": "aa"}, {"server/public/app.js": "bb"}, None, "only-in-packed-scripts"),
    ({"web/dist/app.js": "aa", "server/public/app.js": "aa"}, {"server/public/app.js": "bb"}, None, "only-in-packed-scripts"),
    ({"web/dist/app.js": "aa", "server/dist/main.js": "cc"}, {"server/dist/main.js": "cc", "server/public/app.js": "bb"}, None, "only-in-packed-scripts"),
    # The server's own: the front end was built into a folder of its own, or has a lock file of its own now.
    ({"web/dist/app.js": "aa", "server/dist/main.js": "cc"}, {"server/dist/main.js": "dd"}, None, "component-removed"),
    ({"server/dist/main.js": "cc"}, {"server/dist/main.js": "dd"}, "web/package-lock.json", "component-removed")])
def test_the_part_of_a_workspace_that_is_left_does_not_tell_of_what_another_part_was_built_into(packed_before, packed, web_now, reason):
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:b@1.0.0"])
    old["covered_from_elsewhere"] = {"npm": ["release/server/package.json", "release/web/package.json"]}
    for scan, locks, scripts in ((old, ["package-lock.json"], packed_before), (new, ["server/package-lock.json"] + [web_now] * bool(web_now), packed)):
        for item in scan["components"]:
            item["locations"] = [f"release/{at}" for at in locks]
        scan["bundled_scripts"], scan["packed_scripts"] = [f"release/{at}" for at in scripts], {f"release/{at}": held for at, held in scripts.items()}
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


@pytest.mark.parametrize("was", ["tools/package-lock.json", "tools/node_modules/a/package.json", "package-lock.json"])
def test_a_lock_file_that_lists_nothing_any_more_tells_that_its_project_has_nothing(was):
    """Its last package was removed, and there are packed scripts in the project beside it."""
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:b@1.0.0"])
    for scan, places in ((old, [was, "web/package-lock.json"]), (new, ["web/package-lock.json"])):
        for item, at in zip(scan["components"], places, strict=True):
            item["locations"] = [f"release/{at}"]
        scan["bundled_scripts"], scan["packed_scripts"] = ["release/web/dist/app.js"], {"release/web/dist/app.js": "aa"}
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "only-in-packed-scripts")
    folder = "tools/" if "tools" in was else ""
    new["lockfiles_without_packages"] = [f"release/{folder}package-lock.json"]
    assert told(old, new)["CVE-2026-1", "a"] == ("fixed", "component-removed")
    # That of another project does not.
    new["lockfiles_without_packages"] = ["release/docs/package-lock.json"]
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "only-in-packed-scripts")


@pytest.mark.parametrize("packed_before, packed, reason", [
    # The copy in the server's folder is as it was built, or was that before.
    ({"web/dist/app.js": "aa", "server/public/app.js": "aa"}, {"server/public/app.js": "aa"}, "only-in-packed-scripts"),
    ({"web/dist/app.js": "aa", "server/public/app.js": "aa"}, {"server/public/app.js": "bb"}, "only-in-packed-scripts"),
    ({"web/dist/app.js": "aa", "server/public/app.1a2b.js": "cc"}, {"server/public/app.1a2b.js": "aa"}, "only-in-packed-scripts"),
    # It is the server's own.
    ({"web/dist/app.js": "aa", "server/public/app.js": "cc"}, {"server/public/app.js": "cc"}, "component-removed"),
    ({"web/dist/app.js": "aa", "server/public/app.js": "aa", "server/dist/main.js": "cc"}, {"server/dist/main.js": "cc"}, "component-removed")])
def test_a_copy_of_what_a_project_was_built_into_has_its_packages_when_it_is_gone(packed_before, packed, reason):
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:b@1.0.0"])
    for scan, places, scripts in ((old, ["web", "server"], packed_before), (new, ["server"], packed)):
        for item, folder in zip(scan["components"], places, strict=True):
            item["locations"] = [f"release/{folder}/package-lock.json"]
        scan["bundled_scripts"], scan["packed_scripts"] = [f"release/{at}" for at in scripts], {f"release/{at}": held for at, held in scripts.items()}
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


def test_packed_scripts_that_are_as_they_were_when_the_lock_file_changed_are_named():
    """They may not have been built again: what they are packed from is still as it was then."""
    def scan(version, packed, at="web/package-lock.json"):
        made = result([f"npm:a@{version}"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])] if version == "1.0.0" else [])
        made["components"][0]["locations"] = [f"release/{at}"]
        return made | {"bundled_scripts": [f"release/{at}" for at in packed], "packed_scripts": {f"release/{at}": held for at, held in packed.items()}}

    def named(old, new):
        compared = compare_results(old, new)
        assert [(f["status"], f["reason"]) for f in compared["findings"]] == [("fixed", "version-changed")]
        return [note for note in compared["notes"] if "packed scripts" in note]
    two = {"web/dist/app.js": "aa", "web/dist/vendor.js": "bb"}
    note, = named(scan("1.0.0", two), scan("2.0.0", two))
    assert "fixed: release/web/dist/app.js, release/web/dist/vendor.js. If" in note
    # In the server's jar, which has no lock file, but not where the front end has its own beside it.
    of_the_server = {"app.jar!/BOOT-INF/classes/static/app.js": "aa"}
    note, = named(scan("1.0.0", of_the_server), scan("2.0.0", of_the_server))
    assert "fixed: release/app.jar!/BOOT-INF/classes/static/app.js. If" in note
    assert not named(scan("1.0.0", {**two, **of_the_server}), scan("2.0.0", {"web/dist/app.js": "cc", **of_the_server}))
    # Built again, wholly or in part, or at another place, or of another project, or there are none.
    assert not named(scan("1.0.0", two), scan("2.0.0", {**two, "web/dist/app.js": "cc"}))
    assert not named(scan("1.0.0", two), scan("2.0.0", {"docs/dist/app.js": "cc"}))
    assert not named(scan("1.0.0", {}), scan("2.0.0", {}))
    assert not named(scan("1.0.0", {}), scan("2.0.0", two))
    # The old one does not say what they held.
    old = scan("1.0.0", two)
    del old["packed_scripts"]
    assert not named(old, scan("2.0.0", two))


@pytest.mark.parametrize("kind", ["unmatched_scripts", "bundled_scripts", "project_scripts"])
@pytest.mark.parametrize("also_now", [[], ["npm:a@2.0.0"]])
@pytest.mark.parametrize("script, answer", [
    ("a/dist/a.min.js", ("unconfirmed", "file-unidentified")), ("a/index.js", ("unconfirmed", "file-unidentified")),
    # Of another package.
    ("a/node_modules/c/index.js", None), ("ab/index.js", None)])
def test_an_installed_package_that_lost_its_package_json_is_not_called_removed(script, answer, also_now, kind):
    old = result(["npm:b@1.0.0", *also_now, "npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:b@1.0.0", *also_now]) | {kind: [f"release/web/node_modules/{script}"]}
    for scan in (old, new):
        for item, at in zip(scan["components"], ["web/node_modules/b", *["api/node_modules/a" for _ in also_now], "web/node_modules/a"]):
            item["locations"] = [f"release/{at}/package.json"]
    assert told(old, new)["CVE-2026-1", "a"] == (answer or ("fixed", "version-changed" if also_now else "component-removed"))


@pytest.mark.parametrize("scripts, more, reason", [
    ("web/dist/app.js", {}, "only-in-packed-scripts"), ("frontend/dist/app.js", {}, "only-in-packed-scripts"), ("public/app.js", {}, "only-in-packed-scripts"),
    # The lock file above is said to be for that one.
    ("web/dist/app.js", {"covered_from_elsewhere": {"npm": ["release/web/package.json"]}}, "version-changed"),
    ("web/dist/app.js", {"covered_from_elsewhere": {"npm": ["release/web/package.json"]}, "taken_for_covered": {"npm": ["release/web/package.json"]}},
     "only-in-packed-scripts")])
def test_another_version_in_a_lock_file_above_does_not_speak_for_packed_scripts_that_had_their_own(scripts, more, reason):
    old = result(["npm:a@1.0.0", "npm:a@2.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:a@2.0.0", "npm:b@1.0.0"]) | {"bundled_scripts": [f"release/{scripts}"]} | more
    for scan, places in ((old, ["web/package-lock.json", "package-lock.json", "public/b.js"]), (new, ["package-lock.json", "public/b.js"])):
        for item, at in zip(scan["components"], places, strict=True):
            item["locations"] = [f"release/{at}"]
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


@pytest.mark.parametrize("more, reason", [
    # The scan was told to pass over the file that had it, whatever else is in its place.
    ({"exclude": ["*1.0.0*"]}, "scanned-differently"), ({"exclude": ["docs/*", "next/lib/a-1*"]}, "scanned-differently"),
    ({"exclude": ["next/lib"]}, "scanned-differently"), ({"exclude": ["next/docs", "*.md"]}, "version-changed"),
    ({"exclude": ["release/lib/a-1*"]}, "version-changed"),      # there is no such folder in it
    # Or could not read it.
    ({"not_read": ["next/lib/a-1.0.0.jar"]}, "files-not-looked-up"), ({"not_read": ["next/lib/a.jar"]}, "files-not-looked-up"),
    ({"not_read": ["next/docs/readme.jpg", "next/web/yarn.lock"]}, "version-changed"),
    ({"not_read": ["next/lib/a-2.0.0.jar"]}, "version-changed")])       # a part of it, which is known to be the new one
def test_an_upgrade_beside_the_file_that_was_passed_over_does_not_make_it_fixed(more, reason):
    old, new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:a@2.0.0"], exclude=more.pop("exclude", [])) | more
    new["inputs"][0]["name"] = "next"
    for scan, at in ((old, "release/lib/a-1.0.0.jar"), (new, "next/lib/a-2.0.0.jar")):
        scan["components"][0].update(ecosystem="maven", locations=[at])
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed" if reason == "version-changed" else "unconfirmed", reason)}
    # That the old scan was told the same changes nothing: the file had another name then, or it would not have been found.
    old["options"]["exclude"], old["not_read"] = new["options"]["exclude"], []
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed" if reason == "version-changed" else "unconfirmed", reason)}


def test_another_build_of_the_same_python_version_is_another_version():
    old = python(result(["npm:a@2.0.1+cpu"], [("CVE-2026-1", "HIGH", ["npm:a@2.0.1+cpu"])]))
    both = python(result(["npm:a@2.0.1+cpu", "npm:a@2.0.1+cu118"], [("CVE-2026-1", "HIGH", ["npm:a@2.0.1+cpu", "npm:a@2.0.1+cu118"])]))
    other = python(result(["npm:a@2.0.1+cu118"], [("CVE-2026-1", "HIGH", ["npm:a@2.0.1+cu118"])]))
    assert told(old, both)["CVE-2026-1", "a"] == ("remaining", "same-version")
    assert told(old, other)["CVE-2026-1", "a"] == ("remaining", "still-affected-at-new-version")
    # However it is written.
    respelled = python(result(["npm:a@2.0.1.0+CPU"], [("CVE-2026-1", "HIGH", ["npm:a@2.0.1.0+CPU"])]))
    assert told(old, respelled)["CVE-2026-1", "a"] == ("remaining", "same-version")


@pytest.mark.parametrize("exclude, reason", [
    (["app-2.0/job/requirements.txt"], "scanned-differently"), (["app-2.0/job/req*"], "scanned-differently"),
    (["docs-2.0/job/requirements.txt"], "version-changed"), (["app-2.0/job"], "scanned-differently"), (["app-2.0/web"], "version-changed")])
def test_a_file_passed_over_in_one_of_two_inputs_is_told_by_where_it_would_be_now(exclude, reason):
    old, new = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:a@2.0.0", "npm:b@1.0.0"], exclude=exclude)
    for scan, version, at in ((old, "1.0", "job/requirements.txt"), (new, "2.0", "job/dev.txt")):
        scan["inputs"] = [{"name": f"{name}-{version}", "type": "directory"} for name in ("app", "docs")]
        for item, place in zip(scan["components"], (f"app-{version}/{at}", f"docs-{version}/job/requirements.txt"), strict=True):
            item["locations"] = [place]
    assert told(python(old), python(new))["CVE-2026-1", "a"][1] == reason


@pytest.mark.parametrize("unread, had, known, reason", [
    # Anything can be in an archive that could not be opened.
    ("next/docs/a-1.0.0.jar", None, [], "files-not-looked-up"), ("next/lib/b.jar", None, [], "files-not-looked-up"),
    ("next/app-2.0.zip", None, [], "files-not-looked-up"), ("next/web/site.tar.gz", None, [], "files-not-looked-up"),
    ("next/agent.rpm", None, [], "files-not-looked-up"), ("next/setup.exe", None, [], "files-not-looked-up"),
    ("next/image.tar!/<example/app:2.0>", None, [], "files-not-looked-up"),
    # A folder that could not be entered, and an archive under a name of its own.
    ("next/private", None, [], "files-not-looked-up"), ("next/payload.bin", None, [], "files-not-looked-up"),
    # What the old scan found in it does not say what was put into it since.
    ("next/lib/b-2.0.jar", "release/lib/b-1.0.jar", [], "files-not-looked-up"),
    ("next/app-2.0.zip", "release/app-1.0.zip!/lib/b-1.0.jar", [], "files-not-looked-up"),
    # One that the old scan could not open either is no news.
    ("next/test/corrupt.zip", None, ["release/test/corrupt.zip"], "version-changed"),
    # Nothing else is in any of these: a link leads to what is not there.
    ("next/app-2.0.zip!/lib/c.js", None, [], "version-changed"), ("next/requirements.txt", None, [], "version-changed"),
    ("next/web/node_modules", None, [], "version-changed"), ("next/web/node_modules/b", None, [], "version-changed"),
    ("next/py/b-1.0.dist-info/METADATA", None, [], "version-changed"), ("next/requirements/dev.in", None, [], "version-changed"),
    ("next/py/Pipfile", None, [], "version-changed"), ("next/py/b.egg-info/PKG-INFO", None, [], "version-changed")])
def test_an_upgrade_says_nothing_of_a_new_archive_that_could_not_be_read(unread, had, known, reason):
    b = ["npm:b@1.0.0"] if had else []
    old, new = result(["npm:a@1.0.0", *b], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:a@2.0.0"])
    new["inputs"][0]["name"] = "next"
    for item, at in zip([*old["components"], *new["components"]], ["release/lib/a-1.0.0.jar", *([had] if had else []), "next/lib/a-2.0.0.jar"], strict=True):
        item.update(ecosystem="maven", locations=[at])
    old["not_read"], new["not_read"] = known, [unread]
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed" if reason == "version-changed" else "unconfirmed", reason)}


def test_a_lock_file_that_could_not_be_read_is_not_made_up_for_by_a_new_one_beside_it():
    old, new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:a@2.0.0", "npm:b@1.0.0"], incomplete={"lockfiles_not_read": 1})
    old["components"][0]["locations"], new["components"][0]["locations"] = ["release/web/yarn.lock"], ["release/web/package-lock.json"]
    new["components"][1]["locations"] = ["release/web/yarn.lock"]       # what is before the part that cannot be read
    assert told(old, new | {"not_read": ["release/web/yarn.lock"]}) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    # The one that cannot be read is another tool's, and what is installed beside it is not all that it lists.
    new["components"][0]["locations"] = ["release/web/node_modules/a/package.json"]
    assert told(old, new | {"not_read": ["release/web/pnpm-lock.yaml"]}) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    old["components"][0]["locations"] = ["release/web/node_modules/a/package.json"]
    assert told(old, new | {"not_read": ["release/web/pnpm-lock.yaml"]}) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    assert told(old, new | {"not_read": ["release/web/poetry.lock", "release/web/readme.md"]}) == {("CVE-2026-1", "a"): ("fixed", "version-changed")}


@pytest.mark.parametrize("lost, reason", [
    (["release/pyproject.toml"], "files-not-looked-up"), (["release/jobs/pyproject.toml"], "files-not-looked-up"), ([], "version-changed")])
def test_a_package_gone_from_the_environment_of_a_project_that_asks_for_it_is_not_called_fixed(lost, reason):
    """The environment is still there, without it; another project has it at another version."""
    site = "release/.venv/lib/python3.12/site-packages"
    old = result(["npm:a@1.0.0", "npm:b@1.0.0", "npm:a@2.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(["npm:b@1.0.0", "npm:a@2.0.0"]) | {"not_covered": {"Python": lost} if lost else {}}
    places = [f"{site}/a-1.0.0.dist-info/METADATA", f"{site}/b-1.0.0.dist-info/METADATA", "release/tools/requirements.txt"]
    for scan, at in ((old, places), (new, places[1:])):
        for item, place in zip(scan["components"], at, strict=True):
            item["locations"] = [place]
    assert told(python(old), python(new))["CVE-2026-1", "a"][1] == reason


def test_a_package_that_is_the_distributions_now_is_not_called_removed():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result([])
    new["distribution_packages"] = [{"package": "a", "version": "1.0.0", "location": "release/usr/lib/python3/dist-packages/a.dist-info/METADATA"}]
    assert told(python(old), python(new)) == {("CVE-2026-1", "a"): ("unconfirmed", "not-from-the-registry")}
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}
    other = result([]) | {"distribution_packages": [{**new["distribution_packages"][0], "package": "b"}]}
    assert told(python(old), python(other)) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}
    # It was there before as well, and the other one was replaced.
    old["distribution_packages"], new["components"] = new["distribution_packages"], result(["npm:a@2.0.0"])["components"]
    assert told(python(old), python(new)) == {("CVE-2026-1", "a"): ("fixed", "version-changed")}


def retest(old_at, new_at, covered="release/web/package-lock.json", inputs=(("release",), ("release",))):
    """What is said of a component that is gone, and the notes: ``old_at`` and ``new_at`` are the projects not covered,
    ``covered`` is where the old scan found the component, ``inputs`` are the names of what was scanned."""
    old, new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result([])
    old["components"][0]["locations"] = [covered]
    for document, found_at, names in ((old, old_at, inputs[0]), (new, new_at, inputs[1])):
        document["not_covered"] = {"npm": found_at} if found_at else {}
        document["inputs"] = [{"name": name, "type": "directory"} for name in names]
    compared = compare_results(old, new)
    return compared["findings"][0]["reason"], compared["notes"]


GONE, NOT_KNOWN = "component-removed", "files-not-looked-up"


@pytest.mark.parametrize("old_at, new_at, reason", [
    # One project got its lock file, another lost it: as many as before, and not the same.
    (["release/admin/package.json"], ["release/web/package.json"], NOT_KNOWN),
    (["release/admin/package.json", "release/docs/package.json"], ["release/web/package.json"], NOT_KNOWN),
    (["release/admin/package.json", "release/docs/package.json"], ["release/docs/package.json"], GONE),
    (["release/package.json"], ["release/package.json"], GONE), (["release/admin/package.json"], [], GONE)])
def test_another_project_without_its_lock_file_is_not_taken_for_the_one_before(old_at, new_at, reason):
    assert retest(old_at, new_at)[0] == reason


@pytest.mark.parametrize("old_at, new_at, inputs", [
    ("shop-1.0/admin/package.json", "shop-1.1/admin/package.json", (["shop-1.0"], ["shop-1.1"])),
    ("first/admin/package.json", "retest/admin/package.json", (["first"], ["retest"])),
    ("first/admin/package.json", "shop.zip!/admin/package.json", (["first"], ["shop.zip"])),
    ("package.json", "package.json", (["package.json"], ["package.json"])),
    ("a/shop-1.0/admin/package.json", "a/shop-1.1.2/admin/package.json", (["a"], ["a"])),
    ("a/shop-1.0-src.zip!/package.json", "a/shop-1.1-src.tar.gz!/package.json", (["a"], ["a"])),
    ("a/shop.zip!/shop-v1/package.json", "a/shop-2.zip!/shop-v2/package.json", (["a"], ["a"])),
    ("a/1.0/package.json", "a/v1.1/package.json", (["a"], ["a"])),
    ("a/20260101/package.json", "a/20260301/package.json", (["a"], ["a"])),
    ("a/源码20260101/package.json", "a/源码20260301/package.json", (["a"], ["a"])),
    ("a/me-shop-1a2b3c4/package.json", "a/me-shop-f00ba47/package.json", (["a"], ["a"])),
    ("a/me-shop-1a2b3c4.zip!/package.json", "a/me-shop-f00ba47.zip!/package.json", (["a"], ["a"])),
    ("i.tar!/<me/shop:1.0-1a2b3c4>/package.json", "i.tar!/<me/shop:1.1-f00ba47>/package.json", (["i.tar"], ["i.tar"])),
    ("i.tar!/<shop:sha-a1b2c3d>/package.json", "i.tar!/<shop:sha-f00ba47>/package.json", (["i.tar"], ["i.tar"])),
    ("a/a1b2c3d/package.json", "a/f00ba47/package.json", (["a"], ["a"])),
    ("a/shop-1.0-5-g1a2b3c4/package.json", "a/shop-1.0-12-gf00ba47/package.json", (["a"], ["a"])),
    ("a/shop-1.0.0-SNAPSHOT/package.json", "a/shop-1.0.0/package.json", (["a"], ["a"])),
    ("a/shop-1.0.0-rc.1/package.json", "a/shop-1.0.0.RELEASE/package.json", (["a"], ["a"])),
    ("a/1.0.0rc1/package.json", "a/2.0.0/package.json", (["a"], ["a"])),
    ("a/2025-12-31/package.json", "a/2026-01-01/package.json", (["a"], ["a"])),
    ("a/源码2025-12-31/package.json", "a/源码2026-01-01/package.json", (["a"], ["a"])),
    ("a/shop-1.0.7z!/package.json", "a/shop.7z!/package.json", (["a"], ["a"])),
    # Unpacked the one time, as the archive with its folder in it the other.
    ("shop-1.0/x/admin/package.json", "shop-1.1.tar.gz!/shop-1.1/x/admin/package.json", (["shop-1.0"], ["shop-1.1.tar.gz"])),
    ("shop-1.0.zip!/shop-1.0/x/admin/package.json", "shop/x/admin/package.json", (["shop-1.0.zip"], ["shop"])),
    ("i.tar!/<me/shop:1.0>/srv/package.json", "i.tar!/<me/shop:2.0>/srv/package.json", (["i.tar"], ["i.tar"])),
    # An image is the same one whatever it is tagged, wherever it comes from and however it was saved.
    *((f"i.tar!/<{one}>/srv/package.json", f"i.tar!/<{other}>/srv/package.json", (["i.tar"], ["i.tar"])) for one, other in (
        ("me/shop:1.0", "me/shop:latest"), ("me/shop:1.0", "ghcr.io/me/shop:2.0"), ("shop:1.0", "registry.example:5000/me/shop:retest"),
        ("me/shop:1.0", "2.0"), ("me/shop:1.0", "me/shop-next:2.0"), ("me/shop:1.0", "sha256:1a2b3c4d5e6f"))),
    ("a/shop-1.0.tar!/<me/shop:1.0>/srv/package.json", "a/shop-latest.tar!/<me/shop:latest>/srv/package.json", (["a/shop-1.0.tar"], ["a/shop-latest.tar"])),
    ("a/Shop-V1/package.json", "a/Shop-V2/package.json", (["a"], ["a"])),
    ("api/package.json", "api/package.json", (["api", "web"], ["web", "api"])),
    ("web-1.0/package.json", "web-1.1/package.json", (["web-1.0", "api-1.0"], ["web-1.1", "api-1.1"]))])
def test_a_project_in_a_folder_named_for_the_version_is_the_same_one(old_at, new_at, inputs):
    assert retest([old_at], [new_at], old_at.replace("package.json", "lib/package-lock.json"), inputs) == (GONE, [])


@pytest.mark.parametrize("old_at, new_at, covered, inputs", [
    # Folders that differ in a number only, the other of which had its lock file.
    ("a/test-1/package.json", "a/test-2/package.json", "a/test-2/package-lock.json", (["a"], ["a"])),
    ("a/shop-1.0-api/package.json", "a/shop-1.1-web/package.json", "a/shop-1.0-web/package-lock.json", (["a"], ["a"])),
    ("a/2anki/package.json", "a/3rdparty/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    ("a/module1/package.json", "a/module2/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    ("a/shop-defaced/package.json", "a/shop-effaced/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    ("a/com.shop.admin/package.json", "a/com.shop.web/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    # The same below a folder that is itself named for the version.
    ("a/shop-1.0/test-1/package.json", "a/shop-1.1/test-2/package.json", "a/shop-1.0/test-2/package-lock.json", (["a"], ["a"])),
    ("a/app-1.0.admin/package.json", "a/app-1.1.web/package.json", "a/app-1.0.web/package-lock.json", (["a"], ["a"])),
    ("a/svc-v1auth/package.json", "a/svc-v2pay/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    ("a/com.shop.jar!/package.json", "a/com.pay.jar!/package.json", "a/x/package-lock.json", (["a"], ["a"])),
    # Not a folder around everything: the project at the top was there before.
    ("a/package.json", "a/web/package.json", "a/web/package-lock.json", (["a"], ["a"])),
    # Several inputs are told apart by their names.
    ("api/package.json", "web/package.json", "web/package-lock.json", (["api", "web"], ["api", "web"]))])
def test_projects_whose_folders_look_alike_are_told_apart(old_at, new_at, covered, inputs):
    assert retest([old_at], [new_at], covered, inputs)[0] == NOT_KNOWN


def test_several_images_are_told_apart_by_what_they_are_of():
    web, api, both = "i.tar!/<me/web:1.0>/srv/", "i.tar!/<me/api:1.0>/srv/", (["i.tar"], ["i.tar"])
    for tag, now in (("latest", "registry.example/me/{}:latest"), ("2.0", "me/{}:2.0"), ("one", "{}:one")):
        new = f"i.tar!/<{now}>/srv/package.json"
        assert retest([web + "package.json"], [new.format("web")], api + "package-lock.json", both)[0] == GONE, tag
        assert retest([web + "package.json"], [new.format("api")], api + "package-lock.json", both)[0] == NOT_KNOWN, tag


def test_one_project_before_does_not_stand_for_two_of_another_version():
    reason, notes = retest(["a/shop-1/package.json"], ["a/shop-2/package.json", "a/shop-3/package.json"],
                           "a/x/package-lock.json", (["a"], ["a"]))
    assert reason == NOT_KNOWN and "npm: a/shop-2/package.json, a/shop-3/package.json;" in notes[0]
    # Nor is it known which of two before became the one there is.
    for one, two in ((1, 2), (2, 1)):
        assert retest([f"a/shop-{one}/package.json"], ["a/shop-3/package.json"], f"a/shop-{two}/package-lock.json",
                      (["a"], ["a"]))[0] == NOT_KNOWN
    # Unless the other is still there.
    assert retest(["a/shop-1/package.json", "a/shop-2/package.json"], ["a/shop-1/package.json", "a/shop-3/package.json"],
                  "a/x/package-lock.json", (["a"], ["a"])) == (GONE, [])
    # The one before is still there: the other is new beside it.
    _, notes = retest(["a/shop-1/package.json"], ["a/shop-1/package.json", "a/shop-2/package.json"], "a/x/package-lock.json",
                      (["a"], ["a"]))
    assert "npm: a/shop-2/package.json;" in notes[0] and len(notes) == 1


@pytest.mark.parametrize("top", ["shop-{}/", "<me/shop:{}>/"])
def test_folders_with_numbers_are_told_apart_below_one_that_was_renamed(top):
    old, new = (result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:b@1.0.0"]))
    for document, version, without, with_lock in ((old, "1.0", 1, 2), (new, "1.1", 2, 1)):
        document["inputs"][0]["name"] = f"app-{version}.zip"
        below = f"app-{version}.zip!/{top.format(version)}worker-"
        document["not_covered"] = {"npm": [f"{below}{without}/package.json"]}
        document["components"][0]["locations"] = [f"{below}{with_lock}/package-lock.json"]
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "files-not-looked-up")
    assert ["worker-2/package.json;" in note for note in compare_results(old, new)["notes"]] == [True, False]


def test_a_name_with_a_long_number_takes_no_time():
    name = "shop-1-rc" + "1" * 200 + "z"
    assert retest([f"a/{name}/package.json"], [f"a/{name}y/package.json"], "a/x/package-lock.json", (["a"], ["a"]))[0] == NOT_KNOWN


def test_a_folder_still_there_was_not_renamed():
    old, new = (result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:b@1.0.0"]))
    old["components"][0]["locations"] = ["release/x/package-lock.json"]
    old["not_covered"], new["not_covered"] = {"npm": ["release/test-1/package.json"]}, {"npm": ["release/test-2/package.json"]}
    assert told(old, new)["CVE-2026-1", "a"] == ("fixed", "component-removed")
    new["components"][0]["locations"] = ["release/test-1/ui/package-lock.json"]
    assert told(old, new)["CVE-2026-1", "a"] == ("unconfirmed", "files-not-looked-up")


def test_a_project_not_covered_as_before_is_one_whatever_file_names_it():
    old, new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result([])
    old["components"][0]["locations"] = ["release/job/requirements.txt"]
    old["not_covered"] = {"Python": ["release/api/setup.py"]}
    new["not_covered"] = {"Python": ["release/api/pyproject.toml", "release/api/setup.py"]}
    assert told(python(old), python(new)) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}
    old["not_covered"] = {"Python": ["release/shop-1/setup.py"]}
    new["not_covered"] = {"Python": ["release/shop-2/pyproject.toml", "release/shop-2/setup.py"]}
    assert told(python(old), python(new)) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}


def upgraded(old_at, new_at, lost, kind="npm", beside=((), ()), inputs=("release", "release"), lost_kind=None, elsewhere=()):
    """What is said of a component that the new scan found at another version, in the places ``new_at``. ``old_at`` is
    where the versions with the finding were, ``beside`` is where either scan found another component, ``lost`` are the
    projects that the new scan did not cover, ``elsewhere`` those that only another folder's lock file had the packages of
    in the old one (None: from a version that does not say)."""
    versions = [f"npm:a@1.{n}.0" for n in range(len(old_at))]
    old = result([*versions, "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", versions)])
    new = result(["npm:a@2.0.0", "npm:b@1.0.0"])
    for document, name, places in ((old, inputs[0], [*([at] for at in old_at), beside[0]]), (new, inputs[1], [new_at, beside[1]])):
        document["inputs"][0]["name"] = name
        for item, found_at in zip(document["components"], places, strict=True):
            item["ecosystem"] = {"npm": "npm", "Java": "maven", "Python": "pypi"}[kind]
            item["locations"] = [f"{name}/{at}" for at in found_at]
    new["not_covered"] = {lost_kind or kind: [f"{inputs[1]}/{at}" for at in lost]} if lost else {}
    if elsewhere is not None:
        old["covered_from_elsewhere"] = {kind: [f"{inputs[0]}/{at}" for at in elsewhere]}
    return told(old, new)["CVE-2026-1", "a"][1]


WEB, API = "web/package-lock.json", "api/package-lock.json"
JAR = "app/target/app.jar!/BOOT-INF/lib/a-1.0.0.jar"
ENVIRONMENT = "venv/lib/python3.12/site-packages/"


@pytest.mark.parametrize("old_at, new_at, lost, more", [
    ([WEB], [API], ["web/package.json"], {}), ([API, WEB], [API], ["web/package.json"], {}),
    ([WEB, API], [API], ["web/package.json"], {}),
    ([WEB], [API], ["web/package.json"], {"inputs": ("first", "retest")}),
    (["shop-1.0/" + WEB], ["shop-1.1/" + API], ["shop-1.1/web/package.json"], {}),
    # Something else of the project is seen, not what its lock file had.
    ([WEB], [API, "web/node_modules/a/package.json"], ["web/package.json"], {}),
    (["shop-1.0/" + WEB], ["shop-1.1/web/node_modules/a/package.json"], ["shop-1.1/web/package.json"], {}),
    (["web/node_modules/a/package.json"], [API], ["web/package.json"], {}),
    # One lock file for the projects below it, and a script beside it, which does not speak for it.
    (["yarn.lock"], [API], ["packages/one/package.json"], {}),
    (["yarn.lock"], [API, "a.js", "A.JS"], ["packages/one/package.json"], {}),
    (["yarn.lock"], [API], ["packages/one/package.json"], {"beside": (["packages/one/b.js"], [])}),
    # The project may be the one before at another place.
    ([WEB], [API], ["frontend/package.json"], {}), ([WEB], [API], ["web/app/package.json"], {}),
    (["web/app/package-lock.json"], [API], ["web/package.json"], {"beside": (["web/b.js"], ["web/b.js"])}),
    ([JAR], ["other/target/other.jar!/BOOT-INF/lib/a-2.0.0.jar"], ["app/pom.xml"], {"kind": "Java", "beside": (["app/b.jar"], [])}),
    # Projects below that had the versions of a lock file above them, which is still there without the package.
    (["yarn.lock"], [API], ["packages/web/package.json"], {"beside": (["yarn.lock"], ["yarn.lock"])}),
    (["node_modules/a/package.json"], [API], ["docs/package.json"], {"beside": ([], ["node_modules/b/package.json"])}),
    (["web/yarn.lock"], [API], ["web/packages/one/package.json"], {"beside": (["web/yarn.lock"], ["web/yarn.lock"])}),
    # What a Java project's build made can be anywhere, whatever else its folder has.
    (["deploy/app.jar!/BOOT-INF/lib/a-1.0.0.jar"], ["api/target/api.jar!/BOOT-INF/lib/a-2.0.0.jar"], ["src/app/pom.xml"],
     {"kind": "Java", "beside": (["src/app/tools/b.jar"], ["src/app/tools/b.jar"])}),
    # Libraries unpacked into a jar are in that jar, not in what else is in its folder.
    (["dist/web.jar"], ["dist/api.jar"], ["web/pom.xml"], {"kind": "Java", "beside": (["dist/web.jar"], ["dist/api.jar"])}),
    (["web/requirements.txt"], ["api/requirements.txt"], ["web/pyproject.toml"], {"kind": "Python"}),
    # The folder of the jars, or the lock file, has others still: the build file above it asks for what is gone.
    (["app/lib/a-1.0.0.jar"], ["api/lib/a-2.0.0.jar"], ["app/pom.xml"], {"kind": "Java", "beside": (["app/lib/b.jar"], ["app/lib/b.jar"])}),
    (["uv.lock"], ["api/uv.lock"], ["packages/one/pyproject.toml"], {"kind": "Python", "beside": (["uv.lock"], ["uv.lock"])}),
    # A folder of jars can be that of any project.
    (["deploy/lib/a-1.0.0.jar"], ["api/lib/a-2.0.0.jar"], ["source/pom.xml"], {"kind": "Java", "beside": (["deploy/lib/b.jar"], ["deploy/lib/b.jar"])}),
    # The lock file above it has another version now, which is not one that the project asks for.
    (["yarn.lock"], ["yarn.lock"], ["packages/web/package.json"], {"elsewhere": ["packages/web/package.json"]}),
    (["shop-1.0/yarn.lock"], ["shop-1.1/yarn.lock"], ["shop-1.1/web/package.json"], {"elsewhere": ["shop-1.0/docs/package.json", "shop-1.0/web/package.json"]}),
    (["yarn.lock"], ["yarn.lock"], ["apps/web/package.json"], {"elsewhere": ["packages/web/package.json"]}),       # moved
    (["node_modules/a/package.json"], ["node_modules/a/package.json"], ["packages/web/package.json"], {"elsewhere": ["packages/web/package.json"]}),
    (["uv.lock"], ["uv.lock"], ["packages/one/pyproject.toml"], {"kind": "Python", "elsewhere": ["packages/one/pyproject.toml"]}),
    (["yarn.lock"], ["yarn.lock"], ["packages/web/package.json"], {"elsewhere": None}),
    # A library that was in the one jar of the project, and is in that of another now.
    (["svc/target/svc.jar", "svc/target/svc.jar"], ["api/target/api.jar"], ["svc/pom.xml"], {"kind": "Java", "beside": (["svc/target/svc.jar"], ["svc/target/svc.jar"])})])
def test_another_version_elsewhere_does_not_speak_for_a_project_that_is_not_covered(old_at, new_at, lost, more):
    assert upgraded(old_at, new_at, lost, **more) == NOT_KNOWN


@pytest.mark.parametrize("old_at, new_at, lost, more", [
    ([WEB], [WEB], [], {}), ([WEB], [API], [], {}), ([WEB], [API], ["web/setup.py"], {"lost_kind": "Python"}),
    ([WEB], [WEB], ["docs/package.json"], {}), ([WEB], ["web/pnpm-lock.yaml"], ["docs/package.json"], {}),
    ([WEB], [WEB], ["docs/package.json"], {"inputs": ("first", "retest")}),
    (["shop-1.0/" + WEB], ["shop-1.1/" + WEB], ["shop-1.1/docs/package.json"], {}),
    (["yarn.lock"], ["yarn.lock"], ["packages/new/package.json"], {}), (["a.js"], ["a.js"], ["web/package.json"], {}),
    # Another project had its packages from there, and has them still; or it is one that was there and had its own.
    (["yarn.lock"], ["yarn.lock"], ["packages/new/package.json"], {"elsewhere": ["packages/web/package.json"], "beside": ([], ["packages/web/b.js"])}),
    (["yarn.lock"], ["yarn.lock"], ["docs/package.json"], {"elsewhere": ["packages/web/package.json"], "beside": (["docs/yarn.lock"], [])}),
    (["web/yarn.lock"], ["web/yarn.lock"], ["docs/package.json"], {"elsewhere": ["docs/package.json"]}),
    ([WEB], [WEB], ["docs/package.json"], {"elsewhere": None}),
    (["svc/target/svc.jar", "svc/target/svc.jar"], ["svc/target/svc.jar"], ["svc/pom.xml"], {"kind": "Java", "beside": (["svc/target/svc.jar"], ["svc/target/svc.jar"])}),
    # It is not in the project any more, which the new scan covers.
    ([WEB], [API], ["docs/package.json"], {"beside": ([], [WEB])}),
    (["web/node_modules/b/node_modules/a/package.json"], ["web/node_modules/a/package.json"], ["docs/package.json"], {}),
    (["node_modules/a/package.json"], [API, "node_modules/b/node_modules/a/package.json"], ["docs/package.json"], {}),
    ([ENVIRONMENT + "a-1.0.0.dist-info/METADATA"], ["api/uv.lock"], ["docs/setup.py"],
     {"kind": "Python", "beside": ([], [ENVIRONMENT + "b-1.0.0.egg-info"])}),
    (["usr/lib/python3/dist-packages/a/METADATA"], ["api/uv.lock"], ["docs/setup.py"],
     {"kind": "Python", "beside": ([], ["usr/lib/python3/dist-packages/b/METADATA"])}),
    ([JAR], [JAR.replace("1.0.0", "2.0.0")], ["source/pom.xml"], {"kind": "Java"}),
    (["dist/web-1.0.jar"], ["api/api.jar"], ["source/pom.xml"], {"kind": "Java", "beside": (["dist/web-1.0.jar"], ["dist/web-1.1.jar"])}),
    # An application that has all its libraries in it came without that one.
    (["lib/x.war!/WEB-INF/lib/a-1.0.0.jar"], ["api/lib/a-2.0.0.jar"], ["source/pom.xml"],
     {"kind": "Java", "beside": (["lib/x.war!/WEB-INF/lib/b.jar"], ["lib/x.war!/WEB-INF/lib/b.jar"])}),
    (["a.js"], ["web/a.js"], ["web/app/package.json"], {"beside": (["b.js"], ["b.js"])}),
    # The project was deleted; the one that came without its lock file was there beside it.
    ([WEB], [API], ["docs/package.json"], {"beside": (["docs/package-lock.json"], [])})])
def test_an_upgrade_that_the_new_scan_shows_is_fixed_whatever_else_is_not_covered(old_at, new_at, lost, more):
    assert upgraded(old_at, new_at, lost, **more) == "version-changed"


def brought_by(lock, *path):
    """What a scan says of how a package comes into the project."""
    return [{"lockfile": lock, "direct": False, "required_by": [{"package": path[-2], "range": "*"}], "paths": [{"scope": "runtime", "path": [*path]}], "paths_total": 1}]


@pytest.mark.parametrize("kind, lock, project", [
    ("npm", "yarn.lock", "worker/package.json"), ("Python", "uv.lock", "worker/pyproject.toml"), ("Java", "deploy/lib/a-1.0.0.jar", "worker/pom.xml")])
def test_a_new_project_that_asks_for_what_was_replaced_may_have_it(kind, lock, project):
    """It was split off, say, and nothing says which versions it gets."""
    ecosystem = {"npm": "npm", "Java": "maven", "Python": "pypi"}[kind]
    names = {"npm": "{}", "Java": "org.example:{}", "Python": "{}"}[kind]

    def scan(version, **more):
        made = result([f"npm:a@{version}", "npm:host@1.0.0", "npm:other@1.0.0"], **more)
        for item in made["components"]:
            item.update(ecosystem=ecosystem, name=names.format(item["name"]), locations=[f"release/{lock}".replace("a-1.0.0", item["name"] + "-" + version)])
        if kind == "Java":
            made["components"][1]["depends_on"] = [f"pkg:npm/a@{version}"]
        else:
            made["components"][0]["introduced_by"] = brought_by(f"release/{lock}", "host@1.0.0", f"a@{version}")
        return made
    old, new = scan("1.0.0", findings=[("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]) | {"covered_from_elsewhere": {}}, scan("2.0.0")
    new["not_covered"] = {kind: [f"release/{project}"]}

    def answer(asks):
        new["not_covered_asks"] = {kind: {f"release/{project}": asks}}
        (said, reason), = told(old, new).values()
        return said, reason
    for asks in ({"a": None}, {"b": None, "a": None}, {"host": None}, {"*": None}, {"b": None, "*": None}):
        assert answer(asks) == OPEN, asks
    for asks in ({"b": None}, {"other": None}, {}):
        assert answer(asks) == FIXED, asks
    if kind != "Java":
        assert [answer({"a": wanted})[0] for wanted in ("^1.0.0", "latest", "^2.0.0", ">=2")] == ["unconfirmed", "unconfirmed", "fixed", "fixed"]
        assert [answer({"host": wanted})[0] for wanted in ("==1.0.0" if kind == "Python" else "1.0.0", "^3.0.0")] == ["unconfirmed", "fixed"]
    # What it does not name says nothing of an application with all its libraries in it.
    if kind == "Java":
        for held_in in ("release/deploy/app.war!/WEB-INF/lib/a.jar", "release/deploy/app.jar"):
            for made in (old, new):
                made["components"][0]["locations"] = [held_in]
                made["components"][2]["locations"] = ["release/deploy/app.jar"]
            assert (answer({"*": None}), answer({"*": None, "a": None})) == (FIXED, OPEN), held_in
    # It was not covered before either, or had its own of it then.
    new["not_covered_asks"] = {kind: {f"release/{project}": {"a": None}}}
    assert set(told(old | {"not_covered": new["not_covered"]}, new).values()) == {FIXED}
    if kind != "Java":
        beside = {**old["components"][2], "purl": "pkg:npm/a@2.0.0", "name": "a", "version": "2.0.0", "locations": [f"release/worker/{lock}"]}
        assert set(told(old | {"components": [*old["components"], beside]}, new).values()) == {FIXED}
        # In a version that it does not ask for any more.
        beside.update(purl="pkg:npm/a@0.9.0", version="0.9.0")
        new["not_covered_asks"] = {kind: {f"release/{project}": {"a": ">=1"}}}
        assert set(told(old | {"components": [*old["components"], beside]}, new).values()) == {OPEN}
        # It had not asked for it, or its folder had something else in it.
        beside.update(purl="pkg:npm/own@1.0.0", name="own")
        assert set(told(old | {"components": [*old["components"], beside]}, new).values()) == {OPEN}
        beside.update(ecosystem="maven", name="org.example:own")
        assert set(told(old | {"components": [*old["components"], beside]}, new).values()) == {OPEN}


def test_a_project_whose_lock_file_cannot_be_read_may_have_what_it_asks_for():
    def scan(version, **more):
        made = result([f"npm:a@{version}"], **more)
        made["components"][0].update(locations=["release/api/yarn.lock"])
        return made
    old, new = scan("1.0.0", findings=[("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), scan("2.0.0")
    new["not_read"] = ["release/yarn.lock"]
    member = "release/packages/m/package.json"
    for asks, answer in (({member: {"a": "^1.0.0"}}, OPEN), ({member: {"a": "^2.0.0"}}, FIXED), ({member: {"b": "^1.0.0"}}, FIXED),
                         # It has its own at the place that was read.
                         ({"release/api/package.json": {"a": "^1.0.0"}}, FIXED)):
        new["not_covered_asks"] = {"npm": asks}
        assert set(told(old, new).values()) == {answer}, asks
    # Nor could it be before.
    new["not_covered_asks"] = {"npm": {member: {"a": "^1.0.0"}}}
    assert set(told(old | {"not_covered_asks": new["not_covered_asks"]}, new).values()) == {FIXED}


def test_a_new_project_may_have_what_any_of_the_packages_it_asks_for_brings():
    def scan(version, **more):
        made = result([f"npm:a@{version}"], **more)
        made["components"][0].update(locations=["release/yarn.lock"])
        return made
    old, new = scan("1.0.0", findings=[("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]) | {"covered_from_elsewhere": {}}, scan("2.0.0")
    new["not_covered"] = {"npm": ["release/worker/package.json"]}
    old["components"][0]["introduced_by"] = [brought_by("release/yarn.lock", "@acme/top@3.1.0", "host@1.0.0", "a@1.0.0")[0] | {
        "required_by": [{"package": "host@1.0.0", "range": "*"}, {"package": "beside@2.0.0", "range": "*", "bundled_in": "bundler@1.0.0"}, {"package": None, "range": "*"}],
        "paths_total": 30, "through": ["@acme/top@3.1.0", "twelfth@1.2.0"]}]
    for name, wanted, answer in (("@acme/top", "^3.0.0", OPEN), ("@acme/top", "^4.0.0", FIXED), ("host", "1", OPEN), ("beside", "2", OPEN), ("bundler", "1", OPEN),
                                 ("twelfth", "^1.0.0", OPEN), ("thirteenth", "^1.0.0", FIXED)):
        new["not_covered_asks"] = {"npm": {"release/worker/package.json": {name: wanted}}}
        assert set(told(old, new).values()) == {answer}, name
    # Where it is not known what the packages of a file require, any of them may have brought it.
    other = {**new["components"][0], "purl": "pkg:npm/other@1.5.0", "name": "other", "version": "1.5.0", "locations": ["release/yarn.lock"]}
    unknown = [{**old["components"][0]["introduced_by"][0], "requirements_unknown": 1}]
    for name, wanted, brought, at, answer in (
            ("other", "^1.0.0", unknown, "release/yarn.lock", OPEN), ("other", "^2.0.0", unknown, "release/yarn.lock", FIXED),
            ("other", "^1.0.0", unknown, "release/job/yarn.lock", FIXED), ("other", "^1.0.0", old["components"][0]["introduced_by"], "release/yarn.lock", FIXED),
            ("other", "^1.0.0", [{**{k: v for k, v in unknown[0].items() if k != "lockfile"}, "environment": "release/venv"}], "release/venv/lib/o/METADATA", OPEN),
            ("other", "^1.0.0", [{**{k: v for k, v in unknown[0].items() if k != "lockfile"}, "environment": "release/venv"}], "release/venv2/lib/o/METADATA", FIXED)):
        new["not_covered_asks"] = {"npm": {"release/worker/package.json": {name: wanted}}}
        first = {**old["components"][0], "introduced_by": brought}
        assert set(told(old | {"components": [first, *old["components"][1:], {**other, "locations": [at]}]}, new).values()) == {answer}, (brought, at)
    # Nor is it where nothing but the installed copies tell of them, unless a lock file beside them does.
    at = "release/web/node_modules/{}/package.json"
    for name, wanted, brought, places, answer in (
            ("other", "^1.0.0", [], [at.format("host/node_modules/other")], OPEN), ("other", "^2.0.0", [], [at.format("other")], FIXED),
            ("other", "^1.0.0", [], ["release/node_modules/other/package.json"], FIXED), ("other", "^1.0.0", [], ["release/web/static/other.js"], FIXED),
            ("other", "^1.0.0", brought_by("release/web/package-lock.json", "host@1.0.0", "a@1.0.0"), [at.format("other")], FIXED)):
        new["not_covered_asks"] = {"npm": {"release/worker/package.json": {name: wanted}}}
        first = {**old["components"][0], "introduced_by": brought, "locations": [at.format("a"), *(entry["lockfile"] for entry in brought)]}
        assert set(told(old | {"components": [first, {**other, "locations": places}]}, new | {"components": [
            {**new["components"][0], "locations": first["locations"]}]}).values()) == {answer}, (wanted, brought, places)
    new["not_covered_asks"] = {"npm": {"release/worker/package.json": {"thirteenth": "^1.0.0"}}}
    # A result of an earlier version does not say what the ways it left out go through.
    del old["components"][0]["introduced_by"][0]["through"]
    assert set(told(old, new).values()) == {OPEN}
    old["components"][0]["introduced_by"][0]["paths_total"] = 1
    assert set(told(old, new).values()) == {FIXED}


@pytest.mark.parametrize("kind, lock, project", [("npm", "package-lock.json", "package.json"), ("Python", "uv.lock", "pyproject.toml")])
@pytest.mark.parametrize("version_now", [None, "2.0.0"])
def test_what_a_project_still_asks_for_and_has_nowhere_may_be_there(kind, lock, project, version_now):
    """An application of which a part was packed, or a lock file that was not brought up to date."""
    def scan(versions, **more):
        made = result([f"npm:a@{version}" for version in versions] + ["npm:host@1.0.0", "npm:other@1.0.0"], **more)
        for item in made["components"]:
            item.update(ecosystem="npm" if kind == "npm" else "pypi", locations=[f"release/{lock}"])
        for item in made["components"]:
            if item["name"] == "a":
                item["introduced_by"] = brought_by(f"release/{lock}", "host@1.0.0", f"a@{item['version']}")
        return made
    old, new = scan(["1.0.0"], findings=[("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), scan([version_now] if version_now else [])
    if version_now:
        new["components"][0]["locations"] = [f"release/api/{lock}"]     # another project's

    def answer(asks, at=project, before=None):
        new["missing_dependencies"] = {kind: {f"release/{at}": asks}}
        (said, _), = told(old | (before or {}), new).values()
        return said
    for asks in ({"a": None}, {"a": "1.0.0"}, {"b": "^1.0.0", "a": ">=1"}, {"host": "1.0.0"}):
        assert answer(asks) == "unconfirmed", asks
    for asks in ({"b": None}, {"a": ">=2"}, {"other": None}, {"host": ">=2"}):
        assert answer(asks) == "fixed", asks
    # It had it nowhere before either: what is gone was another's.
    before = {kind: {f"release/worker/{project}": {"a": "1.0.0"}}}
    assert answer({"a": "1.0.0"}, f"worker/{project}") == "unconfirmed"
    assert answer({"a": "1.0.0"}, f"worker/{project}", {"missing_dependencies": before}) == "fixed"
    assert answer({"a": "1.0.0", "host": "1.0.0"}, f"worker/{project}", {"missing_dependencies": before}) == "unconfirmed"
    assert answer({"a": "1.0.0"}, f"worker/{project}", {"not_covered": {kind: [f"release/worker/{project}"]}}) == "fixed"


@pytest.mark.parametrize("asked, was_at, answer", [
    ("^1.0.0", "web/node_modules/host/node_modules/a", "unconfirmed"), ("^2.0.0", "web/node_modules/host/node_modules/a", "fixed"),
    ("^1.0.0", "api/node_modules/a", "fixed")])
def test_what_a_project_had_nowhere_for_itself_may_be_what_it_had_for_another_package(asked, was_at, answer):
    """It was packed into its scripts in both, in a version that only the copy for that package told."""
    old, new = result(["npm:a@1.0.0", "npm:b@1.0.0"], findings=[("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), result(["npm:b@1.0.0"])
    old["components"][0]["locations"] = [f"release/{was_at}/package.json"]
    for made in (old, new):
        made["components"][-1]["locations"] = [f"release/{at}/node_modules/b/package.json" for at in ("web", "api")]
        made["missing_dependencies"] = {"npm": {"release/web/package.json": {"a": asked}}}
    (said, _), = told(old, new).values()
    assert said == answer


def test_a_new_java_project_taken_for_covered_may_have_what_it_asks_for_and_was_not_found():
    """Nearly all that it asks for is there, and this is not."""
    def scan(version, at="lib/x.jar", **more):
        made = result([f"npm:a@{version}"], **more)
        made["components"][0].update(ecosystem="maven", name="org.example:a", locations=[f"release/{at}"])
        return made
    old = scan("1.0.0", findings=[("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]) | {"covered_from_elsewhere": {}, "taken_for_covered": {}}
    places = {"Java": ["release/worker/pom.xml"]}
    taken = {"covered_from_elsewhere": places, "taken_for_covered": places}
    new = scan("2.0.0") | taken
    assert set(told(old, new).values()) == {FIXED}
    for asks, answer in ({"a": None}, OPEN), ({"b": None}, FIXED):
        new["not_covered_asks"] = {"Java": {"release/worker/pom.xml": asks}}
        assert set(told(old, new).values()) == {answer}
    # It was so before the upgrade as well, or it had what it asks for from its own build.
    new["not_covered_asks"] = {"Java": {"release/worker/pom.xml": {"a": None}}}
    assert set(told(old | taken, new).values()) == {FIXED}
    assert set(told(old | {"not_covered": places}, new).values()) == {FIXED}


def delivered(*jars, unidentified=(), incomplete=None, **options):
    """``jars``: (artifact, version, where, digest); the finding is on version 1.0 of the artifact x."""
    made = result([], unidentified=unidentified, incomplete=incomplete, **options)
    for name, version, at, digest in jars:
        purl = f"pkg:maven/org.example/{name}@{version}"
        item = next((c for c in made["components"] if c["purl"] == purl), None)
        if not item:
            item = {"purl": purl, "ecosystem": "maven", "name": f"org.example:{name}", "version": version,
                    "scope": "runtime", "files": [], "locations": [], "vulnerabilities_checked": True}
            made["components"].append(item)
        item["locations"].append(at)
        item["files"].append({"filename": at.rpartition("/")[2], "sha1": digest, "locations": [at]})
    return made


def with_finding(made, purl="pkg:maven/org.example/x@1.0"):
    made["vulnerabilities"] = result([], [("CVE-2026-1", "HIGH", [])])["vulnerabilities"]
    made["vulnerabilities"]["CVE-2026-1"]["affects"] = {purl: {"fixed": []}}
    return made


@pytest.mark.parametrize("was, now, unknown, reason", [
    ("requirements.txt", "requirements.txt", 1, "files-not-looked-up"), ("requirements.txt", "requirements.txt", 0, "component-removed"),
    # A lock file or an environment gave way to a list, which has less of what is installed.
    ("poetry.lock", "requirements.txt", 1, "files-not-looked-up"), ("venv/lib/python3.11/site-packages/a-1.0.0.dist-info", "requirements.txt", 1, "files-not-looked-up"),
    # Read again, it has everything.
    ("poetry.lock", "poetry.lock", 1, "component-removed")])
def test_what_the_packages_of_a_list_bring_in_may_be_what_is_gone(was, now, unknown, reason):
    old, new = python(result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])), python(result(["npm:b@1.0.0"]))
    old["components"][0]["locations"], new["components"][0]["locations"] = [f"release/{was}"], [f"release/{now}"]
    new["summary"]["incomplete"] = {"requirements_not_looked_up": unknown} if unknown else {}
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


@pytest.mark.parametrize("was, now, beside, beside_now, reason", [
    # Another lock file has everything, and a list elsewhere was there all along.
    ("api/poetry.lock", "api/uv.lock", "tools/requirements.txt", "tools/requirements.txt", "component-removed"),
    ("api/poetry.lock", "api/uv.lock", "api/requirements.txt", "api/requirements.txt", "component-removed"),
    ("api/poetry.lock", None, "tools/requirements.txt", "tools/requirements.txt", "component-removed"),
    ("api/venv/lib/python3.11/site-packages/a-1.0.0.dist-info", None, "tools/requirements.txt", "tools/requirements.txt", "component-removed"),
    # What the lock file told is left to the list beside it, or to one that is new.
    ("api/poetry.lock", None, "api/requirements.txt", "api/requirements.txt", "files-not-looked-up"),
    ("api/poetry.lock", None, "api/requirements/prod.txt", "api/requirements/prod.txt", "files-not-looked-up"),
    ("api/poetry.lock", None, "tools/requirements.txt", "deploy/requirements.txt", "files-not-looked-up"),
    ("poetry.lock", None, "deploy/requirements.txt", "deploy/requirements.txt", "files-not-looked-up"),
    # One that was there all along, above it or elsewhere, and has more than it had.
    ("api/poetry.lock", None, "requirements.txt", "requirements.txt more", "files-not-looked-up"),
    ("api/poetry.lock", None, "deploy/requirements.txt", "deploy/requirements.txt more", "files-not-looked-up"),
    ("api/poetry.lock", "api/uv.lock", "requirements.txt", "requirements.txt more", "component-removed"),
    # It says itself that it is left open.
    ("requirements.txt", "requirements.txt", "tools/requirements.txt", "tools/requirements.txt", "files-not-looked-up")])
def test_a_list_that_was_not_looked_up_leaves_only_its_own_project_open(was, now, beside, beside_now, reason):
    old = python(result(["npm:a@1.0.0", "npm:click@8.0.0", "npm:c@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]))
    new = python(result(["npm:click@8.0.0", *(["npm:c@1.0.0"] if now else [])], incomplete={"requirements_not_looked_up": 1}))
    beside_now, _, more = beside_now.partition(" ")
    for scan, places in ((old, [was, beside, was]), (new, [beside_now, now])):
        for item, at in zip(scan["components"], places):
            item["locations"] = [f"release/{at}"]
    if more:
        new["components"].append(python(result(["npm:celery@5.0.0"]))["components"][0] | {"locations": [f"release/{beside_now}"]})
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


@pytest.mark.parametrize("was, forked_in, reason", [
    # Read again, a lock file has everything, and what is only for development does not take the place of what is not.
    ("poetry.lock", "requirements-dev.txt", "component-removed"), ("poetry.lock", "requirements.txt", "component-removed"),
    ("requirements.txt", "requirements-dev.txt", "component-removed"), ("requirements/prod.txt", "requirements/test.txt", "component-removed"),
    ("requirements.txt", "requirements.txt", "not-from-the-registry"), ("requirements.txt", "requirements-prod.txt", "not-from-the-registry"),
    ("requirements-dev.txt", "requirements-dev.txt", "not-from-the-registry"), ("requirements-dev.txt", "requirements-test.txt", "not-from-the-registry")])
@pytest.mark.parametrize("kind", ["outside_registry", "from_a_folder"])
def test_a_package_from_elsewhere_may_be_what_the_same_requirements_named(was, forked_in, reason, kind):
    old = python(result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]))
    new = python(result(["npm:b@1.0.0"])) | {kind: [{"ecosystem": "pypi", "package": "forked", "locations": [f"release/{forked_in}"]}]}
    for item in old["components"] + new["components"]:
        item["locations"] = [f"release/{was}"]
    assert told(old, new)["CVE-2026-1", "a"][1] == reason


FIRST, SECOND = "release/one.war!/WEB-INF/lib/", "release/two.war!/WEB-INF/lib/"
BESIDE = [("x", "2.0", FIRST + "x-2.0.jar", "b"), ("y", "1.0", SECOND + "y-1.0.jar", "c")]
BEFORE = [("x", "1.0", SECOND + "x-1.0.jar", "a"), *BESIDE]
NOT_READ, LOOK_ALIKE = {"incomplete": {"files_not_read": 1}}, {"unidentified": ["x-1.0-patched.jar"]}


@pytest.mark.parametrize("before, after, told_as", [
    ({}, {}, ("fixed", "version-changed")),
    ({}, NOT_READ, ("unconfirmed", "files-not-looked-up")),
    ({}, {"incomplete": {"jars_not_looked_up": 2}}, ("unconfirmed", "files-not-looked-up")),
    ({}, {"incomplete": {"licenses_not_looked_up": 2, "lockfiles_not_read": 1}}, ("fixed", "version-changed")),
    ({}, {"exclude": ["two.war"]}, ("unconfirmed", "scanned-differently")),
    ({"exclude": ["two.war"]}, {"exclude": ["two.war"]}, ("fixed", "version-changed")),
    ({}, LOOK_ALIKE, ("unconfirmed", "file-unidentified")),
    (LOOK_ALIKE, LOOK_ALIKE, ("fixed", "version-changed"))])
def test_another_version_elsewhere_does_not_speak_for_what_the_new_scan_did_not_see(before, after, told_as):
    old = with_finding(delivered(*BEFORE, **before))
    assert told(old, delivered(*BESIDE, **after)) == {("CVE-2026-1", "org.example:x"): told_as}


@pytest.mark.parametrize("after", [NOT_READ, {"exclude": ["docs"]}])
def test_an_upgrade_seen_where_the_old_version_was_is_fixed_whatever_else_was_not_read(after):
    new = delivered(("x", "2.0", FIRST + "x-2.0.jar", "b"), ("x", "2.0", SECOND + "x-2.0.jar", "b"), **after)
    assert told(with_finding(delivered(*BEFORE)), new) == {("CVE-2026-1", "org.example:x"): ("fixed", "version-changed")}


@pytest.mark.parametrize("after, reason", [
    (NOT_READ, "files-not-looked-up"), ({"exclude": ["old"]}, "scanned-differently"), ({}, "version-changed")])
def test_a_copy_that_was_beside_the_affected_one_before_does_not_show_what_became_of_it(after, reason):
    beside = ("x", "2.0", FIRST + "x-2.0.jar", "b")
    old, new = with_finding(delivered(("x", "1.0", FIRST + "x-1.0.jar", "a"), beside)), delivered(beside, **after)
    assert told(old, new)["CVE-2026-1", "org.example:x"][1] == reason
    # One replaced and one gone from sight: two were there.
    old["components"][0]["locations"].append(FIRST + "copy/x-1.0.jar")
    new = delivered(("x", "3.0", FIRST + "x-3.0.jar", "c"), beside, **after)
    assert told(old, new)["CVE-2026-1", "org.example:x"][1] == reason


def installed(*found, **options):
    """``found``: (version, where) of the npm package a, the first of them with the finding."""
    made = result([f"npm:a@{version}" for version, _ in found], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])], **options)
    for item, (_, at) in zip(made["components"], found, strict=True):
        item["locations"] = ["release/" + at]
    return made


def test_a_script_and_a_lock_file_in_one_folder_do_not_speak_for_each_other():
    old = installed(("1.0.0", "web/a.js"), ("2.0.0", "web/yarn.lock"))
    new = installed(("2.1.0", "web/yarn.lock"), scan_js=False)
    new["vulnerabilities"] = {}
    assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "scanned-differently")}


@pytest.mark.parametrize("top, top_now", [("", ""), ("app-1.0/", "app-1.1/"), ("app-1.0/", "")])
def test_a_script_under_the_name_it_had_is_told_by_its_folder_whatever_the_delivery_is_called(top, top_now):
    old = installed(("1.0.0", f"{top}web/js/main.js"))
    new = result([]) | {"unmatched_scripts": [f"release/{top_now}web/js/main.min.js"]}
    assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "file-unidentified")}
    # Any project has a main.js.
    new["unmatched_scripts"] = [f"release/{top_now}docs/js/main.min.js"]
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "component-removed")}


def test_two_versions_that_became_one_in_a_file_read_again_are_fixed_whatever_was_left_out():
    old, new = installed(("1.0.0", "web/yarn.lock"), ("1.1.0", "web/yarn.lock")), installed(("1.2.0", "web/yarn.lock"), exclude=["docs"])
    new["vulnerabilities"] = {}
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "version-changed")}
    # A lock file can be read in part, and which one was is not in the result.
    new["options"]["exclude"], new["summary"]["incomplete"] = [], {"lockfiles_not_read": 1}
    assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "files-not-looked-up")}
    # Where one took the place of the other, that is what was read of it.
    old = installed(("1.0.0", "web/yarn.lock"))
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "version-changed")}


@pytest.mark.parametrize("kind, at, name", [("scripts_not_looked_up", "lib/a-{}.jar", "maven"), ("lockfiles_not_read", "lib/a-{}.jar", "maven"),
                                            ("jars_not_looked_up", "{}/yarn.lock", "npm"), ("jars_not_looked_up", "{}/uv.lock", "pypi"),
                                            ("scripts_not_looked_up", "{}/uv.lock", "pypi")])
def test_only_what_can_hold_a_package_of_its_kind_leaves_it_open(kind, at, name):
    old, new = installed(("1.0.0", at.format("one"))), installed(("2.0.0", "moved/" + at.format("two")), incomplete={kind: 1})
    new["vulnerabilities"] = {}
    for item in old["components"] + new["components"]:
        item["ecosystem"] = name
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "version-changed")}


def test_a_file_that_is_there_unidentified_is_told_by_its_bytes_whatever_it_is_named():
    old = with_finding(delivered(("x", "1.0", FIRST + "x-1.0.jar", "a")))
    for beside in [], [("x", "2.0", FIRST + "x-2.0.jar", "b")]:
        new = delivered(*beside, unidentified=["logging.jar"])
        new["unidentified"][0]["sha1"] = "a"
        assert told(old, new) == {("CVE-2026-1", "org.example:x"): ("unconfirmed", "file-unidentified")}


@pytest.mark.parametrize("listed", ["unmatched_scripts", "bundled_scripts", "project_scripts"])
def test_a_script_that_is_there_unidentified_is_not_called_removed(listed):
    key = "CVE-2026-1", "a"
    old, new = installed(("1.0.0", "web/a-1.0.0.min.js")), result([])
    new[listed] = ["release/web/a.min.js"]
    assert told(old, new) == {key: ("unconfirmed", "file-unidentified")}
    new[listed] = ["release/static/a.js"]
    assert told(old, new) == {key: ("unconfirmed", "file-unidentified")}
    new[listed] = ["release/web/b.js"]
    assert told(old, new) == {key: ("fixed", "component-removed")}
    # Under a name that says nothing, where it was only.
    old["components"][0]["locations"] = ["release/web/main.js"]
    new[listed] = ["release/web/main.js"]
    assert told(old, new) == {key: ("unconfirmed", "file-unidentified")}
    new[listed] = ["release/other/main.js"]
    assert told(old, new) == {key: ("fixed", "component-removed")}
    # Beside another version, one that was there before says nothing.
    old, new = installed(("1.0.0", "web/a.js"), ("2.0.0", "docs/a.js")), installed(("2.0.0", "docs/a.js"))
    new["vulnerabilities"], new[listed] = {}, ["release/lib/a.js"]
    assert told(old, new) == {key: ("unconfirmed", "file-unidentified")}
    old[listed] = ["release/lib/a.js"]
    assert told(old, new) == {key: ("fixed", "version-changed")}


def test_another_file_that_pins_a_version_does_not_speak_for_one_that_no_longer_does():
    def pinned(*versions, without=()):
        made = result([f"npm:lib@{v}" for v in versions])
        for item in made["components"]:
            item.update(ecosystem="pypi", purl=item["purl"].replace("npm", "pypi"),
                        locations=[f"release/{'api' if item['version'] == '1.0' else 'job'}/requirements.txt"])
        made["unpinned_requirements"] = [{"file": f"release/{at}/requirements.txt", "requirements": ["Lib>=1"]} for at in without]
        return made
    old, key = with_finding(pinned("1.0", "2.0"), "pkg:pypi/lib@1.0"), ("CVE-2026-1", "lib")
    assert told(old, pinned("2.0", without=["api"])) == {key: ("unconfirmed", "version-not-stated")}
    assert told(old, pinned("2.0")) == {key: ("fixed", "version-changed")}
    # Nor does a project that states one now make up for one that no longer does.
    old["unpinned_requirements"] = pinned(without=["job"])["unpinned_requirements"]
    assert told(old, pinned("2.0", without=["api"])) == {key: ("unconfirmed", "version-not-stated")}
    # One that never stated a version says nothing of the one that did.
    old["unpinned_requirements"] = pinned(without=["docs"])["unpinned_requirements"]
    assert told(old, pinned("2.0", without=["docs"])) == {key: ("fixed", "version-changed")}


@pytest.mark.parametrize("kind, project, lock, installed", [
    ("npm", "package.json", "yarn.lock", "node_modules/lib/package.json"),
    ("Python", "pyproject.toml", "poetry.lock", ".venv/lib/python3.12/site-packages/lib-1.0.dist-info/METADATA")])
def test_a_lock_file_above_does_not_make_up_for_a_projects_own(kind, project, lock, installed):
    """It has all that the project asks for and is taken for the project's. Nothing says that it is."""
    def at(made, *where):
        for item, place in zip(made["components"], where, strict=True):
            item["locations"] = [f"release/{place}"]
        return made if kind == "npm" else python(made)
    key, said = ("CVE-2026-1", "lib"), {"covered_from_elsewhere": {kind: [f"release/job/{project}"]}}
    taken = {**said, "taken_for_covered": said["covered_from_elsewhere"]}
    new = at(result(["npm:lib@2.0"]), lock)
    for had in (lock, installed):
        old = at(with_finding(result(["npm:lib@1.0", "npm:lib@2.0"]), "pkg:npm/lib@1.0"), f"job/{had}", lock)
        assert told(old, new | taken) == {key: ("unconfirmed", "files-not-looked-up")}
        # Something says so, or the project is gone.
        assert told(old, new | said) == told(old, new) == {key: ("fixed", "version-changed")}
        # Its own is still there.
        assert told(old, at(result(["npm:lib@2.0"]), f"job/{had}") | taken) == {key: ("fixed", "version-changed")}


TAKEN = ("covered_from_elsewhere", "taken_for_covered")


def moved(kind, at, now, taken_before=(), taken=(), named=((), ())):
    """What is said of lib 1.0, which was in the files ``at`` and is in none of ``now``, where lib 2.0 is: in the first of
    them it was before. ``taken``: the projects taken for covered in either scan; ``named``: the files that name lib
    without a version."""
    old = with_finding(result(["npm:lib@1.0", "npm:lib@2.0"]), "pkg:npm/lib@1.0")
    new = result(["npm:lib@2.0"])
    for made, places, projects, files in ((old, [at, now[:1]], taken_before, named[0]), (new, [now], taken, named[1])):
        for item, found_at in zip(made["components"], places, strict=True):
            item["locations"] = [f"release/{place}" for place in found_at]
        made |= {told_by: {kind: [f"release/{place}" for place in projects]} for told_by in TAKEN if projects}
        made["unpinned_requirements"] = [{"file": f"release/{place}", "requirements": ["lib>=1"]} for place in files]
    ecosystem = {"npm": "npm", "Python": "pypi", "Java": "maven"}[kind]
    old, new = (json.loads(json.dumps(made).replace('"ecosystem": "npm"', f'"ecosystem": "{ecosystem}"')) for made in (old, new))
    return told(old, new)["CVE-2026-1", "lib"]


IN_VENV = "venv/lib/python3.12/site-packages/lib-1.0.dist-info/METADATA"
FIXED, OPEN = ("fixed", "version-changed"), ("unconfirmed", "files-not-looked-up")


@pytest.mark.parametrize("kind, at, taken_before, taken, answer", [
    # Its folder has another name now, or it is one below that had its packages from there.
    ("npm", "web/yarn.lock", [], ["front/package.json"], OPEN), ("npm", "web/yarn.lock", [], ["web/api/package.json"], OPEN),
    ("Python", f"job/{IN_VENV}", [], ["jobs/pyproject.toml"], OPEN),
    ("Python", f"job/{IN_VENV}", ["job/api/setup.py"], ["job/api/setup.py"], OPEN),
    ("Java", "api/target/lib/lib-1.0.jar", [], ["api/pom.xml"], OPEN), ("Java", "dist/lib-1.0.jar", [], ["api/pom.xml"], OPEN),
    # One that was taken for covered before, elsewhere, had nothing from there.
    ("npm", "web/yarn.lock", ["docs/package.json"], ["docs/package.json"], FIXED),
    ("Python", f"job/{IN_VENV}", ["docs/setup.py"], ["docs/setup.py"], FIXED),
    ("Java", "api/target/lib/lib-1.0.jar", ["api/pom.xml"], ["api/pom.xml"], FIXED)])
def test_a_project_taken_for_covered_may_be_the_one_that_lost_its_own(kind, at, taken_before, taken, answer):
    top = {"npm": "yarn.lock", "Python": "poetry.lock", "Java": "lib/lib-2.0.jar"}[kind]
    assert moved(kind, [at], [top], taken_before, taken) == answer
    # What had it is still read, without it.
    beside = {"npm": at, "Python": at.replace("1.0", "2.0"), "Java": at.replace("1.0", "2.0")}[kind]
    assert moved(kind, [at], [top, beside], taken_before, taken) == FIXED


@pytest.mark.parametrize("kind, was, now, project", [
    ("npm", "web/package-lock.json", "web/yarn.lock", "web/ui/package.json"), ("Python", "web/requirements.txt", "web/uv.lock", "web/job/pyproject.toml")])
def test_a_project_taken_for_covered_as_before_does_not_keep_what_the_lock_file_above_it_had(kind, was, now, project):
    """That gave way to another tool's, which has all that the project asks for as well."""
    def scan(*components, taken):
        made = result([name for name, _ in components])
        for item, (_, at) in zip(made["components"], components, strict=True):
            item["locations"] = [f"release/{at}"]
        made |= {told_by: {kind: [f"release/{project}"]} for told_by in TAKEN if taken}
        return made if kind == "npm" else python(made)
    beside = "web/" + ("dev/package-lock.json" if kind == "npm" else "dev-requirements.txt")

    def answer(*places, taken_before=True, **before):
        old = scan(("npm:lib@1.0", was), ("npm:b@1.0", beside), taken=taken_before)
        old = with_finding(old, f"pkg:{'npm' if kind == 'npm' else 'pypi'}/lib@1.0") | before
        return told(old, scan(*((f"npm:b@1.{n}", at) for n, at in enumerate(places)), taken=True))["CVE-2026-1", "lib"]
    assert answer(beside, now) == ("fixed", "component-removed")
    assert answer(beside, now, taken_before=False) == OPEN
    # It had nothing of its own then either.
    assert answer(beside, now, taken_before=False, not_covered={kind: [f"release/{project}"]}) == ("fixed", "component-removed")
    # Nothing took its place: the other was there before.
    assert answer(beside) == answer(beside, "api/" + now) == OPEN


def test_a_project_that_still_names_a_package_without_a_version_may_still_have_it():
    """Its environment, which had told the version, did not come this time."""
    was, elsewhere = [f"job/{IN_VENV}"], ["api/requirements.txt"]
    asks = ["job/requirements.txt"]
    for listed in (asks, ["job/requirements/base.txt"]):
        assert moved("Python", was, elsewhere, named=(listed, listed)) == ("unconfirmed", "version-not-stated")
    assert moved("Python", was, elsewhere, named=(asks, [])) == FIXED
    assert moved("Python", was, elsewhere, named=(["docs/requirements.txt"], ["docs/requirements.txt"])) == FIXED
    assert moved("Python", was, [*elsewhere, was[0].replace("1.0", "2.0")], named=(asks, asks)) == FIXED


def test_the_version_in_one_file_of_a_project_does_not_speak_for_another_that_states_none():
    prod, dev, more = "job/requirements/prod.txt", "job/requirements/dev.txt", "job/requirements/more.txt"
    # The environment that had what the one asks for did not come; the other was there before.
    old = python(with_finding(result(["npm:lib@1.0", "npm:lib@2.0"]), "pkg:npm/lib@1.0"))
    new = python(result(["npm:lib@2.0"]))
    old["components"][0]["locations"], old["components"][1]["locations"] = [f"release/job/{IN_VENV}"], [f"release/{dev}"]
    new["components"][0]["locations"] = [f"release/{dev}"]
    unpinned = {"unpinned_requirements": [{"file": f"release/{prod}", "requirements": ["lib>=1"]}]}
    assert told(old | unpinned, new | unpinned) == {("CVE-2026-1", "lib"): ("unconfirmed", "version-not-stated")}
    # It stated a version, and does not now; one that did not either is gone.
    old["components"][0]["locations"] = [f"release/{prod}"]
    old["unpinned_requirements"] = [{"file": f"release/{more}", "requirements": ["lib>=1"]}]
    assert told(old, new | unpinned) == {("CVE-2026-1", "lib"): ("unconfirmed", "version-not-stated")}
    # What it asks for is compiled into another file now.
    new["components"][0]["locations"] = [f"release/{dev}", "release/job/requirements.txt"]
    old["components"][0]["locations"] = ["release/job/requirements/all.txt"]
    assert told(old | unpinned, new | unpinned) == {("CVE-2026-1", "lib"): ("fixed", "version-changed")}


def test_what_was_deleted_does_not_make_up_for_what_is_there_under_a_new_name():
    """One service upgraded, another moved and does not pin the package any more, and one that never did is gone."""
    def pinned(versions, without):
        made = result([f"npm:lib@{version}" for version in versions])
        for item in made["components"]:
            item.update(ecosystem="pypi", purl=item["purl"].replace("npm", "pypi"), locations=[f"release/{at}/requirements.txt" for at in versions[item["version"]]])
        made["unpinned_requirements"] = [{"file": f"release/{at}/requirements.txt", "requirements": ["lib"]} for at in without]
        return made
    old = with_finding(pinned({"1.0": ["one", "two"]}, ["legacy"]), "pkg:pypi/lib@1.0")
    assert told(old, pinned({"2.0": ["one"]}, ["moved"])) == {("CVE-2026-1", "lib"): ("unconfirmed", "version-not-stated")}
    # Every copy is accounted for: the one without a version is the one that never had one.
    assert told(old, pinned({"2.0": ["one", "two"]}, ["moved"])) == {("CVE-2026-1", "lib"): ("fixed", "version-changed")}


@pytest.mark.parametrize("beside", [[], ["npm:a@2.0.0"]])
def test_a_package_that_now_comes_from_a_repository_is_not_called_removed(beside):
    old = result(["npm:a@1.0.0", *beside], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])])
    new = result(beside)
    new["outside_registry"] = [{"ecosystem": "npm", "package": "a", "version": "1.0.0", "locations": ["release/yarn.lock"]}]
    assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "not-from-the-registry")}
    # Another project had it from there before: that says nothing of the one that is gone, unless there is one more now.
    old["outside_registry"] = [{"ecosystem": "npm", "package": "a", "version": "1.0.0", "locations": ["release/other/yarn.lock"]}]
    new["outside_registry"][0]["locations"] = ["release/other/yarn.lock", "release/yarn.lock"]
    assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "not-from-the-registry")}
    new["outside_registry"] = old["outside_registry"]
    assert told(old, new) == {("CVE-2026-1", "a"): ("fixed", "version-changed") if beside else
                              ("unconfirmed", "not-from-the-registry")}
    if beside:
        # One project went back to the registry, and the one with the finding away from it.
        old["components"][0]["locations"] = ["release/web/yarn.lock"]
        new["outside_registry"] = [{**old["outside_registry"][0], "locations": ["release/web/yarn.lock"]}]
        assert told(old, new) == {("CVE-2026-1", "a"): ("unconfirmed", "not-from-the-registry")}
    # Another ecosystem's package of that name is another package.
    new["outside_registry"][0]["ecosystem"] = "pypi"
    assert told(old, new)["CVE-2026-1", "a"][0] == "fixed"


def test_a_file_that_is_still_delivered_under_another_name_is_not_called_fixed():
    # The scans were made by different versions of binwitness, or with other data.
    old, new = with_finding(delivered(("x", "1.0", FIRST + "x-1.0.jar", "a"))), delivered(("z", "1.0", FIRST + "x-1.0.jar", "a"))
    key, renamed = ("CVE-2026-1", "org.example:x"), ("CVE-2026-1", "org.example:z")
    assert told(old, new) == {key: ("no-longer-reported", "identified-differently")}
    assert told(old, with_finding(new, "pkg:maven/org.example/z@1.0")) == {
        key: ("no-longer-reported", "identified-differently"), renamed: ("new", "identified-differently")}
    # Beside another version of it, too.
    both = delivered(("z", "1.0", FIRST + "x-1.0.jar", "a"), ("x", "2.0", FIRST + "x-2.0.jar", "b"))
    assert told(old, both) == {key: ("no-longer-reported", "identified-differently")}


def test_projects_covered_by_one_of_the_scans_only_are_named():
    _, notes = retest(["release/admin/package.json", "release/docs/package.json"],
                      ["release/docs/package.json", "release/web/package.json"])
    assert [note for note in notes if "cover" in note] == [
        "not covered by the new scan, and not named as such by the old one: npm: release/web/package.json; what they ask "
        "for is not in the new result, so a component of theirs that is gone may still be there",
        "not covered by the old scan, and not named as such by the new one: npm: release/admin/package.json; what the "
        "new scan finds there may have been there before"]
    assert retest(["release/admin/package.json"], ["release/admin/package.json"])[1] == []
    old, new = result([]), result([])
    new["not_covered"] = {"Python": ["release/a/pyproject.toml", "release/a/setup.py"]}
    assert "Python: release/a/pyproject.toml; " in compare_results(old, new)["notes"][0]
    # One of several folders is not a folder around everything.
    assert "npm: a/copy/admin/package.json, a/other/package.json; " in retest(
        ["a/admin/package.json"], ["a/copy/admin/package.json", "a/other/package.json"], "a/x/package-lock.json",
        (["a"], ["a"]))[1][0]


def test_a_note_names_the_first_projects_of_every_ecosystem():
    old, new = result([]), result([])
    new["not_covered"] = {"Go": ["release/go.mod"], "npm": [f"release/{n}/package.json" for n in "abcde"]}
    note, = compare_results(old, new)["notes"]
    assert "Go: release/go.mod; npm: release/a/package.json, release/b/package.json, release/c/package.json and 2 more; " in note


@pytest.mark.parametrize("before, after, reason", [
    ({}, {"exclude": ["*/lib/*"]}, "scanned-differently"), ({"scan_js": True}, {"scan_js": False}, "scanned-differently"),
    ({"scan_js": False}, {"scan_js": False}, "component-removed"), ({"scan_js": False}, {}, "component-removed"),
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


GHSA = {"aliases": ["GHSA-aaaa-bbbb-cccc"]}


@pytest.mark.parametrize("before, now, expected", [
    # Another CVE of the same advisory is another flaw.
    ({"CVE-2026-2": GHSA}, {"CVE-2026-2": GHSA, "CVE-2026-3": GHSA}, {"CVE-2026-2": "remaining", "CVE-2026-3": "new"}),
    ({"CVE-2026-2": GHSA}, {"CVE-2026-2": GHSA, "CVE-2026-1": GHSA}, {"CVE-2026-2": "remaining", "CVE-2026-1": "new"}),
    ({"CVE-2026-2": {"aliases": ["CVE-2026-3", "GHSA-aaaa-bbbb-cccc"]}}, {"CVE-2026-2": GHSA, "CVE-2026-3": GHSA},
     {"CVE-2026-2": "remaining", "CVE-2026-3": "new"}),
    # In place of the first as well, unless one is said to be the other.
    ({"CVE-2026-2": GHSA}, {"CVE-2026-3": GHSA}, {"CVE-2026-2": "no-longer-reported", "CVE-2026-3": "new"}),
    ({"CVE-2026-2": GHSA}, {"CVE-2026-1": {"aliases": ["CVE-2026-2", "GHSA-aaaa-bbbb-cccc"]}}, {"CVE-2026-1": "remaining"}),
    ({"CVE-2026-2": {"aliases": ["CVE-2026-3", "GHSA-aaaa-bbbb-cccc"]}}, {"CVE-2026-3": GHSA}, {"CVE-2026-3": "remaining"}),
    # What was told apart, and is one of them now, is that one.
    ({"CVE-2026-2": {"aliases": ["CVE-2026-3", "GHSA-aaaa-bbbb-cccc"]}, "CVE-2026-3": GHSA}, {"CVE-2026-3": GHSA},
     {"CVE-2026-2": "no-longer-reported", "CVE-2026-3": "remaining"}),
    ({"CVE-2026-2": GHSA, "CVE-2026-3": GHSA}, {"CVE-2026-2": {"aliases": ["CVE-2026-3", "GHSA-aaaa-bbbb-cccc"]}}, {"CVE-2026-2": "remaining"}),
    # One advisory without a CVE that has two now was about both.
    ({"GHSA-aaaa-bbbb-cccc": {}}, {"CVE-2026-2": GHSA, "CVE-2026-3": GHSA}, {"CVE-2026-2": "remaining", "CVE-2026-3": "remaining"}),
    ({"PYSEC-1": {}}, {"CVE-2026-2": {"aliases": ["GHSA-aaaa-bbbb-cccc", "PYSEC-1"]}, "CVE-2026-3": GHSA},
     {"CVE-2026-2": "remaining", "CVE-2026-3": "new"})])
def test_findings_that_share_an_advisory_are_each_told(before, now, expected):
    old, new = (result(["npm:a@1.0.0"], [(key, "HIGH", ["npm:a@1.0.0"], more) for key, more in found.items()]) for found in (before, now))
    assert {f["id"]: f["status"] for f in compare_results(old, new)["findings"]} == expected
    assert {f["id"] for f in compare_results(old, new)["findings"]} >= now.keys()


def test_another_cve_of_the_same_advisory_on_another_package_is_not_the_finding():
    old = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-2", "HIGH", ["npm:a@1.0.0", "npm:b@1.0.0"], GHSA)])
    new = result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-2", "HIGH", ["npm:b@1.0.0"], GHSA), ("CVE-2026-3", "HIGH", ["npm:a@1.0.0"], GHSA)])
    assert told(old, new) == {("CVE-2026-2", "a"): ("no-longer-reported", "same-version"), ("CVE-2026-2", "b"): ("remaining", "same-version"),
                              ("CVE-2026-3", "a"): ("new", "advisory-data-changed")}
    # An advisory without a CVE is followed package by package.
    old["vulnerabilities"] = result([], [("GHSA-aaaa-bbbb-cccc", "HIGH", ["npm:a@1.0.0", "npm:b@1.0.0"])])["vulnerabilities"]
    new["vulnerabilities"] = result([], [("GHSA-aaaa-bbbb-cccc", "HIGH", ["npm:b@1.0.0"]), ("CVE-2026-3", "HIGH", ["npm:a@1.0.0"], GHSA)])["vulnerabilities"]
    assert told(old, new) == {("CVE-2026-3", "a"): ("remaining", "same-version"), ("GHSA-aaaa-bbbb-cccc", "b"): ("remaining", "same-version")}


def test_a_finding_that_is_still_there_says_what_the_old_scan_said_of_it():
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "MEDIUM", ["npm:a@1.0.0"])])
    new = result(["npm:a@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"], {"kev_date_added": "2026-05-01"}), ("CVE-2026-2", "LOW", ["npm:a@1.0.0"])])
    was = {f["id"]: (f["old_severity"], f["old_known_exploited_since"]) for f in compare_results(old, new)["findings"]}
    assert was == {"CVE-2026-1": ("MEDIUM", None), "CVE-2026-2": (None, None)}
    # Of two that are one now, the worse: that one was told of too.
    old = result(["npm:a@1.0.0"], [("CVE-2026-1", "MEDIUM", ["npm:a@1.0.0"]), ("PYSEC-1", "HIGH", ["npm:a@1.0.0"], {"kev_date_added": "2026-01-01"})])
    new["vulnerabilities"]["CVE-2026-1"]["aliases"] = ["PYSEC-1"]
    row, _ = sorted(compare_results(old, new)["findings"], key=lambda f: f["id"])
    assert (row["old_severity"], row["old_known_exploited_since"]) == ("HIGH", "2026-01-01")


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
    # The advisory was taken back from a component that is there as before: that it is told of another is nothing left in the delivery.
    moved = compare_results(old, result(["npm:a@1.0.0", "npm:a-next@1.0.0"], [("CVE-2026-1", "HIGH", ["npm:a-next@1.0.0"])]))
    assert {(f["package"], f["status"], len(f["same_vulnerability_in"])) for f in moved["findings"]} == {("a", "no-longer-reported", 1), ("a-next", "new", 0)}
    assert "in another package" not in render(moved)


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
    assert [line for line in lines if line.startswith("fixed")] == ["fixed        1: low 1 (component removed 1), each a vulnerability in a package"]
    assert [line for line in lines if line.startswith("remaining")] == ["remaining    1: critical 1 (same version 1), each a vulnerability in a package"]
    assert [line for line in lines if line.startswith("new")][-1] == "new          1: high 1 (new component 1), each a vulnerability in a package"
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


def split_off(kind, lock, versions, **more):
    """What ``lock`` lists of a delivery whose other project, of ``kind``, may ask for a or for what brings it."""
    made = result([f"npm:a@{version}" for version in versions] + ["npm:host@1.0.0", "npm:other@1.0.0"], **more)
    for item in made["components"]:
        item.update(ecosystem=kind, locations=[f"release/{lock}"])
    for item in made["components"][:len(versions)]:
        item["introduced_by"] = brought_by(f"release/{lock}", "host@1.0.0", f"a@{item['version']}")
    return made


FLAW = [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]


@pytest.mark.parametrize("before_in", ["not_covered_asks", "missing_dependencies"])
@pytest.mark.parametrize("now_in", ["not_covered_asks", "missing_dependencies"])
@pytest.mark.parametrize("before, now, answer", [
    ({"b": "^1.0.0"}, {"b": "^1.0.0", "a": "^1.0.0"}, OPEN), ({"b": "^1.0.0"}, {"b": "^1.0.0", "host": "^1.0.0"}, OPEN),
    ({"a": "^2.0.0"}, {"a": "^1.0.0"}, OPEN), ({"a": "^2.0.0"}, {"a": None}, OPEN), ({"a": "^2.0.0"}, {"a": ">=1"}, OPEN),
    ({"a": "^1.0.0"}, {"a": "^1.0.0"}, FIXED), ({"a": "^1.0.0"}, {"a": "1.0.0"}, FIXED), ({"a": None}, {"a": "^1.0.0"}, OPEN), ({"a": None}, {"a": None}, FIXED),
    ({"a": "^1.0.0"}, {"a": "^2.0.0"}, FIXED), ({"b": "^1.0.0"}, {"b": "^2.0.0"}, FIXED), ({}, {"other": None}, FIXED)])
def test_a_project_that_was_not_covered_before_may_ask_for_more_now(before, now, before_in, now_in, answer):
    """What it asked for then is no news, and what it did not is: a tool in a repository that never had a lock file."""
    old, new = split_off("npm", "api/package-lock.json", ["1.0.0"], findings=FLAW), split_off("npm", "api/package-lock.json", ["2.0.0"])
    at = "release/web/package.json"
    for made, asks, told_in in ((old, before, before_in), (new, now, now_in)):
        made[told_in] = {"npm": {at: asks}}
        made.setdefault("not_covered_asks", {})
        if told_in == "not_covered_asks":
            made["not_covered"] = {"npm": [at]}
        else:
            # It has a lock file now, or had one, which does not have these.
            made["components"].append({**made["components"][-1], "purl": "pkg:npm/own@1.0.0", "name": "own", "locations": ["release/web/package-lock.json"]})
    assert set(told(old, new).values()) == {answer}
    if before_in == "not_covered_asks":
        # A result of a version before 1.9.0 does not tell what it asked for.
        del old["not_covered_asks"]
        assert set(told(old, new).values()) == {FIXED}


@pytest.mark.parametrize("before, now, answer", [
    ([], ["host>=1.0,<2.0"], OPEN), ([], ["host"], OPEN), ([], ["host[fast]~=1.0 ; python_version > '3.8'"], OPEN), ([], ["host>=2.0"], FIXED),
    ([], ["other>=1.0"], FIXED), (["host>=1.0"], ["host>=1.0"], FIXED), (["host>=1.1"], ["host>=1.0"], OPEN),
    (["host>=1.0"], ["host>=1.0,<2.0"], FIXED)])
def test_a_requirement_without_a_version_may_bring_what_the_package_brought(before, now, answer):
    old, new = split_off("pypi", "api/uv.lock", ["1.0.0"], findings=FLAW), split_off("pypi", "api/uv.lock", ["2.0.0"])
    for made, stated in ((old, before), (new, now)):
        made["unpinned_requirements"] = [{"file": "release/job/requirements.txt", "requirements": ["six>=1", *stated]}]
    assert set(told(old, new).values()) == {answer}
    # The same file says which version of the other it gets with it.
    new["components"].append({**new["components"][0], "locations": ["release/job/requirements.txt"]})
    assert set(told(old, new).values()) == {FIXED}


@pytest.mark.parametrize("before, now, reason", [
    (["a>=2.0"], ["a>=1.0,<2.0"], "version-not-stated"), (["a>=2.0"], ["a"], "version-not-stated"), (["a>=2.0"], ["a>=2.1"], "version-changed"),
    (["a>=1.0"], ["a>=1.0,<2.0"], "version-changed"), (["a>=1.0"], ["a"], "version-changed")])
def test_a_requirement_that_takes_the_old_version_now_may_have_it(before, now, reason):
    old, new = split_off("pypi", "api/uv.lock", ["1.0.0"], findings=FLAW), split_off("pypi", "api/uv.lock", ["2.0.0"])
    for made, stated in ((old, before), (new, now)):
        made["unpinned_requirements"] = [{"file": "release/job/requirements.txt", "requirements": stated}]
    assert set(told(old, new).values()) == {("fixed" if reason == "version-changed" else "unconfirmed", reason)}


@pytest.mark.parametrize("listed, answer", [
    ({"host": "1.0.0"}, OPEN), ({"top": "1.0.0"}, OPEN), ({"far": "1.0.0"}, OPEN), ({"far": "2.0.0"}, FIXED), ({"host": "2.0.0"}, FIXED),
    # What is nearer to it says which one it gets.
    ({"top": "1.0.0", "host": "2.0.0"}, FIXED), ({"far": "1.0.0", "host": "2.0.0"}, FIXED), ({"far": "1.0.0", "a": "2.0.0"}, FIXED), ({"other": "1.0.0"}, FIXED)])
@pytest.mark.parametrize("when", [{}, {"when": "sys_platform == 'linux'"}])
def test_what_brought_the_package_brings_it_still_where_only_that_is_listed(listed, answer, when):
    old, new = split_off("pypi", "api/uv.lock", ["1.0.0"], findings=FLAW), split_off("pypi", "api/uv.lock", ["2.0.0"])
    came, = old["components"][0]["introduced_by"] = brought_by("release/api/uv.lock", "top@1.0.0", "host@1.0.0", "a@1.0.0")
    came["required_by"][0] |= when
    came |= {"paths_total": 14, "through": ["far@1.0.0"]}
    new["components"] = new["components"][:1] + [
        {**new["components"][0], "name": name, "version": version, "purl": f"pkg:pypi/{name}@{version}", "introduced_by": [],
         "locations": ["release/job/requirements.txt"]} for name, version in listed.items()]
    assert set(told(old, new).values()) == {(answer[0], "version-not-stated") if answer == OPEN else FIXED}


def test_a_package_from_a_repository_may_bring_what_that_of_the_registry_brought():
    old, new = split_off("pypi", "api/uv.lock", ["1.0.0"], findings=FLAW), split_off("pypi", "api/uv.lock", ["2.0.0"])
    listed = {"ecosystem": "pypi", "package": "host", "version": None, "locations": ["release/job/requirements.txt"]}
    new["outside_registry"] = [listed]
    assert set(told(old, new).values()) == {OPEN}
    assert set(told(old, new | {"outside_registry": [listed | {"package": "other"}]}).values()) == {FIXED}
    assert set(told(old | {"outside_registry": [listed]}, new).values()) == {FIXED}
    # A lock file has all that it brings.
    assert set(told(old, new | {"outside_registry": [listed | {"locations": ["release/job/uv.lock"]}]}).values()) == {FIXED}


def test_requirements_files_that_are_installed_together_may_bring_what_is_in_the_other():
    """requirements/production.txt takes in base.txt with -r."""
    def scan(version, base, production, **more):
        made = result([f"npm:a@{version}", "npm:host@1.0.0"], **more)
        for item in made["components"]:
            here, there = (base, production) if item["name"] == "a" else (production, base)
            item.update(ecosystem="pypi", locations=[f"release/{here}"], introduced_by=[
                {"lockfile": f"release/{here}", "installed_with": [f"release/{there}"], "direct": None, "required_by": [], "paths": [], "paths_total": 0,
                 "requirements_unknown": 2}])
        return made
    for places in (("api/requirements/base.txt", "api/requirements/production.txt"), ("common.txt", "api/requirements.txt")):
        for where in (places, places[::-1]):
            old, new = scan("1.0.0", *where, findings=FLAW) | {"covered_from_elsewhere": {}}, scan("2.0.0", *where)
            new["not_covered"] = {"Python": ["release/job/pyproject.toml"]}
            for wanted, answer in ((">=1.0,<2.0", OPEN), (">=2.0", FIXED)):
                new["not_covered_asks"] = {"Python": {"release/job/pyproject.toml": {"host": wanted}}}
                assert set(told(old, new).values()) == {answer}, (where, wanted)


def test_the_lock_file_in_a_node_modules_tells_what_brings_the_packages_in_it():
    at = "release/api/node_modules/{}"

    def scan(version, **more):
        made = split_off("npm", "x", [version], **more)
        for item in made["components"]:
            item["locations"] = [at.format(".package-lock.json"), at.format(f"{item['name']}/package.json")]
        made["components"][0]["introduced_by"] = brought_by(at.format(".package-lock.json"), "host@1.0.0", f"a@{version}")
        return made
    old, new = scan("1.0.0", findings=FLAW), scan("2.0.0")
    new["not_covered"] = {"npm": ["release/tools/package.json"]}
    for name, answer in (("other", FIXED), ("host", OPEN)):
        new["not_covered_asks"] = {"npm": {"release/tools/package.json": {name: "^1.0.0"}}}
        assert set(told(old, new).values()) == {answer}, name


@pytest.mark.parametrize("was, now, tells, answer", [
    # A jar with others packed into it, which no longer says what these are.
    ("tools/app-all.jar", "tools/app-all.jar", [], OPEN), ("tools-1.0/app-1.0.jar", "tools-1.1/app-1.1.jar", [], OPEN),
    # It says what is in it, or it is another.
    ("tools/app-all.jar", "tools/app-all.jar", ["org.example:b:1.0"], FIXED), ("tools/app-all.jar", "tools/other.jar", [], FIXED),
    ("tools/app-all.jar", "docs/app-all.jar", [], FIXED)])
def test_a_jar_that_had_the_package_and_is_no_longer_identified_may_have_any_version_of_it(was, now, tells, answer):
    old, new = result(["npm:a@1.0.0", "npm:a@2.0.0"], FLAW), result(["npm:a@2.0.0"])
    for made, places in ((old, ["lib/a-1.0.0.jar", was]), (new, ["lib/a-2.0.0.jar"])):
        for item, at in zip(made["components"], places, strict=True):
            item.update(ecosystem="maven", locations=[f"release/{at}"])
    old["unidentified"] = [{"filename": posixpath.basename(was), "sha1": "1", "locations": [f"release/{was}"], "embedded_coordinates": ["a:2.0.0"]}]
    new["unidentified"] = [{"filename": posixpath.basename(now), "sha1": "2", "locations": [f"release/{now}"], "embedded_coordinates": tells}]
    assert set(told(old, new).values()) == {(answer[0], "file-unidentified") if answer == OPEN else FIXED}
    # What is known to be in it now is told.
    new["components"][0]["locations"].append(f"release/{now}")
    assert set(told(old, new).values()) == {FIXED}


@pytest.mark.parametrize("now, answer", [("web/js/main.min.js", OPEN), ("docs/js/main.js", FIXED)])
def test_a_script_that_was_the_package_and_is_no_longer_identified_may_be_any_version_of_it(now, answer):
    old = installed(("1.0.0", "lib/a.js"), ("2.0.0", "web/js/main.js"))
    new = installed(("2.0.0", "lib/a.js")) | {"unmatched_scripts": [f"release/{now}"], "vulnerabilities": {}}
    assert told(old, new)["CVE-2026-1", "a"] == ((answer[0], "file-unidentified") if answer == OPEN else FIXED)


@pytest.mark.parametrize("ecosystem, unread, answer", [
    ("npm", "docs-2.0/yarn.lock", OPEN), ("npm", "docs-2.0/package-lock.json", OPEN), ("npm", "docs-2.0/poetry.lock", FIXED),
    ("pypi", "docs-2.0/poetry.lock", OPEN), ("pypi", "docs-2.0/requirements.txt", OPEN), ("pypi", "docs-2.0/yarn.lock", FIXED),
    ("maven", "docs-2.0/yarn.lock", FIXED), ("maven", "docs-2.0/requirements.txt", FIXED)])
def test_a_lock_file_that_only_the_new_scan_could_not_read_may_have_any_package(ecosystem, unread, answer):
    old, new = result(["npm:a@1.0.0"], FLAW), result(["npm:a@2.0.0"])
    for made in (old, new):
        made["components"][0].update(ecosystem=ecosystem, locations=["release/web/" + {
            "npm": "package-lock.json", "pypi": "poetry.lock", "maven": "a.jar"}[ecosystem]])
    new["not_read"] = [f"release/{unread}"]
    assert set(told(old, new).values()) == {answer}
    # Neither scan could.
    old["not_read"] = [f"release/{unread.replace('2.0', '1.0')}"]
    old["summary"]["incomplete"] = new["summary"]["incomplete"] = {"lockfiles_not_read": 1}
    assert set(told(old, new).values()) == {FIXED}
    # The project says what it asks for.
    old["not_read"] = []
    for asks, then in (({"b": "^1.0.0"}, FIXED), ({"a": "<2"}, answer)):
        manifest = {"npm": "package.json", "pypi": "pyproject.toml"}.get(ecosystem, "pom.xml")
        new["not_covered_asks"] = {{"npm": "npm", "pypi": "Python", "maven": "Java"}[ecosystem]: {f"release/docs-2.0/{manifest}": asks}}
        if ecosystem != "maven" and answer == OPEN:
            assert set(told(old, new).values()) == {then}, asks
    # What another part of it asks for is of another ecosystem.
    if answer == OPEN:
        for kind, manifest in (("npm", "package.json"), ("Python", "pyproject.toml"), ("Java", "pom.xml")):
            if kind != {"npm": "npm", "pypi": "Python"}[ecosystem]:
                new["not_covered_asks"] = {kind: {f"release/docs-2.0/api/{manifest}": {"b": "^1.0.0"}}}
                assert set(told(old, new).values()) == {OPEN}, kind


def test_a_new_archive_that_was_read_in_part_may_hold_the_old_version():
    """Of a jar with libraries in it, what it is itself was read, and one of the libraries could not be."""
    old, new = result(["npm:a@1.0.0"], FLAW), result(["npm:a@2.0.0", "npm:plugin@1.0.0"])
    for made, places in ((old, ["a-1.0.0.jar"]), (new, ["a-2.0.0.jar", "plugin.jar"])):
        for item, at in zip(made["components"], places, strict=True):
            item.update(ecosystem="maven", locations=[f"release/lib/{at}"])
    new["not_read"] = ["release/lib/plugin.jar"]
    assert set(told(old, new).values()) == {OPEN}
    new["not_read"] = ["release/lib/a-2.0.0.jar"]
    assert set(told(old, new).values()) == {FIXED}
    # Neither scan could read it.
    new["not_read"], old["not_read"] = ["release/lib/plugin.jar"], ["release/lib/plugin.jar"]
    new["summary"]["incomplete"] = old["summary"]["incomplete"] = {"files_not_read": 1}
    assert set(told(old, new).values()) == {FIXED}


@pytest.mark.parametrize("ecosystem, was", [("npm", "web/yarn.lock"), ("pypi", "api/requirements.txt"), ("pypi", "api/poetry.lock"), ("maven", "lib/a.jar")])
@pytest.mark.parametrize("unread, counted, leaves_open", [
    ("test/team.rar", "files_not_read", {"npm", "pypi", "maven"}), ("test/poetry.lock", "lockfiles_not_read", {"pypi"}),
    ("test/package-lock.json", "lockfiles_not_read", {"npm"}), ("lib/broken.jar", "files_not_read", {"npm", "pypi", "maven"})])
def test_a_file_that_neither_scan_could_read_does_not_leave_open_what_is_removed(ecosystem, was, unread, counted, leaves_open):
    old, new = result(["npm:a@1.0.0", "npm:b@1.0.0"], FLAW), result(["npm:b@1.0.0"])
    for made in (old, new):
        made["summary"]["incomplete"] = {counted: 1}
        made["not_read"] = [f"release/{unread}"]
        for item in made["components"]:
            item.update(ecosystem=ecosystem, locations=[f"release/{was.replace('a.jar', item['name'] + '.jar')}"])
    assert told(old, new)["CVE-2026-1", "a"] == ("fixed", "component-removed")
    # Only the new one could not, or the old one does not tell what it could not read.
    for was_told in ([], None):
        old["not_read"] = was_told
        if was_told is None:
            del old["not_read"]
        assert told(old, new)["CVE-2026-1", "a"] == (("unconfirmed", "files-not-looked-up") if ecosystem in leaves_open else ("fixed", "component-removed"))
    # Nor does the new one: any may be of what is gone.
    del new["not_read"]
    assert told(old, new)["CVE-2026-1", "a"][0] == ("fixed" if ecosystem == "maven" and counted == "lockfiles_not_read" else "unconfirmed")


@pytest.mark.parametrize("host, a, answer", [
    ("1.0.0", [], "unconfirmed"), ("1.1.0", [], "fixed"), (None, [], "fixed"), ("1.0.0", ["2.0.0"], "fixed")])
@pytest.mark.parametrize("was_in", ["requirements.txt", "poetry.lock"])
def test_a_package_that_what_is_still_required_brings_is_not_gone_with_its_line(was_in, host, a, answer):
    """The file of requirements names the one that brings it, in the version that brought it, and does not say in which one
    it gets the other now."""
    old, new = split_off("pypi", was_in, ["1.0.0"], findings=FLAW), split_off("pypi", "requirements.txt", a)
    new["components"] = [item for item in new["components"] if item["name"] != "host" or host]
    for item in new["components"]:
        if item["name"] == "host":
            item.update(version=host, purl=f"pkg:npm/host@{host}")
    (said, reason), = told(old, new).values()
    assert (said, reason) == (answer, "version-not-stated" if answer == "unconfirmed" else "version-changed" if a else "component-removed")
    # An environment, or a lock file, has all that there is.
    for whole in ("poetry.lock", "venv/lib/python3.12/site-packages/x/METADATA"):
        for item in new["components"]:
            item["locations"] = [f"release/{whole}"]
        assert told(old, new)["CVE-2026-1", "a"][0] == "fixed"


def with_candidates(scan, *candidates, checked=True):
    """``candidates``: (id, severity, [components], date in KEV)."""
    scan["summary"]["candidates"] = {"checked": checked}
    scan["candidates"] = {id_: {"id": id_, "severity": severity, "kev_date_added": known, "description": f"flaw {id_}",
                                "affects": {"pkg:npm/" + one.removeprefix("npm:"): {} for one in affected}}
                          for id_, severity, affected, known in candidates}
    return scan


def test_candidates_are_compared_apart_from_the_findings(tmp_path):
    old = with_candidates(result(["npm:a@1.0.0", "npm:b@1.0.0"], [("CVE-2026-4", "HIGH", ["npm:a@1.0.0"])]),
                          ("CVE-2026-1", "HIGH", ["npm:a@1.0.0"], None), ("CVE-2026-2", "LOW", ["npm:b@1.0.0"], None))
    new = with_candidates(result(["npm:a@1.1.0", "npm:b@1.0.0"]),
                          ("CVE-2026-1", "HIGH", ["npm:a@1.1.0", "npm:b@1.0.0"], None), ("CVE-2026-3", "CRITICAL", ["npm:a@1.1.0"], ""),
                          ("CVE-2026-4", "HIGH", ["npm:a@1.1.0"], None))
    compared = compare_results(old, new)
    assert [f["id"] for f in compared["findings"]] == ["CVE-2026-4"]
    told = compared["candidates"]
    assert (told["compared"], told["summary"]) == (True, {"new": 3, "remaining": 1, "gone": 1})
    assert [(row["id"], row["package"], row["old_versions"], row["new_versions"], row["known_exploited_since"], row["a_finding_before"])
            for row in told["new"]] == [
        ("CVE-2026-3", "a", ["1.0.0"], ["1.1.0"], "", False), ("CVE-2026-4", "a", ["1.0.0"], ["1.1.0"], None, True),
        ("CVE-2026-1", "b", ["1.0.0"], ["1.0.0"], None, False)]
    lines = comparison.render(compared).splitlines()
    at = next(n for n, line in enumerate(lines) if line.startswith("candidates "))
    assert lines[at] == "candidates   3 new, 1 remaining, 1 gone: NVD candidates, not counted above"
    assert lines[at + 1].split() == ["critical", "CVE-2026-3", "a", "1.1.0", "KEV"]
    comparison.write(compared, tmp_path)
    with (tmp_path / "comparison.csv").open(encoding="utf-8-sig", newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if row["status"] == "new NVD candidate"]
    assert [(row["id"], row["old versions"], row["new versions"]) for row in rows] == [
        ("CVE-2026-3", "1.0.0", "1.1.0"), ("CVE-2026-4", "1.0.0", "1.1.0"), ("CVE-2026-1", "1.0.0", "1.0.0")]


def test_the_worst_of_the_new_candidates_is_told_first_and_nothing_when_there_are_none():
    old, new = with_candidates(result(["npm:a@1.0.0", "npm:b@1.0.0"])), with_candidates(
        result(["npm:a@1.0.0", "npm:b@1.0.0"]), ("CVE-2026-1", "LOW", ["npm:a@1.0.0"], None), ("CVE-2026-2", "HIGH", ["npm:b@1.0.0"], None))
    assert [row["id"] for row in compare_results(old, new)["candidates"]["new"]] == ["CVE-2026-2", "CVE-2026-1"]
    assert "candidates" not in comparison.render(compare_results(old, old))


@pytest.mark.parametrize("old, new, why", [
    (True, False, "not looked for in the new scan"), (False, True, "not looked for in the old scan"), (False, False, None)])
def test_candidates_that_one_scan_did_not_look_for_are_not_compared(old, new, why):
    compared = compare_results(*(with_candidates(result(["npm:a@1.0.0"]), checked=checked) for checked in (old, new)))
    assert compared["candidates"]["compared"] is False and "new" not in compared["candidates"]
    # When neither did there is nothing to say of it.
    assert [line for line in comparison.render(compared).splitlines() if line.startswith("candidates")] == (
        [f"candidates   not compared: {why}"] if why else [])


def test_the_summary_says_where_a_severity_rose_or_fell():
    def line(before, after):
        shown = comparison.render(compare_results(result(["npm:a@1.0.0"], [("CVE-2026-1", before, ["npm:a@1.0.0"])]),
                                                  result(["npm:a@1.0.0"], [("CVE-2026-1", after, ["npm:a@1.0.0"])])))
        return next(line for line in shown.splitlines() if "CVE-2026-1" in line)
    assert "(was medium)" in line("MEDIUM", "HIGH") and "(was high)" in line("HIGH", "LOW") and "(was" not in line("HIGH", "HIGH")


# ---- what is not shown, and where it is ----

def test_the_rest_of_a_long_list_is_where_the_files_were_written(tmp_path):
    many = [(f"CVE-2026-{number}", "HIGH", ["npm:a@1.0.0"]) for number in range(1000, 1025)]
    compared = compare_results(result([], []), result(["npm:a@1.0.0"], many))
    assert "  ... 5 more (-o DIR writes all of them)" in render(compared)
    assert f"  ... 5 more (all of them are in {tmp_path / 'comparison.csv'})" in render(compared, tmp_path)


@pytest.mark.parametrize("old, new, status, shown", [
    (["1.0.0", "3.0.0"], result(["npm:a@3.0.0"], incomplete={"lockfiles_not_read": 1}), "unconfirmed", "1.0.0 (delivered now: 3.0.0)"),
    (["1.0.0"], result(["npm:a@2.0.0?"]), "unconfirmed", "1.0.0 (delivered now: 2.0.0)"),
    (["1.0.0"], result(["npm:a@1.0.0?"]), "unconfirmed", "1.0.0"),
    (["1.0.0"], result([], unidentified=["a.jar"]), "unconfirmed", "1.0.0"),
    (["1.0.0"], result(["npm:a@1.0.0"]), "no-longer-reported", "1.0.0"),
    (["1.0.0"], result(["npm:a@1.0.0", "npm:a@3.0.0"]), "no-longer-reported", "1.0.0 (delivered now: 1.0.0, 3.0.0)")],
    ids=["another-that-stays", "upgraded-not-checked", "same-not-checked", "gone", "not-reported", "not-reported-beside-another"])
def test_what_is_not_found_again_is_told_with_the_version_that_had_it(old, new, status, shown):
    """3.0.0 has never been said to have it: beside the finding it would read as if it had."""
    compared = compare_results(result([f"npm:a@{version}" for version in old], [("CVE-2026-1", "HIGH", ["npm:a@1.0.0"])]), new)
    assert [found["status"] for found in compared["findings"]] == [status]
    [line] = [line for line in render(compared).splitlines() if "CVE-2026-1" in line]
    assert line == f"  high     {'CVE-2026-1':20} a {shown}"


def test_a_difference_says_which_scan_did_not_check_everything():
    whole, less = result(["npm:a@1.0.0"]), result(["npm:a@1.0.0", "npm:b@1.0.0?"])
    lines = {line[:12].strip(): line for line in render(compare_results(whole, less)).splitlines()}
    for status in ("fixed", "remaining", "new"):
        assert lines[status].endswith("; in the new scan not checked for 1 of 2 components") and "in the old scan" not in lines[status]
    assert "not checked" not in render(compare_results(whole, whole))
