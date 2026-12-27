"""Reviews of what the rules leave open: findings of npm and Python packages and NVD candidates, with evidence that
binwitness checks itself; the worklist; the export."""
import csv
import json
import os

import pytest

from binwitness import cli, evidence, reviews, scanned_files
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from helpers import ScriptedTransport, without_links
from test_cli import npm_scan

GLOB, TOOL = "pkg:npm/globber@1.0.0", "pkg:npm/bundler@1.0.0"
CODE = "import { glob } from 'globber'\n\nexport const find = (p) => glob(p)\n"


def candidate(ref, **pair):
    """A candidate as a scan writes it, on one component."""
    return {"id": "CVE-2099-5000", "status": "Analyzed", "disputed": False, "severity": "HIGH", "cvss_score": 7.5,
            "kev_date_added": None, "published": "2099-01-01T00:00:00", "cna": None, "url": "https://nvd.example/5000",
            "description": "The Globber server before 2.0 lets a remote user read files. The library is not concerned.",
            "references": ["https://globber.example/advisory"], "cwe": ["CWE-22"],
            "affects": {ref: {"cpe": "globber:globber", "versions": "< 2.0", "basis": "learned", "conditional": False,
                              "single_cve_link": True, "related_findings": [], "other_language_only": True,
                              "corroborated": False, **pair}}}


@pytest.fixture
def project(tmp_path):
    """A scanned npm project with its sources beside the lock file: globber ships, bundler is for development."""
    assert cli.main(npm_scan(tmp_path, {
        "GHSA-glob-0001": ("HIGH", ["globber"]), "GHSA-glob-0002": ("MEDIUM", ["globber"]),
        "GHSA-tool-0001": ("CRITICAL", ["bundler"])}, {"globber": False, "bundler": True})) == 0
    app = tmp_path / "app"
    (app / "package.json").write_text(json.dumps({"dependencies": {"globber": "1.0.0", "unused": "1.0.0"},
                                                  "scripts": {"build": "bundler build"}}))
    (app / "src").mkdir()
    (app / "src" / "find.js").write_text(CODE)
    (app / "node_modules" / "unused").mkdir(parents=True)
    (app / "node_modules" / "unused" / "index.js").write_text("module.exports = 'unused'\n")
    file = tmp_path / "out" / "binwitness.json"
    result = json.loads(file.read_text("utf-8"))
    result["vulnerabilities"]["GHSA-glob-0001"]["summary"] = "Globber follows links out of its directory"
    result["candidates"] = {"CVE-2099-5000": candidate(GLOB)}
    result["summary"]["candidates"] = {"checked": True, "total": 1, "pairs": 1, "components": {
        "with_link": 1, "without_link": 1, "not_checked": 0}}
    file.write_text(json.dumps(result), "utf-8")
    kept_anew(tmp_path)
    return tmp_path


def serve(project, code_access="none", roots=None):
    net = Net(cache_dir=project / "served", transport=ScriptedTransport({}), offline=True)
    service = Service(Config(results=project / "results", lookup="local", code_access=code_access,
                             db_dir=project / "db", roots=(project,) if roots is None else roots), net=net)
    return service, service.open_result(str(project / "out"))["scan_id"]


def kept_anew(project):
    """What a test wrote since is what the scan read."""
    result = json.loads((project / "out" / "binwitness.json").read_text("utf-8"))
    recorder = scanned_files.Recorder([project / "app"], ["app"])
    recorder.add_packages(result)
    recorder.write(project / "out", result)


def record(served, cited, vuln_id="GHSA-glob-0001", component=GLOB, aspect="call", verdict="yes"):
    service, scan_id = served
    return service.record_review(scan_id, vuln_id, component, aspect, verdict, "why", cited)


def stored(project):
    return json.loads((project / "out" / reviews.REVIEWS_FILENAME).read_text("utf-8"))["reviews"]


# ---- a line of the project's own files --------------------------------------------------------------------

@pytest.mark.parametrize("path", ["app/src/find.js", "{root}/app/src/find.js"])
def test_a_review_of_an_npm_finding_cites_a_line_of_the_project(project, path):
    answer = record(serve(project), [{"file": path.format(root=project), "line": 3,
                                      "text": "export const  find = (p) => glob(p)"}])
    # The name the scan gives its files, wherever the project lies on this machine.
    assert stored(project)[0]["evidence"] == [{"file": "app/src/find.js", "line": 3,
                                               "text": "export const find = (p) => glob(p)"}]
    assert answer["review"]["evidence"] == [{"file": "app/src/find.js", "line": 3}]


@pytest.mark.parametrize("item, said", [
    ({"file": "app/src/find.js", "line": 1, "text": "import { glob } from"}, "is not the whole of line 1"),
    ({"file": "app/src/find.js", "line": 1, "text": "export const find = (p) => glob(p)"}, "it is line 3"),
    ({"file": "app/src/find.js", "line": 9, "text": "anything"}, "has 3 lines"),
    ({"file": "app/src/none.js", "line": 1, "text": "anything"}, "no such file"),
    ({"file": "app/src", "line": 1, "text": "anything"}, "no such file"),
    ({"file": "app/src/find.js", "line": 2, "text": ""}, "text"),
    ({"file": "app/src/find.js", "line": 1}, "text"),
    ({"file": "app/src/find.js", "line": True, "text": "x1"}, "line"),
    ({"file": ["app"], "line": 1, "text": "x1"}, "file"),
    ({"file": "app/src/\0", "line": 1, "text": "x1"}, "no such file"),
    ({"file": "app/src/find.js", "line": 1, "text": "x1", "more": 1}, "more"),
])
def test_a_line_that_does_not_say_what_is_cited_is_refused(project, item, said):
    with pytest.raises(Refused, match=said) as refused:
        record(serve(project), [item])
    # What the file does say is not told: the check must not become a way to read files.
    assert "globber" not in str(refused.value)
    assert not (project / "out" / reviews.REVIEWS_FILENAME).exists()


@pytest.mark.parametrize("path", ["app/\0", "\0", "/\0", "C:/app/\0"])
def test_no_path_has_a_null_character(project, path):
    for cited in ({"absent": "unused", "in": path}, {"file": path, "line": 1, "text": "x1"}):
        with pytest.raises(Refused, match="no such file"):
            record(serve(project), [cited], verdict="no")


def test_a_file_outside_what_was_scanned_is_not_evidence(project):
    (project / "other").mkdir()
    (project / "other" / "find.js").write_text(CODE)
    (project / "secret.js").write_text(CODE)
    try:
        (project / "app" / "link.js").symlink_to(project / "secret.js")
    except OSError:
        without_links()
    served = serve(project, roots=(project / "app",))
    line = {"line": 3, "text": "export const find = (p) => glob(p)"}
    record(served, [{"file": "app/src/find.js", **line}])
    # "other/find.js" is looked for below the root, where there is none.
    for path in ("other/find.js", str(project / "other" / "find.js"), "app/../other/find.js", "app/link.js"):
        with pytest.raises(Refused, match="not among the files of this scan|outside|no such file: app/other/find.js"):
            record(served, [{"file": path, **line}])


def test_a_directory_of_the_same_name_that_was_not_scanned_is_not_the_project(project):
    elsewhere = project / "copies" / "app" / "src"
    elsewhere.mkdir(parents=True)
    cited = {"file": str(elsewhere / "find.js"), "line": 3, "text": "export const find = (p) => glob(p)"}
    (elsewhere / "find.js").write_text(CODE + "\n")
    with pytest.raises(Refused, match="not as it was scanned"):
        record(serve(project), [cited])
    (elsewhere / "find.js").write_text(CODE)
    record(serve(project), [cited])
    (project / "out/project-files.json").unlink()       # then only the files that the result names can tell
    with pytest.raises(Refused, match="not among the files of this scan"):
        record(serve(project), [cited])


def test_files_are_checked_only_under_a_root_and_never_on_a_masked_server(project):
    item = {"file": "app/src/find.js", "line": 3, "text": "export const find = (p) => glob(p)"}
    with pytest.raises(Refused, match="--root"):
        record(serve(project, roots=()), [item])
    with pytest.raises(Refused, match="masked"):
        record(serve(project, "masked"), [item])
    with pytest.raises(Refused, match="masked"):
        record(serve(project, "masked"), [{"absent": "globber", "in": "app/src"}], verdict="no")


# ---- a name that occurs nowhere ---------------------------------------------------------------------------

def test_a_name_no_file_of_the_project_holds_is_evidence_that_it_is_not_used(project):
    record(serve(project), [{"absent": "unused"}], verdict="no")
    cited, = stored(project)[0]["evidence"]
    # The lock file, the dependency table of package.json and node_modules hold it: none of them uses it.
    assert cited == {"absent": "unused", "in": "app", "files_searched": 2,
                     "left_out": {"dependency folders": 1, "lock files and manifests": 1}}


@pytest.mark.parametrize("name", ["globber", "glob"])
def test_a_name_that_is_there_is_not_absent(project, name):
    with pytest.raises(Refused, match="occurs in 1 file") as refused:
        record(serve(project), [{"absent": name}], verdict="no")
    assert "find.js" not in str(refused.value)
    with pytest.raises(Refused, match="app/src/find.js"):
        record(serve(project, "full"), [{"absent": name}], verdict="no")


def test_a_script_of_package_json_uses_a_package_too(project):
    with pytest.raises(Refused, match="occurs in 1 file"):
        record(serve(project), [{"absent": "bundler"}], "GHSA-tool-0001", TOOL, verdict="no")
    record(serve(project), [{"absent": "bundler", "in": "app/src"}], "GHSA-tool-0001", TOOL, verdict="no")
    assert stored(project)[0]["evidence"][0]["in"] == "app/src"


def test_a_package_installed_under_another_name_is_named_by_package_json(project):
    (project / "app" / "package.json").write_text(json.dumps({"dependencies": {"old": "npm:unused@1.0.0", "unused": "1"}}))
    kept_anew(project)
    with pytest.raises(Refused, match="occurs in 1 file"):
        record(serve(project), [{"absent": "unused"}], verdict="no")


def test_only_a_whole_name_can_be_asked_for(project):
    """A part of a word would let a client spell out what the files hold, one character at a time."""
    (project / "app" / "src" / "key.js").write_text("const key = 'hunter2value'\n")
    served = serve(project)
    record(served, [{"absent": "hunter2"}], verdict="no")
    for name in ("", "  ", "a b", "key =", "hunter2.*", "x" * 201, 5, None):
        with pytest.raises(Refused, match="absent"):
            record(served, [{"absent": name}], verdict="no")


def test_a_search_of_no_source_file_shows_nothing(project):
    (project / "app" / "docs").mkdir()
    (project / "app" / "docs" / "README.md").write_text("Nothing here.\n")
    kept_anew(project)
    with pytest.raises(Refused, match="no source file"):
        record(serve(project), [{"absent": "unused", "in": "app/docs"}], verdict="no")


def test_the_name_python_imports_a_package_by_is_the_one_to_look_for(project):
    file = project / "out" / "binwitness.json"
    text = file.read_text("utf-8").replace("pkg:npm/globber@1.0.0", "pkg:pypi/pyyaml@1.0.0")
    result = json.loads(text)
    item = next(c for c in result["components"] if c["purl"] == "pkg:pypi/pyyaml@1.0.0")
    item.update(ecosystem="pypi", name="pyyaml")
    file.write_text(json.dumps(result), "utf-8")
    (project / "app" / "src" / "load.py").write_text("import yaml\n")
    with pytest.raises(Refused, match="imported as yaml"):
        record(serve(project), [{"absent": "PyYAML"}], component="pkg:pypi/pyyaml@1.0.0", verdict="no")
    with pytest.raises(Refused, match="occurs in 1 file"):
        record(serve(project), [{"absent": "PyYAML"}, {"absent": "yaml"}], component="pkg:pypi/pyyaml@1.0.0", verdict="no")


def brought_in_by(project, *paths, direct=False, total=None, component=GLOB, **more):
    """Says of a package how the lock file brings it in."""
    file = project / "out" / "binwitness.json"
    result = json.loads(file.read_text("utf-8"))
    itself = [[component.partition("/")[2]]] if direct else []
    ways = [{"path": path, "scope": "runtime"} for path in itself + list(paths)]
    next(c for c in result["components"] if c["purl"] == component)["introduced_by"] = [
        {"lockfile": "app/package-lock.json", "direct": direct, "required_by": [], "paths": ways,
         "paths_total": total or len(ways), **more}]
    file.write_text(json.dumps(result), "utf-8")


def test_a_package_that_others_bring_in_is_not_shown_unused_by_its_name_missing_from_the_project(project):
    """The package that brings it in calls it, and the project's own files never name it."""
    brought_in_by(project, ["walker@2.0.0", "globber@1.0.0"], ["@x/tool@1.0.0", "mid@1.0.0", "globber@1.0.0"])
    for cited in ([{"absent": "unused"}], [{"absent": "unused"}, {"absent": "walker"}],
                  [{"absent": "unused"}, {"record": "GHSA-glob-0001", "text": "follows links out of"}]):
        with pytest.raises(Refused, match="brought in by"):
            record(serve(project), cited, verdict="no")
    with pytest.raises(Refused, match="brought in by @x/tool, so"):
        record(serve(project), [{"absent": "unused"}, {"absent": "walker"}], verdict="no")
    record(serve(project), [{"absent": "unused"}, {"absent": "walker"}, {"absent": "@x/tool"}], verdict="no")
    assert "caution" not in stored(project)[0]
    # How the one in between uses it can be read where it is installed.
    record(serve(project), [{"absent": "unused"}, {"file": "app/node_modules/unused/index.js", "line": 1,
                                                   "text": "module.exports = 'unused'"}], verdict="no")


def test_paths_the_scan_did_not_keep_leave_it_open_who_brings_a_package_in(project):
    brought_in_by(project, ["walker@2.0.0", "globber@1.0.0"], total=40)
    with pytest.raises(Refused, match="more packages than the scan lists"):
        record(serve(project), [{"absent": "unused"}, {"absent": "walker"}], verdict="no")


def test_what_the_missing_name_leaves_open_is_kept_with_the_review(project, capsys):
    record(serve(project), [{"absent": "unused"}], verdict="no")
    assert "does not know what brings this package in" in stored(project)[0]["caution"]
    # The project declares it itself, so that its files do not name it says something; others may still call it.
    brought_in_by(project, ["walker@2.0.0", "globber@1.0.0"], direct=True)
    record(serve(project), [{"absent": "unused"}], verdict="no")
    assert "walker" in stored(project)[1]["caution"]
    brought_in_by(project, direct=True)
    answer = record(serve(project), [{"absent": "unused"}], verdict="no")
    assert "caution" not in answer["review"]
    assert cli.main(["reviews", str(project / "out"), "-o", str(project / "report")]) == 0
    with (project / "report" / "reviews.csv").open(encoding="utf-8-sig", newline="") as handle:
        assert ["walker" in row["caution"] for row in csv.DictReader(handle)] == [False, True, False]


@pytest.mark.skipif(os.name == "nt", reason="links and pipes need rights there")
def test_a_search_says_what_it_did_not_read(project):
    """A link out of the project may lead to sources that use the package; a pipe must not hold the search up."""
    (project / "shared").mkdir()
    (project / "shared" / "use.js").write_text("require('unused')\n")
    (project / "app" / "src" / "shared").symlink_to(project / "shared")
    (project / "app" / "src" / "again.js").symlink_to(project / "app" / "src" / "find.js")
    os.mkfifo(project / "app" / "src" / "pipe.js")
    record(serve(project), [{"absent": "unused"}], verdict="no")
    cited = stored(project)[0]["evidence"][0]
    assert cited["files_searched"] == 2 and cited["links_not_followed"] == 1


# ---- what a record says, and what binwitness flagged ------------------------------------------------------

def test_a_candidate_can_be_judged_from_its_record(project):
    served = serve(project)
    before = (project / "out" / "binwitness.json").read_bytes()
    answer = record(served, [{"record": "cve-2099-5000", "text": "The library is  not concerned"},
                             {"flag": "other_language_only"}], "CVE-2099-5000", aspect="applies", verdict="no")
    assert answer["review"]["kind"] == "candidate"
    assert stored(project)[0]["evidence"] == [{"record": "CVE-2099-5000", "text": "The library is not concerned"},
                                              {"flag": "other_language_only"}]
    service, scan_id = served
    assert [r["verdict"] for r in service.get_candidate(scan_id, "CVE-2099-5000")["reviews"]] == ["no"]
    assert (project / "out" / "binwitness.json").read_bytes() == before


def test_one_cve_may_be_a_finding_of_one_component_and_a_candidate_of_another(project):
    file = project / "out" / "binwitness.json"
    result = json.loads(file.read_text("utf-8"))
    result["vulnerabilities"]["GHSA-tool-0001"]["aliases"] = ["CVE-2099-5000"]
    file.write_text(json.dumps(result), "utf-8")
    service, scan_id = served = serve(project)
    record(served, [{"flag": "other_language_only"}], "CVE-2099-5000", aspect="applies", verdict="no")
    record(served, [{"flag": "dev_only"}], "CVE-2099-5000", TOOL, verdict="no")
    assert [(r["vuln_id"], r.get("kind"), r["component"]) for r in stored(project)] == [
        ("CVE-2099-5000", "candidate", GLOB), ("GHSA-tool-0001", None, TOOL)]
    assert service.list_reviews(scan_id, vuln_id="CVE-2099-5000")["total"] == 2
    assert len(service.get_candidate(scan_id, "CVE-2099-5000")["reviews"]) == 1
    assert len(service.get_vulnerability(scan_id, "CVE-2099-5000")["reviews"]) == 1


@pytest.mark.parametrize("item, said", [
    ({"record": "CVE-2099-5000", "text": "The library is affected"}, "does not say"),
    ({"record": "CVE-2099-5000", "text": "of"}, "text"),
    ({"record": "GHSA-glob-0001", "text": "anything"}, "not one this review judges"),
    ({"flag": "corroborated"}, "other_language_only"),
    ({"flag": "made_up"}, "other_language_only"),
])
def test_a_record_that_does_not_say_what_is_cited_is_refused(project, item, said):
    with pytest.raises(Refused, match=said):
        record(serve(project), [item], "CVE-2099-5000", aspect="applies", verdict="no")


def test_that_only_development_brings_a_package_in_is_a_flag(project):
    record(serve(project), [{"flag": "dev_only"}], "GHSA-tool-0001", TOOL, verdict="no")
    with pytest.raises(Refused, match="none"):
        record(serve(project), [{"flag": "dev_only"}], verdict="no")


# ---- several findings at once -----------------------------------------------------------------------------

def test_one_judgement_covers_several_findings_of_a_component(project):
    answer = record(serve(project), [{"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}],
                    ["GHSA-glob-0001", "GHSA-glob-0002"])
    assert [(r["id"], r["vuln_id"]) for r in answer["reviews"]] == [("R1", "GHSA-glob-0001"), ("R2", "GHSA-glob-0002")]
    with pytest.raises(Refused, match="GHSA-tool-0001 does not affect"):
        record(serve(project), [{"absent": "unused"}], ["GHSA-glob-0001", "GHSA-tool-0001"])
    with pytest.raises(Refused, match="at least one"):
        record(serve(project), [{"absent": "unused"}], [])
    assert len(stored(project)) == 2  # all of them or none


def test_a_record_backs_only_the_finding_it_is_about(project):
    with pytest.raises(Refused, match="GHSA-glob-0001.*requires at least one evidence"):
        record(serve(project), [{"record": "CVE-2099-5000", "text": "The library is not concerned"}],
               ["CVE-2099-5000", "GHSA-glob-0001"], aspect="applies", verdict="no")
    assert not (project / "out" / reviews.REVIEWS_FILENAME).exists()


# ---- the worklist -----------------------------------------------------------------------------------------

def test_the_worklist_has_what_the_rules_left_open_by_component(project):
    service, scan_id = serve(project)
    queue = service.review_queue(scan_id)
    assert [(e["component"], e["kind"]) for e in queue["queue"]] == [
        (GLOB, "not_analysed"), (TOOL, "not_analysed"), (GLOB, "candidate")]  # what ships before what builds
    assert [f["id"] for f in queue["queue"][0]["findings"]] == ["GHSA-glob-0001", "GHSA-glob-0002"]
    assert queue["queue"][1]["scope"] == "dev"
    assert {e["confidence"] for e in queue["queue"]} == {"declared"}
    assert queue["counts"] == {"potential_path": {"pairs": 0, "reviewed": 0}, "not_analysed": {"pairs": 3, "reviewed": 0},
                               "no_path_found": {"pairs": 0, "reviewed": 0}, "candidate": {"pairs": 1, "reviewed": 0}}


def test_what_was_judged_leaves_the_worklist(project):
    served = serve(project)
    record(served, [{"absent": "unused"}], verdict="no")
    record(served, [], "CVE-2099-5000", aspect="applies", verdict="unsure")
    service, scan_id = served
    queue = service.review_queue(scan_id)
    assert [(e["component"], [f["id"] for f in e["findings"]]) for e in queue["queue"]] == [
        (GLOB, ["GHSA-glob-0002"]), (TOOL, ["GHSA-tool-0001"])]
    assert queue["counts"]["not_analysed"] == {"pairs": 3, "reviewed": 1}
    assert queue["counts"]["candidate"] == {"pairs": 1, "reviewed": 1, "of_these_not_confirmed": 1}      # it cites nothing
    assert service.list_reviews(scan_id, evidence_now="not_checkable")["reviews"][0]["vuln_id"] == "CVE-2099-5000"


def test_the_worklist_can_be_narrowed(project):
    service, scan_id = serve(project)

    def listed(**chosen):
        return [(e["component"], len(e["findings"])) for e in service.review_queue(scan_id, **chosen)["queue"]]
    assert listed(min_severity="high") == [(GLOB, 1), (TOOL, 1), (GLOB, 1)]
    assert listed(kind="candidate") == [(GLOB, 1)]
    assert listed(text="bund") == [(TOOL, 1)]
    assert listed(text="ghsa-GLOB-0002") == [(GLOB, 1)]
    assert listed(text="cve-2099-5000") == [(GLOB, 1)]
    assert listed(limit=1) == [(GLOB, 2)]
    with pytest.raises(Refused, match="kind"):
        listed(kind="other")


def test_the_worklist_finds_an_entry_by_another_id_of_it(project):
    saved = json.loads((project / "out" / "binwitness.json").read_text("utf-8"))
    saved["vulnerabilities"]["GHSA-tool-0001"]["aliases"] = ["CVE-2099-7777"]
    (project / "out" / "binwitness.json").write_text(json.dumps(saved), "utf-8")
    service, scan_id = serve(project)
    queue = service.review_queue(scan_id, text="CVE-2099-7777")["queue"]
    assert [(e["component"], [f["id"] for f in e["findings"]]) for e in queue] == [(TOOL, ["GHSA-tool-0001"])]


def test_stored_reviews_can_be_filtered(project):
    served = serve(project)
    record(served, [{"absent": "unused"}], ["GHSA-glob-0001", "GHSA-glob-0002"], verdict="no")
    record(served, [], "GHSA-tool-0001", TOOL, aspect="input", verdict="unsure")
    service, scan_id = served
    for chosen, count in (({}, 3), ({"component": GLOB}, 2), ({"aspect": "input"}, 1), ({"verdict": "no"}, 2),
                          ({"vuln_id": "ghsa-glob-0002"}, 1), ({"component": GLOB, "aspect": "input"}, 0)):
        assert service.list_reviews(scan_id, **chosen)["total"] == count, chosen
    with pytest.raises(Refused, match="aspect"):
        service.list_reviews(scan_id, aspect="other")


def test_a_no_to_a_finding_that_rests_on_the_advisorys_words_alone_says_so(project):
    served = service, scan_id = serve(project)
    said = service.get_vulnerability(scan_id, "GHSA-glob-0001")
    assert "does not by itself limit the issue" in said["matched_by"]
    quote = {"record": "GHSA-glob-0001", "text": said["vulnerability"]["summary"]}
    for aspect in ("applies", "configuration"):
        assert record(served, [quote], aspect=aspect, verdict="no")["review"]["caution"].startswith("only advisory quotes or flags")
    assert "only advisory quotes" in record(served, [{"flag": "dev_only"}], "GHSA-tool-0001", TOOL, verdict="no")["review"]["caution"]
    # With other evidence, for a yes, or for a candidate, whose record is what there is to judge.
    assert "caution" not in record(served, [quote], aspect="applies", verdict="yes")["review"]
    assert "only advisory" not in record(served, [quote, {"absent": "unused"}], verdict="no")["review"].get("caution", "")
    assert "caution" not in record(served, [{"flag": "other_language_only"}], "CVE-2099-5000", aspect="applies", verdict="no")["review"]
    assert "matched_by" not in service.get_candidate(scan_id, "CVE-2099-5000")


def test_an_answer_given_again_names_the_one_that_counts(project):
    served = service, scan_id = serve(project)
    record(served, [{"absent": "unused"}], ["GHSA-glob-0001", "GHSA-glob-0002"], verdict="no")
    record(served, [], "GHSA-glob-0001", aspect="input", verdict="unsure")
    record(served, [], "GHSA-glob-0001", verdict="unsure")
    everything = service.list_reviews(scan_id)["reviews"]
    assert [(r["id"], r.get("superseded_by")) for r in everything] == [("R1", "R4"), ("R2", None), ("R3", None), ("R4", None)]
    # Also where the later answer is not in the list that is asked for.
    assert [(r["id"], r.get("superseded_by")) for r in service.list_reviews(scan_id, verdict="no")["reviews"]] == [
        ("R1", "R4"), ("R2", None)]
    shown = service.get_vulnerability(scan_id, "GHSA-glob-0001")["reviews"]
    assert [(r["id"], r.get("superseded_by")) for r in shown] == [("R1", "R4"), ("R3", None), ("R4", None)]
    assert all("superseded_by" not in r for r in stored(project))


# ---- the export ------------------------------------------------------------------------------------------

def test_reviews_are_exported_beside_what_binwitness_said(project, capsys):
    served = serve(project)
    record(served, [{"absent": "unused"}], verdict="no")
    record(served, [{"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}])
    record(served, [{"flag": "other_language_only"}], "CVE-2099-5000", aspect="applies", verdict="no")
    capsys.readouterr()
    assert cli.main(["reviews", str(project / "out"), "-o", str(project / "report")]) == 0
    with (project / "report" / "reviews.csv").open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [(r["vulnerability"], r["kind"], r["question"], r["verdict"], r["latest"]) for r in rows] == [
        ("GHSA-glob-0001", "finding", "call", "no", ""), ("GHSA-glob-0001", "finding", "call", "yes", "yes"),
        ("CVE-2099-5000", "candidate", "applies", "no", "yes")]
    assert rows[0]["binwitness says"].startswith("not analysed") and rows[0]["severity"] == "HIGH"
    assert "app/src/find.js:1" in rows[1]["evidence"] and "unused" in rows[0]["evidence"]
    told = capsys.readouterr().out
    assert "3 reviews" in told and "2 questions" in told and "1 question was answered more than once" in told
    assert "not binwitness's" in told


def test_there_may_be_no_review_to_export(project, capsys):
    assert cli.main(["reviews", str(project / "out")]) == 0
    assert "no reviews" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["reviews", str(project / "none")])


@pytest.mark.skipif(os.name == "nt", reason="names of this kind cannot exist there")
def test_odd_names_and_bytes_do_not_stop_a_search(project):
    (project / "app" / "src" / "b\udce9.js").write_bytes(b"\xff\xfe\x00globber")
    (project / "app" / "src" / "package.json").write_text("[]")
    (project / "app" / "package.json").write_text("{broken globber")
    (project / "app" / "src" / "loop").symlink_to(project / "app")
    kept_anew(project)
    record(serve(project), [{"absent": "unused"}], verdict="no")
    assert stored(project)[0]["evidence"][0]["files_searched"] == 4


def test_the_import_names_are_the_modules_not_the_packages():
    assert all(name == name.lower() and module.split(".")[0] != name for name, module in evidence.IMPORTED_AS.items())


def test_the_tools_take_one_id_or_several(project):
    pytest.importorskip("mcp")
    import asyncio

    from mcp import Client

    from binwitness.mcp_server import build_server
    service, scan_id = serve(project)

    async def talk():
        async with Client(build_server(service)) as client:
            asked = {"scan_id": scan_id, "component": GLOB, "aspect": "call", "verdict": "yes", "reason": "why",
                     "evidence": [{"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}]}
            return (await client.call_tool("review_queue", {"scan_id": scan_id}),
                    await client.call_tool("record_review", {**asked, "vuln_id": "GHSA-glob-0001"}),
                    await client.call_tool("record_review", {**asked, "vuln_id": ["GHSA-glob-0001", "GHSA-glob-0002"]}),
                    await client.call_tool("list_reviews", {"scan_id": scan_id, "component": GLOB, "aspect": "call"}))
    queue, one, several, listed = asyncio.run(talk())
    assert [e["component"] for e in queue.structured_content["queue"]] == [GLOB, TOOL, GLOB]
    assert one.structured_content["review"]["id"] == "R1"
    assert [r["id"] for r in several.structured_content["reviews"]] == ["R2", "R3"]
    assert listed.structured_content["total"] == 3
    # The line's text is in the local file only.
    assert "import {" not in json.dumps([one.structured_content, several.structured_content, listed.structured_content])


def test_a_masked_server_keeps_the_projects_own_files_out_of_the_reviews_it_lists(project):
    record(serve(project), [{"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"},
                            {"absent": "unused", "in": "app/src"}, {"record": "GHSA-glob-0001", "text": "Globber follows links"}])
    service, scan_id = serve(project, "masked")
    shown = json.dumps([service.list_reviews(scan_id), service.get_vulnerability(scan_id, "GHSA-glob-0001")["reviews"]])
    assert "find.js" not in shown and "unused" not in shown and "import {" not in shown


# ---- what an independent review of these checks found ------------------------------------------------------

def as_python(project, name, code):
    """The scanned package as a Python one of that name, and a file of the project that uses it."""
    file = project / "out" / "binwitness.json"
    result = json.loads(file.read_text("utf-8").replace(GLOB, f"pkg:pypi/{name.lower()}@1.0.0"))
    next(c for c in result["components"] if c["purl"].startswith("pkg:pypi/")).update(ecosystem="pypi", name=name)
    file.write_text(json.dumps(result), "utf-8")
    (project / "app" / "src" / "load.py").write_text(code)
    kept_anew(project)
    return f"pkg:pypi/{name.lower()}@1.0.0"


@pytest.mark.parametrize("name", ["'globber'", '"globber"', "globber.", "globber/", "globber-"])
def test_a_name_with_more_than_the_name_would_miss_the_code_that_has_it(project, name):
    with pytest.raises(Refused, match="absent must be one whole name"):
        record(serve(project), [{"absent": name}], verdict="no")


@pytest.mark.parametrize("package, code, asked", [
    ("PyQt5", "from PyQt5.QtWidgets import QApplication\n", ("PyQt5", "pyqt5")),
    ("zope.interface", "import zope.interface\n", ("zope.interface", "zope_interface", "zope-interface")),
    ("typing-extensions", "import typing_extensions\n", ("typing-extensions", "typing_extensions")),
])
def test_a_python_package_is_found_however_its_name_is_spelled(project, package, code, asked):
    purl = as_python(project, package, code)
    for name in asked:
        with pytest.raises(Refused, match="occurs in 1 file"):
            record(serve(project), [{"absent": name}], component=purl, verdict="no")


def test_a_python_package_others_bring_in_is_judged_as_an_npm_one(project):
    purl = as_python(project, "idna", "import json\n")
    brought_in_by(project, ["requests@2.0.0", "idna@1.0.0"], component=purl)
    with pytest.raises(Refused, match="brought in by requests, .*a line under site-packages"):
        record(serve(project), [{"absent": "idna"}], component=purl, verdict="no")
    record(serve(project), [{"absent": "idna"}, {"absent": "requests"}], component=purl, verdict="no")
    assert "brought in" not in stored(project)[0]["caution"]


@pytest.mark.parametrize("owner, code, absent, answer", [
    ("typing-extensions", "import typing_extensions\n", ["typing-extensions"], "typing-extensions occurs in 1 file"),
    ("beautifulsoup4", "import bs4\n", ["beautifulsoup4"], "beautifulsoup4 is imported as bs4"),
    ("beautifulsoup4", "import bs4\n", ["beautifulsoup4", "bs4"], "bs4 occurs in 1 file"),
])
def test_what_brings_a_python_package_in_is_looked_for_as_it_is_imported(project, owner, code, absent, answer):
    purl = as_python(project, "idna", code)
    brought_in_by(project, [f"{owner}@1.0.0", "idna@1.0.0"], component=purl)
    with pytest.raises(Refused, match=answer):
        record(serve(project), [{"absent": name} for name in ["idna", *absent]], component=purl, verdict="no")


def test_the_module_shows_a_python_package_unused_and_so_does_its_name_in_any_spelling(project):
    purl = as_python(project, "idna", "import json\n")
    brought_in_by(project, ["beautifulsoup4@1.0.0", "idna@1.0.0"], ["typing-extensions@1.0.0", "idna@1.0.0"], component=purl)
    record(serve(project), [{"absent": "idna"}, {"absent": "bs4"}, {"absent": "typing_extensions"}], component=purl,
           verdict="no")
    assert "brought in" not in stored(project)[0]["caution"]


def test_the_module_is_looked_for_wherever_the_package_is(project):
    purl = as_python(project, "idna", "import bs4\n")
    (project / "app" / "test").mkdir()
    (project / "app" / "test" / "test_a.py").write_text("assert True\n")
    kept_anew(project)
    brought_in_by(project, ["beautifulsoup4@1.0.0", "idna@1.0.0"], component=purl)
    names = [{"absent": "idna"}, {"absent": "beautifulsoup4"}]
    with pytest.raises(Refused, match="beautifulsoup4 is imported as bs4: look for that name in app too"):
        record(serve(project), [*names, {"absent": "bs4", "in": "app/test"}], component=purl, verdict="no")
    (project / "app" / "src" / "load.py").write_text("import json\n")
    kept_anew(project)
    record(serve(project), [*names, {"absent": "bs4", "in": "app"}], component=purl, verdict="no")
    # For a part of the project, a search of that part or of the whole will do.
    part = {"absent": "beautifulsoup4", "in": "app/test"}
    brought_in_by(project, ["beautifulsoup4@1.0.0", "idna@1.0.0"], component=purl, direct=True)
    for module in ({"absent": "bs4", "in": "app/test"}, {"absent": "bs4"}):
        record(serve(project), [{"absent": "idna"}, part, module], component=purl, verdict="no")


def test_a_python_package_looked_for_in_two_spellings_is_looked_for_everywhere():
    component = {"ecosystem": "pypi", "name": "idna"}
    ways = {"direct": False, "paths": [["typing-extensions@4.0.0", "idna@1.0.0"]], "total": 1, "silent": 0}
    found = [{"absent": "idna", "in": "one, two"}, {"absent": "typing-extensions", "in": "one"},
             {"absent": "typing_extensions", "in": "two"}]
    assert "was searched" not in (evidence.left_open(found, component, ways, ["one", "two"]) or "")
    with pytest.raises(evidence.EvidenceError, match="brought in by typing-extensions"):
        evidence.left_open(found[:2], component, ways, ["one", "two"])
    # "YAML" is not the module's name, which is looked for as it is written.
    ways["paths"] = [["pyyaml@6.0", "idna@1.0.0"]]
    with pytest.raises(evidence.EvidenceError, match="brought in by pyyaml"):
        evidence.left_open([found[0], {"absent": "YAML", "in": "one, two"}], component, ways, ["one", "two"])


def test_what_is_not_known_of_a_python_package_is_kept_with_the_review(project):
    purl = as_python(project, "idna", "import json\n")
    # On a list of versions it may be the project's own, or what an extra brought in.
    brought_in_by(project, component=purl, direct=None)
    record(serve(project), [{"absent": "idna"}], component=purl, verdict="no")
    assert "does not know what brings this package in" in stored(project)[0]["caution"]
    brought_in_by(project, component=purl, direct=True, requirements_unknown=2)
    record(serve(project), [{"absent": "idna"}], component=purl, verdict="no")
    assert "what 2 of the other packages require is not known" in stored(project)[1]["caution"]
    brought_in_by(project, ["djangorestframework-simplejwt@5.0", "idna@1.0.0"], ["beautifulsoup4@4.0", "idna@1.0.0"],
                  component=purl, direct=True)
    record(serve(project), [{"absent": "idna"}, {"absent": "djangorestframework-simplejwt"}, {"absent": "bs4"}],
           component=purl, verdict="no")
    assert stored(project)[2]["caution"] == ("the code may name a module that is not called as its package is: "
                                             "djangorestframework-simplejwt, idna")
    brought_in_by(project, component=purl, direct=True)
    own = {"file": "app/src/load.py", "line": 1, "text": "import json"}
    assert "caution" not in record(serve(project), [own], component=purl, verdict="no")["review"]


@pytest.mark.parametrize("encoding", ["utf-16", "utf-8-sig"])
def test_a_source_file_a_windows_editor_wrote_is_read(project, encoding):
    (project / "app" / "src" / "wide.js").write_text("require('unused')\r\n", encoding=encoding, newline="")
    kept_anew(project)
    with pytest.raises(Refused, match="occurs in 1 file"):
        record(serve(project), [{"absent": "unused"}], verdict="no")
    record(serve(project), [{"file": "app/src/wide.js", "line": 1, "text": "require('unused')"}])


def test_a_search_of_a_part_of_the_project_says_so(project):
    (project / "app" / "test").mkdir()
    (project / "app" / "test" / "a.js").write_text("1\n")
    brought_in_by(project, direct=True)
    kept_anew(project)
    record(serve(project), [{"absent": "globber", "in": "app/test"}], verdict="no")
    assert "only app/test was searched" in stored(project)[0]["caution"]
    # What brings it in is not shown unused by a part either.
    brought_in_by(project, ["walker@2.0.0", "globber@1.0.0"])
    with pytest.raises(Refused, match="brought in by walker"):
        record(serve(project), [{"absent": "unused"}, {"absent": "walker", "in": "app/test"}], verdict="no")


def test_a_line_of_the_projects_own_does_not_show_what_another_package_calls(project):
    own = {"file": "app/src/find.js", "line": 1, "text": "import { glob } from 'globber'"}
    brought_in_by(project, ["walker@2.0.0", "globber@1.0.0"])
    for cited in ([own], [own, {"absent": "unused"}]):
        answer = record(serve(project), cited, verdict="no")
        assert "brought in by walker" in answer["review"]["caution"]
    installed = {"file": "app/node_modules/unused/index.js", "line": 1, "text": "module.exports = 'unused'"}
    assert "walker" not in record(serve(project), [own, installed], verdict="no")["review"]["caution"]
    assert "caution" not in record(serve(project), [own], verdict="yes")["review"]
    brought_in_by(project, direct=True)
    assert "caution" not in record(serve(project), [own], verdict="no")["review"]


def test_a_copy_beside_what_this_server_scanned_is_not_the_project(tmp_path):
    for version, code in (("v1", CODE), ("v2", "export const find = 1\n")):
        (tmp_path / version / "app" / "src").mkdir(parents=True)
        (tmp_path / version / "app" / "package-lock.json").write_text("{}")
        (tmp_path / version / "app" / "src" / "find.js").write_text(code)
    result = {"inputs": [{"name": "app", "type": "directory"}],
              "components": [{"locations": ["app/package-lock.json"]}]}
    globber = {"ecosystem": "npm", "name": "globber"}
    project = evidence.Project(result, [tmp_path], [str(tmp_path / "v1" / "app")])
    with pytest.raises(evidence.EvidenceError, match="occurs in 1 file"):
        project.absent([{"absent": "globber"}], globber, False)
    with pytest.raises(evidence.EvidenceError, match="not among the files of this scan"):
        project.absent([{"absent": "globber", "in": str(tmp_path / "v2" / "app")}], globber, False)


def test_a_project_deeper_below_the_root_is_given_by_its_full_path(project):
    (project / "client").mkdir()
    (project / "app").rename(project / "client" / "app")
    with pytest.raises(Refused, match="full path"):
        record(serve(project), [{"absent": "unused"}], verdict="no")
    record(serve(project), [{"absent": "unused", "in": str(project / "client" / "app")}], verdict="no")
    assert stored(project)[0]["evidence"][0]["in"] == "app"


@pytest.mark.skipif(os.name != "nt", reason="names differ by case elsewhere")
def test_a_path_in_another_case_is_the_same_on_windows(project):
    record(serve(project), [{"file": str(project / "APP" / "src" / "find.js"), "line": 1,
                             "text": "import { glob } from 'globber'"}])


@pytest.mark.skipif(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs file rights")
def test_nothing_is_absent_from_a_folder_that_can_be_listed_but_not_entered(project):
    closed = project / "app" / "src" / "closed"
    closed.mkdir()
    (closed / "a.js").write_text("1\n")
    (project / "app" / "lib").mkdir()
    (project / "app" / "lib" / "b.js").write_text("2\n")
    kept_anew(project)
    closed.chmod(0o400)
    try:
        with pytest.raises(Refused, match="1 file of app cannot be read, and the name may be in there"):
            record(serve(project), [{"absent": "unused"}], verdict="no")
        record(serve(project), [{"absent": "unused", "in": "app/lib"}], verdict="no")
    finally:
        closed.chmod(0o700)
    assert "files_not_read" not in stored(project)[0]["evidence"][0]


def test_one_directory_is_read_once_however_it_is_written(project, monkeypatch):
    served, read = serve(project), []
    real = scanned_files.content
    monkeypatch.setattr(scanned_files, "content", lambda path, status: read.append(path) or real(path, status))
    record(served, [{"absent": "unused", "in": place} for place in ("app", "app/.", "./app", "app/src/..")], verdict="no")
    assert read and len(read) == len(set(read))


def test_what_brings_a_package_in_is_not_told_by_a_masked_server(project):
    brought_in_by(project, ["walker@2.0.0", "globber@1.0.0"], direct=True)
    record(serve(project), [{"absent": "unused"}], verdict="no")
    service, scan_id = serve(project, "masked")
    shown = json.dumps([service.list_reviews(scan_id), service.get_vulnerability(scan_id, "GHSA-glob-0001")["reviews"]])
    assert "caution" in shown and "walker" not in shown


def test_a_candidate_that_became_a_finding_is_open_again(project):
    record(serve(project), [{"flag": "other_language_only"}], "CVE-2099-5000", aspect="applies", verdict="no")
    file = project / "out" / "binwitness.json"
    result = json.loads(file.read_text("utf-8"))
    result["vulnerabilities"]["CVE-2099-5000"] = {**result["vulnerabilities"].pop("GHSA-glob-0001"), "id": "CVE-2099-5000"}
    result["candidates"] = {}
    file.write_text(json.dumps(result), "utf-8")
    service, scan_id = serve(project)
    assert "CVE-2099-5000" in [f["id"] for f in service.review_queue(scan_id)["queue"][0]["findings"]]


def test_the_worklist_counts_the_ways_that_lead_to_a_package_beside_the_project_itself(project):
    for paths, total in (([], 0), ([["walker@2.0.0", "globber@1.0.0"]], 1)):
        brought_in_by(project, *paths, direct=True)
        service, scan_id = serve(project)
        assert service.review_queue(scan_id)["queue"][0]["brought_in_by"] == {
            "direct": True, "total": total, "paths": [" > ".join(p) for p in paths]}


def test_the_worklist_reads_results_of_other_versions(project):
    file = project / "out" / "binwitness.json"
    result = json.loads(file.read_text("utf-8"))
    result["vulnerabilities"]["GHSA-glob-0001"]["affects"][GLOB]["reachability"]["reason_code"] = "a_later_one"
    del result["vulnerabilities"]["GHSA-glob-0002"]["affects"][GLOB]["reachability"]
    file.write_text(json.dumps(result), "utf-8")
    service, scan_id = serve(project)
    assert service.review_queue(scan_id)["queue"][0]["not_analysed_because"] == {
        "a_later_one": 1, "the result says nothing of reachability": 1}


def test_a_malicious_package_comes_first_within_its_component_too(project):
    file = project / "out" / "binwitness.json"
    result = json.loads(file.read_text("utf-8"))
    result["vulnerabilities"]["GHSA-glob-0002"]["malicious"] = True
    file.write_text(json.dumps(result), "utf-8")
    service, scan_id = serve(project)
    first, second = service.review_queue(scan_id)["queue"][0]["findings"]
    assert (first["id"], first["malicious"]) == ("GHSA-glob-0002", True) and "malicious" not in second


def test_reviews_of_what_a_later_scan_no_longer_has_are_exported_as_such(project, capsys):
    served = serve(project)
    record(served, [{"flag": "other_language_only"}], "CVE-2099-5000", aspect="applies", verdict="no")
    record(served, [{"absent": "unused"}], verdict="no")
    file = project / "out" / "binwitness.json"
    result = json.loads(file.read_text("utf-8"))
    del result["candidates"], result["vulnerabilities"]["GHSA-glob-0001"]
    file.write_text(json.dumps(result), "utf-8")
    capsys.readouterr()
    assert cli.main(["reviews", str(project / "out"), "-o", str(project / "report")]) == 0
    assert "2 of these reviews are of pairs that this result does not have" in capsys.readouterr().out
    with (project / "report" / "reviews.csv").open(encoding="utf-8-sig", newline="") as handle:
        assert {r["binwitness says"] for r in csv.DictReader(handle)} == {"not in this result"}


@pytest.mark.parametrize("damage", [["bad"], [{"id": "R1", "vuln_id": "GHSA-glob-0001"}], [{"evidence": 5}],
                                    [{"evidence": [5, {"file": "a"}, {"class": "a"}, {"record": 1}]}]])
def test_a_review_file_somebody_edited_does_not_end_in_a_traceback(project, capsys, damage):
    (project / "out" / reviews.REVIEWS_FILENAME).write_text(json.dumps({"format": 1, "reviews": damage}))
    with pytest.raises(SystemExit) as ended:
        cli.main(["reviews", str(project / "out"), "-o", str(project / "report")])
    assert ended.value.code == 2 and "reviews.json" in capsys.readouterr().err


def test_evidence_of_a_later_kind_is_exported_as_it_is():
    assert reviews._evidence_text({"file": "a.js", "column": 3}) == '{"file": "a.js", "column": 3}'


def test_quoting_a_record_may_ask_osv_and_the_tool_says_so(project):
    pytest.importorskip("mcp")
    import asyncio
    from dataclasses import replace

    from mcp import Client

    from binwitness.mcp_server import build_server
    service, _ = serve(project)

    async def hint(lookup):
        service.config = replace(service.config, lookup=lookup)
        async with Client(build_server(service)) as client:
            tool, = [t for t in (await client.list_tools()).tools if t.name == "record_review"]
            return tool.annotations.open_world_hint
    assert asyncio.run(hint("local")) is False
    assert asyncio.run(hint("auto")) is True


def test_a_binary_file_is_left_out_and_counted_but_source_with_a_nul_is_read(project):
    (project / "app" / "src" / "logo.png").write_bytes(b"\x89PNG\0\0 unused ")
    record(serve(project), [{"absent": "unused"}], verdict="no")
    cited = stored(project)[0]["evidence"][0]
    assert cited["left_out"]["binary files"] == 1 and cited["files_searched"] == 2
    (project / "app" / "src" / "odd.js").write_bytes(b"const nul = '\0'\nrequire('unused')\n")
    with pytest.raises(Refused, match="occurs in 1 file"):
        record(serve(project), [{"absent": "unused"}], verdict="no")


def test_a_name_far_into_a_file_and_beside_longer_ones_is_found(project):
    (project / "app" / "src" / "long.js").write_text("unusedly = 1\n" * 5000 + "unused()\n")
    with pytest.raises(Refused, match="occurs in 1 file"):
        record(serve(project), [{"absent": "unused"}], verdict="no")
