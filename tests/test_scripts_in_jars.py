"""Scripts in published jars: looked up like any other, and what they are is a part of the jar."""
import json

import pytest

from binwitness.comparison import compare_results
from binwitness.mcp_server import Config, Service
from binwitness.net import Net
from binwitness.output import render_summary, write_all
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, make_zip
from test_scan import published, routes as java_routes
from test_scripts import BUNDLE, JQUERY, MINIFIED_UNKNOWN, OWN_SOURCE, POLYFILL, ROUTES, WEBPACK_CONFIG

FLAW = {"id": "GHSA-0002", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2020-0002"], "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "npm", "name": "jquery"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.7.0"}]}]}]}
CONSOLE, CONSOLE_PURL = "org.example:console", "pkg:maven/org.example/console@1.0"
STATIC = "META-INF/resources/static/"


def scan_files(tmp_path, files: dict[str, bytes], *known, routes=None, **options):
    """``known``: (jar, name, version) of those that the registry has."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "release.zip").write_bytes(make_zip(files))
    table = {}
    for jar in known:
        table |= published(*jar)

    def batch(method, url, body):
        return {"results": [{"vulns": [{"id": FLAW["id"], "modified": FLAW["modified"]}]} if q["package"]["name"] == "jquery" else {}
                            for q in json.loads(body)["queries"]]}
    transport = ScriptedTransport({**(routes or ROUTES), **table, **java_routes(querybatch=batch, **{
        "/v1/vulns/": lambda *a: FLAW, "/v1/query": lambda *a: {"vulns": [FLAW]}})})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    return scan([tmp_path / "release.zip"], net, Options(licenses=False, **options), log=lambda m: None)


def console(**entries: bytes) -> bytes:
    return make_zip({STATIC + name.replace("__", "."): data for name, data in entries.items()})


def of_npm(result) -> dict[str, dict]:
    return {f"{c['name']}@{c['version']}": c for c in result["components"] if c["ecosystem"] == "npm"}


def test_a_library_in_a_published_jar_is_found_and_is_a_part_of_that_jar(tmp_path):
    jar = console(jquery__js=JQUERY, polyfill__js=POLYFILL, app__js=MINIFIED_UNKNOWN, chunk__js=BUNDLE)
    result = scan_files(tmp_path, {"lib/console-1.0.jar": jar}, (jar, CONSOLE, "1.0"))
    item = of_npm(result)["jquery@3.6.0"]
    at = "release.zip!/lib/console-1.0.jar!/" + STATIC
    assert (item["contained_in"], item["only_in_hosts"], item["confidence"], item["locations"]) == (
        [CONSOLE_PURL], True, "exact", [at + "jquery.js"])
    assert [list(v["affects"]) for v in result["vulnerabilities"].values()] == [["pkg:npm/jquery@3.6.0"]]
    assert {c["purl"] for c in result["components"]} == {CONSOLE_PURL, "pkg:npm/jquery@3.6.0"}
    assert [entry["locations"] for entry in result["scripts_without_version"]] == [[at + "polyfill.js"]]
    assert result["script_files"].keys() == {at + "jquery.js"}
    assert result["summary"]["scripts_in_published_jars"] == {"matched": 1, "version_not_determined": 1, "unmatched": 2}
    assert "scripts      matched 1, version not determined 1, in published jars 4 (matched 1, version not determined 1, unmatched 2)\n" \
        in render_summary(result)


def test_what_nothing_tells_of_in_a_published_jar_is_its_own(tmp_path):
    jar = console(app__js=MINIFIED_UNKNOWN, chunk__js=BUNDLE, webpack__config__js=WEBPACK_CONFIG, own__js=OWN_SOURCE)
    result = scan_files(tmp_path, {"lib/console-1.0.jar": jar}, (jar, CONSOLE, "1.0"))
    assert of_npm(result) == {}
    for kind in ("unmatched_scripts", "bundled_scripts", "project_scripts", "packed_scripts", "script_hints"):
        assert not result[kind], kind
    assert result["summary"]["scripts_in_published_jars"]["unmatched"] == 4
    assert [at.rpartition("/")[2] for at in result["unmatched_library_scripts"]] == ["app.js", "chunk.js", "own.js", "webpack.config.js"]
    assert "scripts      in published jars 4 (unmatched 4)" in render_summary(result)


def test_an_overview_counts_the_scripts_of_published_jars_that_nothing_tells_of(tmp_path):
    jar = console(jquery__js=JQUERY, app__js=MINIFIED_UNKNOWN, own__js=OWN_SOURCE)
    write_all(scan_files(tmp_path, {"lib/console-1.0.jar": jar}, (jar, CONSOLE, "1.0")), tmp_path / "out")
    service = Service(Config(results=tmp_path / "scans", lookup="local"),
                      net=Net(cache_dir=tmp_path / "served", transport=ScriptedTransport({}), offline=True))
    assert service.open_result(str(tmp_path / "out"))["coverage"]["not_identified"]["unmatched_scripts_of_published_jars"] == 2


def test_the_same_file_beside_the_jar_is_the_application_s_too(tmp_path):
    jar = console(jquery__js=JQUERY, app__js=MINIFIED_UNKNOWN)
    result = scan_files(tmp_path, {"lib/console-1.0.jar": jar, "web/js/jquery.js": JQUERY, "web/js/app.js": MINIFIED_UNKNOWN},
                        (jar, CONSOLE, "1.0"))
    item = of_npm(result)["jquery@3.6.0"]
    assert (item["only_in_hosts"], item["contained_in"], len(item["locations"])) == (False, [CONSOLE_PURL], 2)
    assert result["unmatched_scripts"] == ["release.zip!/web/js/app.js"]
    assert result["summary"]["scripts"]["matched"] == 2 and result["summary"]["scripts"]["unmatched"] == 1
    assert result["summary"]["scripts_in_published_jars"] == {"matched": 1, "version_not_determined": 0, "unmatched": 1}


@pytest.mark.parametrize("folder", ["BOOT-INF/classes/static/", "WEB-INF/classes/static/"])
def test_the_scripts_of_an_application_that_was_published_are_its_own(tmp_path, folder):
    library = console(jquery__js=JQUERY)
    lib = folder.partition("/")[0] + "/lib/console-1.0.jar"
    app = make_zip({folder + "app.js": MINIFIED_UNKNOWN, folder + "jquery.js": JQUERY, lib: library})
    result = scan_files(tmp_path, {"server-2.0.jar": app}, (app, "org.example:server", "2.0"), (library, CONSOLE, "1.0"))
    assert "pkg:maven/org.example/server@2.0" in {c["purl"] for c in result["components"]}
    assert result["unmatched_scripts"] == [f"release.zip!/server-2.0.jar!/{folder}app.js"]
    item = of_npm(result)["jquery@3.6.0"]
    assert (item["only_in_hosts"], item["contained_in"]) == (False, [CONSOLE_PURL])
    assert result["summary"]["scripts_in_published_jars"] == {"matched": 1, "version_not_determined": 0, "unmatched": 0}


def test_a_jar_that_is_not_the_published_one_is_treated_as_before(tmp_path):
    """What somebody changed may hold what its publisher never put there."""
    result = scan_files(tmp_path, {"lib/own.jar": console(jquery__js=JQUERY, app__js=MINIFIED_UNKNOWN)})
    item = of_npm(result)["jquery@3.6.0"]
    assert (item["only_in_hosts"], item["contained_in"]) == (False, [])
    assert result["unmatched_scripts"] == [f"release.zip!/lib/own.jar!/{STATIC}app.js"]
    assert set(result["summary"]["scripts_in_published_jars"].values()) == {0}
    assert "in published jars" not in render_summary(result)


def test_without_script_lookups_nothing_is_said_of_those_in_jars(tmp_path):
    jar = console(jquery__js=JQUERY)
    result = scan_files(tmp_path, {"lib/console-1.0.jar": jar}, (jar, CONSOLE, "1.0"), scan_js=False)
    assert of_npm(result) == {} and "scripts_in_published_jars" not in result["summary"]
    assert "scripts  " not in render_summary(result)


def test_a_lookup_that_failed_makes_the_scan_incomplete_and_the_script_no_one_else_s(tmp_path):
    jar = console(app__js=MINIFIED_UNKNOWN)
    result = scan_files(tmp_path, {"lib/console-1.0.jar": jar}, (jar, CONSOLE, "1.0"), routes={**ROUTES, "/lookup/hash/": (502, b"")})
    assert result["summary"]["incomplete"]["scripts_not_looked_up"] == 1
    assert result["unmatched_scripts"] == [] and result["packed_scripts"] == {}
    assert [at.rpartition("/")[2] for at in result["unmatched_library_scripts"]] == ["app.js"]


def test_what_an_earlier_version_did_not_look_up_is_not_called_a_new_component(tmp_path):
    jar = console(jquery__js=JQUERY)
    new = scan_files(tmp_path, {"lib/console-1.0.jar": jar}, (jar, CONSOLE, "1.0"))
    old = json.loads(json.dumps(new))
    old["components"] = [c for c in old["components"] if c["ecosystem"] != "npm"]
    old["vulnerabilities"] = {}

    def reasons(now=new):
        return [(f["status"], f["reason"]) for f in compare_results(old, now)["findings"]]
    assert reasons() == [("new", "new-component")]
    del old["summary"]["scripts_in_published_jars"]
    assert reasons() == [("new", "not-looked-for-before")]
    # Beside the jar an earlier version would have found it.
    beside = scan_files(tmp_path / "beside", {"lib/console-1.0.jar": jar, "web/jquery.js": JQUERY}, (jar, CONSOLE, "1.0"))
    assert reasons(beside) == [("new", "new-component")]
    # What came with a package of npm was looked up before as well.
    in_a_package = json.loads(json.dumps(new))
    next(c for c in in_a_package["components"] if c["ecosystem"] == "npm")["contained_in"] = ["pkg:npm/host@1.0.0"]
    assert reasons(in_a_package) == [("new", "new-component")]
    old["options"]["scan_js"] = False
    assert reasons() == [("new", "new-component")]


@pytest.mark.parametrize("now, status", [
    ({"lib/console-1.0.jar": "1.0"}, ("unconfirmed", "file-unidentified")),
    ({"lib/console-1.1.jar": "1.1"}, ("unconfirmed", "file-unidentified")),     # the jar is another, and has it still
    ({"lib/other-1.0.jar": None}, ("fixed", "component-removed"))],
    ids=["the same jar", "the next version of the jar", "the jar is gone"])
@pytest.mark.parametrize("answer", [None, (502, b"")], ids=["nothing known", "no answer"])
def test_a_library_that_is_not_found_again_in_a_published_jar_is_not_called_removed(tmp_path, now, status, answer):
    """The index may have lost the file, or not have the jar's next version of it."""
    jar = console(jquery__js=JQUERY)
    old = scan_files(tmp_path / "old", {"lib/console-1.0.jar": jar}, (jar, CONSOLE, "1.0"))
    [(at, version)] = now.items()
    jar_now = jar if version == "1.0" else console(jquery__js=MINIFIED_UNKNOWN) if version else make_zip({"a.txt": b"a"})
    new = scan_files(tmp_path / "new", {at: jar_now}, *([(jar_now, CONSOLE, version)] if version else []), routes={"/lookup/hash/": answer, "/packages/npm/": None, "registry.npmjs.org/": None})
    [found] = compare_results(old, new)["findings"]
    assert (found["status"], found["reason"]) == status


def test_what_an_earlier_version_did_not_look_up_is_no_change_of_another_copy_s_version(tmp_path):
    jar, lock = console(jquery__js=JQUERY), b'jquery@^3.7.0:\n  version "3.7.1"\n'
    new = scan_files(tmp_path, {"lib/console-1.0.jar": jar, "web/yarn.lock": b"# yarn lockfile v1\n\n" + lock}, (jar, CONSOLE, "1.0"))
    assert of_npm(new).keys() == {"jquery@3.6.0", "jquery@3.7.1"}
    [flaw] = new["vulnerabilities"].values()
    del flaw["affects"]["pkg:npm/jquery@3.7.1"]     # the registry's stand-in does not ask for the version
    old = json.loads(json.dumps(new))
    old["components"] = [c for c in old["components"] if c["version"] != "3.6.0"]
    old["vulnerabilities"] = {}
    assert [f["reason"] for f in compare_results(old, new)["findings"]] == ["version-changed"]
    del old["summary"]["scripts_in_published_jars"]
    assert [f["reason"] for f in compare_results(old, new)["findings"]] == ["not-looked-for-before"]
    # Of two that are new, the one of the lockfile would have been found by any version.
    old["components"] = [c for c in old["components"] if c["ecosystem"] != "npm"]
    flaw["affects"]["pkg:npm/jquery@3.7.1"] = flaw["affects"]["pkg:npm/jquery@3.6.0"]
    next(c for c in new["components"] if c["version"] == "3.7.1")["vulnerabilities"] = [flaw["id"]]
    assert [f["reason"] for f in compare_results(old, new)["findings"]] == ["new-component"]
