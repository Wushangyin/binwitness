"""The command line: argument checks made before a scan starts, and exit statuses. Offline throughout."""
import csv
import json
import re
import threading

import pytest

from binwitness import cli
from binwitness.localdb import LocalDb
from binwitness.output import gaps
from binwitness.scan import OFFLINE_UNKNOWN

from helpers import ScriptedTransport, make_jar, make_zip
from test_localdb import advisory, fetcher, osv_zip


@pytest.fixture
def jar(tmp_path):
    path = tmp_path / "lib-1.0.jar"
    path.write_bytes(make_jar("org.example", "lib", "1.0"))
    return path


def offline(tmp_path, jar, *extra):
    return ["scan", str(jar), "--offline", "--cache-dir", str(tmp_path / "cache"), "--db-dir", str(tmp_path / "db"),
            *extra]


def test_fail_on_exits_4_when_nothing_was_found_because_nothing_could_be_checked(tmp_path, jar, capsys):
    assert cli.main(offline(tmp_path, jar, "-o", str(tmp_path / "out"), "--fail-on", "high")) == 4
    captured = capsys.readouterr()
    assert "could not check everything" in captured.err and "INCOMPLETE" in captured.out
    assert cli.main(offline(tmp_path, jar, "-o", str(tmp_path / "out"))) == 0


def lib_record(osv_id, severity, **affected):
    return {"id": osv_id, "modified": "2026-01-01T00:00:00Z", "aliases": [], "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": "Maven", "name": "org.example:lib"}, **affected}]}


@pytest.mark.parametrize("records, status", [
    ([lib_record("GHSA-ok", "CRITICAL", versions=["2.0"])], 0),
    # Read whole, it would not affect 1.0 either; it cannot be read, so 1.0 is not checked.
    ([lib_record("GHSA-odd", "LOW", versions="2.0")], 4),
    ([lib_record("GHSA-empty", "LOW")], 4),
    ([lib_record("GHSA-no-intro", "LOW", ranges=[{"type": "ECOSYSTEM", "events": [{"fixed": "1.1"}]}])], 4),
    # What is found at the threshold comes first.
    ([lib_record("GHSA-odd", "LOW", versions="2.0"), lib_record("GHSA-crit", "CRITICAL", versions=["1.0"])], 3)])
def test_fail_on_with_a_local_record_that_cannot_be_read(tmp_path, jar, capsys, records, status):
    LocalDb(tmp_path / "db").sync(["osv-maven"], fetcher=fetcher(ScriptedTransport({"/Maven/all.zip": osv_zip(*records)})),
                                  log=lambda m: None)
    assert cli.main(offline(tmp_path, jar, "-o", str(tmp_path / "out"), "--fail-on", "high")) == status


def npm_scan(tmp_path, records, packages):
    """Scans a package-lock of ``packages`` ({name: is it a development dependency}), all at 1.0.0, with OSV
    records of theirs ({id: (severity, names)}) in the local dataset."""
    advisories = [{"id": osv_id, "modified": "2026-01-01T00:00:00Z", "aliases": [],
                   "database_specific": {"severity": severity},
                   "affected": [{"package": {"ecosystem": "npm", "name": name}, "versions": ["1.0.0"]} for name in names]}
                  for osv_id, (severity, names) in records.items()]
    advisories.append(advisory("GHSA-z-other", "something-else", ecosystem="npm"))
    LocalDb(tmp_path / "db").sync(["osv-npm", "kev"], log=lambda m: None, fetcher=fetcher(ScriptedTransport({
        "/npm/all.zip": osv_zip(*advisories), "known_exploited": {"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}})))
    app = tmp_path / "app"
    app.mkdir()
    (app / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        f"node_modules/{name}": {"version": "1.0.0", **({"dev": True} if dev else {})}
        for name, dev in packages.items()}}))
    return offline(tmp_path, app, "-o", str(tmp_path / "out"))


def test_the_summary_tells_findings_of_development_dependencies_alone_apart(tmp_path, capsys):
    assert cli.main(npm_scan(tmp_path, {
        "GHSA-a-dev": ("CRITICAL", ["bundler"]), "GHSA-b-both": ("CRITICAL", ["bundler", "server"]),
        "GHSA-c-ships": ("CRITICAL", ["server"]), "GHSA-d-dev": ("LOW", ["bundler"])},
        {"bundler": True, "server": False})) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "             2 of them only in development dependencies: critical 1, low 1" in lines
    named = [line for line in lines if " GHSA-" in line]
    # Of one severity, what ships comes first.
    assert [line.split()[1] for line in named] == ["GHSA-b-both", "GHSA-c-ships", "GHSA-a-dev"]
    assert [" [dev only]" in line for line in named] == [False, False, True]


def test_fail_on_counts_what_only_development_dependencies_have(tmp_path, capsys):
    arguments = npm_scan(tmp_path, {"GHSA-a-dev": ("CRITICAL", ["bundler"])}, {"bundler": True})
    assert cli.main([*arguments, "--fail-on", "high"]) == 3
    assert "[dev only]" in capsys.readouterr().out


def test_the_summary_says_nothing_of_development_dependencies_without_findings_in_them(tmp_path, capsys):
    assert cli.main(npm_scan(tmp_path, {"GHSA-c-ships": ("CRITICAL", ["server"])},
                             {"bundler": True, "server": False})) == 0
    assert "development" not in capsys.readouterr().out


def test_fail_on_can_leave_out_what_only_development_dependencies_have(tmp_path, capsys):
    arguments = npm_scan(tmp_path, {"GHSA-a-dev": ("CRITICAL", ["bundler"]), "GHSA-c-ships": ("MEDIUM", ["server"])},
                         {"bundler": True, "server": False})
    assert cli.main([*arguments, "--fail-on", "high"]) == 3
    capsys.readouterr()
    assert cli.main([*arguments, "--fail-on", "high", "--fail-on-ignore-dev"]) == 0
    # Left out of the gate, not of the result, and the gate says so.
    told = capsys.readouterr()
    assert "1 finding at that severity is only in development dependencies" in told.err
    assert "GHSA-a-dev" in told.out
    assert cli.main([*arguments, "--fail-on", "medium", "--fail-on-ignore-dev"]) == 3


def test_a_malicious_development_dependency_always_fails_the_gate(tmp_path):
    # It runs on the machine that builds the product.
    arguments = npm_scan(tmp_path, {"MAL-2026-1": ("CRITICAL", ["bundler"])}, {"bundler": True})
    assert cli.main([*arguments, "--fail-on", "high", "--fail-on-ignore-dev"]) == 3


def test_findings_say_whether_only_development_dependencies_have_them(tmp_path):
    assert cli.main(npm_scan(tmp_path, {"GHSA-a-dev": ("HIGH", ["bundler"]), "GHSA-b-both": ("HIGH", ["bundler", "server"])},
                             {"bundler": True, "server": False})) == 0
    result = json.loads((tmp_path / "out" / "binwitness.json").read_text("utf-8"))
    assert {k: v["dev_only"] for k, v in result["vulnerabilities"].items()} == {"GHSA-a-dev": True, "GHSA-b-both": False}
    assert result["summary"]["vulnerabilities"]["development_only"] == 1
    with (tmp_path / "out" / "vulnerabilities.csv").open(encoding="utf-8-sig", newline="") as handle:
        rows = {row["id"]: row for row in csv.DictReader(handle)}
    assert rows["GHSA-a-dev"]["only in development dependencies"] == "yes"
    assert rows["GHSA-b-both"]["only in development dependencies"] == ""


def test_a_gate_names_the_findings_without_a_severity_that_it_lets_pass(tmp_path, capsys):
    arguments = npm_scan(tmp_path, {"GHSA-a-none": ("", ["server"]), "GHSA-b-low": ("LOW", ["server"])}, {"server": False})
    assert cli.main([*arguments, "--fail-on", "high"]) == 0
    assert "that leaves out 1 finding whose advisories state no severity (GHSA-a-none)" in capsys.readouterr().err


def test_the_lowest_severity_takes_findings_without_one(tmp_path):
    arguments = npm_scan(tmp_path, {"GHSA-a-none": ("", ["bundler"])}, {"bundler": True})
    assert cli.main([*arguments, "--fail-on", "low"]) == 3
    assert cli.main([*arguments, "--fail-on", "medium"]) == 0
    assert cli.main([*arguments, "--fail-on", "low", "--fail-on-ignore-dev"]) == 0


def test_a_gate_that_passes_names_what_it_says_nothing_about(tmp_path, capsys):
    arguments = npm_scan(tmp_path, {}, {"server": False}) + ["--fail-on", "high"]
    LocalDb(tmp_path / "db").sync(["osv-pypi"], fetcher=fetcher(ScriptedTransport({
        "/PyPI/all.zip": osv_zip(advisory("GHSA-py", "other", ecosystem="PyPI"))})), log=lambda m: None)
    assert cli.main(arguments) == 0
    assert "--fail-on" not in capsys.readouterr().err
    (tmp_path / "app/go.mod").write_text("module example.org/app\n\nrequire golang.org/x/net v0.1.0\n")
    (tmp_path / "app/requirements.txt").write_text("flask>=2\nrequests\nown @ git+https://example.com/own.git\n")
    assert cli.main(arguments) == 0
    told = capsys.readouterr().err
    assert "--fail-on: nothing at that severity was found in what was identified; that leaves out " \
           "NOT KNOWN: 2 requirements without an exact version, such as app/requirements.txt (unpinned_requirements); " \
           "OUT OF SCOPE: what 1 Go project file asks for: app/go.mod (not_covered), " \
           "1 package that does not come from the registry: own (outside_registry)" in told


@pytest.fixture
def unchecked(tmp_path, jar):
    """What a scan writes whose component could not be looked up."""
    assert cli.main(offline(tmp_path, jar, "-o", str(tmp_path / "out"))) == 0
    return tmp_path / "out"


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


NOT_CHECKED = "vulnerabilities not checked for 1 components"


def test_every_output_says_that_vulnerabilities_were_not_checked(unchecked):
    [row] = rows(unchecked / "vulnerabilities.csv")
    assert row["id"] == "INCOMPLETE" and NOT_CHECKED in row["summary"] and row["severity"] == ""
    [component] = rows(unchecked / "components.csv")
    assert [component[level] for level in ("critical", "high", "medium", "low", "unknown")] == [""] * 5
    assert component["vulnerabilities"] == "(lookup incomplete)"
    bom = json.loads((unchecked / "sbom.cdx.json").read_text("utf-8"))
    assert [p["name"] for p in bom["metadata"]["properties"]] == ["binwitness:incomplete"] * len(bom["metadata"]["properties"])
    assert NOT_CHECKED in [p["value"] for p in bom["metadata"]["properties"]]
    document = json.loads((unchecked / "sbom.spdx.json").read_text("utf-8"))
    assert NOT_CHECKED in document["comment"]
    [package] = [p for p in document["packages"] if p["name"] == "org.example:lib"]
    assert package["comment"].endswith("; vulnerabilities not checked: the lookup failed")


def test_every_output_says_that_vulnerabilities_were_not_asked_for(tmp_path, jar):
    assert cli.main(offline(tmp_path, jar, "-o", str(tmp_path / "out"), "--no-vulns")) == 0
    told = "vulnerabilities not looked up (--no-vulns)"
    [row] = rows(tmp_path / "out/vulnerabilities.csv")
    assert row["id"] == "INCOMPLETE" and told in row["summary"]
    assert rows(tmp_path / "out/components.csv")[0]["critical"] == ""
    assert told in [p["value"] for p in json.loads((tmp_path / "out/sbom.cdx.json").read_text())["metadata"]["properties"]]
    assert told in json.loads((tmp_path / "out/sbom.spdx.json").read_text())["comment"]


def test_a_scan_that_checked_everything_adds_nothing_to_its_outputs(tmp_path):
    assert cli.main(npm_scan(tmp_path, {}, {"server": False}) + ["--no-licenses"]) == 0
    assert json.loads((tmp_path / "out/binwitness.json").read_text())["summary"]["incomplete"] == {}
    assert rows(tmp_path / "out/vulnerabilities.csv") == []
    assert rows(tmp_path / "out/components.csv")[0]["critical"] == "0"
    assert "properties" not in json.loads((tmp_path / "out/sbom.cdx.json").read_text())["metadata"]
    assert "comment" not in json.loads((tmp_path / "out/sbom.spdx.json").read_text())


def test_every_output_names_the_projects_that_are_not_read(tmp_path):
    arguments = npm_scan(tmp_path, {}, {"server": False}) + ["--no-licenses"]
    (tmp_path / "app/go.mod").write_text("module example.org/app\n\nrequire golang.org/x/net v0.1.0\n")
    assert cli.main(arguments) == 0
    told = "Go project files found, whose components are not in this result: app/go.mod"
    [row] = rows(tmp_path / "out/vulnerabilities.csv")
    assert row["id"] == "INCOMPLETE" and told in row["summary"]
    assert told in [p["value"] for p in json.loads((tmp_path / "out/sbom.cdx.json").read_text())["metadata"]["properties"]]
    assert told in json.loads((tmp_path / "out/sbom.spdx.json").read_text())["comment"]


def told_by_every_output(out) -> list[str]:
    """What the outputs name as not checked, which is the same in each."""
    told = [p["value"] for p in json.loads((out / "sbom.cdx.json").read_text())["metadata"].get("properties", [])]
    # The table has the same in sections by kind.
    summary = [row["summary"] for row in rows(out / "vulnerabilities.csv") if row["id"] == "INCOMPLETE"]
    assert len(summary) == bool(told)
    assert sorted(re.split("; |[.] ", re.sub(r"(^|[.] )(INCOMPLETE, [^:]*|NOT KNOWN|OUT OF SCOPE): ", r"\1", "".join(summary)))) == sorted(told or [""])
    assert json.loads((out / "sbom.spdx.json").read_text()).get("comment", "") == ("Not complete: " + "; ".join(told) if told else "")
    return told


def with_python(tmp_path, files: dict[str, str]) -> list[str]:
    arguments = npm_scan(tmp_path, {}, {"server": False}) + ["--no-licenses"]
    LocalDb(tmp_path / "db").sync(["osv-pypi"], fetcher=fetcher(ScriptedTransport({
        "/PyPI/all.zip": osv_zip(advisory("GHSA-py", "other", ecosystem="PyPI"))})), log=lambda m: None)
    for name, text in files.items():
        (tmp_path / "app" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / name).write_text(text)
    return arguments


def test_every_output_names_the_packages_that_have_no_version(tmp_path, capsys):
    """A list of names is as little looked up as a project without its lock file."""
    assert cli.main(with_python(tmp_path, {
        "requirements.txt": "flask>=2\nrequests\nown @ git+https://example.com/own.git\n", "api/requirements.txt": "django\n"})) == 0
    told = ["3 requirements without an exact version, not looked up: app/requirements.txt, app/api/requirements.txt",
            "1 package that does not come from the registry, not looked up: own"]
    assert told_by_every_output(tmp_path / "out") == told
    assert ("NO VERSION   3 requirements without an exact version, not looked up: app/requirements.txt and 1 more; 1 package that does not come from "
            "the registry, not looked up: own (see unpinned_requirements, outside_registry in binwitness.json)") in capsys.readouterr().out.splitlines()


def test_every_output_names_the_jars_that_were_not_identified():
    reasons = ["no registry has this file and the jar declares no Maven coordinates", OFFLINE_UNKNOWN, "registry lookup failed: 503"]
    result = {"options": {}, "summary": {"incomplete": {"jars_not_looked_up": 2}}, "components": [], "unidentified": [
        {"reason": reason, "locations": [f"app/{n}.jar", f"lib/{n}.jar"]} for n, reason in enumerate(reasons)]}
    assert gaps(result) == ["2 jars not looked up", "1 jar that could not be identified: app/0.jar"]


def test_every_output_names_what_a_project_asks_for_and_nothing_has(tmp_path, capsys):
    assert cli.main(with_python(tmp_path, {
        "package.json": '{"dependencies": {"axios": "^1.0.0", "left-pad": "1.3.0", "x": "1"}}',
        "node_modules/x/package.json": '{"name": "x", "version": "1.0.0"}',
        "api/pyproject.toml": '[project]\nname = "api"\ndependencies = ["idna", "flask"]\n',
        "api/poetry.lock": '[[package]]\nname = "idna"\nversion = "2.7"\n\n[metadata]\nlock-version = "2.0"\n'}) + ["--fail-on", "critical"]) == 0
    one, more = "neither the version asked for nor its vulnerabilities are in this result", (
        "neither the versions asked for nor their vulnerabilities are in this result")
    assert told_by_every_output(tmp_path / "out") == [
        f"1 Python package asked for and not found: flask ({one})", f"2 npm packages asked for and not found: axios, left-pad ({more})"]
    shown = capsys.readouterr()
    assert (f"MISSING      1 Python package asked for and not found: flask; 2 npm packages asked for and not found: axios and 1 more ({more}; "
            "see warnings, and missing_dependencies in binwitness.json)") in shown.out.splitlines()
    in_the_gate = [gap["text"] for gap in json.loads((tmp_path / "out/gate.json").read_text("utf-8"))["gaps"] if gap["name"] == "missing_dependencies"]
    assert in_the_gate == [f"1 Python package asked for and not found: flask (missing_dependencies; {one})",
                           f"2 npm packages asked for and not found, such as axios (missing_dependencies; {more})"]
    assert all(text in shown.err.rpartition("--fail-on")[2] for text in in_the_gate)


def test_one_package_that_nothing_has_and_none(tmp_path, capsys):
    """The other lines say what they always said, and nothing says it of a project that has what it asks for."""
    project = {f"{at}node_modules/x/package.json": '{"name": "x", "version": "1.0.0"}' for at in ("", "other/")}
    for asked, said in (('"x": "1", "axios": "1"', ["MISSING      1 npm package asked for and not found: axios (neither the version asked for nor its "
                         "vulnerabilities are in this result; see warnings, and missing_dependencies in binwitness.json)"]), ('"x": "1"', [])):
        folder = tmp_path / str(len(said))
        folder.mkdir()
        assert cli.main(with_python(folder, {f"{at}package.json": f'{{"dependencies": {{{asked}}}}}' for at in ("", "other/")} | project) + ["--fail-on", "critical"]) == 0
        shown, outputs = capsys.readouterr(), [file.read_text("utf-8-sig") for file in (folder / "out").iterdir() if file.is_file()]
        assert [line for line in shown.out.splitlines() if line.startswith("MISSING")] == said
        assert any("asked for nor" in text for text in [shown.err, *outputs]) == bool(said)


FLASK = "Metadata-Version: 2.1\nName: Flask\nVersion: 2.0.0\n"


@pytest.mark.parametrize("files, told", [
    # What is installed for the project, or another of its files, says the version.
    ({"requirements.txt": "flask>=2\n", ".venv/lib/python3.12/site-packages/flask-2.0.0.dist-info/METADATA": FLASK}, 0),
    ({"requirements.txt": "flask>=2\n", "requirements/prod.txt": "Flask==2.0.0\n"}, 0),
    ({"requirements/base.txt": "flask>=2\n", "prod-requirements.txt": "Flask==2.0.0\n"}, 0),
    ({"api/requirements.txt": "flask>=2\n", "requirements.txt": "flask==2.0.0\n"}, 0),
    # Another project's says nothing of this one, nor another package's.
    ({"requirements.txt": "flask>=2\n", "api/requirements.txt": "flask==2.0.0\n"}, 1),
    ({"web/requirements.txt": "flask>=2\n", "api/requirements.txt": "flask==2.0.0\n"}, 1),
    ({"requirements.txt": "flask>=2\ndjango==4.2\n"}, 1)])
def test_a_requirement_whose_version_the_project_states_elsewhere_is_no_gap(tmp_path, capsys, files, told):
    assert cli.main(with_python(tmp_path, files) + ["--fail-on", "critical"]) == 0
    shown = capsys.readouterr()
    assert sum("requirement without an exact version" in text for text in told_by_every_output(tmp_path / "out")) == told
    assert ("NO VERSION" in shown.out, "1 requirement without an exact version" in shown.err.rpartition("--fail-on")[2]) == (
        bool(told), bool(told))


def test_every_output_names_the_scripts_whose_version_is_not_known():
    result = {"options": {}, "summary": {}, "components": [], "scripts_without_version": [
        {"package": "jquery", "locations": ["app/a.js"]}, {"package": "jquery", "locations": ["app/b.js"]},
        {"package": "next", "locations": ["app/c.js"]}]}
    assert gaps(result) == ["3 scripts of packages whose version could not be told, not looked up: jquery, next"]
    # A result of a version that did not have them yet.
    assert gaps({"options": {}, "summary": {}, "components": []}) == []


def test_fail_on_exits_4_for_an_input_with_nothing_to_check(tmp_path, capsys):
    (tmp_path / "empty").mkdir()
    assert cli.main(offline(tmp_path, tmp_path / "empty", "-o", str(tmp_path / "out"), "--fail-on", "low")) == 4
    assert "found nothing to check" in capsys.readouterr().err


@pytest.mark.parametrize("extra, message", [
    (["--fail-on", "high", "--no-vulns"], "--fail-on needs the vulnerability lookup"),
    (["--fail-on-ignore-dev"], "--fail-on-ignore-dev needs --fail-on"),
    (["--maven-repo", "ftp://repo.example/maven"], "--maven-repo takes an http(s) URL"),
])
def test_contradictory_options_are_refused_before_scanning(tmp_path, jar, monkeypatch, capsys, extra, message):
    monkeypatch.setattr(cli, "scan", lambda *a, **k: pytest.fail("scanned"))
    with pytest.raises(SystemExit) as stop:
        cli.main(offline(tmp_path, jar, "-o", str(tmp_path / "out"), *extra))
    assert stop.value.code == 2 and message in capsys.readouterr().err


def test_an_output_path_that_is_a_file_is_refused_before_scanning(tmp_path, jar, monkeypatch, capsys):
    monkeypatch.setattr(cli, "scan", lambda *a, **k: pytest.fail("scanned"))
    taken = tmp_path / "report.json"
    taken.write_text("{}")
    with pytest.raises(SystemExit) as stop:
        cli.main(offline(tmp_path, jar, "-o", str(taken)))
    assert stop.value.code == 2 and "is a file" in capsys.readouterr().err


def test_crosscheck_output_must_name_a_file(tmp_path, capsys):
    result, other = tmp_path / "binwitness.json", tmp_path / "other.csv"
    result.write_text("{}")
    other.write_text("component,version,vulnerability\n")
    with pytest.raises(SystemExit) as stop:
        cli.main(["crosscheck", str(result), str(other), "-o", str(tmp_path), "--offline"])
    assert stop.value.code == 2 and "is a directory" in capsys.readouterr().err


def test_ctrl_c_ends_with_130_and_one_line(tmp_path, jar, monkeypatch, capsys):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "scan", interrupted)
    # With lookup threads still running, main() ends the process at once; this test has none to wait for.
    monkeypatch.setattr(threading, "active_count", lambda: 1)
    assert cli.main(offline(tmp_path, jar, "-o", str(tmp_path / "out"))) == 130
    assert capsys.readouterr().err.strip() == "binwitness: interrupted"


@pytest.mark.parametrize("extra, recorded", [
    (["--lookup", "local"], "local"),
    (["--offline"], "local"),
    (["--lookup", "online", "--offline"], "online"),
])
def test_the_result_records_the_lookup_asked_for_even_with_no_datasets_installed(tmp_path, jar, extra, recorded):
    import json
    out = tmp_path / "out"
    assert cli.main(["scan", str(jar), "-o", str(out), "--cache-dir", str(tmp_path / "cache"),
                     "--db-dir", str(tmp_path / "db"), *extra]) == 0
    options = json.loads((out / "binwitness.json").read_text("utf-8"))["options"]
    assert (options["lookup"], options["offline"]) == (recorded, True)


@pytest.mark.parametrize("workers", ["0", "-3"])
def test_a_scan_with_no_workers_is_refused_at_the_command_line(tmp_path, capsys, workers):
    with pytest.raises(SystemExit) as stop:
        cli.main(["scan", str(tmp_path), "-o", str(tmp_path / "out"), "--workers", workers])
    assert stop.value.code == 2 and "must be 1 or more" in capsys.readouterr().err


@pytest.mark.parametrize("text", ["SEE LICENSE IN LICENSE.md", "Apache 2.0", "BSD", "MIT WITH AND"])
def test_cyclonedx_keeps_non_spdx_license_text_as_name(tmp_path, text):
    package = tmp_path / "app" / "node_modules" / "example" / "package.json"
    package.parent.mkdir(parents=True)
    package.write_text(json.dumps({"name": "example", "version": "1.0.0", "license": text}), "utf-8")
    out = tmp_path / "out"
    assert cli.main(offline(tmp_path, tmp_path / "app", "--no-vulns", "-o", str(out))) == 0
    document = json.loads((out / "sbom.cdx.json").read_text("utf-8"))
    assert document["components"][0]["licenses"] == [{"license": {"name": text}}]


def test_unchecked_candidates_row_matches_header(tmp_path):
    from binwitness.output import candidates_csv

    path = tmp_path / "candidates.csv"
    summary = {"checked": False, "not_checked": "missing NVD", "data_as_of": {"kev": "2026-01-01"}}
    candidates_csv({"summary": {"candidates": summary}}, path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        header, row = csv.reader(stream)
    assert len(row) == len(header)
    assert {key: value for key, value in zip(header, row) if value} == {
        "id": "not checked", "description": "missing NVD", "data as of": "kev 2026-01-01"}


def test_a_war_that_came_without_its_libraries_is_not_all_that_there_is_to_check(tmp_path, capsys):
    (tmp_path / "orders.war").write_bytes(make_zip({
        "WEB-INF/web.xml": "<web-app/>",
        "META-INF/maven/com.acme/orders/pom.properties": "groupId=com.acme\nartifactId=orders\nversion=1.0\n"}))
    LocalDb(tmp_path / "db").sync(["osv-maven", "osv-npm"], log=lambda m: None, fetcher=fetcher(ScriptedTransport({
        "/Maven/all.zip": osv_zip(lib_record("GHSA-a", "LOW", versions=["2.0"])),
        "/npm/all.zip": osv_zip(advisory("GHSA-b", "something-else", ecosystem="npm"))})))

    def status(*delivered):
        return cli.main(["scan", *map(str, delivered), *offline(tmp_path, "", "-o", str(tmp_path / "out"), "--fail-on", "low")[2:]])
    assert status(tmp_path / "orders.war") == 4
    assert "found nothing to check" in capsys.readouterr().err
    result = json.loads((tmp_path / "out" / "binwitness.json").read_text(encoding="utf-8"))
    assert [component["name"] for component in result["components"]] == ["com.acme:orders"]
    assert [told for told in result["warnings"] if told.startswith("nothing to identify")] == [
        "nothing to identify but what a war, or one that was unpacked, states of itself: the inputs hold no jar, npm or Python lockfile, "
        "installed npm or Python package or JavaScript file that binwitness reads"]
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}))
    assert status(tmp_path / "orders.war", tmp_path / "web") == 0
