"""The command line: argument checks made before a scan starts, and exit statuses. Offline throughout."""
import csv
import json
import threading

import pytest

from binwitness import cli
from binwitness.localdb import LocalDb

from helpers import ScriptedTransport, make_jar
from test_localdb import fetcher, osv_zip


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
    LocalDb(tmp_path / "db").sync(["osv-npm"], fetcher=fetcher(ScriptedTransport({"/npm/all.zip": osv_zip(*advisories)})),
                                  log=lambda m: None)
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
