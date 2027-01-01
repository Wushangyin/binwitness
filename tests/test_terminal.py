"""What a delivery calls its files and components, on a terminal and in the log of a CI job: one line stays one line, and nothing in a
name does anything there. The files keep the names as they are."""
import io
import json
import unicodedata

import pytest

from binwitness import cli, comparison, progress

from helpers import make_zip
from test_cli import offline
from test_comparison import result
from test_localdb import installed
from test_progress import Terminal

# A line of its own for a CI job to obey, colours, the start of the line again, letters from right to left, a control character of one byte.
NAME = "x\n::error::forged\x1b[31m\rover\u202egnp\x9b1m\u2028"
SHOWN = r"x\u000a::error::forged\u001b[31m\u000dover\u202egnp\u009b1m\u2028"


def harmless(text):
    lines = text.split("\n")
    assert not [line for line in lines if any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in line)]
    assert not [line for line in lines if line.startswith("::")]
    return text


@pytest.fixture
def delivery(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {"": {}, f"node_modules/{NAME}": {"version": "1.0.0"}}}
    path = tmp_path / "app.zip"
    path.write_bytes(make_zip({f"lib/{NAME}.jar": make_zip({"com/acme/A.class": b"\xca\xfe\xba\xbe"}), f"lib/broken {NAME}.jar": b"PK\3\4nonsense",
                               f"web {NAME}/package-lock.json": json.dumps(lock), f"web {NAME}/requirements.txt": "requests>=2\n"}))
    return path


def test_a_scan_and_its_gate(tmp_path, delivery, capsys):
    assert cli.main(offline(tmp_path, delivery, "-o", str(tmp_path / "out"), "--fail-on", "high")) == 4
    out, err = capsys.readouterr()
    assert "INCOMPLETE" in harmless(out) and SHOWN + ".jar" in harmless(err)
    written = json.loads((tmp_path / "out/binwitness.json").read_text("utf-8"))
    assert {u["filename"] for u in written["unidentified"]} == {f"{NAME}.jar", f"broken {NAME}.jar"}


def test_a_name_that_is_no_text_can_be_written_to_the_terminal():
    """As Python has the name of a file that is not in the encoding of the system."""
    name = "caf\udce9"
    compared = comparison.compare_results(result([]), result([f"npm:{name}@1.0.0"], [("CVE-2026-1", "HIGH", [f"npm:{name}@1.0.0"])]))
    assert rb"caf\udce9" in comparison.render(compared).encode("utf-8")


def test_a_comparison_and_its_gate(tmp_path, capsys):
    for name, held in (("old", result([f"npm:{NAME}@1.0.0"])),
                       ("new", result([f"npm:{NAME}@1.0.0"], [("CVE-2026-1", "HIGH", [f"npm:{NAME}@1.0.0"])], unidentified=[NAME + ".jar"]))):
        (tmp_path / name).mkdir()
        (tmp_path / name / "binwitness.json").write_text(json.dumps(held), "utf-8")
    assert cli.main(["compare", str(tmp_path / "old"), str(tmp_path / "new"), "--fail-on", "high"]) == 3
    out, err = capsys.readouterr()
    assert SHOWN in harmless(out) and SHOWN in harmless(err)


def test_artifacts_left_out_of_what_is_to_be_looked_up(tmp_path, capsys):
    """Their coordinates are as a pom.properties in the delivery has them, which can write any character as \\u and its number."""
    coordinates = "groupId=org.acme\\u000a::error::forged\\u001b[31m\nartifactId=core\nversion=1.0\\u000a::error::forged\n"
    (tmp_path / "app.jar").write_bytes(make_zip({"META-INF/maven/org.acme/core/pom.properties": coordinates, "com/acme/A.class": b"\xca\xfe\xba\xbe"}))
    installed(tmp_path, [("org.example", "lib", "1.0", "1" * 40)])
    databases = ["--db-dir", str(tmp_path / "db")]
    assert cli.main(offline(tmp_path, tmp_path / "app.jar", "-o", str(tmp_path / "out"), *databases)) == 0
    harmless("".join(capsys.readouterr()))
    assert cli.main(["cache", "wanted", str(tmp_path / "out"), "-o", str(tmp_path / "wanted.txt"), *databases]) == 0
    assert r"org.acme\u000a::error::forged\u001b[31m:core:1.0\u000a::error::forged" in harmless(capsys.readouterr().err)


@pytest.mark.parametrize("arguments", [["scan", NAME, "-o", "{result}/out"], ["report", NAME], ["compare", "{result}", "{result}"]])
def test_why_a_command_was_not_carried_out(tmp_path, capsys, arguments):
    changed = result([], [("CVE-2026-1", "HIGH", [f"npm:{NAME}@1.0.0"])])
    (tmp_path / "binwitness.json").write_text(json.dumps(changed), "utf-8")
    with pytest.raises(SystemExit):
        cli.main([argument.format(result=tmp_path) for argument in arguments])
    assert SHOWN in harmless(capsys.readouterr().err)


def test_a_cross_check(tmp_path, monkeypatch, capsys):
    summary = {"components_in_both": 0, "findings_in_both": 0, "only_ours": 0, "only_theirs": 0, "only_theirs_by_class": {},
               "only_theirs_among_candidates": {}, "candidates_checked": True, "github_token": True}
    monkeypatch.setattr(cli, "crosscheck", lambda *a, **k: {"summary": summary, "groups_not_asked": [NAME]})
    monkeypatch.setattr(cli, "load_other", lambda path: None)
    (tmp_path / "result.json").write_text("{}", "utf-8")
    assert cli.main(["crosscheck", str(tmp_path / "result.json"), str(tmp_path / "result.json"), "-o", str(tmp_path / "checked.json")]) == 0
    assert SHOWN in harmless(capsys.readouterr().out)


@pytest.mark.parametrize("stream", [io.StringIO, Terminal])
def test_a_line_of_the_progress(monkeypatch, stream):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    out = stream()
    progress.to(out)(f"reading {NAME}")
    assert out.getvalue() == f"reading {SHOWN}\n"
