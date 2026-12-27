"""The file of accepted risks: what is an entry, and what is told of one that is not."""
import re
from datetime import date
from pathlib import Path

import pytest

from binwitness import acceptances

ENTRY = {"vulnerability": "CVE-2026-1000", "component": "pkg:npm/lib@1.2.0", "accepted-by": "Security team", "reason": "not reached",
         "until": "2026-12-31"}


def text(**changed):
    fields = {**ENTRY, **{name.replace("_", "-"): value for name, value in changed.items()}}
    return "".join(f"{name}: {value}\n" for name, value in fields.items() if value is not None)


def load(tmp_path, written, encoding="utf-8"):
    path = tmp_path / "accepted.txt"
    path.write_bytes(written.encode(encoding))
    return acceptances.load(path)


def problems(tmp_path, written):
    with pytest.raises(acceptances.Invalid) as wrong:
        load(tmp_path, written)
    start = f"{tmp_path / 'accepted.txt'}, line "
    assert all(problem.startswith(start) for problem in wrong.value.problems)
    return [problem.removeprefix(start) for problem in wrong.value.problems]


def test_an_entry(tmp_path):
    one, two = load(tmp_path, "# A comment.\n\n" + text() + "\n\n# Another one.\n" + text(vulnerability="GHSA-aaaa-bbbb-cccc", known_exploited="yes"))
    assert one == acceptances.Acceptance(line=3, vulnerability="CVE-2026-1000", component="pkg:npm/lib@1.2.0", accepted_by="Security team",
                                         reason="not reached", until=date(2026, 12, 31), known_exploited=False, named=("npm", "lib", "1.2.0"))
    assert two.line == 11 and two.known_exploited


@pytest.mark.parametrize("written", [
    text().replace("\n", "\r\n"), "\ufeff" + text(), text().replace(": ", ":"), text().replace(": ", "  :   "), "\n\n" + text().rstrip("\n"),
    text().replace("reason", "# a comment inside\nreason")])
def test_how_an_entry_can_be_written(tmp_path, written):
    one, = load(tmp_path, written)
    assert (one.vulnerability, one.accepted_by, one.reason) == ("CVE-2026-1000", "Security team", "not reached")


def test_a_reason_can_hold_a_colon_and_any_script(tmp_path):
    one, = load(tmp_path, text(reason="内网部署：不接收外部输入, see http://wiki/x", accepted_by="安全组"))
    assert (one.reason, one.accepted_by) == ("内网部署：不接收外部输入, see http://wiki/x", "安全组")


def test_a_file_without_an_entry_accepts_nothing(tmp_path):
    assert load(tmp_path, "") == load(tmp_path, "# Nothing yet.\n") == []


@pytest.mark.parametrize("purl, named", [
    ("pkg:maven/org.example/lib@1.0", ("maven", "org.example:lib", "1.0")), ("pkg:npm/%40scope/lib@1.0.0", ("npm", "@scope/lib", "1.0.0")),
    ("pkg:npm/@scope/lib@1.0.0", ("npm", "@scope/lib", "1.0.0")), ("pkg:pypi/Some_Thing@1.0", ("pypi", "some-thing", "1.0")),
    ("pkg:maven/a/b@1.0%2Bbuild", ("maven", "a:b", "1.0+build")), ("PKG:NPM/lib@1.0.0-rc.1", ("npm", "lib", "1.0.0-rc.1"))])
def test_a_component(tmp_path, purl, named):
    assert load(tmp_path, text(component=purl))[0].named == named


@pytest.mark.parametrize("purl, told", [
    ("lib@1.0", "is not a purl"), ("pkg:npm/lib", "has no version"), ("pkg:npm/lib@", "has no version"), ("pkg:npm/%40scope/lib", "has no version"),
    ("pkg:npm/@scope/lib", "has no version"), ("pkg:npm/lib@*", "not for a range"), ("pkg:npm/lib@^1.0", "not for a range"),
    ("pkg:npm/lib@~1.0", "not for a range"), ("pkg:npm/lib@>=1.0", "not for a range"), ("pkg:maven/a/b@[1.0,2.0)", "not for a range"),
    ("pkg:npm/lib@1.0 || 2.0", "not for a range"), ("pkg:maven/b@1.0", "is not the purl of a maven package"), ("pkg:maven//b@1.0", "is not the purl of a maven package"),
    ("pkg:npm/a/b@1.0", "is not the purl of a npm package"), ("pkg:pypi/a/b@1.0", "is not the purl of a pypi package"),
    ("pkg:maven/a/b@1.0?type=war", "leave out what begins with ? or #")])
def test_what_is_no_component(tmp_path, purl, told):
    problem, = problems(tmp_path, text(component=purl))
    assert problem.startswith("2: ") and told in problem


@pytest.mark.parametrize("field, value, told", [
    ("vulnerability", "CVE-2026-1", "is not one id"), ("vulnerability", "CVE-2026-1000, CVE-2026-1001", "is not one id"), ("vulnerability", "*", "states nothing"),
    ("until", "2026-02-31", "no day"), ("until", "31.12.2026", "no day"), ("until", "20261231", "no day"), ("until", "2026-W10-1", "no day"),
    ("until", "never", "no day"), ("until", "", "states nothing"), ("reason", "", "states nothing"), ("reason", "\u200b", "states nothing"),
    ("reason", "-", "states nothing"), ("accepted_by", "...", "states nothing"), ("known_exploited", "true", "which is yes or no"),
    ("known_exploited", "", "states nothing"), ("expires", "2026-12-31", "none of")])
def test_a_field_that_is_not_right(tmp_path, field, value, told):
    problem, = problems(tmp_path, text(**{field: value}))
    assert told in problem


@pytest.mark.parametrize("lacking", ENTRY)
def test_a_field_that_is_not_there(tmp_path, lacking):
    assert problems(tmp_path, "\n" + text(**{lacking: None})) == [f"2: begins an entry without '{lacking}'"]


def test_everything_that_is_wrong_is_told_at_once(tmp_path):
    told = problems(tmp_path, text(until="soon", reason="") + "\n" + text(component="lib") + "\njust words\n")
    assert [problem.partition(":")[0] for problem in told] == ["4", "5", "8", "13", "13"]


def test_two_entries_without_an_empty_line_between_them(tmp_path):
    told = problems(tmp_path, text() + text(vulnerability="CVE-2026-2000"))
    assert len(told) == 5 and all("a second time in one entry" in problem for problem in told)


def test_an_entry_twice(tmp_path):
    assert len(load(tmp_path, text() + "\n" + text(vulnerability="cve-2026-1000"))) == 1
    for changed in ({"until": "2027-01-01"}, {"reason": "another"}, {"accepted_by": "Someone"}, {"known_exploited": "yes"}):
        problem, = problems(tmp_path, text() + "\n" + text(**changed))
        assert problem.startswith("7: accepts what the entry in line 1 accepts")
    # Of another version, or of another vulnerability, it is another one.
    assert len(load(tmp_path, text() + "\n" + text(component="pkg:npm/lib@1.3.0") + "\n" + text(vulnerability="CVE-2026-2000"))) == 3


def test_a_file_that_is_no_text(tmp_path):
    with pytest.raises(acceptances.Invalid, match="cannot read"):
        load(tmp_path, text(), "utf-16")
    with pytest.raises(acceptances.Invalid, match="cannot read"):
        acceptances.load(tmp_path)


@pytest.mark.parametrize("page", ["gate.md", "zh-CN/gate.md"])
def test_the_file_in_the_documentation_can_be_used_as_it_is(tmp_path, page):
    shown = (Path(__file__).parent.parent / "docs" / page).read_text("utf-8")
    first, second = load(tmp_path, re.search(r"```\n(#.*?)```", shown, re.DOTALL)[1])
    assert (first.named, first.known_exploited) == (("maven", "com.fasterxml.jackson.core:jackson-databind", "2.11.4"), False)
    assert second.vulnerability == "CVE-2021-44228" and second.known_exploited
