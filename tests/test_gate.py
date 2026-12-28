"""What --fail-on decides: every case of the rules, by the exit status and by what is said of it."""
import csv
import json
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone

import pytest

from binwitness import cli, gate
from test_cli import npm_scan
from test_comparison import result

TODAY = date(2026, 6, 15)
LIB, NEXT = "npm:lib@1.2.0", "npm:lib@1.3.0"
CVE = "CVE-2026-1000"


the_day = gate.today


@pytest.fixture(autouse=True)
def on_a_day(monkeypatch):
    monkeypatch.setattr(gate, "today", lambda: TODAY)


def scan(components=(LIB,), findings=(), **more):
    out = result(components, findings, **{"finished": "2026-06-01T00:00:00+00:00", **more})
    out["summary"]["kev_catalog_entries"] = 1500
    for item in out["components"]:
        item["evidence"] = [{"method": "manifest"}]
    return out


def found(ident=CVE, severity="HIGH", on=(LIB,), **fields):
    return ident, severity, list(on), fields


def accept(vulnerability=CVE, component="pkg:npm/lib@1.2.0", until="2026-12-31", **more):
    fields = {"vulnerability": vulnerability, "component": component, "accepted-by": "Security team", "reason": "never given input from outside",
              "until": until, **{name.replace("_", "-"): value for name, value in more.items()}}
    return "\n".join(f"{name}: {value}" for name, value in fields.items() if value is not None) + "\n"


@pytest.fixture
def judge(tmp_path, capsys):
    """Runs `compare` with the gate: its exit status, what it says of the gate, and gate.json."""
    def run(old, new, *options, accepted=None):
        for name, held in (("old", old), ("new", new)):
            (tmp_path / name).mkdir(exist_ok=True)
            (tmp_path / name / "binwitness.json").write_text(json.dumps(held), "utf-8")
        if accepted is not None:
            (tmp_path / "accepted.txt").write_text("# Risks that were accepted.\n\n" + "\n".join(accepted), "utf-8")
            options = *options, "--accepted", str(tmp_path / "accepted.txt")
        capsys.readouterr()
        try:
            status = cli.main(["compare", str(tmp_path / "old"), str(tmp_path / "new"), "-o", str(tmp_path / "out"), *(options or HIGH)])
        except SystemExit as stop:
            status = stop.code
        file = tmp_path / "out" / "gate.json"
        outcome = json.loads(file.read_text("utf-8")) if file.exists() else None
        assert outcome is None or outcome["exit_status"] == status
        return status, "\n".join(line for line in capsys.readouterr().err.splitlines() if not line.startswith("wrote ")), outcome
    return run


HIGH = "--fail-on", "high"
WITH_KEV = *HIGH, "--fail-on-kev"
KNOWN = {"kev_date_added": "2026-05-01"}


def counted(outcome):
    return [(row["id"], row["component"], [why["code"] for why in row["because"]], row["switches"]) for row in outcome["counted"]]


def open_questions(outcome):
    return [question["code"] for question in outcome["cannot_tell"]]


# The rules, in their order. ------------------------------------------------------------------------------------------------

def test_1_a_new_finding_at_the_severity(judge):
    status, said, outcome = judge(scan(), scan(findings=[found()]))
    assert status == 3
    assert counted(outcome) == [(CVE, "pkg:npm/lib@1.2.0", ["new"], ["--fail-on"])]
    assert said.splitlines()[-2:] == ["binwitness: --fail-on: 1 finding fails the gate:",
                                      f"binwitness:   high     {CVE} pkg:npm/lib@1.2.0: new (advisory data changed since) [--fail-on high]; "
                                      "what to do: not looked for (--no-upgrades)"]


def test_2_a_new_finding_below_it(judge):
    status, said, outcome = judge(scan(), scan(findings=[found(severity="MEDIUM")]))
    assert (status, said, outcome["counted"]) == (0, "", [])


def test_3_a_new_finding_below_it_that_is_known_to_be_exploited(judge):
    status, said, outcome = judge(scan(), scan(findings=[found(severity="MEDIUM", **KNOWN)]), *WITH_KEV)
    assert status == 3
    assert counted(outcome) == [(CVE, "pkg:npm/lib@1.2.0", ["new", "known-exploited"], ["--fail-on-kev"])]
    assert "known to be exploited since 2026-05-01 [--fail-on-kev]" in said


def test_4_the_same_without_the_switch_for_it(judge):
    status, said, outcome = judge(scan(), scan(findings=[found(severity="MEDIUM", **KNOWN)]))
    assert status == 0
    assert said == f"binwitness: --fail-on: 1 finding known to be exploited ({CVE}) is not counted: --fail-on-kev counts it"
    assert [row["id"] for row in outcome["not_counted"]["known_exploited_without_the_switch"]] == [CVE]


def test_5_a_finding_that_was_there_before(judge):
    status, said, outcome = judge(scan(findings=[found()]), scan(findings=[found()]))
    assert status == 0
    assert said == "binwitness: --fail-on: 1 finding at that severity was in the old scan already and is not counted"
    assert [row["id"] for row in outcome["not_counted"]["remaining"]] == [CVE]


def test_6_one_that_was_there_before_and_is_more_severe_now(judge):
    status, said, outcome = judge(scan(findings=[found(severity="MEDIUM")]), scan(findings=[found()]))
    assert status == 3
    assert counted(outcome) == [(CVE, "pkg:npm/lib@1.2.0", ["severity-raised"], ["--fail-on"])]
    assert "its severity was medium in the old scan [--fail-on high]" in said


def test_7_one_that_was_there_before_and_is_known_to_be_exploited_now(judge):
    old, new = scan(findings=[found(severity="LOW")]), scan(findings=[found(severity="LOW", **KNOWN)])
    status, said, outcome = judge(old, new, *WITH_KEV)
    assert status == 3
    assert counted(outcome) == [(CVE, "pkg:npm/lib@1.2.0", ["known-exploited", "newly-known-exploited"], ["--fail-on-kev"])]
    assert "it was not known to be exploited in the old scan" in said
    # It was so before: nothing changed. And without the switch, that is said as of a new one, at the severity too.
    assert judge(new, new, *WITH_KEV)[0] == 0
    for severity in ("LOW", "HIGH"):
        status, said, _ = judge(scan(findings=[found(severity=severity)]), scan(findings=[found(severity=severity, **KNOWN)]))
        assert status == 0 and "--fail-on-kev counts it" in said


def test_what_is_known_to_be_exploited_is_said_without_the_switch_only_when_nothing_else_is_said_of_it(judge):
    new = scan(findings=[found(**KNOWN)])
    status, said, _ = judge(scan(), new)
    assert status == 3 and "--fail-on-kev" not in said
    status, said, _ = judge(scan(), new, *HIGH, accepted=[accept(known_exploited="yes")])
    assert status == 0 and "--fail-on-kev" not in said
    low = scan(findings=[found(severity="LOW", **KNOWN)])
    assert "--fail-on-kev" not in judge(scan(), low, *HIGH, accepted=[accept(known_exploited="yes")])[1]
    low["components"][0]["scope"] = "dev"
    assert "--fail-on-kev" not in judge(scan(), low, *HIGH, "--fail-on-ignore-dev")[1]


def test_8_one_that_was_fixed(judge):
    assert judge(scan(findings=[found()]), scan([NEXT]))[:2] == (0, "")


def test_9_one_that_is_not_reported_any_more(judge):
    status, said, outcome = judge(scan(findings=[found()]), scan())
    assert status == 0
    assert said == ("binwitness: --fail-on: 1 finding is not reported any more, though what had it is still delivered: not counted, and "
                    "not fixed by the delivery")
    assert [row["id"] for row in outcome["not_counted"]["no_longer_reported"]] == [CVE]


def test_10_one_that_could_not_be_confirmed(judge):
    # Its component is there and was not looked up.
    status, said, outcome = judge(scan(findings=[found()]), scan([LIB + "?"]))
    assert status == 4
    assert open_questions(outcome) == ["unconfirmed"]
    assert [row["id"] for row in outcome["cannot_tell"][0]["findings"]] == [CVE]
    assert f"  high     {CVE} lib 1.2.0: not checked in the new scan" in said
    # Below the severity it would not count either.
    assert judge(scan(findings=[found(severity="LOW")]), scan([LIB + "?"]))[0] == 0


@pytest.mark.parametrize("incomplete, text", [
    ({"files_not_read": 1}, "1 file(s) not read"), ({"jars_not_looked_up": 2}, "2 jars not looked up"),
    ({"scripts_not_looked_up": 1}, "1 scripts not looked up"), ({"lockfiles_not_read": 1}, "1 lock file(s) not read"),
    ({"vulnerabilities_not_checked": 3}, "vulnerabilities not checked for 3 components")])
def test_11_a_new_scan_that_is_not_whole(judge, incomplete, text):
    status, said, outcome = judge(scan(), scan(incomplete=incomplete))
    assert status == 4
    assert open_questions(outcome) == ["not-everything-checked"]
    assert f"the new scan could not check everything: {text}" in said


def test_12_a_new_scan_that_is_not_whole_and_has_a_new_finding(judge):
    status, said, outcome = judge(scan(), scan(findings=[found()], incomplete={"files_not_read": 1}))
    assert status == 3
    assert len(outcome["counted"]) == 1 and open_questions(outcome) == ["not-everything-checked"]
    assert "could not check everything: 1 file(s) not read" in said and said.splitlines()[-2].endswith("1 finding fails the gate:")


def test_13_an_old_scan_that_is_not_whole(judge):
    status, said, outcome = judge(scan(incomplete={"files_not_read": 1}), scan())
    assert status == 0
    assert said == ("binwitness: --fail-on: the old scan could not check everything (1 file(s) not read): what is new to it may have been "
                    "there before")
    assert outcome["old_scan_not_whole"] == ["1 file(s) not read"]


def test_14_a_new_finding_that_was_accepted(judge, tmp_path):
    status, said, outcome = judge(scan(), scan(findings=[found()]), accepted=[accept()], *HIGH)
    assert status == 0
    assert said.splitlines() == [
        "binwitness: --fail-on: 1 finding at that severity is accepted:",
        f"binwitness:   high     {CVE} pkg:npm/lib@1.2.0: by Security team until 2026-12-31 (line 3): never given input from outside"]
    assert outcome["not_counted"]["accepted"][0]["acceptance"] == {
        "line": 3, "accepted_by": "Security team", "reason": "never given input from outside", "until": "2026-12-31", "known_exploited": False}
    assert [(entry["state"], entry["why"]) for entry in outcome["acceptances"]] == [("holds", [])]
    with (tmp_path / "out" / "comparison.csv").open(encoding="utf-8-sig", newline="") as handle:
        row, = csv.DictReader(handle)
    assert row["accepted"] == "pkg:npm/lib@1.2.0 by Security team until 2026-12-31: never given input from outside"


@pytest.mark.parametrize("before", [[], [found()]])
def test_15_an_acceptance_that_ended_yesterday(judge, before):
    status, said, outcome = judge(scan(findings=before), scan(findings=[found()]), *HIGH, accepted=[accept(until="2026-06-14")])
    assert status == 3
    assert "the acceptance in line 3 does not hold: it was accepted until 2026-06-14" in said
    assert counted(outcome)[0][2] == [*([] if before else ["new"]), "expired"]


def test_16_an_acceptance_that_ends_today(judge):
    assert judge(scan(), scan(findings=[found()]), *HIGH, accepted=[accept(until="2026-06-15")])[0] == 0


@pytest.mark.parametrize("old", [scan(findings=[found()]), scan()])
def test_17_an_acceptance_of_another_version(judge, old):
    status, said, outcome = judge(old, scan([NEXT], [found(on=[NEXT])]), *HIGH, accepted=[accept()])
    assert status == 3
    assert counted(outcome)[0][1] == "pkg:npm/lib@1.3.0" and counted(outcome)[0][2][-1] == "other-version"
    assert "what was accepted is version 1.2.0" in said


@pytest.mark.parametrize("before", [[], [found()], [found(**KNOWN)]])
@pytest.mark.parametrize("switches", [HIGH, WITH_KEV])
def test_18_an_acceptance_that_does_not_know_of_the_exploitation(judge, before, switches):
    status, said, outcome = judge(scan(findings=before), scan(findings=[found(**KNOWN)]), *switches, accepted=[accept()])
    assert status == 3
    assert "it is known to be exploited, and the entry does not say `known-exploited: yes`" in said
    status, said, _ = judge(scan(findings=before), scan(findings=[found(**KNOWN)]), *switches, accepted=[accept(known_exploited="no")])
    assert status == 3


@pytest.mark.parametrize("switches", [HIGH, WITH_KEV])
def test_19_an_acceptance_that_knows_of_it(judge, switches):
    assert judge(scan(), scan(findings=[found(**KNOWN)]), *switches, accepted=[accept(known_exploited="yes")])[0] == 0


@pytest.mark.parametrize("entry, text", [
    (accept("CVE-2026-9999"), "this scan has no such finding in that component"),
    (accept(component="pkg:npm/gone@1.0"), "this scan has no such component")])
def test_20_an_acceptance_that_matches_nothing(judge, entry, text):
    status, said, outcome = judge(scan(), scan(), *HIGH, accepted=[entry])
    assert status == 0 and "(line 3) is not used: " + text in said
    assert [entry["state"] for entry in outcome["acceptances"]] == ["unused"]
    assert judge(scan(), scan(findings=[found()]), *HIGH, accepted=[entry])[0] == 3


@pytest.mark.parametrize("entries, line, text", [
    ([accept(until=None)], 3, "without 'until'"), ([accept(component="pkg:npm/lib")], 4, "has no version"),
    ([accept(until="2026-02-31")], 7, "'2026-02-31'"),
    ([accept(), accept(until="2026-11-30")], 9, "not in the same terms"), ([accept(), accept(reason="another one")], 9, "not in the same terms"),
    ([accept(), accept(**{"accepted-by": "Someone else"})], 9, "not in the same terms"),
    ([accept(), accept(known_exploited="yes")], 9, "not in the same terms")])
def test_21_a_file_of_acceptances_that_is_not_right(judge, entries, line, text):
    status, said, outcome = judge(scan(), scan(findings=[found()]), *HIGH, accepted=entries)
    assert (status, outcome) == (2, None)
    assert f"accepted.txt, line {line}: " in said and text in said


def test_21_the_same_acceptance_twice_is_one(judge):
    status, _, outcome = judge(scan(), scan(findings=[found()]), *HIGH, accepted=[accept(), accept()])
    assert status == 0 and len(outcome["acceptances"]) == 1


@pytest.mark.parametrize("name", ["GHSA-aaaa-bbbb-cccc", "ghsa-AAAA-bbbb-cccc", "cve-2026-1000"])
def test_22_an_acceptance_by_another_id(judge, name):
    new = scan(findings=[found(aliases=["GHSA-aaaa-bbbb-cccc"])])
    assert judge(scan(), new, *HIGH, accepted=[accept(name)])[0] == 0


def test_23_an_acceptance_by_an_id_that_two_findings_have(judge):
    shared = {"aliases": ["GHSA-aaaa-bbbb-cccc"]}
    new = scan(findings=[found(**shared), found("CVE-2026-2000", **shared)])
    status, said, outcome = judge(scan(), new, *HIGH, accepted=[accept("GHSA-aaaa-bbbb-cccc")])
    assert status == 3 and {row[0] for row in counted(outcome)} == {CVE, "CVE-2026-2000"}
    assert f"GHSA-aaaa-bbbb-cccc is {CVE} and CVE-2026-2000 in this component: name the CVE" in said
    # Each by its own.
    assert judge(scan(), new, *HIGH, accepted=[accept(), accept("CVE-2026-2000")])[0] == 0
    # In another component there is one of them only.
    new = scan([LIB, "npm:b@1.0.0"], [found(**shared), found("CVE-2026-2000", on=["npm:b@1.0.0"], **shared)])
    status, _, outcome = judge(scan(), new, *HIGH, accepted=[accept("GHSA-aaaa-bbbb-cccc")])
    assert status == 3 and [row[0] for row in counted(outcome)] == ["CVE-2026-2000"]


def test_24_another_vulnerability_of_the_same_advisory(judge):
    shared = {"aliases": ["GHSA-aaaa-bbbb-cccc"]}
    status, _, outcome = judge(scan(findings=[found(**shared)]), scan(findings=[found(**shared), found("CVE-2026-2000", **shared)]))
    assert status == 3 and counted(outcome) == [("CVE-2026-2000", "pkg:npm/lib@1.2.0", ["new"], ["--fail-on"])]


def test_25_no_list_of_what_is_exploited(judge):
    old, new = scan(findings=[found(severity="LOW")]), scan(findings=[found(severity="LOW")], incomplete={"kev_catalog_unavailable": True})
    status, said, outcome = judge(old, new, *WITH_KEV)
    assert status == 4 and open_questions(outcome) == ["no-exploit-data"]
    assert "the new scan could not look up what is known to be exploited" in said and "db sync" not in said
    new["summary"]["datasets_to_install"] = ["osv-npm", "kev"]
    said = judge(old, new, *WITH_KEV)[1]
    assert "exploited (CISA KEV) (binwitness db sync kev installs data that this scan did not have)" in said
    assert judge(old, new)[0] == 0      # it was not asked for
    new["vulnerabilities"]["CVE-2026-2000"] = scan(findings=[found("CVE-2026-2000")])["vulnerabilities"]["CVE-2026-2000"]
    assert judge(old, new, *WITH_KEV)[0] == 3


def test_26_one_of_two_versions_is_accepted(judge):
    both = scan([LIB, NEXT], [found(on=[LIB, NEXT])])
    for old in (scan(), scan(findings=[found()])):
        status, said, outcome = judge(old, both, *HIGH, accepted=[accept()])
        assert status == 3 and [row[1] for row in counted(outcome)] == ["pkg:npm/lib@1.3.0"]


# What the rules leave to judge. ---------------------------------------------------------------------------------------------

def test_a_version_that_comes_in_addition_is_new_and_one_that_takes_the_place_of_another_is_not(judge):
    old = scan(findings=[found()])
    status, _, outcome = judge(old, scan([LIB, NEXT], [found(on=[LIB, NEXT])]))
    assert status == 3 and counted(outcome) == [(CVE, "pkg:npm/lib@1.3.0", ["new"], ["--fail-on"])]
    assert [row["component"] for row in outcome["not_counted"]["remaining"]] == ["pkg:npm/lib@1.2.0"]
    assert judge(old, scan([NEXT], [found(on=[NEXT])]))[0] == 0
    # One of the two is there in addition, and nothing tells which.
    later = "npm:lib@1.4.0"
    status, _, outcome = judge(old, scan([NEXT, later], [found(on=[NEXT, later])]))
    assert status == 3 and len(outcome["counted"]) == 2
    # It was delivered before, and did not have the finding.
    status, _, outcome = judge(scan([LIB, NEXT], [found()]), scan([NEXT], [found(on=[NEXT])]))
    assert status == 3 and counted(outcome)[0][:2] == (CVE, "pkg:npm/lib@1.3.0")


def test_another_build_of_a_python_version_is_there_in_addition(judge):
    cpu, cuda = "npm:lib@1.2.0+cpu", "npm:lib@1.2.0+cu118"
    old, both, other = (json.loads(json.dumps(scan(of, [found(on=of)])).replace("pkg:npm/", "pkg:pypi/").replace('"npm"', '"pypi"'))
                        for of in ([cpu], [cpu, cuda], [cuda]))
    status, _, outcome = judge(old, both, *HIGH, accepted=[accept(component="pkg:pypi/lib@1.2.0+cpu")])
    assert status == 3 and [row[1] for row in counted(outcome)] == ["pkg:pypi/lib@1.2.0+cu118"]
    # One in the place of the other is what was there.
    assert judge(old, other)[0] == 0


@pytest.mark.parametrize("before, now, counts", [
    # (version, for development), as the old and the new delivery have them
    ([("1.2.0", False), ("1.3.0", True)], [("1.2.0", False), ("1.3.0", False)], ["1.3.0"]),
    ([("1.2.0", False), ("1.3.0", True)], [("1.2.0", False), ("1.4.0", False)], ["1.4.0"]),
    ([("1.2.0", False), ("1.3.0", True)], [("1.4.0", False)], []),                      # the one that was delivered before
    ([("1.2.0", False), ("1.3.0", True)], [("1.4.0", False), ("1.5.0", False)], ["1.4.0", "1.5.0"]),
    ([("1.2.0", False), ("1.3.0", True)], [("1.4.0", False), ("1.5.0", True)], []),
    ([("1.2.0", True), ("1.3.0", True)], [("1.4.0", False)], ["1.4.0"])])
def test_a_version_that_was_for_development_only_counts_once_it_is_not(judge, before, now, counts):
    def delivery(versions):
        made = scan([f"npm:lib@{version}" for version, _ in versions], [found(on=[f"npm:lib@{version}" for version, _ in versions])])
        for item, (_, development) in zip(made["components"], versions, strict=True):
            item["scope"] = "dev" if development else "runtime"
        return made
    status, _, outcome = judge(delivery(before), delivery(now), *HIGH, "--fail-on-ignore-dev")
    assert [row[1].partition("@")[2] for row in counted(outcome)] == counts and status == (3 if counts else 0)
    assert all(row[2] == ["not-for-development-any-more"] for row in counted(outcome))


def test_a_version_that_had_no_finding_before_does_not_make_another_one_new_to_production(judge):
    """1.4.0 is in the place of 1.2.0, which was no development dependency; 1.3.0 was there without the finding."""
    old = scan(["npm:lib@1.2.0", "npm:lib@1.3.0"], [found(on=["npm:lib@1.2.0"])])
    new = scan(["npm:lib@1.4.0", "npm:lib@1.3.0"], [found(on=["npm:lib@1.4.0", "npm:lib@1.3.0"])])
    _, _, outcome = judge(old, new, *HIGH, "--fail-on-ignore-dev")
    assert [(row[1], row[2]) for row in counted(outcome)] == [("pkg:npm/lib@1.3.0", ["new"])]


def test_the_outcome_says_which_scans_it_is_about(judge):
    old, new = {**scan(), "identity": "a" * 64}, {**scan(), "identity": "b" * 64}
    outcome = judge(old, new)[2]
    assert (outcome["old"]["identity"], outcome["new"]["identity"]) == ("a" * 64, "b" * 64)


def test_a_higher_severity_counts_above_the_level_too_and_an_unknown_one_ranks_as_low(judge):
    def raised(before, after, *options):
        return judge(scan(findings=[found(severity=before)]), scan(findings=[found(severity=after)]), *(options or HIGH))[0]
    assert raised("HIGH", "CRITICAL") == 3 and raised("CRITICAL", "HIGH") == 0
    assert raised("UNKNOWN", "HIGH") == 3
    assert raised("UNKNOWN", "LOW", "--fail-on", "low") == 0 and raised("LOW", "UNKNOWN", "--fail-on", "low") == 0
    assert raised("LOW", "MEDIUM") == 0


def test_a_severity_that_nobody_states_counts_at_low_only(judge):
    new = scan(findings=[found(severity="UNKNOWN")])
    status, said, outcome = judge(scan(), new)
    assert status == 0 and f"that leaves out 1 finding whose advisories state no severity ({CVE})" in said
    assert judge(scan(), new, "--fail-on", "low")[0] == 3
    # The one that was there before is not told of again.
    assert judge(new, new)[:2] == (0, "")
    # Nor what somebody accepted, nor any where the severity decides nothing.
    assert "state no severity" not in judge(scan(), new, *HIGH, accepted=[accept()])[1]
    assert judge(scan(), new, "--fail-on-kev")[:2] == (0, "")


def test_a_malicious_package_counts_whatever_else_holds(judge):
    new = scan(findings=[found("MAL-2026-1", "UNKNOWN", malicious=True)])
    new["components"][0]["scope"] = "dev"
    for options in ((*HIGH, "--fail-on-ignore-dev"), ("--fail-on-kev",)):
        status, _, outcome = judge(scan(), new, *options)
        assert status == 3 and counted(outcome)[0][2] == ["new"]
        status, _, outcome = judge(new, new, *options)
        assert status == 3 and counted(outcome)[0][2] == ["malicious"]
        assert judge(new, new, *options, accepted=[accept("MAL-2026-1")])[0] == 0


def test_a_finding_of_development_dependencies(judge):
    ignoring = *HIGH, "--fail-on-ignore-dev"
    dev, runtime = scan(findings=[found()]), scan(findings=[found()])
    dev["components"][0]["scope"] = "dev"
    assert judge(scan(), dev)[0] == 3
    status, said, _ = judge(scan(), dev, *ignoring)
    assert (status, said) == (0, "binwitness: --fail-on-ignore-dev: 1 finding at that severity is only in development dependencies and was "
                                 "not counted")
    status, said, outcome = judge(dev, runtime, *ignoring)
    assert status == 3 and counted(outcome)[0][2] == ["not-for-development-any-more"]
    assert judge(dev, runtime)[0] == 0
    # One that cannot be confirmed is of no more weight than it was.
    gone = scan([LIB + "?"])
    assert judge(dev, gone, *ignoring)[0] == 0 and judge(dev, gone)[0] == 4
    malicious = scan(findings=[found("MAL-2026-1", malicious=True)])
    malicious["components"][0]["scope"] = "dev"
    assert judge(malicious, gone, *ignoring)[0] == 4


def test_a_finding_that_counts_elsewhere_is_not_told_as_one_of_development_dependencies_only(judge):
    new = scan([LIB, "npm:other@1.0.0"], [found(on=[LIB, "npm:other@1.0.0"])])
    new["components"][0]["scope"] = "dev"
    status, said, outcome = judge(scan(["npm:other@0.9.0"]), new, *HIGH, "--fail-on-ignore-dev")
    assert status == 3 and "only in development dependencies" not in said
    assert [row["component"] for row in outcome["not_counted"]["for_development"]] == ["pkg:npm/lib@1.2.0"]


def test_a_new_scan_that_leaves_out_more(judge):
    for more, text in (({"exclude": ["docs/**"]}, "exclude: docs/**"), ({"first_party_npm": ["lib"]}, "first_party_npm: lib"),
                       ({"scan_js": False}, "scan_js off")):
        status, said, outcome = judge(scan(), scan(**more))
        assert status == 4 and open_questions(outcome) == ["leaves-out-more"] and text in said
        assert judge(scan(**more), scan())[0] == 0 and judge(scan(**more), scan(**more))[0] == 0


def test_a_scan_with_nothing_in_it(judge):
    status, said, outcome = judge(scan(), scan([]))
    assert status == 4 and open_questions(outcome) == ["nothing-to-check"] and "found nothing to check" in said
    assert said.splitlines()[0] == ("binwitness: --fail-on: nothing new at that severity was found, but that does not say that there is none:")
    # A result of an earlier release does not say what a component is known by.
    earlier = scan()
    del earlier["components"][0]["evidence"]
    assert judge(scan(), earlier)[0] == 0


def test_what_is_said_of_the_rest_does_not_pass_over_what_was_accepted(judge):
    missing = {"unidentified": ["a.jar"]}
    new = scan(findings=[found()], **missing)
    assert judge(scan(), scan(**missing))[1].startswith("binwitness: --fail-on: nothing new at that severity was found in what was identified; ")
    assert "--fail-on: nothing else new at that severity was found in what was identified; " in judge(scan(), new, *HIGH, accepted=[accept()])[1]


def test_a_scan_that_had_nothing_to_look_up_in_the_list_of_what_is_exploited(judge):
    # The list is read for findings only: none of its entries were read here, and none were missed.
    new = scan()
    new["summary"]["kev_catalog_entries"] = 0
    assert judge(scan(), new, *WITH_KEV)[0] == 0
    new = scan(findings=[found(severity="LOW")])
    new["summary"]["kev_catalog_entries"] = 0
    status, _, outcome = judge(scan(), new, *WITH_KEV)
    assert status == 4 and open_questions(outcome) == ["no-exploit-data"]


def test_a_severity_that_rose_below_the_level_does_not_count(judge):
    # It reaches the gate as one that is exploited, and was so before.
    old, new = (scan(findings=[found(severity=severity, **KNOWN)]) for severity in ("LOW", "MEDIUM"))
    assert judge(old, new, *WITH_KEV)[0] == 0


def test_an_old_scan_without_a_list_of_what_is_exploited(judge):
    old, new = scan(findings=[found(severity="LOW")], incomplete={"kev_catalog_unavailable": True}), scan(findings=[found(severity="LOW", **KNOWN)])
    status, said, outcome = judge(old, new, *WITH_KEV)
    assert status == 4 and open_questions(outcome) == ["not-known-exploited-before"] and CVE in said
    # A new one counts whatever was known then.
    assert judge(scan(["npm:other@1.0.0"], incomplete={"kev_catalog_unavailable": True}), new, *WITH_KEV)[0] == 3


def test_what_is_gone_from_sight_may_have_been_exploited_where_the_old_scan_had_no_such_list(judge):
    old = scan(findings=[found(severity="LOW")], incomplete={"kev_catalog_unavailable": True})
    status, said, outcome = judge(old, scan([LIB + "?"]), *WITH_KEV)
    assert status == 4 and open_questions(outcome) == ["unconfirmed-exploitation-not-known"] and CVE in said
    # Without the switch it would not count in any case; and that it is fixed says enough.
    assert judge(old, scan([LIB + "?"]))[0] == 0
    assert judge(old, scan(["npm:lib@2.0.0"]), *WITH_KEV)[0] == 0
    # At the severity it is an open question already.
    old = scan(findings=[found()], incomplete={"kev_catalog_unavailable": True})
    assert open_questions(judge(old, scan([LIB + "?"]), *WITH_KEV)[2]) == ["unconfirmed"]


def test_a_component_that_was_not_checked_is_told_without_a_summary_too(judge):
    new = scan([LIB + "?", NEXT])
    del new["summary"]["incomplete"]
    status, said, _ = judge(scan([LIB, NEXT]), new)
    assert status == 4 and "vulnerabilities not checked for 1 components" in said


def test_a_result_with_findings_in_what_it_does_not_list_is_refused(judge):
    new = scan([LIB, NEXT], [found()])
    del new["components"][0]
    status, said, outcome = judge(scan(findings=[found()]), new)
    assert (status, outcome) == (2, None)
    assert "was changed after the scan: it has findings in pkg:npm/lib@1.2.0, which is not among its components" in said


def test_an_acceptance_that_cannot_be_checked_for_want_of_that_list(judge):
    new = scan(findings=[found()], incomplete={"kev_catalog_unavailable": True})
    for old in (scan(), scan(findings=[found()])):
        status, _, outcome = judge(old, new, *HIGH, accepted=[accept()])
        assert status == 4 and open_questions(outcome) == ["acceptance-not-verified"]
        assert judge(old, new, *HIGH, accepted=[accept(known_exploited="yes")])[0] == 0
        assert judge(old, new, *HIGH, accepted=[accept(until="2026-06-14")])[0] == 3


def test_an_acceptance_of_what_could_not_be_confirmed(judge):
    status, _, outcome = judge(scan(findings=[found()]), scan([LIB + "?"]), *HIGH, accepted=[accept()])
    assert status == 4 and outcome["acceptances"][0]["state"] == "unused"


def test_an_acceptance_that_does_not_hold_counts_only_from_the_severity_on(judge):
    new = scan(findings=[found(severity="LOW")])
    status, said, _ = judge(new, new, *HIGH, accepted=[accept(until="2026-06-14")])
    assert status == 0 and "(line 3) does not hold: it was accepted until 2026-06-14" in said


def test_an_acceptance_that_names_what_is_only_an_alias(judge):
    # One record can state two CVEs, and the finding goes by the first.
    new = scan(findings=[found(aliases=["CVE-2026-1001", "GHSA-aaaa-bbbb-cccc"])])
    status, said, _ = judge(scan(), new, *HIGH, accepted=[accept("CVE-2026-1001")])
    assert status == 3 and f"CVE-2026-1001 is told as {CVE}: name that" in said


def test_acceptances_that_turn_out_to_be_of_one_finding(judge):
    new = scan(findings=[found(aliases=["GHSA-aaaa-bbbb-cccc"])])
    status, said, outcome = judge(scan(), new, *HIGH, accepted=[accept(), accept("GHSA-aaaa-bbbb-cccc", until="2027-01-31")])
    assert (status, outcome) == (2, None) and "line 9: " in said and f"(both are {CVE})" in said
    assert judge(scan(), new, *HIGH, accepted=[accept(), accept("GHSA-aaaa-bbbb-cccc")])[0] == 0


def test_one_acceptance_holds_whatever_another_version_was_accepted_for(judge):
    new = scan([NEXT], [found(on=[NEXT])])
    status, said, _ = judge(scan(), new, *HIGH, accepted=[accept(), accept(component="pkg:npm/lib@1.3.0")])
    assert status == 0 and "line 3) does not hold: what was accepted is version 1.2.0" in said


def test_the_switch_for_what_is_exploited_by_itself(judge):
    new = scan(findings=[found(), found("CVE-2026-2000", "LOW", **KNOWN)])
    status, said, outcome = judge(scan(), new, "--fail-on-kev")
    assert status == 3 and [row[0] for row in counted(outcome)] == ["CVE-2026-2000"] and "--fail-on:" not in said


def test_what_is_apart_from_the_findings_is_told_and_not_counted(judge):
    new = scan()
    new["products"] = [{"product": "example:app", "version": "1.0", "vulnerabilities": [
        {"id": "CVE-2026-3000", "severity": "CRITICAL", "kev_date_added": None, "description": "", "flags": [], "published": ""}]}]
    new["candidates"] = {f"CVE-2026-{n}": {"id": f"CVE-2026-{n}", "severity": severity, "kev_date_added": None, "description": "",
                                           "affects": {"pkg:npm/lib@1.2.0": {}}} for n, severity in ((4000, "HIGH"), (4001, "LOW"))}
    new["summary"]["candidates"] = {"checked": True}
    status, said, outcome = judge(scan(), new)
    assert status == 0
    assert said.splitlines() == [
        "binwitness: --fail-on: 1 record of a product named with --product is not counted, 1 of them at that severity",
        "binwitness: --fail-on: 2 NVD candidates are not counted, 1 of them at that severity"]
    assert [row["id"] for row in outcome["not_counted"]["product_records"]] == ["CVE-2026-3000"]
    assert [row["id"] for row in outcome["not_counted"]["candidates"]] == ["CVE-2026-4000", "CVE-2026-4001"]


def test_an_earlier_verdict_does_not_stay_beside_other_results(judge, tmp_path):
    judge(scan(), scan(findings=[found()]))
    assert (tmp_path / "out" / "gate.json").exists()
    assert cli.main(["compare", str(tmp_path / "old"), str(tmp_path / "new"), "-o", str(tmp_path / "out")]) == 0
    assert not (tmp_path / "out" / "gate.json").exists()
    # A file of that name that is not one of ours stays.
    (tmp_path / "out" / "gate.json").write_text('{"gate": 1}')
    assert cli.main(["compare", str(tmp_path / "old"), str(tmp_path / "new"), "-o", str(tmp_path / "out")]) == 0
    assert (tmp_path / "out" / "gate.json").exists()


def test_an_earlier_verdict_that_cannot_be_removed_stops_the_command(judge, tmp_path, monkeypatch, capsys):
    judge(scan(), scan(findings=[found()]))

    def held(self, missing_ok=False):
        raise PermissionError(13, "in use")
    monkeypatch.setattr("pathlib.Path.unlink", held)
    with pytest.raises(SystemExit) as stop:
        cli.main(["compare", str(tmp_path / "old"), str(tmp_path / "new"), "-o", str(tmp_path / "out"), *HIGH])
    assert stop.value.code == 2 and "gate.json, which is about an earlier result" in capsys.readouterr().err


@pytest.mark.parametrize("option", [["--accepted", "x"], ["--fail-on-ignore-dev"]])
def test_an_option_of_the_gate_without_the_gate_is_refused(tmp_path, capsys, option):
    with pytest.raises(SystemExit) as stop:
        cli.main(["compare", str(tmp_path), str(tmp_path), *option])
    assert stop.value.code == 2 and "needs --fail-on" in capsys.readouterr().err


def test_a_result_without_a_vulnerability_lookup_is_refused(judge):
    status, _, outcome = judge(scan(), scan(vulnerabilities=False))
    assert (status, outcome) == (2, None)


def test_the_day_is_the_same_wherever_the_command_runs(monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            here = datetime(2026, 6, 15, 23, 30, tzinfo=timezone.utc)
            return here.astimezone(tz or timezone(timedelta(hours=9)))
    monkeypatch.setattr(gate, "datetime", Clock)
    assert the_day() == date(2026, 6, 15)


def test_the_worst_is_told_first(judge):
    new = scan(findings=[found("CVE-2026-1000"), found("CVE-2026-3000", "CRITICAL"), found("CVE-2026-2000", "CRITICAL")])
    assert [row["id"] for row in judge(scan(), new)[2]["counted"]] == ["CVE-2026-2000", "CVE-2026-3000", "CVE-2026-1000"]


def test_no_more_than_a_screen_of_findings_is_told_and_the_file_has_them_all(judge, tmp_path):
    status, said, outcome = judge(scan(), scan(findings=[found(f"CVE-2026-{1000 + n}") for n in range(25)]))
    assert status == 3 and len(outcome["counted"]) == 25
    assert said.count("[--fail-on high]") == 20 and said.splitlines()[-1] == (
        f"binwitness:   ... 5 more (all of them are in {tmp_path / 'out' / 'gate.json'})")
    assert "25 findings fail the gate:" in said


@pytest.mark.parametrize("number, rest", [(20, None), (21, "... 1 more")])
@pytest.mark.parametrize("which", ["counted", "accepted", "unconfirmed"])
def test_every_list_that_is_cut_off_says_where_all_of_it_is(judge, tmp_path, which, number, rest):
    findings = [found(f"CVE-2026-{1000 + n}") for n in range(number)]
    accepted = [accept(ident) for ident, *_ in findings] if which == "accepted" else None
    old, new = (scan(findings=findings), scan([LIB + "?"])) if which == "unconfirmed" else (scan(), scan(findings=findings))
    _, said, outcome = judge(old, new, *HIGH, accepted=accepted)
    in_a_file = [line.strip() for line in said.splitlines() if " more" in line]
    without = [line.strip() for line in gate.told(gate.Switches("high"), outcome) if " more" in line]
    assert without == ([rest] if rest else [])
    assert in_a_file == ([f"binwitness:   {'  ' * (which == 'unconfirmed')}{rest} (all of them are in {tmp_path / 'out' / 'gate.json'})"] if rest else [])


TWICE = ", listed once for each component that has "


@pytest.mark.parametrize("more, heading", [
    ([], "24 findings fail the gate:"),                                                                   # as many as there are lines
    ([found("CVE-2026-2000", on=(LIB, "npm:other@2.0.0"))], f"25 findings fail the gate{TWICE}them, 26 in all:"),
    ([found("CVE-2026-2000", on=(LIB, NEXT)), found("CVE-2026-2001", on=(LIB, NEXT))], f"26 findings fail the gate{TWICE}them, 28 in all:")],
    ids=["one-each", "two-packages", "two-versions"])
def test_the_lines_of_a_list_add_up_to_a_number_that_is_said(judge, more, heading):
    new = scan((LIB, NEXT, "npm:other@2.0.0"), [found(f"CVE-2026-{1000 + n}") for n in range(24)] + more)
    status, said, outcome = judge(scan(("npm:else@1.0.0",)), new)
    lines = said.splitlines()
    assert status == 3 and f"binwitness: --fail-on: {heading}" in lines
    listed, left = said.count("[--fail-on high]"), int(lines[-1].split("...")[1].split()[0])
    numbers = [int(word) for word in heading.replace(",", " ").split() if word.isdigit()]
    assert listed == 20 and listed + left == len(outcome["counted"]) == numbers[-1] and numbers[0] == len({row["id"] for row in outcome["counted"]})


def test_a_single_finding_in_two_components_and_one_that_was_accepted_in_both(judge):
    new = scan((LIB, NEXT), [found(on=(LIB, NEXT))])
    status, said, _ = judge(scan(("npm:else@1.0.0",)), new)
    assert status == 3 and said.splitlines()[-3] == f"binwitness: --fail-on: 1 finding fails the gate{TWICE}it, 2 in all:"
    status, said, _ = judge(scan(("npm:else@1.0.0",)), new, *HIGH, accepted=[accept(), accept(component="pkg:npm/lib@1.3.0")])
    assert status == 0 and said.splitlines()[-3] == f"binwitness: --fail-on: 1 finding at that severity is accepted{TWICE}it, 2 in all:"


def test_what_fails_the_gate_is_the_last_of_a_log_that_takes_both_outputs(judge, tmp_path):
    judge(scan(), scan(findings=[found()]))
    log = subprocess.run([sys.executable, "-m", "binwitness", "compare", str(tmp_path / "old"), str(tmp_path / "new"), *HIGH],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    assert log.returncode == 3
    assert [line.startswith("binwitness: ") for line in log.stdout.splitlines()][-3:] == [False, True, True]


# A scan by itself. ----------------------------------------------------------------------------------------------------------

def gated(tmp_path, arguments, *options, accepted=None):
    if accepted is not None:
        (tmp_path / "accepted.txt").write_text(accepted, "utf-8")
        options = *options, "--accepted", str(tmp_path / "accepted.txt")
    status = cli.main([*arguments, *options])
    outcome = json.loads((tmp_path / "out" / "gate.json").read_text("utf-8"))
    assert outcome["exit_status"] == status
    return status, outcome


@pytest.mark.parametrize("over", [0, 1])
def test_a_line_that_is_too_long_says_in_short_what_to_do_and_where_it_is_in_full(tmp_path, capsys, over):
    """Without the file there is nowhere else to read it."""
    def scanned(folder, name, findings):
        (tmp_path / folder).mkdir()
        arguments = npm_scan(tmp_path / folder, {"GHSA-aaaa-bbbb-cccc": ("HIGH", [name if findings else "other"])}, {name: False})
        return arguments, tmp_path / folder / "out"

    def last(*arguments):
        capsys.readouterr()
        assert cli.main([*map(str, arguments)]) == 3
        return capsys.readouterr().err.splitlines()[-1]
    arguments, out = scanned("short", "server", True)
    room = gate.LONGEST - len(last(*arguments, *HIGH))
    name = "server" + "x" * (room + over)
    arguments, new = scanned("long", name, True)
    line = last(*arguments, *HIGH)
    [entry] = json.loads((new / "gate.json").read_text("utf-8"))["counted"][0]["what_to_do"]
    start = f"binwitness:   high     GHSA-aaaa-bbbb-cccc pkg:npm/{name}@1.0.0: "
    assert line == start + "[--fail-on high]; what to do: " + ("not known; in full in gate.json" if over else entry["text"])
    assert len(line) <= gate.LONGEST and entry["text"].startswith("not known: no version could be checked (")
    arguments, old = scanned("before", name, False)
    assert cli.main(arguments) == 0
    assert last("compare", old, new, *HIGH).endswith(f"; what to do: {entry['text']}")
    assert last("compare", old, new, *HIGH, "-o", tmp_path / "compared").endswith("; what to do: not known; in full in gate.json")


def test_a_scan_counts_whatever_it_finds_and_lets_an_accepted_one_pass(tmp_path, capsys):
    arguments = npm_scan(tmp_path, {"GHSA-aaaa-bbbb-cccc": ("HIGH", ["server"]), "GHSA-aaaa-bbbb-dddd": ("LOW", ["server"])}, {"server": False})
    status, outcome = gated(tmp_path, arguments, *HIGH)
    assert status == 3 and counted(outcome) == [("GHSA-aaaa-bbbb-cccc", "pkg:npm/server@1.0.0", [], ["--fail-on"])]
    assert capsys.readouterr().err.splitlines()[-2:] == [
        "binwitness: --fail-on: 1 finding fails the gate:",
        "binwitness:   high     GHSA-aaaa-bbbb-cccc pkg:npm/server@1.0.0: [--fail-on high]; what to do: not known: no version could be checked "
        "(the npm registry's version list is not in the cache (offline))"]
    entry = accept("GHSA-aaaa-bbbb-cccc", "pkg:npm/server@1.0.0")
    status, outcome = gated(tmp_path, arguments, *HIGH, accepted=entry)
    assert status == 0 and outcome["acceptances"][0]["state"] == "holds" and outcome["switches"]["accepted"] == "accepted.txt"
    with (tmp_path / "out" / "vulnerabilities.csv").open(encoding="utf-8-sig", newline="") as handle:
        rows = {row["id"]: row["accepted"] for row in csv.DictReader(handle)}
    assert rows == {"GHSA-aaaa-bbbb-cccc": "pkg:npm/server@1.0.0 by Security team until 2026-12-31: never given input from outside",
                    "GHSA-aaaa-bbbb-dddd": "", "INCOMPLETE": ""}
    # What was found is what it was: the acceptance is the gate's.
    assert "Security team" not in (tmp_path / "out" / "binwitness.json").read_text("utf-8")
    assert gated(tmp_path, arguments, *HIGH, accepted=accept("GHSA-aaaa-bbbb-cccc", "pkg:npm/server@1.0.0", until="2026-06-14"))[0] == 3
    # A scan without a gate leaves no verdict on the results before it.
    assert cli.main(arguments) == 0 and not (tmp_path / "out" / "gate.json").exists()


def test_an_acceptance_that_does_not_hold_is_not_written_beside_the_finding(judge, tmp_path):
    new = scan([LIB, NEXT], [found(on=[LIB, NEXT])])
    judge(scan(), new, *HIGH, accepted=[accept(), accept(component="pkg:npm/lib@1.3.0", until="2026-06-14")])
    with (tmp_path / "out" / "comparison.csv").open(encoding="utf-8-sig", newline="") as handle:
        assert [row["accepted"] for row in csv.DictReader(handle) if row["id"] == CVE] == [
            "pkg:npm/lib@1.2.0 by Security team until 2026-12-31: never given input from outside"]


def test_a_scan_counts_what_is_known_to_be_exploited_with_the_switch_for_it(tmp_path, capsys):
    arguments = npm_scan(tmp_path, {"CVE-2020-0001": ("LOW", ["server"])}, {"server": False})
    assert gated(tmp_path, arguments, *HIGH)[0] == 0
    assert "1 finding known to be exploited (CVE-2020-0001) is not counted: --fail-on-kev counts it" in capsys.readouterr().err
    status, outcome = gated(tmp_path, arguments, "--fail-on-kev")
    assert status == 3 and counted(outcome) == [("CVE-2020-0001", "pkg:npm/server@1.0.0", ["known-exploited"], ["--fail-on-kev"])]


def test_a_scan_without_the_list_of_what_is_exploited(tmp_path):
    arguments = npm_scan(tmp_path, {"CVE-2020-0001": ("LOW", ["server"])}, {"server": False})
    for file in (tmp_path / "db").rglob("*kev*"):
        file.unlink()
    status, outcome = gated(tmp_path, arguments, *WITH_KEV)
    assert status == 4 and open_questions(outcome) == ["no-exploit-data"]
    assert gated(tmp_path, arguments, *HIGH)[0] == 0


def test_a_file_of_acceptances_is_read_before_the_scan(tmp_path, capsys):
    arguments = npm_scan(tmp_path, {}, {"server": False})
    (tmp_path / "accepted.txt").write_text("vulnerability: CVE-2026-1000\n")
    for file in (tmp_path / "accepted.txt", tmp_path / "none.txt"):
        with pytest.raises(SystemExit) as stop:
            cli.main([*arguments, *HIGH, "--accepted", str(file)])
        assert stop.value.code == 2 and str(file) in capsys.readouterr().err
    assert not list((tmp_path / "out").glob("*"))
