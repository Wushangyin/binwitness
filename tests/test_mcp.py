"""The MCP service and server. Service tests need no SDK; protocol tests are skipped without the mcp extra."""
import json
import os
import re
import subprocess
import sys
import time

import pytest

from binwitness import reachability, upgrades
from binwitness.cli import main
from binwitness.mcp_server import INSTRUCTIONS, PLAN_NOTES, SENDS_SCAN, STATEMENT, Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all

from helpers import ScriptedTransport, make_jar
from test_scan import delivery, routes, run  # noqa: F401 (delivery is a fixture)

# Our own wording must never vouch for a component; advisory texts quoted from OSV are not ours.
FORBIDDEN = re.compile(r"\b(safe|safely|clean|secure)\b|no (known )?vulnerabilit", re.I)
TOOLS = {"start_scan", "scan_status", "open_result", "list_scans", "overview", "list_components",
         "list_unidentified", "get_component", "get_vulnerability", "upgrade_plan", "crosscheck", "list_candidates",
         "get_candidate", "get_chain", "get_class", "get_method", "list_resources", "read_resource", "get_facts",
         "search_code", "record_review", "list_reviews", "review_queue"}


@pytest.fixture
def result_dir(tmp_path, delivery):  # noqa: F811
    result, _ = run(tmp_path / "scan", delivery, ScriptedTransport(routes()))
    out = tmp_path / "out"
    write_all(result, out)
    return out


# The delivery is made of libraries only: nothing to search from.
NO_APPLICATION_CODE = {"finding": "not_analysed", "reason_code": "no_application_code",
                       "reason": reachability.NOT_ANALYSED["no_application_code"],
                       "judged": reachability.JUDGED_NOTHING}
# The delivery's unidentified jar is application code; its one class file is two bytes.
APPLICATION_UNREADABLE = {**NO_APPLICATION_CODE, "reason_code": "application_unreadable",
                          "reason": reachability.NOT_ANALYSED["application_unreadable"]}


def service(tmp_path, transport=None, **config):
    net = Net(cache_dir=tmp_path / "served-cache", transport=transport or ScriptedTransport(routes()),
              sleep=lambda s: None, offline=config.get("lookup") == "local")
    return Service(Config(results=tmp_path / "results", **config), net=net)


class FakeProcess:
    def __init__(self, code=None):
        self.code = code

    def poll(self):
        return self.code


class Launcher:
    def __init__(self, code=None):
        self.calls, self.processes, self.code = [], [], code

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        self.processes.append(FakeProcess(self.code))
        return self.processes[-1]


def test_without_a_root_only_opening_a_result_works(tmp_path, result_dir):
    served = service(tmp_path)
    with pytest.raises(Refused, match="--root"):
        served.start_scan([str(result_dir)])
    overview = served.open_result(str(result_dir))
    assert next(iter(overview)) == "coverage"
    coverage = overview["coverage"]
    assert coverage["not_identified"] == {"unidentified_jars": 1, "unmatched_scripts": 0, "bundled_scripts": 0,
                                          "scripts_without_version": 0, "unmatched_scripts_of_published_jars": 0, "first_party_jars": 1,
                                          "requirements_without_version": 0, "packages_outside_registries": 0,
                                          "linux_distribution_python_packages": 0, "packed_scripts_of_unknown_contents": 0,
                                          "packages_taken_for_the_deliverers_own": 0}
    assert coverage["not_covered"] == {}
    assert coverage["lookups_complete"] and coverage["statement"] == STATEMENT
    assert coverage["result"] == str((result_dir / "binwitness.json").resolve())
    assert overview["worst_findings"][0]["id"] == "CVE-2023-0001"
    assert overview["worst_findings"][0]["advice"] == "upgrade to 1.1"
    assert overview["upgrades"]["meaning"]["no-published-fix"] == upgrades.VERDICT_TEXT["no-published-fix"]
    # Opening the same file again keeps its id.
    again = served.open_result(str(result_dir / "binwitness.json"))
    assert again["scan_id"] == overview["scan_id"]
    listed = served.list_scans()
    assert [s["scan_id"] for s in listed["scans"]] == [overview["scan_id"]] and listed["scanning"].startswith("off")


def test_components_are_paged_in_purl_order_with_counts_not_locations(tmp_path, result_dir):
    served = service(tmp_path)
    scan_id = served.open_result(str(result_dir))["scan_id"]
    everything = served.list_components(scan_id, limit=100)
    purls = [c["purl"] for c in everything["components"]]
    assert purls == sorted(purls) and everything["remaining"] == 0
    first = served.list_components(scan_id, limit=1)
    assert (first["returned"], first["remaining"], first["total"]) == (1, len(purls) - 1, len(purls))
    assert all(isinstance(c["locations"], int) for c in everything["components"])
    critical = served.list_components(scan_id, min_severity="critical")
    assert [c["purl"] for c in critical["components"]] == ["pkg:maven/org.example/lib@1.0"]
    assert critical["components"][0]["findings"] == {"CRITICAL": 1} and critical["components"][0]["known_exploited"]
    blocked = served.list_components(scan_id, verdict="no-published-fix")
    assert [c["purl"] for c in blocked["components"]] == ["pkg:maven/io.netty/netty-codec-http@4.1.54.Final"]
    assert served.list_components(scan_id, text="NETTY", limit=100)["total"] == 3
    with pytest.raises(Refused, match="min_severity"):
        served.list_components(scan_id, min_severity="severe")
    with pytest.raises(Refused, match="limit"):
        served.list_components(scan_id, limit=0)


def test_a_component_by_purl_or_name_with_its_findings_and_advice(tmp_path, result_dir):
    served = service(tmp_path)
    scan_id = served.open_result(str(result_dir))["scan_id"]
    lib = served.get_component(scan_id, "org.example:lib@1.0")["component"]
    assert lib["purl"] == "pkg:maven/org.example/lib@1.0" and lib["location_count"] == 1
    assert "locations" not in lib and lib["files"][0]["locations"] == 1
    assert [(f["id"], f["fixed"], f["advice"]) for f in lib["findings"]] == [("CVE-2023-0001", ["1.1"],
                                                                             "upgrade to 1.1")]
    assert lib["upgrade"]["meaning"] == upgrades.VERDICT_TEXT["upgrade"]
    shown = served.get_component(scan_id, "pkg:maven/org.example/lib@1.0", include_locations=True)["component"]
    assert shown["locations"] == ["delivery.zip!/lib/lib-1.0.jar"] and shown["files"][0]["locations"] == \
        ["delivery.zip!/lib/lib-1.0.jar"]
    patched = served.get_component(scan_id, "org.example:patched@2.0")["component"]
    assert patched["findings"] == [] and patched["findings_note"].startswith("OSV has no advisory")
    with pytest.raises(Refused, match="no component netty in this scan; 3 names contain it"):
        served.get_component(scan_id, "netty")
    with pytest.raises(Refused, match="no component"):
        served.get_component(scan_id, "org.example:absent")


def test_a_vulnerability_by_any_alias_with_its_record_unless_lookups_are_local(tmp_path, result_dir):
    served = service(tmp_path)
    scan_id = served.open_result(str(result_dir))["scan_id"]
    answer = served.get_vulnerability(scan_id, "ghsa-aaaa")
    assert answer["vulnerability"]["id"] == "CVE-2023-0001"
    assert answer["affects"] == [{"component": "pkg:maven/org.example/lib@1.0", "scope": "runtime",
                                  "confidence": "exact", "fixed": ["1.1"], "via": None,
                                  "advice": "upgrade to 1.1", "reachability": APPLICATION_UNREADABLE}]
    record = answer["advisories"][0]
    assert (record["id"], record["source"], record["summary"]) == ("GHSA-aaaa", "api.osv.dev",
                                                                   "flaw in org.example:lib")
    assert record["affected"][0]["ranges"][0]["events"] == [{"introduced": "0"}, {"fixed": "1.1"}]
    local = service(tmp_path / "local", transport=ScriptedTransport({}), lookup="local")
    scan_id = local.open_result(str(result_dir))["scan_id"]
    assert "--lookup local" in local.get_vulnerability(scan_id, "CVE-2023-0001")["advisories"][0]["note"]
    with pytest.raises(Refused, match="not among this scan's findings"):
        local.get_vulnerability(scan_id, "CVE-1999-0001")


def test_a_record_that_says_it_is_another_one_s_is_none_of_the_vulnerability_asked_about(tmp_path, result_dir):
    other = {"id": "GHSA-other", "summary": "Something else", "affected": []}
    served = service(tmp_path, transport=ScriptedTransport({"/v1/vulns/": other}))
    scan_id = served.open_result(str(result_dir))["scan_id"]
    record = served.get_vulnerability(scan_id, "CVE-2023-0001")["advisories"][0]
    assert record["id"] == "GHSA-aaaa" and "could not be fetched" in record["note"] and "Something else" not in json.dumps(record)


def test_an_answer_about_one_item_gives_coverage_in_brief(tmp_path, result_dir):
    """An assistant asks for tens of them: what the whole scan covered is said in full by the overview."""
    served = service(tmp_path)
    at = result_dir / "binwitness.json"
    result = json.loads(at.read_text())
    result["summary"]["incomplete"] = {"vulnerabilities": 2}
    at.write_text(json.dumps(result))
    whole = served.open_result(str(result_dir))
    scan_id, full = whole["scan_id"], whole["coverage"]
    assert not full["lookups_complete"] and full["not_checked"]["vulnerabilities"]["count"] == 2
    brief = {"lookups_complete": False, "not_checked": {"vulnerabilities": 2},
             "reachability_complete": full["reachability"]["completeness"]["complete"]}
    for answer in (served.get_vulnerability(scan_id, "CVE-2023-0001"), served.get_component(scan_id, "org.example:lib")):
        assert next(iter(answer)) == "coverage"
        assert "overview" in answer["coverage"].pop("in_full")
        assert answer["coverage"] == brief
    # Of what has no finding, the data's date is part of the answer.
    clean = next(c["purl"] for c in result["components"] if not c["vulnerabilities"])
    answer = served.get_component(scan_id, clean)
    assert answer["coverage"]["data_sources"] == full["data_sources"]
    assert "data_sources" in answer["component"]["findings_note"]


def test_the_worklist_says_what_the_scan_covered(tmp_path, result_dir):
    """An empty one would read as nothing left to judge, when nothing had been looked up."""
    served = service(tmp_path)
    at = result_dir / "binwitness.json"
    result = json.loads(at.read_text())
    assert "turned_off" not in served.get_component(served.open_result(str(result_dir))["scan_id"], "org.example:lib")["coverage"]
    result["options"]["vulnerabilities"], result["vulnerabilities"], result["candidates"] = False, {}, {}
    result["not_covered"] = {"npm": ["app/package.json"]}
    result["missing_dependencies"] = {"npm": {"web/package.json": {"axios": "1", "x": "1"}, "api/package.json": {"axios": "2"}}}
    result["packed_scripts"] = {"web/dist/main.js": "aa", "web/dist/chunk.js": "bb"}
    assert "source_only" not in served.open_result(str(result_dir))["coverage"]
    result["source_only"] = {"Java": {"folders": {"app/src": 2, "app/jobs": 1}, "imports": {"org.quartz": {"files": 1, "first": "app/src/A.java:3"}}}}
    for component in result["components"]:
        component["vulnerabilities"], component["vulnerabilities_checked"] = [], False
    at.write_text(json.dumps(result))
    whole = served.open_result(str(result_dir))
    queue = served.review_queue(whole["scan_id"])
    assert (next(iter(queue)), queue["total"]) == ("coverage", 0) and queue["coverage"] == whole["coverage"]
    assert "vulnerability lookup" in queue["coverage"]["turned_off"] and queue["coverage"]["not_covered"] == {"npm": 1}
    assert queue["coverage"]["missing_dependencies"] == {"npm": 2} and queue["coverage"]["source_only"] == {"Java": 3}
    assert queue["coverage"]["not_identified"]["packed_scripts_of_unknown_contents"] == 2
    # An answer about one item names what was turned off as well.
    assert served.get_component(whole["scan_id"], "org.example:lib")["coverage"]["turned_off"] == whole["coverage"]["turned_off"]


def test_the_upgrade_plan_puts_the_worst_first_and_routes_bundled_components_to_their_host(tmp_path, result_dir):
    served = service(tmp_path)
    scan_id = served.open_result(str(result_dir))["scan_id"]
    plan = served.upgrade_plan(scan_id)
    first, second = plan["plan"]
    assert (first["action"], first["component"], first["target"], first["clears"]) == (
        "upgrade", "pkg:maven/org.example/lib@1.0", "1.1", ["CVE-2023-0001"])
    assert first["known_exploited"] and first["worst_severity"] == "CRITICAL"
    assert second["action"] == "change the host" and second["host"] == "pkg:maven/io.netty/netty-all@4.1.54.Final"
    assert second["host_upgrade"] is None  # the host itself has no findings here
    bundled = second["bundled"][0]
    assert (bundled["verdict"], bundled["target"]) == ("no-published-fix", None)
    assert bundled["fix_versions_not_published"] == [{"id": "CVE-2023-0002", "fixed": "9.9"}]
    assert plan["notes"] == [PLAN_NOTES["compatibility"], PLAN_NOTES["bom-managed"]]
    assert plan["not_checked"]["total"] == 0
    assert served.upgrade_plan(scan_id, min_severity="critical")["total"] == 1


def test_a_component_is_found_by_its_name_as_well_as_by_its_purl(tmp_path, result_dir):
    served = service(tmp_path)
    at = result_dir / "binwitness.json"
    result = json.loads(at.read_text())
    scoped = {**next(c for c in result["components"] if not c["vulnerabilities"]), "purl": "pkg:npm/%40acme/ui@1.0.0",
              "name": "@acme/ui", "version": "1.0.0", "ecosystem": "npm"}
    result["components"].append(scoped)
    at.write_text(json.dumps(result))
    scan_id = served.open_result(str(result_dir))["scan_id"]

    def listed(text):
        return [c["purl"] for c in served.list_components(scan_id, text=text)["components"]]
    lib = "pkg:maven/org.example/lib@1.0"
    assert listed("org.example:lib") == listed("ORG.example/lib") == listed("org.example/lib@1.0") == [lib]
    assert listed("@acme/ui") == listed("%40acme/ui") == listed("npm/@acme/ui@1") == [scoped["purl"]]
    assert {g["component"] for g in served.review_queue(scan_id, text="org.example:lib")["queue"]} == {lib}


def test_a_filter_that_the_scan_cannot_answer_is_refused(tmp_path, result_dir):
    """No components of that license would read as an answer."""
    served = service(tmp_path)
    at = result_dir / "binwitness.json"
    scan_id = served.open_result(str(result_dir))["scan_id"]
    with pytest.raises(Refused, match="license_family is one of .*weak-copyleft.*unknown"):
        served.list_components(scan_id, license_family="copyleft")
    assert "total" in served.list_components(scan_id, license_family="permissive")
    result = json.loads(at.read_text())
    result["options"]["licenses"] = result["options"]["vulnerabilities"] = False
    at.write_text(json.dumps(result))
    scan_id = served.open_result(str(result_dir))["scan_id"]
    with pytest.raises(Refused, match="without license lookup"):
        served.list_components(scan_id, license_family="permissive")
    with pytest.raises(Refused, match="without vulnerability lookup"):
        served.list_components(scan_id, min_severity="low")
    assert served.list_components(scan_id)["total"] == len(result["components"])


def test_the_upgrade_plan_keeps_what_was_found_by_another_coordinate_only(tmp_path, result_dir):
    served = service(tmp_path)
    at = result_dir / "binwitness.json"
    result = json.loads(at.read_text())
    [lib] = [c for c in result["components"] if c["purl"] == "pkg:maven/org.example/lib@1.0"]
    lib["upgrade"] = {"verdict": "unverified", "target": None, "clears": [], "remaining": [], "introduced": [], "caveats": [],
                      "reason": "every finding comes from another coordinate of the same file",
                      "via_alias": [{"id": "CVE-2023-0001", "via": "pkg:maven/org.other/lib@1.0", "fixed": ["1.1"]}]}
    at.write_text(json.dumps(result))
    scan_id = served.open_result(str(result_dir))["scan_id"]
    for severity in (None, "low", "critical"):
        assert [x["component"] for x in served.upgrade_plan(scan_id, min_severity=severity)["not_checked"]["first"]] == [lib["purl"]]


def test_lookups_may_only_be_narrowed_and_class_search_needs_the_servers_consent(tmp_path, result_dir):
    launch = Launcher()
    served = Service(Config(results=tmp_path / "results", roots=(tmp_path,), lookup="auto",
                            cache_dir=tmp_path / "c", maven_repos=("https://repo.example.org/m2",)), launch=launch)
    with pytest.raises(Refused, match="up to 'auto'"):
        served.start_scan([str(result_dir)], lookup="online")
    with pytest.raises(Refused, match="--allow-class-search"):
        served.start_scan([str(result_dir)], class_search=True)
    started = served.start_scan([str(result_dir)], lookup="local", upgrade_advice=False,
                                first_party_groups=["com.acme"])
    command, kwargs = launch.calls[0]
    assert command[1:4] == ["-m", "binwitness", "scan"] and command[4] == str(result_dir.resolve())
    assert "--lookup=local" in command and f"--cache-dir={tmp_path / 'c'}" in command
    assert "--maven-repo=https://repo.example.org/m2" in command and "--first-party-group=com.acme" in command
    assert "--no-upgrades" in command and "--class-search" not in command and "--no-vulns" not in command
    # The protocol runs over the server's stdin and stdout.
    assert kwargs["stdin"] == subprocess.DEVNULL and kwargs["stdout"].name.endswith("summary.txt")
    assert served.scan_status(started["scan_id"])["state"] == "running"
    with pytest.raises(Refused, match="still running"):
        served.start_scan([str(result_dir)])
    with pytest.raises(Refused, match="has no result yet"):
        served.overview(started["scan_id"])


def test_paths_outside_the_roots_and_odd_scan_ids_are_refused(tmp_path):
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    paths = [str(outside), str(root / ".." / "outside")]
    try:
        (root / "link").symlink_to(outside, target_is_directory=True)
        paths.append(str(root / "link"))
    except OSError:  # Windows without the symlink privilege
        pass
    served = Service(Config(results=tmp_path / "results", roots=(root,)), launch=Launcher())
    for path in paths:
        with pytest.raises(Refused, match="outside the directories"):
            served.start_scan([path])
    with pytest.raises(Refused, match="not found"):
        served.start_scan([str(root / "absent")])
    # A directory outside the results that looks like a scan must not be reachable by its relative path.
    (tmp_path / "results").mkdir()
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "job.json").write_text("{}")
    for scan_id in ("../elsewhere", "", "a/b"):
        with pytest.raises(Refused, match="no scan"):
            served.scan_status(scan_id)


@pytest.mark.parametrize("path", ["a" * 300, "a/" * 3000, "a\0b", "~nobody-of-that-name/app"])
def test_what_can_be_no_path_is_not_found(tmp_path, path):
    served = Service(Config(results=tmp_path / "results", roots=(tmp_path,)), launch=Launcher())
    with pytest.raises(Refused, match="not found"):
        served.start_scan([path])
    with pytest.raises(Refused, match="no binwitness.json at"):
        served.open_result(path)


def test_a_failed_scan_reports_its_exit_code_and_the_end_of_its_log(tmp_path):
    served = Service(Config(results=tmp_path / "results", roots=(tmp_path,)), launch=Launcher(code=2))
    scan_id = served.start_scan([str(tmp_path)])["scan_id"]
    (tmp_path / "results" / scan_id / "scan.log").write_text("starting\nbinwitness scan: error: boom\n")
    status = served.scan_status(scan_id)
    assert (status["state"], status["exit_code"]) == ("failed", 2)
    assert status["log_tail"] == ["starting", "binwitness scan: error: boom"]
    # A later server, which did not start it, still knows how it ended.
    later = Service(Config(results=tmp_path / "results", roots=(tmp_path,)))
    assert later.scan_status(scan_id)["state"] == "failed"
    assert later.list_scans()["scans"][0]["state"] == "failed"


def test_crosscheck_counts_failed_lookups_as_incomplete(tmp_path, result_dir, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    other = tmp_path / "other.csv"
    other.write_text("component,version,vulnerability\norg.example:lib,1.0,CVE-2023-0001\n"
                     "org.example:lib,1.0,CVE-2024-9999\n")
    transport = ScriptedTransport({"api.github.com": lambda m, url, b: (403, b"{}", {}), **routes()})
    served = service(tmp_path, transport=transport, roots=(tmp_path,))
    scan_id = served.open_result(str(result_dir))["scan_id"]
    answer = served.crosscheck(scan_id, str(other))
    assert answer["summary"]["findings_in_both"] == 1
    assert answer["summary"]["only_theirs_by_class"] == {"lookup-failed": 1}
    assert answer["incomplete"]["lookup_failed"] == 1
    assert json.loads(open(answer["report"], encoding="utf-8").read())["only_theirs"][0]["id"] == "CVE-2024-9999"
    local = service(tmp_path / "local", lookup="local", roots=(tmp_path,))
    with pytest.raises(Refused, match="sends nothing"):
        local.crosscheck(scan_id, str(other))


def test_our_own_wording_never_vouches_for_a_component():
    texts = [STATEMENT, SENDS_SCAN, INSTRUCTIONS, *PLAN_NOTES.values()]
    assert not [t for t in texts if FORBIDDEN.search(t)]


def test_the_core_never_imports_the_sdk_and_says_how_to_install_it(tmp_path, capsys, monkeypatch):
    code = ("import sys; sys.modules['mcp'] = None\n"
            "from binwitness import cli, mcp_server, scan, output\n"
            "assert cli.main(['--version']) == 0\n")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    # argparse's --version exits through SystemExit(0).
    assert done.returncode == 0 and "binwitness" in done.stdout, done.stderr
    monkeypatch.setitem(sys.modules, "mcp", None)
    assert main(["mcp", "--results", str(tmp_path)]) == 2
    assert 'pip install "binwitness[mcp]"' in capsys.readouterr().err


# ---- the protocol ---------------------------------------------------------------------------------------

def call(server_or_params, steps):
    """Run ``steps(client)`` against a server and return what it returns."""
    import anyio
    from mcp import Client

    async def main():
        async with Client(server_or_params) as client:
            return await steps(client)
    return anyio.run(main)


def test_tools_answer_with_structured_content_and_refusals_carry_their_reason(tmp_path, result_dir):
    pytest.importorskip("mcp")
    from binwitness.mcp_server import build_server
    served = service(tmp_path)

    async def steps(client):
        tools = {t.name: t for t in (await client.list_tools()).tools}
        opened = await client.call_tool("open_result", {"path": str(result_dir)})
        scan_id = opened.structured_content["scan_id"]
        plan = await client.call_tool("upgrade_plan", {"scan_id": scan_id, "min_severity": "critical"})
        refused = await client.call_tool("start_scan", {"paths": [str(result_dir)]})
        bad = await client.call_tool("list_components", {"scan_id": scan_id, "limit": 0})
        return tools, opened, plan, refused, bad

    tools, opened, plan, refused, bad = call(build_server(served), steps)
    assert set(tools) == TOOLS
    assert tools["start_scan"].annotations.open_world_hint and tools["overview"].annotations.read_only_hint
    assert "File contents are never sent" in tools["start_scan"].description
    assert all(FORBIDDEN.search(t.description) is None for t in tools.values())
    assert not opened.is_error and list(opened.structured_content)[0] == "coverage"
    assert plan.structured_content["plan"][0]["target"] == "1.1"
    assert refused.is_error and "--root" in refused.content[0].text
    assert bad.is_error  # rejected by the input schema before the service sees it


def test_a_local_only_server_offers_no_crosscheck(tmp_path):
    pytest.importorskip("mcp")
    from binwitness.mcp_server import build_server

    async def steps(client):
        return {t.name for t in (await client.list_tools()).tools}
    names = call(build_server(service(tmp_path, lookup="local")), steps)
    assert names == TOOLS - {"crosscheck"}


def test_over_stdio_a_scan_runs_to_its_overview(tmp_path):
    pytest.importorskip("mcp")
    from mcp import StdioServerParameters
    delivery_dir = tmp_path / "delivery"
    delivery_dir.mkdir()
    (delivery_dir / "lib-1.0.jar").write_bytes(make_jar("org.example", "lib", "1.0"))
    env = {**os.environ, "BINWITNESS_CACHE": str(tmp_path / "cache"), "BINWITNESS_DB": str(tmp_path / "db")}
    params = StdioServerParameters(command=sys.executable, env=env,
                                   args=["-m", "binwitness", "mcp", "--lookup", "local", "--root", str(tmp_path),
                                         "--results", str(tmp_path / "results")])

    async def steps(client):
        import anyio
        started = (await client.call_tool("start_scan", {"paths": [str(delivery_dir)]})).structured_content
        deadline = time.monotonic() + 60
        while True:
            status = (await client.call_tool("scan_status", {"scan_id": started["scan_id"]})).structured_content
            if status["state"] != "running" or time.monotonic() > deadline:
                break
            await anyio.sleep(0.2)  # polling the scan's state, which is the signal
        overview = (await client.call_tool("overview", {"scan_id": started["scan_id"]})).structured_content
        return started, status, overview

    started, status, overview = call(params, steps)
    assert status["state"] == "finished", status
    assert overview["components"]["total"] == 1 and overview["coverage"]["lookup"] == "local"
    # Offline, the jar's checksum could not be compared with the published one; the coverage says so.
    assert not overview["coverage"]["lookups_complete"]
    summary = (tmp_path / "results" / started["scan_id"] / "summary.txt").read_text("utf-8")
    assert summary.startswith("components")


def named_components(*specs):
    out = []
    for ecosystem, name, version in specs:
        path = name.replace(":", "/") if ecosystem == "maven" else name.replace("@", "%40")
        out.append({"purl": f"pkg:{ecosystem}/{path}@{version}", "ecosystem": ecosystem, "name": name,
                    "version": version})
    return {"components": out}


def test_an_exact_name_wins_over_a_part_of_one():
    found = named_components(("maven", "org.springframework:spring-web", "5.3.4"),
                             ("maven", "org.springframework:spring-webmvc", "5.3.4"),
                             ("maven", "org.springframework:spring-websocket", "5.3.4"),
                             ("npm", "@babel/core", "7.0.0"))
    assert Service._find(found, "spring-web")["name"] == "org.springframework:spring-web"
    assert Service._find(found, "org.springframework:spring-web")["version"] == "5.3.4"
    assert Service._find(found, "@babel/core")["version"] == "7.0.0"
    assert Service._find(found, "@babel/core@7.0.0")["name"] == "@babel/core"
    two = named_components(("maven", "org.springframework:spring-web", "5.3.4"),
                           ("maven", "org.springframework:spring-web", "5.3.20"))
    assert Service._find(two, "spring-web@5.3.20")["version"] == "5.3.20"
    with pytest.raises(Refused, match="matches 2 components.*give the version"):
        Service._find(two, "spring-web")


def test_a_part_of_a_name_is_offered_never_taken():
    # log4j 1.x asked for, log4j-api 2.x in the scan: answering with it would be another library's findings.
    found = named_components(("maven", "com.alibaba.fastjson2:fastjson2", "2.0.43"),
                             ("maven", "org.apache.logging.log4j:log4j-api", "2.17.1"),
                             ("maven", "org.springframework:spring-webmvc", "5.3.4"))
    for wanted, offered in (("log4j:log4j", "log4j-api@2.17.1"), ("com.alibaba:fastjson", None),
                            ("fastjson", "fastjson2@2.0.43"), ("webmvc", "spring-webmvc@5.3.4")):
        with pytest.raises(Refused) as refused:
            Service._find(found, wanted)
        message = str(refused.value)
        assert message.startswith(f"no component {wanted} in this scan")
        assert (offered in message) if offered else "contain" not in message


def test_a_release_family_is_one_step_with_what_each_member_would_need_alone(tmp_path, result_dir):
    result = json.loads((result_dir / "binwitness.json").read_text())
    lib = next(c for c in result["components"] if c["name"] == "org.example:lib")
    lib["upgrade_family"] = "org.example@1.0"
    result["upgrade_families"] = [{
        "family": "org.example@1.0", "group": "org.example", "version": "1.0",
        "members": [lib["purl"], "pkg:maven/org.example/other@1.0"], "verdict": "upgrade", "target": "1.2",
        "clears": ["CVE-2023-0001"], "remaining": [], "introduced": [], "caveats": [],
        "per_member": [{"component": lib["purl"], "own_target": "1.1", "remaining": [], "introduced": []},
                       {"component": "pkg:maven/org.example/other@1.0", "own_target": None, "remaining": [],
                        "introduced": []}]}]
    (result_dir / "binwitness.json").write_text(json.dumps(result))
    served = service(tmp_path)
    scan_id = served.open_result(str(result_dir))["scan_id"]
    plan = served.upgrade_plan(scan_id)
    first = plan["plan"][0]
    assert (first["family"], first["target"], first["clears"]) == ("org.example@1.0", "1.2", ["CVE-2023-0001"])
    assert not any(step.get("component") == lib["purl"] for step in plan["plan"])
    assert PLAN_NOTES["family"] in plan["notes"]
    shown = served.get_component(scan_id, "org.example:lib@1.0")["component"]
    assert shown["upgrade_family"]["target"] == "1.2" and shown["upgrade"]["target"] == "1.1"
    assert shown["findings"][0]["advice"] == "upgrade to 1.2 with the other 1 org.example artifact"


def test_a_malicious_component_stays_a_removal_in_the_plan_though_another_record_cannot_be_read(tmp_path, result_dir):
    result = json.loads((result_dir / "binwitness.json").read_text())
    lib = next(c for c in result["components"] if c["name"] == "org.example:lib")
    table = result["vulnerabilities"]
    table["MAL-2026-0001"] = {**next(iter(table.values())), "id": "MAL-2026-0001", "malicious": True,
                              "affects": {lib["purl"]: {"fixed": []}}}
    lib["vulnerabilities"] = ["MAL-2026-0001"]
    package = {"ecosystem": "Maven", "name": "org.example:lib"}

    class Mirror:
        def has(self, name):
            return name == "osv-maven"

        def osv_records(self, ecosystem, name):
            return [{"id": "MAL-2026-0001", "affected": [{"package": package, "versions": ["1.0"]}]},
                    {"id": "GHSA-odd", "affected": [{"package": package, "versions": "1.1"}]}]
    net = Net(cache_dir=tmp_path / "advice", offline=True, transport=ScriptedTransport({}))
    upgrades.attach(net, Mirror(), [lib], table)
    (result_dir / "binwitness.json").write_text(json.dumps(result))
    served = service(tmp_path)
    plan = served.upgrade_plan(served.open_result(str(result_dir))["scan_id"])
    step = next(s for s in plan["plan"] if s.get("component") == lib["purl"])
    assert (step["action"], step["verdict"]) == ("remove", "remove-malicious")
    assert any("OSV advisories of the package" in text for text in step["caveats"])
    assert lib["purl"] not in json.dumps(plan.get("not_checked"))


def test_a_family_step_lists_only_the_members_with_something_to_say(tmp_path, result_dir):
    result = json.loads((result_dir / "binwitness.json").read_text())
    lib = next(c for c in result["components"] if c["name"] == "org.example:lib")
    lib["upgrade_family"] = "org.example@1.0"
    quiet = {"component": "pkg:maven/org.example/quiet@1.0", "own_target": None, "remaining": [], "introduced": []}
    left = {"component": "pkg:maven/org.example/left@1.0", "own_target": None, "remaining": ["CVE-2023-0009"],
            "introduced": []}
    result["upgrade_families"] = [{
        "family": "org.example@1.0", "group": "org.example", "version": "1.0",
        "members": [lib["purl"], quiet["component"], left["component"]], "verdict": "upgrade", "target": "1.2",
        "clears": ["CVE-2023-0001"], "remaining": [], "introduced": [], "caveats": [], "alternatives": ["1.2-jre"],
        "per_member": [{"component": lib["purl"], "own_target": "1.1", "remaining": [], "introduced": []}, quiet,
                       left]}]
    (result_dir / "binwitness.json").write_text(json.dumps(result))
    served = service(tmp_path)
    step = served.upgrade_plan(served.open_result(str(result_dir))["scan_id"])["plan"][0]
    assert len(step["members"]) == 3 and (step["target"], step["alternatives"]) == ("1.2", ["1.2-jre"])
    assert [m["component"] for m in step["per_member"]] == [lib["purl"], left["component"]]


def test_mcp_uses_per_component_malicious_flag_and_falls_back_for_pre_1_3_1_results(tmp_path, result_dir):
    # A saved result written before 1.3.1 has no per-component malicious flag: upgrade_plan and get_component
    # fall back to the entry flag, even when the vulnerability key does not start with MAL-.
    result = json.loads((result_dir / "binwitness.json").read_text())
    lib = next(c for c in result["components"] if c["name"] == "org.example:lib")
    table = result["vulnerabilities"]
    table["CVE-2026-9999"] = {**next(iter(table.values())), "id": "CVE-2026-9999", "malicious": True,
                              "affects": {lib["purl"]: {"fixed": []}}}
    lib["vulnerabilities"] = ["CVE-2026-9999"]
    package = {"ecosystem": "Maven", "name": "org.example:lib"}

    class Mirror:
        def has(self, name):
            return name == "osv-maven"

        def osv_records(self, ecosystem, name):
            return [{"id": "GHSA-odd", "affected": [{"package": package, "versions": "1.1"}]}]

    net = Net(cache_dir=tmp_path / "advice", offline=True, transport=ScriptedTransport({}))
    upgrades.attach(net, Mirror(), [lib], table)
    (result_dir / "binwitness.json").write_text(json.dumps(result))
    served = service(tmp_path)
    scan_id = served.open_result(str(result_dir))["scan_id"]
    step = next(s for s in served.upgrade_plan(scan_id)["plan"] if s.get("component") == lib["purl"])
    assert (step["action"], step["verdict"]) == ("remove", "remove-malicious")
    assert served.get_component(scan_id, lib["purl"])["component"]["findings"][0]["malicious"] is True

    # When the per-component flag is present and False, get_component reports False though the entry flag is True.
    table["CVE-2026-9999"]["affects"][lib["purl"]]["malicious"] = False
    (result_dir / "binwitness.json").write_text(json.dumps(result))
    served_new = service(tmp_path / "new")
    scan_id_new = served_new.open_result(str(result_dir))["scan_id"]
    assert served_new.get_component(scan_id_new, lib["purl"])["component"]["findings"][0]["malicious"] is False


def test_the_overview_names_the_malicious_package_of_a_finding_another_package_shares(tmp_path, result_dir):
    result = json.loads((result_dir / "binwitness.json").read_text())
    lib = next(c for c in result["components"] if c["name"] == "org.example:lib")
    sharing = "pkg:maven/org.example/sharing@1.0"
    result["vulnerabilities"]["CVE-2026-9999"] = {
        **next(iter(result["vulnerabilities"].values())), "id": "CVE-2026-9999", "malicious": True,
        "affects": {sharing: {"fixed": ["1.1"], "malicious": False}, lib["purl"]: {"fixed": [], "malicious": True}}}
    (result_dir / "binwitness.json").write_text(json.dumps(result))
    worst = service(tmp_path).open_result(str(result_dir))["worst_findings"][0]
    assert (worst["id"], worst["component"], worst["malicious"]) == ("CVE-2026-9999", lib["purl"], True)


def test_malicious_package_advisory_failure_marks_coverage_incomplete(tmp_path):
    jar = tmp_path / "lib-1.0.jar"
    jar.write_bytes(make_jar("org.example", "lib", "1.0"))
    package = {"ecosystem": "Maven", "name": "org.example:lib"}
    record = {"id": "MAL-2026-0001", "affected": [{"package": package, "versions": ["1.0"]}]}
    transport = ScriptedTransport(routes(querybatch={"results": [{"vulns": [{"id": record["id"]}]}]},
                                         **{"/v1/vulns/": record, "/v1/query": (503, b"")}))
    result, _ = run(tmp_path, jar, transport)
    component, = result["components"]
    assert component["vulnerabilities_checked"] and component["upgrade"]["verdict"] == "remove-malicious"
    assert any("HTTP 503" in warning for warning in result["warnings"])
    write_all(result, tmp_path / "out")
    served = service(tmp_path)
    coverage = served.open_result(str(tmp_path / "out"))["coverage"]
    assert not coverage["lookups_complete"]
    assert result["summary"]["incomplete"] == {"upgrade_advisories_not_read": 1}
    assert coverage["not_checked"]["upgrade_advisories_not_read"]["count"] == 1
    assert not served.list_scans()["scans"][0]["lookups_complete"]


def test_unidentified_jar_evidence_survives_listing(tmp_path, result_dir):
    path = result_dir / "binwitness.json"
    result = json.loads(path.read_text("utf-8"))
    evidence = {"hint": "Mystery 1.0", "embedded_coordinates": ["org.example:lib:1.0"],
                "same_content_as": ["org.other:lib:1.0"]}
    result["unidentified"][0].update(evidence)
    path.write_text(json.dumps(result), "utf-8")
    served = service(tmp_path)
    scan_id = served.open_result(str(result_dir))["scan_id"]
    jar, = served.list_unidentified(scan_id)["jars"]
    assert jar["declared"] == evidence["hint"]
    assert {key: jar[key] for key in evidence} == evidence


@pytest.mark.parametrize("content", [b"{truncated", b"[]", b"\xff"])
def test_corrupt_job_does_not_hide_other_scans(tmp_path, content):
    served = Service(Config(results=tmp_path / "results", roots=(tmp_path,)), launch=Launcher())
    running = served.start_scan([str(tmp_path)])["scan_id"]
    broken = "20260101-000000-abcd"
    directory = served.results / broken
    directory.mkdir()
    (directory / "job.json").write_bytes(content)
    listed = {entry["scan_id"]: entry for entry in served.list_scans()["scans"]}
    assert listed[running]["state"] == "running"
    for entry in (listed[broken], served.scan_status(broken)):
        assert entry["state"] == "unreadable" and "job.json" in entry["error"]


def test_the_overview_and_a_finding_tell_what_only_development_dependencies_have(tmp_path):
    from binwitness import cli
    from test_cli import npm_scan
    assert cli.main(npm_scan(tmp_path, {"GHSA-a-dev": ("CRITICAL", ["bundler"]), "GHSA-c-ships": ("HIGH", ["server"])},
                             {"bundler": True, "server": False})) == 0
    running = service(tmp_path, lookup="local")
    scan_id = running.open_result(str(tmp_path / "out"))["scan_id"]
    overview = running.overview(scan_id)
    assert overview["vulnerabilities"]["development_only"] == 1
    assert {w["id"]: w["only_in_development_dependencies"] for w in overview["worst_findings"]} == {
        "GHSA-a-dev": True, "GHSA-c-ships": False}
    found = running.get_vulnerability(scan_id, "GHSA-a-dev")
    assert found["vulnerability"]["dev_only"] is True
    assert [a["scope"] for a in found["affects"]] == ["dev"]


def test_atomic_job_writes_on_start_and_finish(tmp_path, monkeypatch):
    writes = []
    replace = os.replace

    def observe(source, target):
        assert source != target and source.parent == target.parent
        writes.append(json.loads(source.read_text("utf-8")))
        replace(source, target)

    monkeypatch.setattr(os, "replace", observe)
    served = Service(Config(results=tmp_path / "results", roots=(tmp_path,)), launch=Launcher(code=2))
    scan_id = served.start_scan([str(tmp_path)])["scan_id"]
    assert served.scan_status(scan_id)["state"] == "failed"
    assert [record.get("exit_code") for record in writes] == [None, 2]


def test_overview_preserves_candidate_summary_fields(tmp_path, result_dir):
    path = result_dir / "binwitness.json"
    result = json.loads(path.read_text("utf-8"))
    counts = {"checked": True, "total": 1, "components": {"with_link": 1, "without_link": 0, "not_checked": 0}}
    details = {"corroborated": 1, "pairs_corroborated": 1, "pairs_corroborated_by": {"fixed_classes": 1},
               "pairs_by_basis": {"learned": 1}, "records_from_cna": 0, "records_from_osv": 1, "fix_commits": {"found": 1}}
    result["summary"]["candidates"] = {**counts, **details}
    path.write_text(json.dumps(result), "utf-8")
    assert service(tmp_path).open_result(str(result_dir))["candidates"] == {**counts, **details}
    result["summary"]["candidates"] = {**counts, "fix_commits": None}
    assert Service._candidate_state(result) == counts


def test_start_scan_accepts_dash_prefixed_values(tmp_path):
    jar = tmp_path / "lib.jar"
    jar.write_bytes(make_jar("org.example", "lib", "1.0"))
    launch = Launcher()
    served = Service(Config(results=tmp_path / "results", roots=(tmp_path,), lookup="local",
                            cache_dir=tmp_path / "cache", db_dir=tmp_path / "db"), launch=launch)
    started = served.start_scan([str(jar)], exclude=["-generated/*"], first_party_npm=["--no-js"],
                                public_npm=["corp-pay"], public_pypi=["corp-billing"])
    command, _ = launch.calls[0]
    assert main(command[3:]) == 0
    path = served.results / started["scan_id"] / "binwitness.json"
    options = json.loads(path.read_text("utf-8"))["options"]
    assert options["exclude"] == ["-generated/*"] and options["first_party_npm"] == ["--no-js"]
    assert options["public_npm"] == ["corp-pay"] and options["public_pypi"] == ["corp-billing"]
    assert options["scan_js"]


def test_the_lower_versions_of_a_step_are_told_in_a_few_words(tmp_path, result_dir):
    """All that each of forty has would be more than the rest of the answer."""
    lower = [{"version": f"4.1.{n}", "named_for": ["CVE-2026-1"], "why": [{"code": "still-has", "ids": [f"CVE-2026-{i}" for i in range(2, 60)]}]} for n in range(40)]
    path = result_dir / "binwitness.json"
    document = json.loads(path.read_text("utf-8"))
    advised = [c for c in document["components"] if (c.get("upgrade") or {}).get("target")]
    for component in advised:
        component["upgrade"]["lower_fixed_versions"] = lower
    path.write_text(json.dumps(document), "utf-8")
    served = service(tmp_path)
    scan_id = served.open_result(str(result_dir))["scan_id"]
    told = served.get_component(scan_id, advised[0]["purl"])["component"]["upgrade"]["lower_fixed_versions"]
    assert told[-2:] == ["4.1.39: still has CVE-2026-2, CVE-2026-3, CVE-2026-4 and 55 more",
                         "and 35 more, lower than these (lower_fixed_versions in binwitness.json)"] and len(told) == 6

    def every(found):
        if isinstance(found, dict):
            yield from ([found["lower_fixed_versions"]] if "lower_fixed_versions" in found else [])
            found = list(found.values())
        if isinstance(found, list):
            for one in found:
                yield from every(one)
    assert (steps := list(every(served.upgrade_plan(scan_id)["plan"]))) and all(one == told for one in steps)


def test_an_answer_has_the_english_of_a_scan_and_not_the_codes_beside_it(tmp_path, result_dir):
    """The codes are for the report in other languages; here each would only be read, and paid for, along with the sentence it stands for."""
    path = result_dir / "binwitness.json"
    result = json.loads(path.read_text("utf-8"))
    assert '_coded"' in path.read_text("utf-8")
    result.update(warnings=["a warning of this test"], warnings_coded=[{"code": "of-this-test"}])
    path.write_text(json.dumps(result), "utf-8")
    asked = service(tmp_path)
    scan = asked.open_result(str(path))["scan_id"]
    each = [asked.get_component(scan, one["purl"]) for one in result["components"]] + [asked.get_vulnerability(scan, one) for one in result["vulnerabilities"]]
    answers = json.dumps([asked.overview(scan), asked.list_components(scan), asked.list_unidentified(scan), asked.upgrade_plan(scan), each], default=str)
    assert "a warning of this test" in answers and "_coded" not in answers and "of-this-test" not in answers
