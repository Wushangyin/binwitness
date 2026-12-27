"""Tests for MCP code-access levels, scrubbing, unscrubbing, get_chain, get_class, get_method."""
import hashlib
import json

import pytest

from binwitness import codestore
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_jar, make_zip


def _build_scanned_delivery(tmp_path, keep_code: bool = True):
    """Build and scan a WAR with:
    - a published vulnerable library (org.vulnlib:vulnlib:1.0.0) with a reachable finding (CVE-2099-0001)
    - a second published vulnerable library (org.otherlib:otherlib:1.0.0) with a not_reached finding (CVE-2099-0002)
    - an application class EntryController -> Helper -> org.vulnlib.Parser.parse
    - an unused application class UnusedSecret (not on any chain)
    - a first-party jar acme-domain-1.0.jar containing Helper
    """
    target_cls = make_class("org/vulnlib/Parser", declares=("parse",))
    target_inner = make_class("org/vulnlib/Parser$Inner", declares=("assist",))
    lib_jar = make_jar(
        "org.vulnlib", "vulnlib", "1.0.0",
        extra={
            "org/vulnlib/Parser.class": target_cls,
            "org/vulnlib/Parser$Inner.class": target_inner,
        },
    )
    lib_sha1 = hashlib.sha1(lib_jar).hexdigest()

    other_cls = make_class("org/otherlib/Sink", declares=("boom",))
    other_jar = make_jar(
        "org.otherlib", "otherlib", "1.0.0",
        extra={"org/otherlib/Sink.class": other_cls},
    )
    other_sha1 = hashlib.sha1(other_jar).hexdigest()

    helper_cls = make_class(
        "com/acme/domain/SecretHelper",
        calls=(("org/vulnlib/Parser", "parse"),),
        strings=("https://internal.acme.invalid/token",),
    )
    fp_jar = make_jar(
        "com.acme.internal", "acme-domain", "1.0.0",
        extra={"com/acme/domain/SecretHelper.class": helper_cls},
    )
    entry_cls = make_class(
        "com/acme/web/EntryController",
        calls=(("com/acme/domain/SecretHelper", "work"),),
    )
    unused_cls = make_class(
        "com/acme/web/UnusedSecret",
        declares=("hidden",),
        strings=("AcmePrivateBanner",),
    )
    war_bytes = make_zip({
        "WEB-INF/classes/com/acme/web/EntryController.class": entry_cls,
        "WEB-INF/classes/com/acme/web/UnusedSecret.class": unused_cls,
        "WEB-INF/classes/application.properties": "spring.profiles.active=prod\nacme.secret=hunter2\n",
        "WEB-INF/lib/vulnlib-1.0.0.jar": lib_jar,
        "WEB-INF/lib/otherlib-1.0.0.jar": other_jar,
        "WEB-INF/lib/acme-domain-1.0.0.jar": fp_jar,
    })
    war_path = tmp_path / "acme-portal.war"
    war_path.write_bytes(war_bytes)

    def osv_batch(method, url, body):
        payload = json.loads(body.decode("utf-8"))
        results = []
        for q in payload.get("queries", []):
            name = (q.get("package") or {}).get("name", "")
            if name == "org.vulnlib:vulnlib":
                results.append({"vulns": [{"id": "GHSA-test-0001"}]})
            elif name == "org.otherlib:otherlib":
                results.append({"vulns": [{"id": "GHSA-test-0002"}]})
            else:
                results.append({"vulns": []})
        return {"results": results}

    transport = ScriptedTransport({
        "/org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0.jar.sha1": f"{lib_sha1}  vulnlib-1.0.0.jar".encode(),
        "/org/otherlib/otherlib/1.0.0/otherlib-1.0.0.jar.sha1": f"{other_sha1}  otherlib-1.0.0.jar".encode(),
        "solrsearch": {"response": {"docs": []}},
        "api.osv.dev/v1/querybatch": osv_batch,
        "api.osv.dev/v1/vulns/GHSA-test-0001": {
            "id": "GHSA-test-0001",
            "aliases": ["CVE-2099-0001"],
            "summary": "Flaw in org.vulnlib.Parser",
            "details": "Flaw in org.vulnlib.Parser",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.vulnlib:vulnlib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
            }],
            "references": [],
            "database_specific": {"severity": "HIGH"},
        },
        "api.osv.dev/v1/vulns/GHSA-test-0002": {
            "id": "GHSA-test-0002",
            "aliases": ["CVE-2099-0002"],
            "summary": "Flaw in org.otherlib.Sink",
            "details": "Flaw in org.otherlib.Sink",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.otherlib:otherlib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
            }],
            "references": [],
            "database_specific": {"severity": "MEDIUM"},
        },
        "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
    })
    net = Net(cache_dir=tmp_path / "cache", transport=transport)
    out_dir = tmp_path / ("out_keep" if keep_code else "out_plain")
    opts = Options(scan_js=False, licenses=False, upgrades=False, keep_code=keep_code)
    result = scan([war_path], net, opts, log=lambda _: None, code_dir=(out_dir / "code") if keep_code else None)
    write_all(result, out_dir)
    return out_dir, result


def _service(tmp_path, code_access="none", **extra):
    net = Net(cache_dir=tmp_path / "srv-cache", transport=ScriptedTransport({}), offline=True)
    return Service(Config(results=tmp_path / "results", lookup="local", code_access=code_access, **extra), net=net)


def test_code_access_none_refuses_code_tools(tmp_path):
    out_dir, _ = _build_scanned_delivery(tmp_path, keep_code=True)
    srv = _service(tmp_path, code_access="none")
    scan_id = srv.open_result(str(out_dir))["scan_id"]

    for fn in (
        lambda: srv.get_chain(scan_id, "CVE-2099-0001"),
        lambda: srv.get_class(scan_id, "org.vulnlib.Parser"),
        lambda: srv.get_method(scan_id, "org.vulnlib.Parser", "parse"),
    ):
        with pytest.raises(Refused, match="--code-access"):
            fn()


def test_lowering_per_call_and_refusing_escalation(tmp_path):
    out_dir, _ = _build_scanned_delivery(tmp_path, keep_code=True)
    srv_full = _service(tmp_path, code_access="full")
    scan_id = srv_full.open_result(str(out_dir))["scan_id"]

    # Full server shows raw application class by default
    raw_cls = srv_full.get_class(scan_id, "com.acme.domain.SecretHelper")
    assert raw_cls["class"] == "com.acme.domain.SecretHelper"
    assert raw_cls["access"] == "full"

    # Lowering to masked on a full server masks the output
    store = codestore.CodeStore.open(out_dir)
    c_tok = store.masker.mask_class("com/acme/domain/SecretHelper")
    masked_cls = srv_full.get_class(scan_id, c_tok, access="masked")
    assert masked_cls["class"] == c_tok
    assert masked_cls["access"] == "masked"
    assert "SecretHelper" not in json.dumps(masked_cls)

    # Asking above server level is refused naming the server's level
    srv_lib = _service(tmp_path, code_access="library")
    sid_lib = srv_lib.open_result(str(out_dir))["scan_id"]
    with pytest.raises(Refused, match="library"):
        srv_lib.get_class(sid_lib, "org.vulnlib.Parser", access="masked")

    # Invalid level name refused
    with pytest.raises(Refused, match="access is one of"):
        srv_full.get_class(scan_id, "org.vulnlib.Parser", access="admin")


def test_start_scan_passes_keep_code_when_enabled(tmp_path):
    class FakeProc:
        def poll(self):
            return 0

    calls = []

    def launcher(cmd, **kwargs):
        calls.append(cmd)
        return FakeProc()

    target = tmp_path / "inputs"
    target.mkdir()
    (target / "a.jar").write_bytes(make_jar("g", "a", "1"))

    # code_access=none -> no --keep-code
    srv_none = Service(
        Config(results=tmp_path / "s1/results", lookup="local", code_access="none", roots=(target,)),
        net=Net(cache_dir=tmp_path / "s1/cache", transport=ScriptedTransport({}), offline=True),
        launch=launcher,
    )
    srv_none.start_scan([str(target)])
    assert "--keep-code" not in calls[-1]

    # code_access=masked with reachability on -> --keep-code passed
    srv_masked = Service(
        Config(results=tmp_path / "s2/results", lookup="local", code_access="masked", roots=(target,)),
        net=Net(cache_dir=tmp_path / "s2/cache", transport=ScriptedTransport({}), offline=True),
        launch=launcher,
    )
    srv_masked.start_scan([str(target)])
    assert "--keep-code" in calls[-1]

    # code_access=masked with reachability off -> no --keep-code
    srv_masked.start_scan([str(target)], reachability_analysis=False)
    assert "--keep-code" not in calls[-1]


def test_masked_server_scrubs_old_tools_unscrubs_args_and_refuses_unknown_tokens(tmp_path):
    out_dir, _ = _build_scanned_delivery(tmp_path, keep_code=True)
    srv = _service(tmp_path, code_access="masked")
    opened = srv.open_result(str(out_dir))
    scan_id = opened["scan_id"]

    # Check every existing tool leaks ZERO application class/pkg/jar names
    ov = srv.overview(scan_id)
    comps = srv.list_components(scan_id)
    unid = srv.list_unidentified(scan_id)
    vuln = srv.get_vulnerability(scan_id, "CVE-2099-0001")
    plan = srv.upgrade_plan(scan_id)
    scans = srv.list_scans()
    status = srv.scan_status(scan_id)

    blob = json.dumps([opened, ov, comps, unid, vuln, plan, scans, status])
    for secret in ("acme", "EntryController", "SecretHelper", "UnusedSecret", "acme-domain"):
        assert secret.lower() not in blob.lower(), f"leaked {secret!r} in masked output: {blob}"

    # Verify the chain is still present with tokens!
    steps = vuln["affects"][0]["reachability"]["chain"]
    assert any(s["class"].startswith("C") for s in steps)
    assert any(s["class"] == "org.vulnlib.Parser" for s in steps)

    # Also verify get_component on the masked first-party component round-trips without leaking
    fp_comp = [c for c in comps["components"] if "not-on-central" in (c.get("published") or ())][0]
    assert "acme" not in fp_comp["purl"].lower()
    comp_detail = srv.get_component(scan_id, fp_comp["purl"])
    assert "acme" not in json.dumps(comp_detail).lower()

    # Unknown tokens passed as arguments are refused
    with pytest.raises(Refused, match="unknown"):
        srv.get_class(scan_id, "C999")
    with pytest.raises(Refused, match="unknown"):
        srv.list_components(scan_id, text="C999")
    with pytest.raises(Refused, match="unknown"):
        srv.get_component(scan_id, "J999.jar")


def test_masked_server_without_code_store_withholds_reachability_fields(tmp_path):
    out_dir, _ = _build_scanned_delivery(tmp_path, keep_code=False)
    srv = _service(tmp_path, code_access="masked")
    scan_id = srv.open_result(str(out_dir))["scan_id"]

    vuln = srv.get_vulnerability(scan_id, "CVE-2099-0001")
    reach = vuln["affects"][0]["reachability"]
    assert "chain" not in reach
    assert "reached" not in reach
    assert "entry" not in reach
    assert "withheld" in reach

    ov = srv.overview(scan_id)
    blob = json.dumps([ov, vuln])
    assert "EntryController" not in blob
    assert "SecretHelper" not in blob

    # Code tools refuse saying how to get a store
    with pytest.raises(Refused, match="--keep-code"):
        srv.get_chain(scan_id, "CVE-2099-0001")


@pytest.mark.parametrize("searched, is_partly", [(1, True), (2, False)])
def test_that_there_is_no_path_to_show_says_whether_all_was_searched(tmp_path, searched, is_partly):
    out_dir, _ = _build_scanned_delivery(tmp_path)
    path = out_dir / "binwitness.json"
    result = json.loads(path.read_text("utf-8"))
    for found in result["vulnerabilities"]["CVE-2099-0002"]["affects"].values():
        found["reachability"] = {"finding": "no_path_found", "reason_code": None, "targets_searched": searched, "targets_total": 2}
    path.write_text(json.dumps(result), "utf-8")
    service = _service(tmp_path, code_access="full")
    with pytest.raises(Refused) as caught:
        service.get_chain(service.open_result(str(out_dir))["scan_id"], "CVE-2099-0002")
    assert "no path found within class-level reachability" in str(caught.value) and ("only partly searched" in str(caught.value)) is is_partly


def test_get_chain_get_class_get_method_across_levels_and_non_oracle(tmp_path):
    out_dir, _ = _build_scanned_delivery(tmp_path, keep_code=True)
    store = codestore.CodeStore.open(out_dir)
    helper_tok = store.masker.mask_class("com/acme/domain/SecretHelper")
    unused_tok = store.masker.mask_class("com/acme/web/UnusedSecret")

    # 1. library level: get_chain lists app steps without methods; library classes readable; app classes refused
    srv_lib = _service(tmp_path, code_access="library")
    sid_lib = srv_lib.open_result(str(out_dir))["scan_id"]
    ch_lib = srv_lib.get_chain(sid_lib, "CVE-2099-0001")
    assert any("masked or full" in s.get("note", "") for s in ch_lib["chain"])
    # Library class readable
    lib_cls = srv_lib.get_class(sid_lib, "org.vulnlib.Parser")
    assert lib_cls["class"] == "org.vulnlib.Parser"
    lib_m = srv_lib.get_method(sid_lib, "org.vulnlib.Parser", "parse")
    assert lib_m["methods"][0]["name"] == "parse"
    # App class refused without revealing existence (same message as nonexistent class)
    with pytest.raises(Refused) as exc_app:
        srv_lib.get_class(sid_lib, "com.acme.web.UnusedSecret")
    with pytest.raises(Refused) as exc_missing:
        srv_lib.get_class(sid_lib, "com.nope.DoesNotExist")
    assert "masked" in str(exc_app.value) and "full" in str(exc_app.value)
    assert "masked" in str(exc_missing.value) and "full" in str(exc_missing.value)

    # Non-potential_path finding refused by get_chain
    with pytest.raises(Refused, match="potential_path"):
        srv_lib.get_chain(sid_lib, "CVE-2099-0002")

    # 2. masked level: chain app classes readable & masked; non-chain app classes refused needing full
    srv_mask = _service(tmp_path, code_access="masked")
    sid_mask = srv_mask.open_result(str(out_dir))["scan_id"]
    ch_mask = srv_mask.get_chain(sid_mask, "CVE-2099-0001")
    assert "SecretHelper" not in json.dumps(ch_mask)
    helper_step = [s for s in ch_mask["chain"] if s["class"] == helper_tok][0]
    assert helper_step["methods"], "expected bytecode call method on SecretHelper step"
    assert any("org.vulnlib.Parser.parse" in r["member"] for m in helper_step["methods"] for r in m["references"])

    # Read masked method disassembly via masked token returned by get_chain
    m_name_tok = helper_step["methods"][0]["method"]
    dis = srv_mask.get_method(sid_mask, helper_tok, m_name_tok)
    dis_blob = json.dumps(dis)
    assert "internal.acme.invalid" not in dis_blob
    assert "<string:url>" in dis_blob
    assert "org.vulnlib.Parser.parse" in dis_blob

    # Non-chain app class refused at masked (needs full), even if passed by its token
    with pytest.raises(Refused, match="full"):
        srv_mask.get_class(sid_mask, unused_tok)

    # 3. full level: any app class in store readable raw
    srv_full = _service(tmp_path, code_access="full")
    sid_full = srv_full.open_result(str(out_dir))["scan_id"]
    raw_unused = srv_full.get_class(sid_full, "com.acme.web.UnusedSecret")
    assert raw_unused["class"] == "com.acme.web.UnusedSecret"
    raw_helper_m = srv_full.get_method(sid_full, "com.acme.domain.SecretHelper", "run")
    assert "https://internal.acme.invalid/token" in json.dumps(raw_helper_m)
