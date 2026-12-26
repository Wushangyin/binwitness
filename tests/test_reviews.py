"""Tests for reviews (SPEC section 9) and disclosure logging (SPEC section 10)."""
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
import os

import pytest

from binwitness import codestore, reviews
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, _Pool, make_class, make_jar, make_zip


def _u2(n: int) -> bytes:
    return n.to_bytes(2, "big")


def _build_review_scan(tmp_path):
    """Build a scan with a reachable finding, a local fact, and an application resource."""
    target_cls = make_class("org/vulnlib/Parser", declares=("parse",))
    lib_jar = make_jar("org.vulnlib", "vulnlib", "1.0.0", extra={"org/vulnlib/Parser.class": target_cls})
    lib_sha1 = hashlib.sha1(lib_jar).hexdigest()

    # App class calls org.vulnlib.Parser.parse AND Jackson enableDefaultTyping (gives fact F1)
    p = _Pool()
    entry_code = (
        b"\xb8" + _u2(p.member(10, "org/vulnlib/Parser", "parse", "()V"))
        + b"\xb6" + _u2(p.member(10, "com/fasterxml/jackson/databind/ObjectMapper", "enableDefaultTyping", "()V"))
        + b"\xb1"
    )
    from test_facts import _build_custom_class
    entry_cls = _build_custom_class(
        "com/acme/web/PortalController",
        methods=[(0x0001, "handlePortal", "()V", entry_code, [])],
        pool=p,
    )
    unused_cls = make_class("com/acme/web/UnusedInternal", declares=("secretOp",))

    war_bytes = make_zip({
        "WEB-INF/classes/com/acme/web/PortalController.class": entry_cls,
        "WEB-INF/classes/com/acme/web/UnusedInternal.class": unused_cls,
        "WEB-INF/classes/application.properties": "spring.profiles.active=prod\nacme.mode=strict\n",
        "WEB-INF/classes/config/custom.properties": "acme.flag=true\n",
        "WEB-INF/lib/vulnlib-1.0.0.jar": lib_jar,
    })
    war_path = tmp_path / "portal.war"
    war_path.write_bytes(war_bytes)

    def osv_batch(method, url, body):
        payload = json.loads(body.decode("utf-8"))
        return {"results": [{"vulns": [{"id": "GHSA-rev-0001"}]} for _ in payload.get("queries", [])]}

    transport = ScriptedTransport({
        "/org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0.jar.sha1": f"{lib_sha1}  vulnlib-1.0.0.jar".encode(),
        "solrsearch": {"response": {"docs": []}},
        "api.osv.dev/v1/querybatch": osv_batch,
        "api.osv.dev/v1/vulns/GHSA-rev-0001": {
            "id": "GHSA-rev-0001",
            "aliases": ["CVE-2099-1234"],
            "summary": "Flaw in org.vulnlib.Parser",
            "details": "Flaw in org.vulnlib.Parser",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.vulnlib:vulnlib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
            }],
            "references": [],
            "database_specific": {"severity": "HIGH"},
        },
        "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
    })
    net = Net(cache_dir=tmp_path / "cache", transport=transport)
    out_dir = tmp_path / "out"
    opts = Options(scan_js=False, licenses=False, upgrades=False, keep_code=True)
    result = scan([war_path], net, opts, log=lambda _: None, code_dir=out_dir / "code")
    write_all(result, out_dir)
    return out_dir


def _service(tmp_path, code_access="full"):
    net = Net(cache_dir=tmp_path / "srv-cache", transport=ScriptedTransport({}), offline=True)
    return Service(Config(results=tmp_path / "results", lookup="local", code_access=code_access), net=net)


def test_review_validation_every_failure_case(tmp_path):
    out_dir = _build_review_scan(tmp_path)
    purl = "pkg:maven/org.vulnlib/vulnlib@1.0.0"

    srv_full = _service(tmp_path / "f", code_access="full")
    sid = srv_full.open_result(str(out_dir))["scan_id"]

    # Bad aspect, bad verdict, empty reason, >2000 char reason
    with pytest.raises(Refused, match="aspect"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "network", "unsure", "r", [])
    with pytest.raises(Refused, match="verdict"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "call", "maybe", "r", [])
    with pytest.raises(Refused, match="reason"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "call", "unsure", "   ", [])
    with pytest.raises(Refused, match="2000"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "call", "unsure", "x" * 2001, [])

    # yes / no without evidence
    with pytest.raises(Refused, match="evidence"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "call", "yes", "reason", [])
    with pytest.raises(Refused, match="evidence"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "call", "no", "reason", [])

    # Unknown vuln / wrong component
    with pytest.raises(Refused, match="findings"):
        srv_full.record_review(sid, "CVE-9999-0000", purl, "call", "unsure", "r", [])

    # Bad evidence shapes & unresolved items
    with pytest.raises(Refused, match="does not exist"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "configuration", "yes", "r", [{"fact": "F999"}])
    with pytest.raises(Refused, match="resource"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "configuration", "yes", "r", [{"resource": "nope.xml", "line": 1}])
    with pytest.raises(Refused, match="out of range"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "configuration", "yes", "r", [{"resource": "application.properties", "line": 99}])
    with pytest.raises(Refused, match="method"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "call", "yes", "r",
                               [{"class": "com.acme.web.PortalController", "method": "noSuchMethod"}])
    with pytest.raises(Refused, match="descriptor"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "call", "yes", "r",
                               [{"class": "com.acme.web.PortalController", "method": "handlePortal", "descriptor": "(I)V"}])
    with pytest.raises(Refused, match="offset"):
        srv_full.record_review(sid, "CVE-2099-1234", purl, "call", "yes", "r",
                               [{"class": "com.acme.web.PortalController", "method": "handlePortal", "at": 999}])

    # Evidence the effective level could not have shown is refused:
    # 1. resource at library
    srv_lib = _service(tmp_path / "l", code_access="library")
    sid_l = srv_lib.open_result(str(out_dir))["scan_id"]
    with pytest.raises(Refused, match="masked"):
        srv_lib.record_review(sid_l, "CVE-2099-1234", purl, "configuration", "yes", "r",
                              [{"resource": "application.properties", "line": 1}])
    # 2. app class at library
    with pytest.raises(Refused, match="masked"):
        srv_lib.record_review(sid_l, "CVE-2099-1234", purl, "call", "yes", "r",
                              [{"class": "com.acme.web.PortalController", "method": "handlePortal"}])
    # 3. non-chain app class at masked
    srv_mask = _service(tmp_path / "m", code_access="masked")
    sid_m = srv_mask.open_result(str(out_dir))["scan_id"]
    store = codestore.CodeStore.open(out_dir)
    unused_tok = store.masker.mask_class("com/acme/web/UnusedInternal")
    with pytest.raises(Refused, match="full"):
        srv_mask.record_review(sid_m, "CVE-2099-1234", purl, "call", "yes", "r",
                               [{"class": unused_tok, "method": "m1"}])
    # 4. any evidence at none
    srv_none = _service(tmp_path / "n", code_access="none")
    sid_n = srv_none.open_result(str(out_dir))["scan_id"]
    with pytest.raises(Refused, match="--code-access"):
        srv_none.record_review(sid_n, "CVE-2099-1234", purl, "configuration", "yes", "r", [{"fact": "F1"}])

    # Verify nothing was written on all those refusals
    assert not (out_dir / reviews.REVIEWS_FILENAME).exists()


def test_review_storage_scrubbing_labels_untouched_and_concurrency(tmp_path):
    out_dir = _build_review_scan(tmp_path)
    purl = "pkg:maven/org.vulnlib/vulnlib@1.0.0"
    store = codestore.CodeStore.open(out_dir)
    c_tok = store.masker.mask_class("com/acme/web/PortalController")
    m_tok = store.masker.mask_method_name("com/acme/web/PortalController", "handlePortal")
    r_tok = store.masker.mask_resource_path("config/custom.properties")

    srv_mask = _service(tmp_path / "m", code_access="masked")
    sid_m = srv_mask.open_result(str(out_dir))["scan_id"]

    # Before any review, get_vulnerability has NO "reviews" key
    before = srv_mask.get_vulnerability(sid_m, "CVE-2099-1234")
    assert "reviews" not in before
    reach_before = json.dumps(before["affects"][0]["reachability"])

    # Record a review using masked tokens for class, method, resource + fact F1
    rec = srv_mask.record_review(
        sid_m,
        "CVE-2099-1234",
        purl,
        "call",
        "yes",
        f"{c_tok}.{m_tok} invokes Parser.parse and {r_tok} enables strict mode",
        [
            {"class": c_tok, "method": m_tok, "descriptor": "()V", "at": 0},
            {"resource": r_tok, "line": 1},
            {"fact": "F1"},
        ],
        client={"name": "test-client", "version": "1.2.3"},
    )
    # Output to masked client MUST NOT contain real names or reason_resolved
    rec_blob = json.dumps(rec)
    assert "PortalController" not in rec_blob
    assert "handlePortal" not in rec_blob
    assert "custom.properties" not in rec_blob
    assert "reason_resolved" not in rec["review"]

    # Disk reviews.json stores resolved real names + reason_resolved + client
    disk = json.loads((out_dir / reviews.REVIEWS_FILENAME).read_text("utf-8"))
    saved = disk["reviews"][0]
    assert saved["id"] == "R1"
    assert saved["evidence"][0] == {
        "class": "com.acme.web.PortalController",
        "method": "handlePortal",
        "descriptor": "()V",
        "at": 0,
        "unit": "portal.war",
    }
    assert saved["evidence"][1] == {"resource": "config/custom.properties", "line": 1}
    assert saved["evidence"][2] == {"fact": "F1"}
    assert "com.acme.web.PortalController.handlePortal" in saved["reason_resolved"]
    assert "config/custom.properties" in saved["reason_resolved"]
    assert saved["client"] == {"name": "test-client", "version": "1.2.3"}

    # get_vulnerability now includes scrubbed reviews, and reachability is UNTOUCHED
    after = srv_mask.get_vulnerability(sid_m, "CVE-2099-1234")
    assert len(after["reviews"]) == 1
    assert "PortalController" not in json.dumps(after)
    assert json.dumps(after["affects"][0]["reachability"]) == reach_before

    # list_reviews works even on a server without code access, which says that there is evidence and not of which class
    srv_none = _service(tmp_path / "n", code_access="none")
    sid_n = srv_none.open_result(str(out_dir))["scan_id"]
    listed = srv_none.list_reviews(sid_n, vuln_id="CVE-2099-1234")
    assert listed["total"] == 1
    assert listed["reviews"][0]["evidence"] == [
        {"withheld": "code that this access does not read"}, {"withheld": "needs 'masked' access or higher"}, {"fact": "F1"}]
    assert "PortalController" not in json.dumps(listed) and "written at a higher access" in listed["reviews"][0]["reason"]

    # Concurrent append test: 16 threads writing simultaneously must not lose any record
    srv_full = _service(tmp_path / "f", code_access="full")
    sid_f = srv_full.open_result(str(out_dir))["scan_id"]

    def worker(i: int):
        return srv_full.record_review(
            sid_f, "CVE-2099-1234", purl, "configuration", "unsure", f"concurrent note {i}", []
        )["review"]["id"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        ids = list(pool.map(worker, range(16)))
    assert len(set(ids)) == 16
    disk_after = json.loads((out_dir / reviews.REVIEWS_FILENAME).read_text("utf-8"))
    assert len(disk_after["reviews"]) == 17


PURL = "pkg:maven/org.vulnlib/vulnlib@1.0.0"


def test_an_open_answer_says_what_is_missing_and_any_answer_what_it_assumes(tmp_path):
    out_dir = _build_review_scan(tmp_path)
    server = _service(tmp_path / "f")
    sid = server.open_result(str(out_dir))["scan_id"]
    record = lambda aspect, verdict, evidence=(), **said: server.record_review(  # noqa: E731
        sid, "CVE-2099-1234", PURL, aspect, verdict, "because", list(evidence), **said)["review"]
    waits = record("configuration", "unsure", missing="deployment", assumes="the admin port is open to the network")
    assert (waits["missing"], waits["assumes"]) == ("deployment", "the admin port is open to the network")
    record("input", "unsure", missing="unreadable")
    record("applies", "unsure", missing="advisory")
    # What older clients send is taken as it is, and the answer says what would help.
    plain = record("call", "unsure")
    assert "missing" not in plain and "missing" in plain["hint"]
    stands = record("call", "yes", [{"fact": "F1"}], assumes="the servlet is deployed")
    assert stands["assumes"] == "the servlet is deployed" and "hint" not in stands and "hint" not in waits
    assert "hint" not in json.dumps(json.loads((out_dir / "reviews.json").read_text("utf-8")))
    assert [r["aspect"] for r in server.list_reviews(sid, missing="deployment")["reviews"]] == ["configuration"]

    reviews.write_csv(json.loads((out_dir / "binwitness.json").read_text("utf-8")), reviews.load_reviews(out_dir), tmp_path)
    rows = list(csv.DictReader((tmp_path / "reviews.csv").read_text("utf-8-sig").splitlines()))
    assert [(row["missing"], row["assumes"]) for row in rows] == [
        ("deployment information", "the admin port is open to the network"), ("content that could not be read", ""),
        ("clear advisory", ""), ("", ""), ("", "the servlet is deployed")]
    said = reviews.render(json.loads((out_dir / "binwitness.json").read_text("utf-8")), reviews.load_reviews(out_dir))
    assert "1 deployment information" in said and "1 clear advisory" in said


def test_what_is_missing_goes_with_unsure_only_and_what_is_assumed_has_a_limit(tmp_path):
    server = _service(tmp_path / "f")
    sid = server.open_result(str(_build_review_scan(tmp_path)))["scan_id"]
    ask = lambda verdict, evidence=(), **said: server.record_review(  # noqa: E731
        sid, "CVE-2099-1234", PURL, "call", verdict, "because", list(evidence), **said)
    for said, complaint in (({"missing": "time"}, "missing is one of"), ({"assumes": "x" * 501}, "500"), ({"assumes": 7}, "assumes")):
        with pytest.raises(Refused, match=complaint):
            ask("unsure", **said)
    with pytest.raises(Refused, match="unsure"):
        ask("yes", [{"fact": "F1"}], missing="deployment")
    assert "assumes" not in ask("unsure", assumes="  ")["review"]
    with pytest.raises(Refused, match="missing is one of"):
        server.list_reviews(sid, missing="time")


def test_what_an_answer_assumes_is_withheld_like_its_reason(tmp_path):
    out_dir = _build_review_scan(tmp_path)
    token = codestore.CodeStore.open(out_dir).masker.mask_class("com/acme/web/PortalController")
    masked, full = _service(tmp_path / "m", code_access="masked"), _service(tmp_path / "f")
    of = lambda server: server.open_result(str(out_dir))["scan_id"]  # noqa: E731
    mine = masked.record_review(of(masked), "CVE-2099-1234", PURL, "call", "unsure", "r", [], missing="deployment",
                                assumes=f"{token} is deployed")["review"]
    assert mine["assumes"] == f"{token} is deployed" and "PortalController" not in json.dumps(mine)
    assert "com.acme.web.PortalController is deployed" in json.dumps(full.list_reviews(of(full)))
    full.record_review(of(full), "CVE-2099-1234", PURL, "call", "unsure", "r", [], missing="deployment",
                       assumes="PortalController is reachable")
    shown = masked.list_reviews(of(masked))["reviews"]
    assert "PortalController" not in json.dumps(shown) and "withheld" in shown[1]["assumes"]
    assert shown[1]["missing"] == "deployment"


def test_disclosure_log_records_every_code_tool_with_real_names(tmp_path):
    out_dir = _build_review_scan(tmp_path)
    store = codestore.CodeStore.open(out_dir)
    c_tok = store.masker.mask_class("com/acme/web/PortalController")
    m_tok = store.masker.mask_method_name("com/acme/web/PortalController", "handlePortal")
    r_tok = store.masker.mask_resource_path("config/custom.properties")

    srv = _service(tmp_path / "m", code_access="masked")
    sid = srv.open_result(str(out_dir))["scan_id"]

    srv.get_chain(sid, "CVE-2099-1234")
    srv.get_class(sid, c_tok)
    srv.get_method(sid, c_tok, m_tok)
    srv.list_resources(sid)
    srv.read_resource(sid, r_tok)
    srv.get_facts(sid)
    # Refused call must NOT append a disclosure entry
    with pytest.raises(Refused):
        srv.get_class(sid, "C999")

    log_path = out_dir / reviews.DISCLOSURES_FILENAME
    assert log_path.is_file()
    entries = [json.loads(line) for line in log_path.read_text("utf-8").splitlines() if line.strip()]
    assert [e["tool"] for e in entries] == [
        "get_chain", "get_class", "get_method", "list_resources", "read_resource", "get_facts"
    ]
    for e in entries:
        assert e["access"] == "masked"
        assert e["server_access"] == "masked"
        assert e["characters"] > 0
        assert "T" in e["time"]
    # Disclosure log records REAL names locally even when served masked!
    assert entries[1]["items"][0]["class"] == "com.acme.web.PortalController"
    assert entries[2]["items"][0]["method"] == "handlePortal"
    assert entries[4]["items"][0]["resource"] == "config/custom.properties"
    assert entries[5]["items"][0]["fact"] == "F1"


def test_mcp_protocol_captures_client_info_on_record_review(tmp_path):
    pytest.importorskip("mcp")
    from binwitness.mcp_server import build_server
    from test_mcp import call

    out_dir = _build_review_scan(tmp_path)
    srv = _service(tmp_path / "p", code_access="full")

    async def steps(client):
        opened = await client.call_tool("open_result", {"path": str(out_dir)})
        sid = opened.structured_content["scan_id"]
        res = await client.call_tool("record_review", {
            "scan_id": sid,
            "vuln_id": "CVE-2099-1234",
            "component": "pkg:maven/org.vulnlib/vulnlib@1.0.0",
            "aspect": "configuration",
            "verdict": "yes",
            "reason": "Checked fact F1",
            "evidence": [{"fact": "F1"}],
            "assumes": "the portal is deployed",
        })
        return res

    res = call(build_server(srv), steps)
    assert not res.is_error
    disk = json.loads((out_dir / reviews.REVIEWS_FILENAME).read_text("utf-8"))
    saved = disk["reviews"][0]
    assert isinstance(saved.get("client"), dict)
    assert saved["client"].get("name") and saved["assumes"] == "the portal is deployed"


def test_a_blank_jar_in_a_search_is_none(tmp_path):
    out_dir = _build_review_scan(tmp_path)
    server = _service(tmp_path / "f")
    sid = server.open_result(str(out_dir))["scan_id"]
    ask = lambda unit: server.record_review(sid, "CVE-2099-1234", PURL, "call", "unsure", "r", [  # noqa: E731
        {"search": {"kind": "class", "query": "NoSuchClass", "unit": unit}, "found": False}])["review"]["evidence"][0]["search"]
    assert ask("  ") == {"kind": "class", "query": "NoSuchClass"}
    assert ask(" libraries ") == {"kind": "class", "query": "NoSuchClass", "unit": "libraries"}


@pytest.mark.parametrize("value", [[], {}, False, 1])
def test_what_is_no_text_is_refused_with_a_sentence(tmp_path, value):
    server = _service(tmp_path / "f")
    sid = server.open_result(str(_build_review_scan(tmp_path)))["scan_id"]
    with pytest.raises(Refused, match="missing is one of"):
        server.record_review(sid, "CVE-2099-1234", PURL, "call", "unsure", "r", [], missing=value)
    for name in ("missing", "aspect", "verdict"):
        with pytest.raises(Refused, match=f"{name} is one of"):
            server.list_reviews(sid, **{name: value})


def test_two_processes_wait_for_each_other_where_there_is_no_fcntl(tmp_path, monkeypatch):
    """As on Windows, whose lock is of bytes of a file and fails at once where another holds it."""
    held, tried = [], []

    class Bytes:
        LK_NBLCK, LK_UNLCK = 1, 2

        @staticmethod
        def locking(descriptor, mode, count):
            assert count == 1 and os.lseek(descriptor, 0, os.SEEK_CUR) == 0
            if mode == Bytes.LK_UNLCK:
                return held.append("freed")
            tried.append(descriptor)
            if len(tried) < 3:
                raise OSError("held by another process")
            held.append("held")
    monkeypatch.setattr(reviews, "fcntl", None)
    monkeypatch.setattr(reviews, "msvcrt", Bytes, raising=False)
    record = {"vuln_id": "CVE-2099-1234", "component": PURL, "aspect": "call", "verdict": "unsure", "reason": "r", "evidence": []}
    assert reviews.append_reviews(tmp_path, [record])[0]["id"] == "R1"
    assert len(tried) == 3 and held == ["held", "freed"]
    tried.clear()
    monkeypatch.setattr(reviews, "LOCK_SECONDS", -1)
    with pytest.raises(reviews.ReviewError, match="another process"):
        reviews.append_reviews(tmp_path, [record])
