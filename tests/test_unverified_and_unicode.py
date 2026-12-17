"""Tests for Fix round 3: unverified jars in code access and non-ASCII names in free-text scrubbing."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path

import pytest

from binwitness import codestore, disassembly, masking
from binwitness.localdb import LocalDb
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_jar, make_zip


def _u2(n: int) -> bytes:
    return n.to_bytes(2, "big")


def _build_class_full(
    internal: str,
    *,
    field_name: str,
    method_name: str,
    calls: tuple[tuple[str, str, str], ...] = (),
    strings: tuple[str, ...] = (),
) -> bytes:
    """Build a minimal valid class file with a declared field, a declared method, calls and string constants."""
    entries: list[bytes] = []
    utf8_idx: dict[str, int] = {}
    cls_idx: dict[str, int] = {}

    def utf8(text: str) -> int:
        if text not in utf8_idx:
            raw = text.encode("utf-8")
            entries.append(b"\x01" + _u2(len(raw)) + raw)
            utf8_idx[text] = len(entries)
        return utf8_idx[text]

    def cls(name: str) -> int:
        if name not in cls_idx:
            i = utf8(name)
            entries.append(b"\x07" + _u2(i))
            cls_idx[name] = len(entries)
        return cls_idx[name]

    def string_const(text: str) -> int:
        i = utf8(text)
        entries.append(b"\x08" + _u2(i))
        return len(entries)

    def member(owner: str, name: str, desc: str) -> int:
        c = cls(owner)
        ni, di = utf8(name), utf8(desc)
        entries.append(b"\x0c" + _u2(ni) + _u2(di))
        nat = len(entries)
        entries.append(b"\x0a" + _u2(c) + _u2(nat))
        return len(entries)

    this_c = cls(internal)
    super_c = cls("java/lang/Object")
    code_attr = utf8("Code")
    fn_idx = utf8(field_name)
    fd_idx = utf8("Ljava/lang/String;")
    mn_idx = utf8(method_name)
    md_idx = utf8("()V")

    code = bytearray()
    for owner, mname, mdesc in calls:
        code += b"\xb8" + _u2(member(owner, mname, mdesc))
    for s in strings:
        code += b"\x13" + _u2(string_const(s)) + b"\x57"
    code += b"\xb1"
    code_body = _u2(4) + _u2(4) + len(code).to_bytes(4, "big") + bytes(code) + _u2(0) + _u2(0)
    code_a = _u2(code_attr) + len(code_body).to_bytes(4, "big") + code_body

    return (
        b"\xca\xfe\xba\xbe\x00\x00\x00\x34"
        + _u2(len(entries) + 1)
        + b"".join(entries)
        + _u2(0x0021) + _u2(this_c) + _u2(super_c)
        + _u2(0)
        + _u2(1) + _u2(0x0002) + _u2(fn_idx) + _u2(fd_idx) + _u2(0)
        + _u2(1) + _u2(0x0009) + _u2(mn_idx) + _u2(md_idx) + _u2(1) + code_a
        + _u2(0)
    )


def _build_unverified_delivery(
    tmp_path: Path,
    mode: str,
    *,
    vulnerable_unverified: bool = False,
) -> tuple[Path, dict]:
    """Build and scan a WAR with one verified library jar (publib) and one jar carrying pom.properties
    whose publication status is ``mode`` (``unchecked``, ``differs``, or ``not-on-central``)."""
    decoder_cls = make_class("org/publib/Decoder", declares=("static decode",))
    pub_jar = make_jar(
        "org.publib", "publib", "2.0.0",
        extra={"org/publib/Decoder.class": decoder_cls},
    )
    pub_sha1 = hashlib.sha1(pub_jar).hexdigest()

    ledger_cls = _build_class_full(
        "com/acme/billing/LedgerCodec",
        field_name="ledgerSalt",
        method_name="decodeLedger",
        calls=(("org/publib/Decoder", "decode", "()V"),),
        strings=("https://vault.acme.invalid/secret-key-999",),
    )
    hidden_cls = _build_class_full(
        "com/acme/billing/HiddenVault",
        field_name="vaultToken",
        method_name="unlockVault",
        strings=("VaultSecretBanner42",),
    )
    first_party_jar = make_jar(
        "com.acme", "acme-billing-core", "3.1",
        extra={
            "com/acme/billing/LedgerCodec.class": ledger_cls,
            "com/acme/billing/HiddenVault.class": hidden_cls,
            "acme-billing.properties": b"acme.billing.endpoint=https://ledger.acme.invalid\n",
        },
    )
    entry_cls = make_class(
        "com/acme/web/BillingEntry",
        calls=(("com/acme/billing/LedgerCodec", "decodeLedger"),),
    )
    war_bytes = make_zip({
        "WEB-INF/classes/com/acme/web/BillingEntry.class": entry_cls,
        "WEB-INF/lib/publib-2.0.0.jar": pub_jar,
        "WEB-INF/lib/acme-billing-core-3.1.jar": first_party_jar,
    })
    war_path = tmp_path / "billing-portal.war"
    war_path.write_bytes(war_bytes)

    def osv_batch(method, url, body):
        payload = json.loads(body.decode("utf-8"))
        results = []
        for q in payload.get("queries", []):
            name = (q.get("package") or {}).get("name", "")
            if name == "org.publib:publib":
                results.append({"vulns": [{"id": "GHSA-fix3-0001"}]})
            elif vulnerable_unverified and name == "com.acme:acme-billing-core":
                results.append({"vulns": [{"id": "GHSA-fix3-0002"}]})
            else:
                results.append({"vulns": []})
        return {"results": results}

    routes: dict = {
        "/org/publib/publib/2.0.0/publib-2.0.0.jar.sha1": f"{pub_sha1}  publib-2.0.0.jar".encode(),
        "solrsearch": {"response": {"docs": []}},
        "api.osv.dev/v1/querybatch": osv_batch,
        "api.osv.dev/v1/vulns/GHSA-fix3-0001": {
            "id": "GHSA-fix3-0001",
            "aliases": ["CVE-2099-3001"],
            "summary": "Flaw in org.publib.Decoder",
            "details": "Flaw in org.publib.Decoder",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.publib:publib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.1"}]}],
            }],
            "references": [],
            "database_specific": {"severity": "HIGH"},
        },
        "api.osv.dev/v1/vulns/GHSA-fix3-0002": {
            "id": "GHSA-fix3-0002",
            "aliases": ["CVE-2099-3002"],
            "summary": "Flaw in com.acme.billing.LedgerCodec",
            "details": "Flaw in com.acme.billing.LedgerCodec",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "com.acme:acme-billing-core"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.2"}]}],
            }],
            "references": [],
            "database_specific": {"severity": "MEDIUM"},
        },
        "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
    }
    if mode == "unchecked":
        routes["/com/acme/acme-billing-core/3.1/acme-billing-core-3.1.jar.sha1"] = (503, b"service unavailable")
    elif mode == "differs":
        # Published artifact exists on Central with different bytes for LedgerCodec.
        published_alt = make_jar(
            "com.acme", "acme-billing-core", "3.1",
            extra={
                "com/acme/billing/LedgerCodec.class": make_class("com/acme/billing/LedgerCodec"),
            },
        )
        routes["/com/acme/acme-billing-core/3.1/acme-billing-core-3.1.jar.sha1"] = (
            f"{hashlib.sha1(published_alt).hexdigest()}  acme-billing-core-3.1.jar".encode()
        )
        routes["/com/acme/acme-billing-core/3.1/acme-billing-core-3.1.jar"] = published_alt
    elif mode == "not-on-central":
        pass  # 404 from ScriptedTransport -> published: not-on-central
    else:
        raise ValueError(f"unexpected mode {mode!r}")

    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport(routes), sleep=lambda _: None)
    out_dir = tmp_path / f"out-{mode}"
    opts = Options(scan_js=False, licenses=False, upgrades=False, keep_code=True)
    result = scan([war_path], net, opts, log=lambda _: None, code_dir=out_dir / "code")
    write_all(result, out_dir)
    return out_dir, result


def _service(tmp_path: Path, code_access: str) -> Service:
    net = Net(cache_dir=tmp_path / "srv-cache", offline=True)
    return Service(Config(results=tmp_path / f"srv-{code_access}", lookup="local", code_access=code_access), net=net)


@pytest.mark.parametrize("mode", ["unchecked", "differs", "not-on-central"])
def test_unverified_jar_masked_and_refused_at_library(tmp_path: Path, mode: str):
    out_dir, result = _build_unverified_delivery(tmp_path, mode)
    comps_by_name = {c["name"]: c for c in result["components"]}
    assert comps_by_name["org.publib:publib"]["files"][0]["published"] == "identical"
    assert comps_by_name["com.acme:acme-billing-core"]["files"][0]["published"] == mode

    # Verify code store index treats the unverified jar as an application unit, not a library unit.
    store = codestore.CodeStore.open(out_dir)
    assert "org/publib" in store.library_packages
    assert "com/acme/billing" not in store.library_packages
    assert "com/acme/billing/LedgerCodec" in store.application_classes
    assert "com/acme/billing/HiddenVault" in store.application_classes
    ledger_units = store.classes_by_name["com/acme/billing/LedgerCodec"]
    assert ledger_units and all(store.is_application_class(u, "com/acme/billing/LedgerCodec") for u in ledger_units)

    # --- masked server: every tool's output hides first-party jar names/code/jar file; verified library stays visible ---
    srv_masked = _service(tmp_path, "masked")
    opened = srv_masked.open_result(str(out_dir))
    scan_id = opened["scan_id"]

    comps = srv_masked.list_components(scan_id)
    purls_seen = [c["purl"] for c in comps["components"]]
    assert "pkg:maven/org.publib/publib@2.0.0" in purls_seen
    if mode == "differs":
        assert "pkg:maven/com.acme/acme-billing-core@3.1" in purls_seen
        target_purl = "pkg:maven/com.acme/acme-billing-core@3.1"
    else:
        assert "pkg:maven/com.acme/acme-billing-core@3.1" not in purls_seen
        target_purl = [p for p in purls_seen if p != "pkg:maven/org.publib/publib@2.0.0"][0]

    target_comp_view = srv_masked.get_component(scan_id, target_purl, include_locations=True)
    target_comp = target_comp_view["component"]
    if mode == "differs":
        assert target_comp["purl"] == "pkg:maven/com.acme/acme-billing-core@3.1"
        assert target_comp["name"] == "com.acme:acme-billing-core"
    else:
        assert target_comp["purl"] == target_purl
        assert "acme" not in target_comp["name"].lower()

    chain = srv_masked.get_chain(scan_id, "CVE-2099-3001", "pkg:maven/org.publib/publib@2.0.0")
    step_classes = [s["class"] for s in chain["chain"]]
    # Entry -> LedgerCodec -> Decoder; first two are masked C<n> tokens, Decoder is public library.
    assert "org.publib.Decoder" in step_classes
    ledger_tok = step_classes[-2]
    assert re.fullmatch(r"C[0-9]+", ledger_tok)

    ledger_cls_view = srv_masked.get_class(scan_id, ledger_tok)
    assert ledger_cls_view["application"] is True
    assert len(ledger_cls_view["methods"]) == 1
    decode_tok = ledger_cls_view["methods"][0]["name"]
    assert re.fullmatch(r"m[0-9]+", decode_tok)
    assert len(ledger_cls_view["fields"]) == 1
    assert re.fullmatch(r"f[0-9]+", ledger_cls_view["fields"][0]["name"])
    ledger_method_view = srv_masked.get_method(scan_id, ledger_tok, decode_tok)

    pub_cls_view = srv_masked.get_class(scan_id, "org.publib.Decoder")
    assert pub_cls_view["class"] == "org.publib.Decoder"
    assert pub_cls_view["application"] is False
    pub_method_view = srv_masked.get_method(scan_id, "org.publib.Decoder", "decode")
    assert pub_method_view["class"] == "org.publib.Decoder"
    assert pub_method_view["methods"][0]["name"] == "decode"

    res_list = srv_masked.list_resources(scan_id)
    assert res_list["resources"]
    res_reads = [srv_masked.read_resource(scan_id, r["resource"]) for r in res_list["resources"]]

    review_rec = srv_masked.record_review(
        scan_id,
        vuln_id="CVE-2099-3001",
        component="pkg:maven/org.publib/publib@2.0.0",
        aspect="call",
        verdict="yes",
        reason=f"{ledger_tok}.{decode_tok} calls org.publib.Decoder.decode",
        evidence=[{"class": ledger_tok, "method": decode_tok}],
    )

    outputs: list[tuple[str, object]] = [
        ("open_result", opened),
        ("list_scans", srv_masked.list_scans()),
        ("overview", srv_masked.overview(scan_id)),
        ("list_components", comps),
        ("get_component_target", target_comp_view),
        ("get_component_pub", srv_masked.get_component(scan_id, "pkg:maven/org.publib/publib@2.0.0", include_locations=True)),
        ("list_unidentified", srv_masked.list_unidentified(scan_id)),
        ("get_vulnerability", srv_masked.get_vulnerability(scan_id, "CVE-2099-3001")),
        ("list_candidates", srv_masked.list_candidates(scan_id)),
        ("upgrade_plan", srv_masked.upgrade_plan(scan_id)),
        ("get_chain", chain),
        ("get_class_ledger", ledger_cls_view),
        ("get_method_ledger", ledger_method_view),
        ("get_class_pub", pub_cls_view),
        ("get_method_pub", pub_method_view),
        ("list_resources", res_list),
        ("read_resources", res_reads),
        ("get_facts", srv_masked.get_facts(scan_id)),
        ("record_review", review_rec),
        ("list_reviews", srv_masked.list_reviews(scan_id)),
    ]
    # Also check refusal paths on masked server leak nothing.
    with pytest.raises(Refused) as ref_hidden:
        srv_masked.get_class(scan_id, "com.acme.billing.HiddenVault")
    outputs.append(("refused_hidden", str(ref_hidden.value)))
    with pytest.raises(Refused) as ref_method:
        srv_masked.get_method(scan_id, ledger_tok, "nonexistentMethod")
    outputs.append(("refused_method", str(ref_method.value)))

    always_forbidden = (
        "com.acme.billing",
        "com/acme/billing",
        "LedgerCodec",
        "HiddenVault",
        "BillingEntry",
        "decodeLedger",
        "ledgerSalt",
        "unlockVault",
        "vaultToken",
        "acme-billing-core-3.1.jar",
        "acme-billing.properties",
        "billing-portal.war",
        "vault.acme.invalid",
        "secret-key-999",
        "VaultSecretBanner42",
        "ledger.acme.invalid",
    )
    coord_forbidden = (
        "com.acme",
        "com/acme",
        "acme-billing-core",
    )
    forbidden = always_forbidden if mode == "differs" else always_forbidden + coord_forbidden

    for tool_name, payload in outputs:
        blob = json.dumps(payload, ensure_ascii=False)
        for secret in forbidden:
            assert secret not in blob, f"mode={mode}: {secret!r} leaked in {tool_name}: {blob}"

    # --- library server: first-party classes refused with no strings leaked; verified library stays readable ---
    srv_lib = _service(tmp_path, "library")
    lib_scan_id = srv_lib.open_result(str(out_dir))["scan_id"]

    for cls_name, method_name in (
        ("com.acme.billing.LedgerCodec", "decodeLedger"),
        ("com.acme.billing.HiddenVault", "unlockVault"),
    ):
        with pytest.raises(Refused) as exc_cls:
            srv_lib.get_class(lib_scan_id, cls_name)
        with pytest.raises(Refused) as exc_m:
            srv_lib.get_method(lib_scan_id, cls_name, method_name)
        for msg in (str(exc_cls.value), str(exc_m.value)):
            for secret in always_forbidden:
                assert secret not in msg, f"mode={mode}: {secret!r} leaked in library refusal: {msg!r}"

    # Verified public library remains readable raw at library level.
    raw_cls = srv_lib.get_class(lib_scan_id, "org.publib.Decoder")
    assert raw_cls["class"] == "org.publib.Decoder"
    assert raw_cls["application"] is False
    raw_method = srv_lib.get_method(lib_scan_id, "org.publib.Decoder", "decode")
    assert raw_method["methods"][0]["name"] == "decode"


def test_vulnerable_unchecked_jar_keeps_coordinate_but_masks_code(tmp_path: Path):
    out_dir, result = _build_unverified_delivery(tmp_path, "unchecked", vulnerable_unverified=True)
    comps_by_name = {c["name"]: c for c in result["components"]}
    assert comps_by_name["com.acme:acme-billing-core"]["files"][0]["published"] == "unchecked"
    assert comps_by_name["com.acme:acme-billing-core"]["vulnerabilities"]

    srv_masked = _service(tmp_path, "masked")
    scan_id = srv_masked.open_result(str(out_dir))["scan_id"]
    comps = srv_masked.list_components(scan_id)
    purls_seen = [c["purl"] for c in comps["components"]]
    assert "pkg:maven/com.acme/acme-billing-core@3.1" in purls_seen
    comp_view = srv_masked.get_component(scan_id, "pkg:maven/com.acme/acme-billing-core@3.1", include_locations=True)
    assert comp_view["component"]["name"] == "com.acme:acme-billing-core"
    assert "acme-billing-core-3.1.jar" not in json.dumps(comp_view)

    srv_lib = _service(tmp_path, "library")
    lib_scan_id = srv_lib.open_result(str(out_dir))["scan_id"]
    with pytest.raises(Refused):
        srv_lib.get_class(lib_scan_id, "com.acme.billing.LedgerCodec")


def test_lookup_local_with_synced_hashes_keeps_identical_and_masks_unchecked(tmp_path: Path):
    """With maven-hashes synced locally, --lookup=local recognises Central jars (identical) while masking unchecked jars."""
    decoder_cls = make_class("org/publib/Decoder", declares=("static decode",))
    pub_jar = make_jar("org.publib", "publib", "2.0.0", extra={"org/publib/Decoder.class": decoder_cls})
    pub_sha1 = hashlib.sha1(pub_jar).hexdigest()

    ledger_cls = _build_class_full(
        "com/acme/billing/LedgerCodec",
        field_name="ledgerSalt",
        method_name="decodeLedger",
        calls=(("org/publib/Decoder", "decode", "()V"),),
        strings=("https://vault.acme.invalid/local-only",),
    )
    fp_jar = make_jar(
        "com.acme", "acme-billing-core", "3.1",
        extra={"com/acme/billing/LedgerCodec.class": ledger_cls},
    )
    war_path = tmp_path / "local-app.war"
    war_path.write_bytes(make_zip({
        "WEB-INF/lib/publib-2.0.0.jar": pub_jar,
        "WEB-INF/lib/acme-billing-core-3.1.jar": fp_jar,
    }))

    # Create a minimal local maven-hashes sqlite database containing only publib.
    db_dir = tmp_path / "db"
    db_dir.mkdir()
    conn = sqlite3.connect(db_dir / "maven-hashes.db")
    conn.execute("CREATE TABLE artifacts (id INTEGER PRIMARY KEY, group_id TEXT, artifact_id TEXT)")
    conn.execute("CREATE TABLE indices (artifact_id INTEGER, version TEXT, sha1 BLOB)")
    conn.execute("INSERT INTO artifacts VALUES (1, 'org.publib', 'publib')")
    conn.execute("INSERT INTO indices VALUES (1, '2.0.0', ?)", (bytes.fromhex(pub_sha1),))
    conn.commit()
    conn.close()
    (db_dir / "state.json").write_text(json.dumps({
        "maven-hashes": {
            "data_as_of": "2026-12-01T00:00:00+00:00",
            "synced": "2026-12-01T00:00:00+00:00",
            "checked": "2026-12-01T00:00:00+00:00",
            "records": 1,
        },
    }), "utf-8")

    db = LocalDb(db_dir)
    net = Net(cache_dir=tmp_path / "offline-cache", offline=True)
    out_dir = tmp_path / "out-local"
    opts = Options(scan_js=False, licenses=False, upgrades=False, vulnerabilities=False, keep_code=True, lookup="local")
    result = scan([war_path], net, opts, log=lambda _: None, db=db, code_dir=out_dir / "code")
    write_all(result, out_dir)

    comps_by_name = {c["name"]: c for c in result["components"]}
    assert comps_by_name["org.publib:publib"]["files"][0]["published"] == "identical"
    assert comps_by_name["com.acme:acme-billing-core"]["files"][0]["published"] == "unchecked"

    store = codestore.CodeStore.open(out_dir)
    assert "org/publib" in store.library_packages
    assert "com/acme/billing" not in store.library_packages
    assert "com/acme/billing/LedgerCodec" in store.application_classes

    srv_lib = _service(tmp_path, "library")
    lib_scan_id = srv_lib.open_result(str(out_dir))["scan_id"]
    with pytest.raises(Refused):
        srv_lib.get_class(lib_scan_id, "com.acme.billing.LedgerCodec")


# ---- Problem 2: non-ASCII names in free-text scrubbing -----------------------------------------------


def _build_unicode_masker() -> masking.Masker:
    cls_ascii = disassembly.read(_build_class_full(
        "com/acme/App",
        field_name="secret",
        method_name="processOrder",
    ))
    cls_cn = disassembly.read(_build_class_full(
        "com/acme/订单服务",
        field_name="密钥",
        method_name="下单",
    ))
    cls_cn_nested = disassembly.read(_build_class_full(
        "com/acme/订单服务$内部明细",
        field_name="标记",
        method_name="校验",
    ))
    cls_mixed = disassembly.read(_build_class_full(
        "com/acme/OrderFlow",
        field_name="令牌",
        method_name="审批",
    ))
    cls_cn_pkg = disassembly.read(_build_class_full(
        "com/企业/风控引擎",
        field_name="阈值",
        method_name="拦截",
    ))
    app_classes = frozenset({
        "com/acme/App",
        "com/acme/订单服务",
        "com/acme/订单服务$内部明细",
        "com/acme/OrderFlow",
        "com/企业/风控引擎",
    })
    return masking.build_masker(
        application_classes=app_classes,
        library_packages=frozenset({"org/publib"}),
        disassembled_classes=(cls_ascii, cls_cn, cls_cn_nested, cls_mixed, cls_cn_pkg),
        application_jars={"acme-billing.jar"},
        resource_entries=(),
    )


def test_scrub_text_non_ascii_names_match_ascii_shape():
    m = _build_unicode_masker()

    ascii_cls = m.scrub_text("com.acme.App")
    ascii_slashed = m.scrub_text("com/acme/App")
    ascii_method = m.scrub_text("com.acme.App.processOrder")
    ascii_field = m.scrub_text("com.acme.App.secret")
    assert re.fullmatch(r"C[0-9]+", ascii_cls)
    assert ascii_slashed == ascii_cls
    assert re.fullmatch(r"C[0-9]+\.m[0-9]+", ascii_method)
    assert re.fullmatch(r"C[0-9]+\.f[0-9]+", ascii_field)

    # Exact examples from FIX3: dotted, slashed, Class.method, Class.field, Class$Nested, .class paths.
    cn_cls = m.scrub_text("com.acme.订单服务")
    cn_slashed = m.scrub_text("com/acme/订单服务")
    cn_method = m.scrub_text("com.acme.订单服务.下单")
    cn_field = m.scrub_text("com.acme.订单服务.密钥")
    assert re.fullmatch(r"C[0-9]+", cn_cls)
    assert cn_slashed == cn_cls
    assert re.fullmatch(r"C[0-9]+\.m[0-9]+", cn_method)
    assert cn_method.startswith(cn_cls + ".")
    assert re.fullmatch(r"C[0-9]+\.f[0-9]+", cn_field)
    assert cn_field.startswith(cn_cls + ".")

    # Nested class and .class paths.
    nested_cls = m.scrub_text("com.acme.订单服务$内部明细")
    nested_method = m.scrub_text("com.acme.订单服务$内部明细.校验")
    assert re.fullmatch(r"C[0-9]+", nested_cls) and nested_cls != cn_cls
    assert re.fullmatch(r"C[0-9]+\.m[0-9]+", nested_method)
    assert m.scrub_text("WEB-INF/classes/com/acme/订单服务.class") == f"WEB-INF/classes/{cn_cls}.class"
    assert m.scrub_text("com.acme.订单服务.class") == f"{cn_cls}.class"

    # Non-ASCII method and field on an ASCII masked class.
    flow_cls = m.scrub_text("com.acme.OrderFlow")
    flow_method = m.scrub_text("com.acme.OrderFlow.审批")
    flow_field = m.scrub_text("com.acme.OrderFlow.令牌")
    assert re.fullmatch(r"C[0-9]+", flow_cls)
    assert re.fullmatch(r"C[0-9]+\.m[0-9]+", flow_method)
    assert flow_method.startswith(flow_cls + ".")
    assert re.fullmatch(r"C[0-9]+\.f[0-9]+", flow_field)
    assert flow_field.startswith(flow_cls + ".")

    # Non-ASCII package name and class inside it.
    pkg_cls = m.scrub_text("com.企业.风控引擎")
    pkg_slashed = m.scrub_text("com/企业/风控引擎")
    pkg_method = m.scrub_text("com.企业.风控引擎.拦截")
    pkg_tok = m.scrub_text("com.企业")
    assert re.fullmatch(r"C[0-9]+", pkg_cls)
    assert pkg_slashed == pkg_cls
    assert re.fullmatch(r"C[0-9]+\.m[0-9]+", pkg_method)
    assert re.fullmatch(r"P[0-9]+", pkg_tok)

    # Embedded in free text surrounded by punctuation/spaces.
    prose = m.scrub_text("调用 com.acme.订单服务.下单 失败（见 com/acme/订单服务.class）")
    assert prose == f"调用 {cn_method} 失败（见 {cn_cls}.class）"
    for secret in ("com.acme", "订单服务", "下单"):
        assert secret not in prose

    # Reverse direction accepts the tokens and resolves back to the real non-ASCII names.
    assert m.unscrub_text(cn_cls) == "com.acme.订单服务"
    assert m.unscrub_text(cn_method) == "com.acme.订单服务.下单"
    assert m.unscrub_text(cn_field) == "com.acme.订单服务.密钥"
    pairs = dict(m.collect_unscrubbed_pairs([cn_method, cn_field]))
    assert pairs.get("com.acme.订单服务.下单") == cn_method
    assert pairs.get("com.acme.订单服务.密钥") == cn_field


def test_scrub_text_leaves_ordinary_non_ascii_prose_unchanged():
    m = _build_unicode_masker()

    sentences = [
        "今天下午在公园散步时，系统日志一切正常，没有发现异常。",
        "今日は天気も良く、通常の検査処理は問題なく完了しました。",
        "Les données vérifiées à l'entrée restent inchangées après résumé.",
    ]
    for sentence in sentences:
        assert m.scrub_text(sentence) == sentence
