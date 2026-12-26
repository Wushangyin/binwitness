"""Regression tests for FIX1 & FIX2: error text scrubbing and strict JVM descriptor matching in prose."""
from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path

import pytest

from binwitness import codesearch, codestore, disassembly, masking, mcp_server
from binwitness.mcp_server import Config, Refused, Service, build_server
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_jar, make_zip

APP_SECRETS = (
    "quasarvault",
    "nebulasecretengine",
    "decryptnebulakey",
    "nebulamasterseed",
    "orbitportalcontroller",
    "quasarbeanid",
    "quasarvault-core",
    "quasarvault-unid",
    "quasarvault-custom",
    "3.1.4-quasar",
    "quasarvault-app.war",
)


def _u2(n: int) -> bytes:
    return n.to_bytes(2, "big")


def _build_class_with_field_and_method(
    internal: str,
    *,
    field_name: str,
    method_name: str,
    calls: tuple[tuple[str, str, str], ...] = (),
) -> bytes:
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
    code += b"\xb1"
    code_body = _u2(4) + _u2(4) + len(code).to_bytes(4, "big") + bytes(code) + _u2(0) + _u2(0)
    code_a = _u2(code_attr) + len(code_body).to_bytes(4, "big") + code_body

    return (
        b"\xca\xfe\xba\xbe\x00\x00\x00\x34"
        + _u2(len(entries) + 1)
        + b"".join(entries)
        + _u2(0x0021) + _u2(this_c) + _u2(super_c)
        + _u2(0)  # interfaces
        + _u2(1) + _u2(0x0002) + _u2(fn_idx) + _u2(fd_idx) + _u2(0)  # 1 field
        + _u2(1) + _u2(0x0001) + _u2(mn_idx) + _u2(md_idx) + _u2(1) + code_a  # 1 method
        + _u2(0)  # class attrs
    )


def _assert_no_app_secret(text: str, context: str):
    lower = text.lower()
    for secret in APP_SECRETS:
        assert secret not in lower, f"leaked {secret!r} in {context}: {text!r}"


def _build_fixture(tmp_path: Path, *, keep_code: bool = True) -> Path:
    target_cls = make_class("org/vulnlib/Parser", declares=("parse",))
    lib_jar = make_jar("org.vulnlib", "vulnlib", "1.0.0", extra={"org/vulnlib/Parser.class": target_cls})
    lib_sha1 = hashlib.sha1(lib_jar).hexdigest()

    eng_cls = _build_class_with_field_and_method(
        "com/quasarvault/engine/NebulaSecretEngine",
        field_name="nebulaMasterSeed",
        method_name="decryptNebulaKey",
        calls=(("org/vulnlib/Parser", "parse", "()V"),),
    )
    fp_jar_1 = make_jar(
        "com.quasarvault.internal", "quasarvault-core", "3.1.4-QUASAR",
        extra={"com/quasarvault/engine/NebulaSecretEngine.class": eng_cls},
    )
    fp_jar_2 = make_jar(
        "com.quasarvault.internal", "quasarvault-core-ext", "3.1.4-QUASAR",
        extra={"com/quasarvault/engine/ExtraHelper.class": make_class("com/quasarvault/engine/ExtraHelper")},
    )
    unid_jar = make_zip({"com/quasarvault/unid/Blob.class": make_class("com/quasarvault/unid/Blob")})

    ctrl_cls = _build_class_with_field_and_method(
        "com/quasarvault/web/OrbitPortalController",
        field_name="portalToken",
        method_name="handleOrbit",
        calls=(("com/quasarvault/engine/NebulaSecretEngine", "decryptNebulaKey", "()V"),),
    )
    xml_cfg = (
        '<beans>'
        '  <bean id="quasarBeanId" class="com.quasarvault.engine.NebulaSecretEngine">'
        '    <property name="engineRef" ref="quasarBeanId"/>'
        '  </bean>'
        '</beans>'
    )
    war_bytes = make_zip({
        "WEB-INF/classes/com/quasarvault/web/OrbitPortalController.class": ctrl_cls,
        "WEB-INF/classes/config/quasarvault-custom.properties": (
            "quasarvault.secret.key=topsecret\n"
            "acmeLogCfg=secretval\n"
            "com.quasarvault.internal-zephyrTag=secretval\n"
        ),
        "WEB-INF/classes/applicationContext.xml": xml_cfg,
        "WEB-INF/lib/vulnlib-1.0.0.jar": lib_jar,
        "WEB-INF/lib/quasarvault-core-3.1.4-QUASAR.jar": fp_jar_1,
        "WEB-INF/lib/quasarvault-core-ext-3.1.4-QUASAR.jar": fp_jar_2,
        "WEB-INF/lib/quasarvault-unid-8.8.jar": unid_jar,
    })
    war_path = tmp_path / "quasarvault-app.war"
    war_path.write_bytes(war_bytes)

    def osv_batch(method, url, body):
        payload = json.loads(body.decode("utf-8"))
        out = []
        for q in payload.get("queries", []):
            if (q.get("package") or {}).get("name") == "org.vulnlib:vulnlib":
                out.append({"vulns": [{"id": "GHSA-qsr-0001"}]})
            else:
                out.append({"vulns": []})
        return {"results": out}

    transport = ScriptedTransport({
        "/org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0.jar.sha1": f"{lib_sha1}  vulnlib-1.0.0.jar".encode(),
        "solrsearch": {"response": {"docs": []}},
        "api.osv.dev/v1/querybatch": osv_batch,
        "api.osv.dev/v1/vulns/GHSA-qsr-0001": {
            "id": "GHSA-qsr-0001",
            "aliases": ["CVE-2099-7777"],
            "summary": "Log4j2 allows lookups; see the fix in org.vulnlib.Parser",
            "details": "See JsonFactory.Feature.INCLUDE_SOURCE_IN_LOCATION); flaw in org.vulnlib.Parser.",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.vulnlib:vulnlib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
            }],
            "references": [],
            "database_specific": {"severity": "CRITICAL"},
        },
        "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
    })
    net = Net(cache_dir=tmp_path / "cache", transport=transport)
    out_dir = tmp_path / ("out" if keep_code else "out-nocode")
    opts = Options(scan_js=False, licenses=False, upgrades=False, keep_code=keep_code)
    result = scan([war_path], net, opts, log=lambda _: None, code_dir=(out_dir / "code" if keep_code else None))
    # Mark candidates as checked so get_candidate exercises its "<id> is not among this scan's candidates; ..." refusal.
    result.setdefault("summary", {})["candidates"] = {
        "checked": True,
        "total": 0,
        "components": {"with_link": 0, "without_link": 0, "not_checked": 0},
    }
    result["candidates"] = {}
    write_all(result, out_dir)
    return out_dir


def _service(tmp_path: Path, *, code_access: str = "masked", lookup: str = "auto") -> Service:
    return Service(
        Config(results=tmp_path / f"res-{code_access}-{lookup}", roots=(tmp_path,),
               lookup=lookup, code_access=code_access),
        net=Net(cache_dir=tmp_path / "srv-cache", transport=ScriptedTransport({}), offline=True),
    )


def _tokens(out_dir: Path) -> dict[str, str]:
    store = codestore.CodeStore.open(out_dir)
    m = store.masker
    cls_eng = "com/quasarvault/engine/NebulaSecretEngine"
    c_tok = m.mask_class(cls_eng)
    m_tok = m.mask_method_name(cls_eng, "decryptNebulaKey")
    f_tok = m.mask_field_name(cls_eng, "nebulaMasterSeed")
    k_tok = m.config_keys["quasarvault.secret.key"]
    k_bean = m.config_keys["quasarBeanId"]
    k_art = m.config_keys["quasarvault-core"]
    p_tok = m.packages["com/quasarvault/internal"]
    purl_tok = m.purls["pkg:maven/com.quasarvault.internal/quasarvault-core@3.1.4-QUASAR"]
    j_tok = m.jars["quasarvault-core-3.1.4-QUASAR.jar"]
    r_tok = m.resources["config/quasarvault-custom.properties"]
    return {
        "class": c_tok,
        "class_method": f"{c_tok}.{m_tok}",
        "bare_method": m_tok,
        "class_field": f"{c_tok}.{f_tok}",
        "k_prop": k_tok,
        "k_bean": k_bean,
        "k_art": k_art,
        "pkg": p_tok,
        "purl": purl_tok,
        "jar": j_tok,
        "resource": r_tok,
        "unknown_class": "C9999",
        "unknown_resource": "R9999.yml",
        "unknown_key": "K9999",
    }


def test_every_tool_string_arg_scrubs_every_token_kind_in_answers_and_refusals(tmp_path):
    out_dir = _build_fixture(tmp_path, keep_code=True)
    toks = _tokens(out_dir)
    srv = _service(tmp_path, code_access="masked", lookup="auto")
    sid = srv.open_result(str(out_dir))["scan_id"]

    # Every public tool on Service must be covered below (except list_scans which takes no args).
    public_tools = {
        name for name, obj in inspect.getmembers(Service, predicate=inspect.isfunction)
        if not name.startswith("_")
    }
    exercised: set[str] = set()

    def invoke(tool_name: str, label: str, fn):
        exercised.add(tool_name)
        try:
            answer = fn()
        except Refused as refusal:
            _assert_no_app_secret(str(refusal), f"{tool_name}({label}) Refused")
            return
        _assert_no_app_secret(json.dumps(answer, ensure_ascii=False), f"{tool_name}({label}) answer")

    # list_scans (no string args)
    invoke("list_scans", "default", lambda: srv.list_scans())

    for kind, tok in toks.items():
        # Existing tools with string arguments
        invoke("start_scan", f"paths={kind}", lambda t=tok: srv.start_scan([t]))
        invoke("start_scan", f"lookup={kind}", lambda t=tok: srv.start_scan([str(tmp_path)], lookup=t))
        invoke("scan_status", f"scan_id={kind}", lambda t=tok: srv.scan_status(t))
        invoke("open_result", f"path={kind}", lambda t=tok: srv.open_result(t))
        invoke("overview", f"scan_id={kind}", lambda t=tok: srv.overview(t))
        invoke("list_components", f"text={kind}", lambda t=tok: srv.list_components(sid, text=t))
        invoke("list_components", f"min_severity={kind}", lambda t=tok: srv.list_components(sid, min_severity=t))
        invoke("list_components", f"ecosystem={kind}", lambda t=tok: srv.list_components(sid, ecosystem=t))
        invoke("list_components", f"license_family={kind}", lambda t=tok: srv.list_components(sid, license_family=t))
        invoke("list_components", f"verdict={kind}", lambda t=tok: srv.list_components(sid, verdict=t))
        invoke("list_unidentified", f"scan_id={kind}", lambda t=tok: srv.list_unidentified(t))
        invoke("get_component", f"purl={kind}", lambda t=tok: srv.get_component(sid, t))
        invoke("get_vulnerability", f"vuln_id={kind}", lambda t=tok: srv.get_vulnerability(sid, t))
        invoke("list_candidates", f"text={kind}", lambda t=tok: srv.list_candidates(sid, text=t))
        invoke("list_candidates", f"min_severity={kind}", lambda t=tok: srv.list_candidates(sid, min_severity=t))
        invoke("get_candidate", f"cve_id={kind}", lambda t=tok: srv.get_candidate(sid, t))
        invoke("upgrade_plan", f"min_severity={kind}", lambda t=tok: srv.upgrade_plan(sid, min_severity=t))
        invoke("crosscheck", f"other_path={kind}", lambda t=tok: srv.crosscheck(sid, t))

        # New code/resource/fact/review tools with string arguments
        invoke("get_chain", f"vuln_id={kind}", lambda t=tok: srv.get_chain(sid, t))
        invoke("get_chain", f"component={kind}", lambda t=tok: srv.get_chain(sid, "CVE-2099-7777", component=t))
        invoke("get_chain", f"access={kind}", lambda t=tok: srv.get_chain(sid, "CVE-2099-7777", access=t))
        invoke("get_class", f"class_name={kind}", lambda t=tok: srv.get_class(sid, t))
        invoke("get_class", f"access={kind}", lambda t=tok: srv.get_class(sid, toks["class"], access=t))
        invoke("get_method", f"class_name={kind}", lambda t=tok: srv.get_method(sid, t, toks["bare_method"]))
        invoke("get_method", f"method={kind}", lambda t=tok: srv.get_method(sid, toks["class"], t))
        invoke("get_method", f"descriptor={kind}",
               lambda t=tok: srv.get_method(sid, toks["class"], toks["bare_method"], descriptor=t))
        invoke("get_method", f"access={kind}",
               lambda t=tok: srv.get_method(sid, toks["class"], toks["bare_method"], access=t))
        invoke("list_resources", f"access={kind}", lambda t=tok: srv.list_resources(sid, access=t))
        invoke("read_resource", f"resource={kind}", lambda t=tok: srv.read_resource(sid, t))
        invoke("read_resource", f"access={kind}", lambda t=tok: srv.read_resource(sid, toks["resource"], access=t))
        invoke("get_facts", f"access={kind}", lambda t=tok: srv.get_facts(sid, access=t))
        for searched in codesearch.KINDS:
            invoke("search_code", f"{searched}={kind}", lambda t=tok, k=searched: srv.search_code(sid, k, t))
            invoke("search_code", f"{searched} in {kind}", lambda t=tok, k=searched: srv.search_code(sid, k, "java.lang.String", unit=t))
        invoke("search_code", f"kind={kind}", lambda t=tok: srv.search_code(sid, t, "java.lang.String"))
        invoke("search_code", f"access={kind}", lambda t=tok: srv.search_code(sid, "type", "java.lang.String", access=t))
        invoke("get_class", f"unit={kind}", lambda t=tok: srv.get_class(sid, toks["class"], unit=t))
        invoke("get_method", f"unit={kind}", lambda t=tok: srv.get_method(sid, toks["class"], toks["bare_method"], unit=t))
        invoke("record_review", f"vuln_id={kind}",
               lambda t=tok: srv.record_review(sid, t, "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "unsure", "note", []))
        invoke("record_review", f"component={kind}",
               lambda t=tok: srv.record_review(sid, "CVE-2099-7777", t, "call", "unsure", "note", []))
        invoke("record_review", f"aspect={kind}",
               lambda t=tok: srv.record_review(sid, "CVE-2099-7777", "pkg:maven/org.vulnlib/vulnlib@1.0.0", t, "unsure", "note", []))
        invoke("record_review", f"verdict={kind}",
               lambda t=tok: srv.record_review(sid, "CVE-2099-7777", "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", t, "note", []))
        invoke("record_review", f"reason={kind}",
               lambda t=tok: srv.record_review(sid, "CVE-2099-7777", "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "unsure", t, []))
        invoke("record_review", f"evidence={kind}",
               lambda t=tok: srv.record_review(
                   sid, "CVE-2099-7777", "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "yes", "note",
                   [{"class": toks["class"], "method": t, "descriptor": "(I)V"}],
               ))
        invoke("list_reviews", f"vuln_id={kind}", lambda t=tok: srv.list_reviews(sid, vuln_id=t))
        for name in ("component", "aspect", "verdict"):
            invoke("list_reviews", f"{name}={kind}", lambda t=tok, n=name: srv.list_reviews(sid, **{n: t}))
        for name in ("kind", "text", "min_severity"):
            invoke("review_queue", f"{name}={kind}", lambda t=tok, n=name: srv.review_queue(sid, **{n: t}))
        for item in ({"file": tok, "line": 1, "text": tok}, {"absent": tok, "in": tok}, {"record": tok, "text": tok},
                     {"flag": tok}, {tok: tok}, {"search": {"kind": "type", "query": tok}, "found": False},
                     {"search": {"kind": tok, "query": tok, "unit": tok}, "found": True},
                     {"class": toks["class"], "method": toks["bare_method"], "unit": tok}):
            invoke("record_review", f"evidence={kind}", lambda i=item: srv.record_review(
                sid, ["CVE-2099-7777"], "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "no", "note", [i]))

    assert exercised == public_tools

    # Explicit checks for the specific FIX1 repro cases so a mutation removing error scrubbing is guaranteed to fail:
    # 1. get_vulnerability echoes resource/jar/purl/class tokens without leaking real names
    for tok_key in ("resource", "jar", "purl", "class", "k_bean"):
        with pytest.raises(Refused) as exc:
            srv.get_vulnerability(sid, toks[tok_key])
        _assert_no_app_secret(str(exc.value), f"get_vulnerability({tok_key})")
        assert toks[tok_key] in str(exc.value)

    # 2. _find's "N names contain it" refusal lists application purls (must be scrubbed, not raw)
    with pytest.raises(Refused) as exc:
        srv.get_component(sid, toks["pkg"])
    _assert_no_app_secret(str(exc.value), "get_component(pkg -> containing)")
    assert toks["purl"] in str(exc.value)

    # 3. record_review "{key} does not affect {comp_purl}" refusal scrubs application comp_purl
    with pytest.raises(Refused) as exc:
        srv.record_review(sid, "CVE-2099-7777", toks["purl"], "call", "unsure", "note", [])
    _assert_no_app_secret(str(exc.value), "record_review(does not affect)")
    assert toks["purl"] in str(exc.value)

    # 4. get_chain(component=app purl) "{key} does not affect {comp_purl}" scrubs application comp_purl
    with pytest.raises(Refused) as exc:
        srv.get_chain(sid, "CVE-2099-7777", component=toks["purl"])
    _assert_no_app_secret(str(exc.value), "get_chain(does not affect)")
    assert toks["purl"] in str(exc.value)

    # 5. Full server + per-call access="masked" also scrubs refusals
    srv_full = _service(tmp_path, code_access="full", lookup="local")
    sid_full = srv_full.open_result(str(out_dir))["scan_id"]
    with pytest.raises(Refused) as exc:
        srv_full.get_chain(sid_full, toks["class"], access="masked")
    _assert_no_app_secret(str(exc.value), "full server + access=masked get_chain")
    assert toks["class"] in str(exc.value)


def test_generic_exception_path_scrubs_application_names(tmp_path, monkeypatch):
    out_dir = _build_fixture(tmp_path, keep_code=True)
    toks = _tokens(out_dir)
    srv = _service(tmp_path, code_access="masked", lookup="local")
    sid = srv.open_result(str(out_dir))["scan_id"]

    boom_msg = (
        "unexpected parse failure on com.quasarvault.engine.NebulaSecretEngine.decryptNebulaKey "
        "in quasarvault-core-3.1.4-QUASAR.jar (bean quasarBeanId)"
    )

    def explode(*_a, **_kw):
        raise RuntimeError(boom_msg)

    # Direct Service call (generic exception path inside Service wrapper)
    monkeypatch.setattr(codestore.CodeStore, "disassemble", explode)
    with pytest.raises(RuntimeError) as exc:
        srv.get_class(sid, toks["class"])
    _assert_no_app_secret(str(exc.value), "direct Service generic exception")
    assert toks["class"] in str(exc.value)
    assert toks["jar"] in str(exc.value)


def test_mcp_protocol_generic_exception_scrubs_application_names(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    import anyio
    from mcp import Client

    out_dir = _build_fixture(tmp_path, keep_code=True)
    toks = _tokens(out_dir)
    srv = _service(tmp_path, code_access="masked", lookup="local")
    sid = srv.open_result(str(out_dir))["scan_id"]

    boom_msg = (
        "unexpected parse failure on com.quasarvault.engine.NebulaSecretEngine.decryptNebulaKey "
        "in quasarvault-core-3.1.4-QUASAR.jar (bean quasarBeanId)"
    )

    def explode(*_a, **_kw):
        raise RuntimeError(boom_msg)

    monkeypatch.setattr(codestore.CodeStore, "disassemble", explode)
    server = build_server(srv)

    async def run_protocol():
        async with Client(server) as client:
            res1 = await client.call_tool("get_class", {"scan_id": sid, "class_name": toks["class"]})
            assert getattr(res1, "is_error", getattr(res1, "isError", False))
            txt1 = " ".join(getattr(c, "text", "") for c in res1.content)
            _assert_no_app_secret(txt1, "MCP call() generic exception via CodeStore")
            assert "RuntimeError" in txt1

            # Also verify call() catches an exception raised directly by a replaced method on service
            monkeypatch.setattr(srv, "overview", explode)
            res2 = await client.call_tool("overview", {"scan_id": sid})
            assert getattr(res2, "is_error", getattr(res2, "isError", False))
            txt2 = " ".join(getattr(c, "text", "") for c in res2.content)
            _assert_no_app_secret(txt2, "MCP call() generic exception via tool replacement")
            assert "RuntimeError" in txt2

    anyio.run(run_protocol)


def test_masked_server_without_code_store_scrubs_withheld_names_in_errors(tmp_path, monkeypatch):
    out_dir = _build_fixture(tmp_path, keep_code=False)
    srv = _service(tmp_path, code_access="masked", lookup="local")
    sid = srv.open_result(str(out_dir))["scan_id"]

    # Force a Refused and an unexpected RuntimeError carrying withheld reachability / archive names
    # from the scan result (which has no code store).
    leaking_msg = (
        "failed tracing com.quasarvault.engine.NebulaSecretEngine in quasarvault-app.war "
        "(unidentified quasarvault-unid-8.8.jar)"
    )

    def boom_refused(*_a, **_kw):
        raise Refused(leaking_msg)

    def boom_runtime(*_a, **_kw):
        raise RuntimeError(leaking_msg)

    monkeypatch.setattr(mcp_server, "_prepare_reachability", boom_refused)
    with pytest.raises(Refused) as exc1:
        srv.get_vulnerability(sid, "CVE-2099-7777")
    _assert_no_app_secret(str(exc1.value), "no-store Refused")
    assert "<withheld>" in str(exc1.value)

    monkeypatch.setattr(mcp_server, "_prepare_reachability", boom_runtime)
    with pytest.raises(RuntimeError) as exc2:
        srv.get_vulnerability(sid, "CVE-2099-7777")
    _assert_no_app_secret(str(exc2.value), "no-store RuntimeError")
    assert "<withheld>" in str(exc2.value)


def _substrings_at_least(text: str, min_len: int = 4) -> set[str]:
    lower = text.lower()
    return {
        lower[i:j]
        for i in range(len(lower))
        for j in range(i + min_len, len(lower) + 1)
    }


def test_prose_L_semicolon_unchanged_and_real_descriptors_masked(tmp_path):
    out_dir = _build_fixture(tmp_path, keep_code=True)
    store = codestore.CodeStore.open(out_dir)
    m = store.masker
    c_eng = m.mask_class("com/quasarvault/engine/NebulaSecretEngine")
    j_core = m.jars["quasarvault-core-3.1.4-QUASAR.jar"]

    # 1. End-to-end masked server answer preserves advisory prose containing L...; runs.
    srv = Service(
        Config(results=tmp_path / "res-prose", roots=(tmp_path,), lookup="auto", code_access="masked",
               cache_dir=tmp_path / "cache"),
        net=Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({}), offline=True),
    )
    sid = srv.open_result(str(out_dir))["scan_id"]
    vuln = srv.get_vulnerability(sid, "CVE-2099-7777")
    assert vuln["vulnerability"]["summary"] == "Log4j2 allows lookups; see the fix in org.vulnlib.Parser"
    assert any(
        "See JsonFactory.Feature.INCLUDE_SOURCE_IN_LOCATION); flaw in org.vulnlib.Parser." in (adv.get("details") or "")
        for adv in vuln["advisories"]
    )

    # 2. Prose strings with L...; runs pass through scrub_text and scrub_chain_step unchanged.
    prose_samples = [
        "Log4j2 allows lookups; see the fix",
        "... JsonFactory.Feature.INCLUDE_SOURCE_IN_LOCATION); ...",
        "calls x, extractClassLoader; uses its field LOGGER",
        "Log4j2; see details",
        "(Linux; Android 10)",
        "see Linux/Unix; details",
    ]
    for sample in prose_samples:
        assert m.scrub_text(sample) == sample

    step = {
        "class": "org.vulnlib.Parser",
        "how": "calls x, extractClassLoader; uses its field LOGGER",
    }
    scrubbed_step = m.scrub_chain_step(step)
    assert scrubbed_step["how"] == "calls x, extractClassLoader; uses its field LOGGER"

    # Mixed prose + real application names: prose intact, real names masked.
    mixed = (
        "Log4j2 allows lookups; caller com.quasarvault.engine.NebulaSecretEngine "
        "in quasarvault-core-3.1.4-QUASAR.jar"
    )
    assert m.scrub_text(mixed) == f"Log4j2 allows lookups; caller {c_eng} in {j_core}"

    # 3. Real JVM descriptors are still masked (and kept library descriptors remain unchanged).
    assert m.scrub_text("Lcom/quasarvault/engine/NebulaSecretEngine;") == f"L{c_eng};"
    assert m.scrub_text("[Lcom/quasarvault/engine/NebulaSecretEngine;") == f"[L{c_eng};"
    assert m.scrub_text("(Lcom/quasarvault/engine/NebulaSecretEngine;I)V") == f"(L{c_eng};I)V"
    assert m.scrub_text("(ILcom/quasarvault/engine/NebulaSecretEngine;I)V") == f"(IL{c_eng};I)V"
    assert m.scrub_text("name:Lcom/quasarvault/engine/NebulaSecretEngine;") == f"name:L{c_eng};"

    for desc in ("Lcom/x/App;", "[Lcom/x/App;", "(Lcom/x/App;I)V", "name:Lcom/x/App;"):
        masked_desc = m.scrub_text(desc)
        assert "com/x/App" not in masked_desc
        assert "L" in masked_desc and ";" in masked_desc
        # Idempotent when scrubbed a second time.
        assert m.scrub_text(masked_desc) == masked_desc

    assert m.scrub_text("Ljava/lang/String;") == "Ljava/lang/String;"
    assert m.scrub_text("(Ljava/lang/String;I)V") == "(Ljava/lang/String;I)V"

    # 4. unscrub_text / unscrub_descriptor / _INTERNAL_OR_NESTED obey the same strict rules.
    assert m.unscrub_text(f"L{c_eng};") == "Lcom/quasarvault/engine/NebulaSecretEngine;"
    assert m.unscrub_text(f"[L{c_eng};") == "[Lcom/quasarvault/engine/NebulaSecretEngine;"
    assert m.unscrub_text(f"(L{c_eng};I)V") == "(Lcom/quasarvault/engine/NebulaSecretEngine;I)V"
    assert m.unscrub_text(f"(IL{c_eng};I)V") == "(ILcom/quasarvault/engine/NebulaSecretEngine;I)V"
    assert m.unscrub_text(f"name:L{c_eng};") == "name:Lcom/quasarvault/engine/NebulaSecretEngine;"
    assert m.unscrub_text(f"fooL{c_eng};") == f"fooL{c_eng};"
    assert m.unscrub_descriptor(f"fooL{c_eng};") == f"fooL{c_eng};"
    assert masking._INTERNAL_OR_NESTED.fullmatch("com/quasarvault/engine/Outer$1")
    assert masking._INTERNAL_OR_NESTED.fullmatch("com/acme/订单服务")
    assert masking._INTERNAL_OR_NESTED.fullmatch("com/acme/Café")
    assert masking._INTERNAL_OR_NESTED.fullmatch("com/acme/my-thing")
    assert not masking._INTERNAL_OR_NESTED.fullmatch("com/acme/has space")
    assert not masking._INTERNAL_OR_NESTED.fullmatch("com/acme/bad;semi")


def test_dotless_config_key_with_L_scrubs_every_substring_across_all_tools(tmp_path):
    out_dir = _build_fixture(tmp_path, keep_code=True)
    store = codestore.CodeStore.open(out_dir)
    real_key = "acmeLogCfg"
    k_tok = store.masker.config_keys[real_key]
    subs = _substrings_at_least(real_key, 4)

    toks = _tokens(out_dir)
    srv = _service(tmp_path, code_access="masked", lookup="auto")
    sid = srv.open_result(str(out_dir))["scan_id"]

    public_tools = {
        name for name, _ in inspect.getmembers(Service, predicate=inspect.isfunction)
        if not name.startswith("_")
    }
    exercised: set[str] = set()

    def check_no_part(text: str, ctx: str):
        lower = text.lower()
        for sub in subs:
            assert sub not in lower, f"leaked substring {sub!r} of {real_key!r} in {ctx}: {text!r}"

    def invoke(tool_name: str, label: str, fn):
        exercised.add(tool_name)
        try:
            answer = fn()
        except Refused as refusal:
            check_no_part(str(refusal), f"{tool_name}({label}) Refused")
            return
        check_no_part(json.dumps(answer, ensure_ascii=False), f"{tool_name}({label}) answer")

    # Exercise every tool on Service with k_tok in every string argument.
    invoke("list_scans", "no-args", lambda: srv.list_scans())
    invoke("start_scan", "target", lambda: srv.start_scan(k_tok))
    invoke("start_scan", "lookup", lambda: srv.start_scan(str(tmp_path / "quasarvault-app.war"), lookup=k_tok))
    invoke("scan_status", "scan_id", lambda: srv.scan_status(k_tok))
    invoke("open_result", "path", lambda: srv.open_result(k_tok))
    invoke("overview", "scan_id", lambda: srv.overview(k_tok))
    invoke("list_components", "text", lambda: srv.list_components(sid, text=k_tok))
    invoke("list_components", "min_severity", lambda: srv.list_components(sid, min_severity=k_tok))
    invoke("list_components", "ecosystem", lambda: srv.list_components(sid, ecosystem=k_tok))
    invoke("list_components", "license_family", lambda: srv.list_components(sid, license_family=k_tok))
    invoke("list_components", "verdict", lambda: srv.list_components(sid, verdict=k_tok))
    invoke("list_unidentified", "scan_id", lambda: srv.list_unidentified(k_tok))
    invoke("get_component", "purl", lambda: srv.get_component(sid, k_tok))
    invoke("get_vulnerability", "vuln_id", lambda: srv.get_vulnerability(sid, k_tok))
    invoke("list_candidates", "text", lambda: srv.list_candidates(sid, text=k_tok))
    invoke("list_candidates", "min_severity", lambda: srv.list_candidates(sid, min_severity=k_tok))
    invoke("get_candidate", "cve_id", lambda: srv.get_candidate(sid, k_tok))
    invoke("upgrade_plan", "min_severity", lambda: srv.upgrade_plan(sid, min_severity=k_tok))
    invoke("crosscheck", "other_path", lambda: srv.crosscheck(sid, k_tok))
    invoke("get_chain", "vuln_id", lambda: srv.get_chain(sid, k_tok))
    invoke("get_chain", "component", lambda: srv.get_chain(sid, "CVE-2099-7777", component=k_tok))
    invoke("get_chain", "access", lambda: srv.get_chain(sid, "CVE-2099-7777", access=k_tok))
    invoke("get_class", "class_name", lambda: srv.get_class(sid, k_tok))
    invoke("get_class", "access", lambda: srv.get_class(sid, toks["class"], access=k_tok))
    invoke("get_method", "class_name", lambda: srv.get_method(sid, k_tok, toks["bare_method"]))
    invoke("get_method", "method", lambda: srv.get_method(sid, toks["class"], k_tok))
    invoke("get_method", "descriptor", lambda: srv.get_method(sid, toks["class"], toks["bare_method"], descriptor=k_tok))
    invoke("get_method", "access", lambda: srv.get_method(sid, toks["class"], toks["bare_method"], access=k_tok))
    invoke("list_resources", "access", lambda: srv.list_resources(sid, access=k_tok))
    invoke("read_resource", "resource", lambda: srv.read_resource(sid, k_tok))
    invoke("read_resource", "access", lambda: srv.read_resource(sid, toks["resource"], access=k_tok))
    invoke("get_facts", "access", lambda: srv.get_facts(sid, access=k_tok))
    for kind in codesearch.KINDS:
        invoke("search_code", kind, lambda k=kind: srv.search_code(sid, k, k_tok))
        invoke("search_code", f"{kind}, unit", lambda k=kind: srv.search_code(sid, k, "java.lang.String", unit=k_tok))
    invoke("record_review", "vuln_id",
           lambda: srv.record_review(sid, k_tok, "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "unsure", "note", []))
    invoke("record_review", "component",
           lambda: srv.record_review(sid, "CVE-2099-7777", k_tok, "call", "unsure", "note", []))
    invoke("record_review", "aspect",
           lambda: srv.record_review(sid, "CVE-2099-7777", "pkg:maven/org.vulnlib/vulnlib@1.0.0", k_tok, "unsure", "note", []))
    invoke("record_review", "verdict",
           lambda: srv.record_review(sid, "CVE-2099-7777", "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", k_tok, "note", []))
    invoke("record_review", "reason",
           lambda: srv.record_review(sid, "CVE-2099-7777", "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "unsure", k_tok, []))
    invoke("record_review", "evidence",
           lambda: srv.record_review(
               sid, "CVE-2099-7777", "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "yes", "note",
               [{"class": toks["class"], "method": k_tok, "descriptor": "(I)V"}],
           ))
    invoke("list_reviews", "vuln_id", lambda: srv.list_reviews(sid, vuln_id=k_tok))
    for name in ("component", "aspect", "verdict"):
        invoke("list_reviews", name, lambda n=name: srv.list_reviews(sid, **{n: k_tok}))
    for name in ("kind", "text", "min_severity"):
        invoke("review_queue", name, lambda n=name: srv.review_queue(sid, **{n: k_tok}))

    assert exercised == public_tools

    # Explicit verification of the exact refusal paths cited in FIX2.
    for label, call in (
        ("get_vulnerability", lambda: srv.get_vulnerability(sid, k_tok)),
        ("get_candidate", lambda: srv.get_candidate(sid, k_tok)),
        ("get_component", lambda: srv.get_component(sid, k_tok)),
        ("get_chain(component)", lambda: srv.get_chain(sid, "CVE-2099-7777", component=k_tok)),
        ("record_review(component)", lambda: srv.record_review(sid, "CVE-2099-7777", k_tok, "call", "unsure", "note", [])),
    ):
        with pytest.raises(Refused) as exc:
            call()
        msg = str(exc.value)
        check_no_part(msg, label)
        assert k_tok in msg


def test_scrub_error_text_replaces_call_pairs_before_scrub_text(tmp_path):
    out_dir = _build_fixture(tmp_path, keep_code=True)
    store = codestore.CodeStore.open(out_dir)
    real_key = "com.quasarvault.internal-zephyrTag"
    k_hy = store.masker.config_keys[real_key]
    suffix_subs = _substrings_at_least("zephyrTag", 4)

    srv = _service(tmp_path, code_access="masked", lookup="local")
    sid = srv.open_result(str(out_dir))["scan_id"]

    # If scrub_text ran before pair replacement, _NAME_RUN_RE would split the app package prefix
    # "com.quasarvault.internal" -> P<n>, leaving "-zephyrTag" unreplaced and leaking "zephyrTag".
    for label, call in (
        ("get_candidate", lambda: srv.get_candidate(sid, k_hy)),
        ("get_component", lambda: srv.get_component(sid, k_hy)),
    ):
        with pytest.raises(Refused) as exc:
            call()
        msg = str(exc.value)
        _assert_no_app_secret(msg, label)
        lower = msg.lower()
        for sub in suffix_subs:
            assert sub not in lower, f"leaked {sub!r} in {label}: {msg!r}"
        assert k_hy in msg


def test_unicode_and_hyphen_jvm_class_names_masked_across_descriptors_bytecode_xml_and_text():
    order_cls = "com/acme/订单服务"
    cafe_cls = "com/acme/Café"
    hyphen_cls = "com/acme/my-thing"
    caller_cls = "com/acme/Caller"
    xml_only_uni = "com/acme/账单服务"
    xml_only_hyphen = "com/acme/étoile-cfg"

    caller_bytes = _build_class_with_field_and_method(
        caller_cls,
        field_name="orderRef",
        method_name="invokeAll",
        calls=(
            ("org/example/Sink", "handle", f"(L{order_cls};[L{cafe_cls};L{hyphen_cls};)V"),
        ),
    )
    parsed_caller = disassembly.read(caller_bytes)
    parsed_order = disassembly.read(make_class(order_cls, declares=("run",)))
    parsed_cafe = disassembly.read(make_class(cafe_cls, declares=("brew",)))
    parsed_hyphen = disassembly.read(make_class(hyphen_cls, declares=("work",)))

    xml_text = (
        "<web-app>"
        '  <bean id="b1" class="com.acme.订单服务"/>'
        '  <bean id="b2" class="com.acme.Café"/>'
        '  <bean id="b3" class="com.acme.账单服务"/>'
        "  <servlet><servlet-class>com.acme.my-thing</servlet-class></servlet>"
        "  <servlet><servlet-class>com.acme.étoile-cfg</servlet-class></servlet>"
        "</web-app>"
    )

    m = masking.build_masker(
        application_classes={order_cls, cafe_cls, hyphen_cls, caller_cls},
        library_packages={"org/example"},
        disassembled_classes=[parsed_caller, parsed_order, parsed_cafe, parsed_hyphen],
        application_jars=set(),
        resource_entries=[("WEB-INF/web.xml", xml_text)],
    )

    # 1. mask_descriptor masks Unicode and hyphenated JVM class names in field, array, and method descriptors.
    c_order = m.classes[order_cls]
    c_cafe = m.classes[cafe_cls]
    c_hyphen = m.classes[hyphen_cls]
    assert m.mask_descriptor(f"L{order_cls};") == f"L{c_order};"
    assert m.mask_descriptor(f"[L{cafe_cls};") == f"[L{c_cafe};"
    assert m.mask_descriptor(f"[[L{hyphen_cls};") == f"[[L{c_hyphen};"
    assert m.mask_descriptor(f"(L{order_cls};)V") == f"(L{c_order};)V"
    assert m.mask_descriptor(f"(L{cafe_cls};I)V") == f"(L{c_cafe};I)V"
    assert m.mask_descriptor(f"(L{hyphen_cls};[L{order_cls};)V") == f"(L{c_hyphen};[L{c_order};)V"

    # 2. Masked method listing whose code invokes a method taking those classes shows no real name.
    masked_caller = m.mask_class_ast(parsed_caller)
    listing = "\n".join(line for meth in masked_caller.methods for line in disassembly.render_method(meth))
    for leaked in ("订单服务", "Café", "my-thing", "com/acme", "com.acme"):
        assert leaked not in listing
    assert f"L{c_order};" in listing
    assert f"[L{c_cafe};" in listing
    assert f"L{c_hyphen};" in listing

    # 3. XML class attributes and class elements naming Unicode / hyphenated classes are collected and masked.
    assert xml_only_uni in m.classes
    assert xml_only_hyphen in m.classes
    masked_xml = m.mask_resource_content("WEB-INF/web.xml", xml_text)
    for leaked in ("订单服务", "Café", "my-thing", "账单服务", "étoile-cfg", "com.acme"):
        assert leaked not in masked_xml
    assert f'class="{c_order}"' in masked_xml
    assert f'class="{c_cafe}"' in masked_xml
    assert f'class="{m.classes[xml_only_uni]}"' in masked_xml
    assert f"<servlet-class>{c_hyphen}</servlet-class>" in masked_xml
    assert f"<servlet-class>{m.classes[xml_only_hyphen]}</servlet-class>" in masked_xml

    # 4. scrub_text masks each inside a method descriptor embedded in prose and after name:.
    sentence = (
        f"Log4j2 allows lookups; calls helper(L{order_cls};I)V and (L{cafe_cls};[L{hyphen_cls};)V "
        f"with field:L{order_cls}; cafe:L{cafe_cls}; tag:L{hyphen_cls};"
    )
    scrubbed = m.scrub_text(sentence)
    expected = (
        f"Log4j2 allows lookups; calls helper(L{c_order};I)V and (L{c_cafe};[L{c_hyphen};)V "
        f"with field:L{c_order}; cafe:L{c_cafe}; tag:L{c_hyphen};"
    )
    assert scrubbed == expected
