"""End-to-end canary leak test at a masked MCP server (SPEC section 12).

Builds a WAR containing application classes, a first-party jar, an unidentified jar, byte-array keys,
annotations, large numbers, strings, and configuration files (properties, yml, xml, ini, json) filled
with distinctive canaries, reaching a vulnerable library so chains exist. Scans offline with --keep-code,
calls EVERY tool (old and new) over every reachable class, method, resource, fact, and review on a
masked server, serialises every output, and asserts ZERO canaries appear in any form.
"""
import hashlib
import json
import re
import zipfile

import pytest

from binwitness import codesearch, mcp_server
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, _Pool, make_class, make_jar, make_zip

CANARY_KEY_BYTES = [111, 117, 109, 101, 123, 87, 91, 73]
SHIRO_PUB_KEY = "kPH+bIxk5D2deZiIxcaaaA=="

CANARIES = [
    "canarylair",
    "ZebraVaultController",
    "InnerCanary",
    "QuartzSecretEngine",
    "HiddenFoxService",
    "dispatchZebraToken",
    "decryptQuartzVault",
    "zebraMasterPin",
    "QUARTZ_SEED",
    "CanarySentinelToken",
    "CanaryLair",
    "内部金丝雀口令",
    "987654321",
    "31337000",
    "777888",
    "CanaryAnnotationSecret",
    "CanaryPropComment",
    "CanaryPropSecret",
    "CanaryYamlComment",
    "CanaryYamlSecret",
    "CanaryXmlComment",
    "canaryBeanId",
    "canaryPropName",
    "canaryRefTarget",
    "CanaryCdataPayload",
    "CanaryIniComment",
    "canaryRealm",
    "CanaryIniSecret",
    "canarylair-routes",
    "canarylair-core",
    "canarylair-unid",
    "CANARYBUILD",
    "secretRoute",
    "canary_accept_prefix",
    SHIRO_PUB_KEY,
]


def _u2(n: int) -> bytes:
    return n.to_bytes(2, "big")


def _u4(n: int) -> bytes:
    return n.to_bytes(4, "big")


def _int_const(pool: _Pool, val: int) -> int:
    return pool._add(("int", val), b"\x03" + val.to_bytes(4, "big", signed=True))


def _build_rich_class(
    name: str,
    *,
    fields: list[tuple[int, str, str, int | None]] = (),
    methods: list[tuple[int, str, str, bytes]] = (),
    annotations: list[tuple[str, list[tuple[str, str, object]]]] = (),
    source_file: str = "ZebraVaultController.java",
    pool: _Pool | None = None,
) -> bytes:
    """Build a valid classfile with ConstantValue fields, arbitrary bytecode, SourceFile, and annotations."""
    pool = pool or _Pool()
    this_cls = pool.cls(name)
    super_cls = pool.cls("java/lang/Object")

    field_chunks = []
    for access, fname, fdesc, const_int in fields:
        attrs = []
        if const_int is not None:
            cv_idx = _int_const(pool, const_int)
            attrs.append(_u2(pool.utf8("ConstantValue")) + _u4(2) + _u2(cv_idx))
        field_chunks.append(_u2(access) + _u2(pool.utf8(fname)) + _u2(pool.utf8(fdesc)) + _u2(len(attrs)) + b"".join(attrs))

    method_chunks = []
    for access, mname, mdesc, code_bytes in methods:
        code_attr = _u2(6) + _u2(6) + _u4(len(code_bytes)) + code_bytes + _u2(0) + _u2(0)
        attr = _u2(pool.utf8("Code")) + _u4(len(code_attr)) + code_attr
        method_chunks.append(_u2(access) + _u2(pool.utf8(mname)) + _u2(pool.utf8(mdesc)) + _u2(1) + attr)

    cls_attrs = [
        _u2(pool.utf8("SourceFile")) + _u4(2) + _u2(pool.utf8(source_file)),
    ]
    if annotations:
        body = bytearray(_u2(len(annotations)))
        for type_desc, elems in annotations:
            body += _u2(pool.utf8(type_desc)) + _u2(len(elems))
            for ename, kind, val in elems:
                body += _u2(pool.utf8(ename))
                if kind == "string":
                    body += b"s" + _u2(pool.utf8(str(val)))
                elif kind == "int":
                    body += b"I" + _u2(_int_const(pool, int(val)))
                elif kind == "class":
                    body += b"c" + _u2(pool.utf8(str(val)))
        cls_attrs.append(_u2(pool.utf8("RuntimeVisibleAnnotations")) + _u4(len(body)) + bytes(body))

    return (
        b"\xca\xfe\xba\xbe\x00\x00\x00\x3d"
        + pool.bytes()
        + _u2(0x0021) + _u2(this_cls) + _u2(super_cls)
        + _u2(0)
        + _u2(len(field_chunks)) + b"".join(field_chunks)
        + _u2(len(method_chunks)) + b"".join(method_chunks)
        + _u2(len(cls_attrs)) + b"".join(cls_attrs)
    )


@pytest.mark.parametrize("unpacked", [False, True])
def test_masked_server_leaks_zero_canaries_across_all_tools(tmp_path, monkeypatch, unpacked):
    # Small pages, so that every tool that reads on is made to.
    monkeypatch.setattr(mcp_server, "METHOD_INSTRUCTIONS_SHOWN", 9)
    monkeypatch.setattr(mcp_server, "RESOURCE_CHARS_SHOWN", 300)
    # Published vulnerable library
    target_cls = make_class("org/vulnlib/Parser", declares=("parse",))
    lib_jar = make_jar("org.vulnlib", "vulnlib", "1.0.0", extra={"org/vulnlib/Parser.class": target_cls})
    lib_sha1 = hashlib.sha1(lib_jar).hexdigest()

    # First-party jar class: QuartzSecretEngine -> calls org.vulnlib.Parser.parse, contains byte-array key,
    # large numbers, secret strings, Shiro key setter, Jackson enableDefaultTyping, Fastjson addAccept
    p_eng = _Pool()
    eng_code = bytearray()
    # Byte array key pushed with bipush + bastore: new byte[]{111, 117, 109, 101, 123, 87, 91, 73}
    eng_code += b"\x10" + bytes([len(CANARY_KEY_BYTES)]) + b"\xbc\x08"  # bipush 8; newarray byte
    for idx, bval in enumerate(CANARY_KEY_BYTES):
        eng_code += b"\x59" + b"\x10" + bytes([idx]) + b"\x10" + bytes([bval]) + b"\x54"  # dup; bipush idx; bipush val; bastore
    eng_code += b"\x57"  # pop
    # Large numbers (ldc int 987654321 and sipush 31337)
    eng_code += b"\x13" + _u2(_int_const(p_eng, 987654321)) + b"\x57"
    eng_code += b"\x11" + (31337).to_bytes(2, "big") + b"\x57"
    # Secret strings of every kind
    for s in (
        "https://vault.canarylair.invalid/api",
        "sec@canarylair.invalid",
        "jdbc:postgresql://db.canarylair.invalid/vault",
        "/etc/canarylair/master.key",
        "SELECT zebra_pin FROM canarylair_users",
        "内部金丝雀口令",
        "CanarySentinelToken",
        "CanaryLair Private Portal",
    ):
        eng_code += b"\x13" + _u2(p_eng.string(s)) + b"\x57"
    # Fastjson addAccept with canary prefix (fact must report count only, never prefix)
    eng_code += b"\x13" + _u2(p_eng.string("com.canarylair.canary_accept_prefix."))
    eng_code += b"\xb6" + _u2(p_eng.member(10, "com/alibaba/fastjson/parser/ParserConfig", "addAccept", "(Ljava/lang/String;)V"))
    # Jackson enableDefaultTyping (fact)
    eng_code += b"\xb6" + _u2(p_eng.member(10, "com/fasterxml/jackson/databind/ObjectMapper", "enableDefaultTyping", "()V"))
    # Call vulnerable library target
    eng_code += b"\xb8" + _u2(p_eng.member(10, "org/vulnlib/Parser", "parse", "()V"))
    eng_code += b"\xb1"

    engine_cls = _build_rich_class(
        "com/canarylair/domain/QuartzSecretEngine",
        fields=[
            (0x0019, "QUARTZ_SEED", "I", 31337000),
            (0x0002, "zebraMasterPin", "Ljava/lang/String;", None),
        ],
        methods=[
            (0x0001, "decryptQuartzVault", "(Ljava/lang/String;)V", bytes(eng_code)),
            (0x0002, "run", "()V", b"\xb1"),  # private callback must be masked!
        ],
        annotations=[
            ("Lorg/vulnlib/Tag;", [
                ("label", "string", "CanaryAnnotationSecret"),
                ("code", "int", 777888),
                ("owner", "class", "Lcom/canarylair/web/ZebraVaultController;"),
            ]),
        ],
        source_file="QuartzSecretEngine.java",
        pool=p_eng,
    )
    fp_jar = make_jar(
        "com.canarylair.internal", "canarylair-core", "2.0.0-CANARYBUILD",
        extra={"com/canarylair/domain/QuartzSecretEngine.class": engine_cls},
    )

    # Entry controller + nested class
    p_ctrl = _Pool()
    ctrl_code = (
        b"\xb6" + _u2(p_ctrl.member(10, "com/canarylair/domain/QuartzSecretEngine", "decryptQuartzVault", "(Ljava/lang/String;)V"))
        + b"\xb1"
    )
    ctrl_cls = _build_rich_class(
        "com/canarylair/web/ZebraVaultController",
        methods=[(0x0001, "dispatchZebraToken", "()V", ctrl_code)],
        source_file="ZebraVaultController.java",
        pool=p_ctrl,
    )
    nested_cls = _build_rich_class(
        "com/canarylair/web/ZebraVaultController$InnerCanary",
        methods=[(0x0001, "dispatchZebraToken", "()V", b"\xb1")],
        source_file="ZebraVaultController.java",
    )
    unused_cls = make_class("com/canarylair/unused/HiddenFoxService", declares=("secretOp",))
    unid_jar = make_zip({"com/canarylair/unid/Blob.class": make_class("com/canarylair/unid/Blob")})

    xml_cfg = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE beans [<!ENTITY xxe SYSTEM "file:///etc/canarylair/master.key">]>\n'
        '<!-- CanaryXmlComment -->\n'
        '<beans>\n'
        '  <bean id="canaryBeanId" class="com.canarylair.domain.QuartzSecretEngine">\n'
        '    <property name="canaryPropName" ref="canaryRefTarget"/>\n'
        '    <property name="note"><![CDATA[CanaryCdataPayload]]></property>\n'
        '  </bean>\n'
        '  <bean id="canaryRefTarget" class="org.apache.shiro.web.mgt.CookieRememberMeManager">\n'
        f'    <property name="cipherKey" value="{SHIRO_PUB_KEY}"/>\n'
        '  </bean>\n'
        '</beans>\n'
    )

    war_bytes = make_zip({
        "WEB-INF/classes/com/canarylair/web/ZebraVaultController.class": ctrl_cls,
        "WEB-INF/classes/com/canarylair/web/ZebraVaultController$InnerCanary.class": nested_cls,
        "WEB-INF/classes/com/canarylair/unused/HiddenFoxService.class": unused_cls,
        "WEB-INF/classes/application.properties": "# CanaryPropComment\nspring.port=8080\ncanarylair.api.key=CanaryPropSecret\n",
        "WEB-INF/classes/application.yml": "# CanaryYamlComment\ncanarylair:\n  token: CanaryYamlSecret\n",
        "WEB-INF/classes/applicationContext.xml": xml_cfg,
        "WEB-INF/classes/shiro.ini": "; CanaryIniComment\n[main]\ncanaryRealm.secret = CanaryIniSecret\n",
        "WEB-INF/classes/config/canarylair-routes.json": '{"canarylair": {"secretRoute": "/canarylair/admin"}}',
        "WEB-INF/lib/vulnlib-1.0.0.jar": lib_jar,
        "WEB-INF/lib/canarylair-core-2.0.0-CANARYBUILD.jar": fp_jar,
        "WEB-INF/lib/canarylair-unid-9.9.jar": unid_jar,
    })
    # Beside the program: a jar with a library merged into it, configuration, and two files of one name.
    merged_jar = make_jar("com.canarylair.internal", "canarylair-merged", "1.0", extra={
        "META-INF/maven/org.mergedlib/mergedlib/pom.properties": "groupId=org.mergedlib\nartifactId=mergedlib\nversion=3.0\n",
        "org/mergedlib/HiddenFoxTool.class": make_class("org/mergedlib/HiddenFoxTool", calls=(("org/vulnlib/Parser", "parse"),)),
        "com/canarylair/domain/QuartzSecretEngine.class": make_class(
            "com/canarylair/domain/QuartzSecretEngine", declares=("decryptQuartzVault",), strings=("CanarySentinelToken",))})
    war_path = tmp_path / "canarylair-suite.zip"
    war_path.write_bytes(make_zip({
        "canarylair-suite/canarylair-portal.war": war_bytes,
        "canarylair-suite/lib/canarylair-merged-1.0.jar": merged_jar,
        "canarylair-suite/conf/canarylair-routes.yml": "canarylair:\n  token: CanaryYamlSecret  # CanaryYamlComment\n",
        "canarylair-suite/conf/application.properties":
            "server.port=8080\n" + "".join(f"canarylair.api.key{n}=CanaryPropSecret{n}\n" for n in range(40)),
    }))

    if unpacked:
        folder = tmp_path / "canarylair-delivery"
        with zipfile.ZipFile(war_path) as archive:
            archive.extractall(folder)
        war_path = folder

    def osv_batch(method, url, body):
        payload = json.loads(body.decode("utf-8"))
        out = []
        for q in payload.get("queries", []):
            if (q.get("package") or {}).get("name") == "org.vulnlib:vulnlib":
                out.append({"vulns": [{"id": "GHSA-can-0001"}]})
            else:
                out.append({"vulns": []})
        return {"results": out}

    transport = ScriptedTransport({
        "/org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0.jar.sha1": f"{lib_sha1}  vulnlib-1.0.0.jar".encode(),
        "solrsearch": {"response": {"docs": []}},
        "api.osv.dev/v1/querybatch": osv_batch,
        "api.osv.dev/v1/vulns/GHSA-can-0001": {
            "id": "GHSA-can-0001",
            "aliases": ["CVE-2099-9999"],
            "summary": "Flaw in org.vulnlib.Parser",
            "details": "Flaw in org.vulnlib.Parser",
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
    out_dir = tmp_path / "out"
    opts = Options(scan_js=False, licenses=False, upgrades=False, keep_code=True)
    result = scan([war_path], net, opts, log=lambda _: None, code_dir=out_dir / "code")
    write_all(result, out_dir)

    srv = Service(
        Config(results=tmp_path / "results", lookup="local", code_access="masked"),
        net=Net(cache_dir=tmp_path / "srv-cache", transport=ScriptedTransport({}), offline=True),
    )

    outputs: list[tuple[str, object]] = []

    opened = srv.open_result(str(out_dir))
    sid = opened["scan_id"]
    outputs.append(("open_result", opened))
    outputs.append(("list_scans", srv.list_scans()))
    outputs.append(("scan_status", srv.scan_status(sid)))
    outputs.append(("overview", srv.overview(sid)))

    comps = srv.list_components(sid)
    outputs.append(("list_components", comps))
    for comp in comps["components"]:
        outputs.append((f"get_component:{comp['purl']}", srv.get_component(sid, comp["purl"], include_locations=True)))

    outputs.append(("list_unidentified", srv.list_unidentified(sid)))
    outputs.append(("upgrade_plan", srv.upgrade_plan(sid)))
    vuln = srv.get_vulnerability(sid, "CVE-2099-9999")
    outputs.append(("get_vulnerability", vuln))

    chain = srv.get_chain(sid, "CVE-2099-9999")
    outputs.append(("get_chain", chain))

    # Inspect every class and every method reachable on the chain
    reviewed_cls = None
    reviewed_method = None
    for step in chain["chain"]:
        cname = step["class"]
        c_out = srv.get_class(sid, cname)
        outputs.append((f"get_class:{cname}", c_out))
        for m in c_out["methods"]:
            m_out = srv.get_method(sid, cname, m["name"], m["descriptor"])
            outputs.append((f"get_method:{cname}.{m['name']}", m_out))
            read_on = m_out
            while (at := read_on["methods"][0].get("next_from_at")) is not None:
                read_on = srv.get_method(sid, cname, m["name"], m["descriptor"], from_at=at)
                outputs.append((f"get_method:{cname}.{m['name']} from {at}", read_on))
            if step["application"] and reviewed_cls is None:
                reviewed_cls = cname
                reviewed_method = m["name"]
                reviewed_unit = c_out["unit"]

    # Inspect every resource in the store
    res_list = srv.list_resources(sid)
    outputs.append(("list_resources", res_list))
    reviewed_res = None
    for r in res_list["resources"]:
        r_out = srv.read_resource(sid, r["resource"])
        outputs.append((f"read_resource:{r['resource']}", r_out))
        while (line := r_out.get("next_line")) is not None:
            r_out = srv.read_resource(sid, r["resource"], line=line, character=r_out.get("next_character", 0))
            outputs.append((f"read_resource:{r['resource']} from {line}", r_out))
        if reviewed_res is None:
            reviewed_res, reviewed_line = r["resource"], int(r_out["content"].split(":", 1)[0])

    # Inspect all facts
    facts_out = srv.get_facts(sid)
    outputs.append(("get_facts", facts_out))

    # Search for everything there is a public name for, for every token the server gave out, and in every unit it named
    said = json.dumps([o for _, o in outputs], ensure_ascii=False)
    tokens = sorted(set(re.findall(r"\b[CPJRK]\d+(?:\.[a-z]+)?\b", said)))
    units = [None, "libraries", *sorted(set(re.findall(r'"unit": "([^"]+)"', said)))]
    assert {token[0] for token in tokens} >= set("CPJR") and len(units) > 4, (tokens, units)
    answers = refusals = 0
    for kind in codesearch.KINDS:
        for query in ("org.vulnlib.Parser", "org.vulnlib.Parser.parse", "org.vulnlib.Parser.close", "java.lang.String", "server.port",
                      "application.properties", "e", "java.lang.Object.<init>", "org.mergedlib.Missing", *tokens, *(f"{t}.m1" for t in tokens[:3])):
            for unit in units:
                try:
                    outputs.append((f"search_code:{kind} {query} in {unit}", srv.search_code(sid, kind, query, unit)))
                    answers += 1
                except Refused as refusal:
                    outputs.append((f"search_code:{kind} {query} in {unit}", str(refusal)))
                    refusals += 1
    assert answers > 40 and refusals > 40
    for token in tokens:
        for call in (lambda: srv.get_class(sid, token), lambda: srv.get_method(sid, token, "run"), lambda: srv.get_method(sid, token, "m99"),
                     lambda: srv.get_class(sid, "org.vulnlib.Parser", unit=token), lambda: srv.read_resource(sid, token),
                     lambda: srv.get_component(sid, token), lambda: srv.list_components(sid, text=token),
                     lambda: srv.record_review(sid, "CVE-2099-9999", "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "yes", token,
                                               [{"search": {"kind": "type", "query": token}, "found": True}])):
            try:
                outputs.append((f"with {token}", call()))
            except Refused as refusal:
                outputs.append((f"with {token}", str(refusal)))

    # Record a review citing masked class/method, masked resource, and fact F1, then read it back
    assert reviewed_cls and reviewed_method and reviewed_res and facts_out["facts"]
    rev = srv.record_review(
        sid,
        "CVE-2099-9999",
        "pkg:maven/org.vulnlib/vulnlib@1.0.0",
        "call",
        "yes",
        f"{reviewed_cls}.{reviewed_method} calls org.vulnlib.Parser.parse; see {reviewed_res} and F1",
        [
            {"class": reviewed_cls, "method": reviewed_method, "unit": reviewed_unit},
            {"resource": reviewed_res, "line": reviewed_line},
            {"fact": facts_out["facts"][0]["id"]},
            {"search": {"kind": "call", "query": "org.vulnlib.Parser.parse"}, "found": True},
        ],
    )
    outputs.append(("record_review", rev))
    outputs.append(("list_reviews", srv.list_reviews(sid)))
    outputs.append(("get_vulnerability_with_reviews", srv.get_vulnerability(sid, "CVE-2099-9999")))

    # Positive anchors: ensure we actually exercised real masked output (not empty stubs)
    all_json = json.dumps([o for _, o in outputs], ensure_ascii=False)
    assert "org.vulnlib.Parser" in all_json
    assert "<masked>" in all_json
    assert "<string:url>" in all_json
    assert "<string:jdbc>" in all_json
    assert "<string:cjk_text>" in all_json
    assert "<number>" in all_json
    assert "shiro_cipher_key" in all_json
    assert "jackson_default_typing" in all_json
    assert "fastjson_autotype" in all_json

    # Negative assertions: ZERO canaries in ANY output (dotted, slashed, case-insensitive)
    for label, obj in outputs:
        text = json.dumps(obj, ensure_ascii=False)
        low = text.lower()
        for canary in CANARIES:
            assert canary.lower() not in low, f"CANARY LEAK {canary!r} in {label}: {text[:500]}"
            assert canary.replace(".", "/").lower() not in low, f"CANARY LEAK (slashed) {canary!r} in {label}"
        # Byte-array key values MUST NEVER appear in sequence
        seq_pattern = r"\b" + r"\D+".join(str(b) for b in CANARY_KEY_BYTES) + r"\b"
        assert not re.search(seq_pattern, text), f"BYTE ARRAY CANARY LEAK in {label}"
