"""Tests for local facts (SPEC section 8) and MCP resource/fact tools."""
import base64
import hashlib
import json

import pytest

from binwitness import facts
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, _Pool, make_class, make_jar, make_zip


def _u2(n: int) -> bytes:
    return n.to_bytes(2, "big")


def _u4(n: int) -> bytes:
    return n.to_bytes(4, "big")


def _build_custom_class(
    name: str,
    methods: list[tuple[int, str, str, bytes, list[tuple[str, list[tuple[str, tuple[str, str]]]]]]] = (),
    fields: list[tuple[int, str, str, list[tuple[str, list[tuple[str, tuple[str, str]]]]]]] = (),
    class_annotations: list[tuple[str, list[tuple[str, tuple[str, str]]]]] = (),
    pool: _Pool | None = None,
) -> bytes:
    """Build a minimal valid classfile with arbitrary bytecode methods and enum RuntimeVisibleAnnotations."""
    pool = pool or _Pool()

    def encode_ann_attr(anns):
        if not anns:
            return b""
        body = bytearray(_u2(len(anns)))
        for type_desc, elems in anns:
            body += _u2(pool.utf8(type_desc)) + _u2(len(elems))
            for elem_name, (enum_desc, enum_const) in elems:
                body += _u2(pool.utf8(elem_name)) + b"e" + _u2(pool.utf8(enum_desc)) + _u2(pool.utf8(enum_const))
        return _u2(pool.utf8("RuntimeVisibleAnnotations")) + _u4(len(body)) + bytes(body)

    this_cls = pool.cls(name)
    super_cls = pool.cls("java/lang/Object")

    field_chunks = []
    for access, fname, fdesc, fanns in fields:
        attrs = []
        if fanns:
            attrs.append(encode_ann_attr(fanns))
        field_chunks.append(_u2(access) + _u2(pool.utf8(fname)) + _u2(pool.utf8(fdesc)) + _u2(len(attrs)) + b"".join(attrs))

    method_chunks = []
    for access, mname, mdesc, code_bytes, manns in methods:
        attrs = []
        if code_bytes:
            code_attr = _u2(4) + _u2(4) + _u4(len(code_bytes)) + code_bytes + _u2(0) + _u2(0)
            attrs.append(_u2(pool.utf8("Code")) + _u4(len(code_attr)) + code_attr)
        if manns:
            attrs.append(encode_ann_attr(manns))
        method_chunks.append(_u2(access) + _u2(pool.utf8(mname)) + _u2(pool.utf8(mdesc)) + _u2(len(attrs)) + b"".join(attrs))

    cls_attrs = []
    if class_annotations:
        cls_attrs.append(encode_ann_attr(class_annotations))

    return (
        b"\xca\xfe\xba\xbe\x00\x00\x00\x3d"
        + pool.bytes()
        + _u2(0x0021) + _u2(this_cls) + _u2(super_cls)
        + _u2(0)
        + _u2(len(field_chunks)) + b"".join(field_chunks)
        + _u2(len(method_chunks)) + b"".join(method_chunks)
        + _u2(len(cls_attrs)) + b"".join(cls_attrs)
    )


def _scan_war(tmp_path, entries: dict[str, bytes | str], lib_jars: dict[str, tuple[str, str, str]] = ()):
    war_entries = dict(entries)
    routes = {"solrsearch": {"response": {"docs": []}}, "known_exploited_vulnerabilities.json": {"vulnerabilities": []}}
    osv_results = []
    for jar_name, (g, a, v) in (lib_jars or {}).items():
        jb = make_jar(g, a, v, extra={f"{g.replace('.', '/')}/Stub.class": make_class(f"{g.replace('.', '/')}/Stub")})
        sha1 = hashlib.sha1(jb).hexdigest()
        war_entries[f"WEB-INF/lib/{jar_name}"] = jb
        routes[f"/{g.replace('.', '/')}/{a}/{v}/{a}-{v}.jar.sha1"] = f"{sha1}  {jar_name}".encode()
        osv_results.append({"vulns": []})

    def osv_batch(method, url, body):
        payload = json.loads(body.decode("utf-8"))
        return {"results": [{"vulns": []} for _ in payload.get("queries", [])]}

    routes["api.osv.dev/v1/querybatch"] = osv_batch
    tmp_path.mkdir(parents=True, exist_ok=True)
    war_path = tmp_path / "facts-app.war"
    war_path.write_bytes(make_zip(war_entries))
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport(routes))
    out_dir = tmp_path / "out"
    opts = Options(scan_js=False, licenses=False, upgrades=False, keep_code=True)
    result = scan([war_path], net, opts, log=lambda _: None, code_dir=out_dir / "code")
    write_all(result, out_dir)
    return out_dir, result


def _service(tmp_path, code_access="full"):
    net = Net(cache_dir=tmp_path / "srv-cache", transport=ScriptedTransport({}), offline=True)
    return Service(Config(results=tmp_path / "results", lookup="local", code_access=code_access), net=net)


def test_shiro_public_keys_all_decode_to_16_bytes():
    assert len(facts.SHIRO_PUBLIC_KEYS) == 22
    assert all(len(k) == 16 for k in facts.SHIRO_PUBLIC_KEYS)


def test_shiro_cipher_key_positive_bytecode_and_configs_never_leak_key(tmp_path):
    pub_key = "kPH+bIxk5D2deZiIxcaaaA=="
    custom_key_256 = base64.b64encode(b"0123456789abcdefFEDCBA9876543210").decode("ascii")

    # Bytecode 1: CookieRememberMeManager.setCipherKey(org.apache.shiro.codec.Base64.decode(pub_key))
    p1 = _Pool()
    c1 = (
        b"\x13" + _u2(p1.string(pub_key))
        + b"\xb8" + _u2(p1.member(10, "org/apache/shiro/codec/Base64", "decode", "(Ljava/lang/String;)[B"))
        + b"\xb6" + _u2(p1.member(10, "org/apache/shiro/web/mgt/CookieRememberMeManager", "setCipherKey", "([B)V"))
        + b"\xb1"
    )
    # Bytecode 2: CustomRememberMeManager.setEncryptionCipherKey(java.util.Base64$Decoder.decode(custom_key_256))
    c2 = (
        b"\x13" + _u2(p1.string(custom_key_256))
        + b"\xb6" + _u2(p1.member(10, "java/util/Base64$Decoder", "decode", "(Ljava/lang/String;)[B"))
        + b"\xb6" + _u2(p1.member(10, "com/acme/sec/CustomRememberMeManager", "setEncryptionCipherKey", "([B)V"))
        + b"\xb1"
    )
    # Negative bytecode: setCipherKey without Base64 decode -> must NOT trigger
    c3 = (
        b"\x13" + _u2(p1.string(pub_key))
        + b"\xb6" + _u2(p1.member(10, "org/apache/shiro/web/mgt/CookieRememberMeManager", "setCipherKey", "([B)V"))
        + b"\xb1"
    )
    cls_bytes = _build_custom_class(
        "com/acme/sec/ShiroConfig",
        methods=[
            (0x0001, "configureDefault", "()V", c1, []),
            (0x0001, "configureCustom", "()V", c2, []),
            (0x0001, "configureRawNoDecode", "()V", c3, []),
        ],
        pool=p1,
    )

    xml_cfg = (
        '<beans><bean id="rm" class="org.apache.shiro.web.mgt.CookieRememberMeManager">'
        f'<property name="cipherKey" value="#{{T(org.apache.shiro.codec.Base64).decode(\'{pub_key}\')}}"/>'
        '</bean></beans>'
    )
    yml_cfg = f"shiro:\n  rememberMe:\n    cipher-key: {custom_key_256}\n"
    ini_cfg = f"[main]\nsecurityManager.rememberMeManager.cipherKey = {pub_key}\n"

    out_dir, _ = _scan_war(tmp_path, {
        "WEB-INF/classes/com/acme/sec/ShiroConfig.class": cls_bytes,
        "WEB-INF/classes/applicationContext.xml": xml_cfg,
        "WEB-INF/classes/application.yml": yml_cfg,
        "WEB-INF/classes/shiro.ini": ini_cfg,
    })

    srv = _service(tmp_path, code_access="full")
    sid = srv.open_result(str(out_dir))["scan_id"]
    res = srv.get_facts(sid)
    shiro_facts = [f for f in res["facts"] if f["kind"] == "shiro_cipher_key"]
    assert len(shiro_facts) == 5  # 2 bytecode + xml + yml + ini (NOT configureRawNoDecode)
    methods_found = {f["location"].get("method") for f in shiro_facts if "location" in f}
    assert "configureDefault" in methods_found
    assert "configureCustom" in methods_found
    assert "configureRawNoDecode" not in methods_found

    # Check publicly_listed & key_bits
    assert any(f["publicly_listed"] is True and f["key_bits"] == 128 and f["hardcoded"] is True for f in shiro_facts)
    assert any(f["publicly_listed"] is False and f["key_bits"] == 256 and f["hardcoded"] is True for f in shiro_facts)

    # Raw keys MUST NEVER appear anywhere in get_facts output
    blob = json.dumps(res)
    assert pub_key not in blob
    assert custom_key_256 not in blob


def test_shiro_negative_present_without_key_reports_found_false(tmp_path):
    out_dir, _ = _scan_war(
        tmp_path,
        {"WEB-INF/classes/com/acme/App.class": make_class("com/acme/App")},
        lib_jars={"shiro-core-1.7.0.jar": ("org.apache.shiro", "shiro-core", "1.7.0")},
    )
    srv = _service(tmp_path, code_access="library")
    sid = srv.open_result(str(out_dir))["scan_id"]
    res = srv.get_facts(sid)
    shiro_facts = [f for f in res["facts"] if f["kind"] == "shiro_cipher_key"]
    assert len(shiro_facts) == 1
    assert shiro_facts[0]["found"] is False
    assert shiro_facts[0]["versions"] == ["1.7.0"]


PUBLIC, RANDOM = "the default key of the library is used, which is public", "a random one is generated at each start"


@pytest.mark.parametrize("components, public, random", [
    ([("shiro-core", "1.2.4")], "1.2.4", None),
    ([("shiro-core", "1.0.0-incubating")], "1.0.0-incubating", None),
    ([("shiro-core", "1.2.5")], None, "1.2.5"),
    ([("shiro-core", "1.13.0")], None, "1.13.0"),
    ([("shiro-core", "2.0.0-alpha-1")], None, "2.0.0-alpha-1"),
    ([("shiro-core", "1.10.0"), ("shiro-core", "1.2.4"), ("shiro-core", "1.2.3"), ("shiro-core", "1.7.1")], "1.2.3, 1.2.4", "1.7.1, 1.10.0"),
    # The key is in the core: what the other modules say does not count.
    ([("shiro-core", "1.7.1"), ("shiro-spring", "1.2.4")], None, "1.7.1"),
    ([("shiro-spring", "1.2.4")], None, None),
    ([("shiro-core", "1.2.4.vendor-3")], None, None),
    ([("shiro-core", "unknown")], None, None),
    ([("shiro-core", None)], None, None),
])
def test_what_shiro_does_without_a_key_is_told_by_the_version_of_its_core(components, public, random):
    note = facts._shiro_note({"components": [
        {"purl": f"pkg:maven/org.apache.shiro/{name}@{version}", "name": f"org.apache.shiro:{name}", "version": version}
        for name, version in components]})
    if not public and not random:
        assert note is None
        return
    assert (f"shiro-core {public}: without a configured key, {PUBLIC}." in note) if public else PUBLIC not in note
    assert (f"shiro-core {random}: without a configured key, {RANDOM}." in note) if random else RANDOM not in note
    assert "does not mean that there is none" in note and "Whether rememberMe is enabled was not checked." in note


def test_what_is_said_of_shiro_is_the_same_at_every_level_and_not_said_beside_a_key(tmp_path):
    # The application has methods called like words of the note.
    classes = {"WEB-INF/classes/com/acme/App.class": make_class("com/acme/App", declares=("random", "generated", "enabled"))}
    jars = {"shiro-core-1.2.4.jar": ("org.apache.shiro", "shiro-core", "1.2.4")}
    out, _ = _scan_war(tmp_path, classes, lib_jars=jars)
    said = set()
    for level in ("library", "masked", "full"):
        service = _service(tmp_path, code_access=level)
        told, = (fact for fact in service.get_facts(service.open_result(str(out))["scan_id"])["facts"] if fact["kind"] == "shiro_cipher_key")
        said.add(told["note"])
    assert len(said) == 1 and PUBLIC in said.pop()
    with_key = tmp_path / "with-key"
    with_key.mkdir()
    out, _ = _scan_war(with_key, {**classes, "WEB-INF/classes/shiro.ini": "[main]\nsecurityManager.rememberMeManager.cipherKey = "
                                                                         "kPH+bIxk5D2deZiIxcaaaA==\n"}, lib_jars=jars)
    service = _service(with_key, code_access="library")
    told, = (fact for fact in service.get_facts(service.open_result(str(out))["scan_id"])["facts"] if fact["kind"] == "shiro_cipher_key")
    assert told["publicly_listed"] is True and "note" not in told


def test_log4j_lookups_positive_and_negative(tmp_path):
    p = _Pool()
    c_set = (
        b"\x13" + _u2(p.string("log4j2.formatMsgNoLookups"))
        + b"\x13" + _u2(p.string("true"))
        + b"\xb8" + _u2(p.member(10, "java/lang/System", "setProperty", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"))
        + b"\x57\xb1"
    )
    cls_bytes = _build_custom_class("com/acme/Boot", methods=[(0x0009, "initLog", "()V", c_set, [])], pool=p)
    out_dir, _ = _scan_war(tmp_path, {
        "WEB-INF/classes/com/acme/Boot.class": cls_bytes,
        "WEB-INF/classes/log4j2.component.properties": "log4j2.formatMsgNoLookups=false\n",
        "WEB-INF/classes/log4j2.xml": '<Configuration><PatternLayout pattern="%d %msg{nolookups}%n"/></Configuration>\n',
    })
    srv = _service(tmp_path, code_access="full")
    sid = srv.open_result(str(out_dir))["scan_id"]
    res = srv.get_facts(sid)
    l4j = [f for f in res["facts"] if f["kind"] == "log4j_lookups"]
    assert len(l4j) == 3
    sources = {f["source"] for f in l4j}
    assert sources == {"System.setProperty", "configuration", "pattern_layout"}
    assert all("JVM options" in f["note"] and "environment variables" in f["note"] for f in l4j)

    # Negative: log4j-core component without any setting -> found: False with note
    out_neg, _ = _scan_war(
        tmp_path / "neg",
        {"WEB-INF/classes/com/acme/Empty.class": make_class("com/acme/Empty")},
        lib_jars={"log4j-core-2.14.1.jar": ("org.apache.logging.log4j", "log4j-core", "2.14.1")},
    )
    sid_neg = srv.open_result(str(out_neg))["scan_id"]
    l4j_neg = [f for f in srv.get_facts(sid_neg)["facts"] if f["kind"] == "log4j_lookups"]
    assert len(l4j_neg) == 1
    assert l4j_neg[0]["found"] is False
    assert "JVM options" in l4j_neg[0]["note"]


def test_jackson_default_typing_positive_and_negative(tmp_path):
    p = _Pool()
    c_enable = (
        b"\xb6" + _u2(p.member(10, "com/fasterxml/jackson/databind/ObjectMapper", "enableDefaultTyping", "()Lcom/fasterxml/jackson/databind/ObjectMapper;"))
        + b"\x57\xb1"
    )
    c_activate = (
        b"\xb6" + _u2(p.member(10, "com/fasterxml/jackson/databind/cfg/MapperBuilder", "activateDefaultTyping", "()V"))
        + b"\xb1"
    )
    cls_pos = _build_custom_class(
        "com/acme/JsonSetup",
        methods=[
            (0x0001, "setup1", "()V", c_enable, []),
            (0x0001, "setup2", "()V", c_activate, [
                ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo;", [
                    ("use", ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo$Id;", "MINIMAL_CLASS")),
                ]),
            ]),
        ],
        fields=[
            (0x0002, "payload", "Ljava/lang/Object;", [
                ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo;", [
                    ("use", ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo$Id;", "CLASS")),
                ]),
            ]),
        ],
        class_annotations=[
            ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo;", [
                ("use", ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo$Id;", "CLASS")),
            ]),
        ],
        pool=p,
    )
    # Negative: @JsonTypeInfo(use = NAME) must NOT trigger
    cls_neg = _build_custom_class(
        "com/acme/SafeDto",
        class_annotations=[
            ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo;", [
                ("use", ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo$Id;", "NAME")),
            ]),
        ],
    )
    out_dir, _ = _scan_war(tmp_path, {
        "WEB-INF/classes/com/acme/JsonSetup.class": cls_pos,
        "WEB-INF/classes/com/acme/SafeDto.class": cls_neg,
    })
    srv = _service(tmp_path, code_access="full")
    sid = srv.open_result(str(out_dir))["scan_id"]
    jfacts = [f for f in srv.get_facts(sid)["facts"] if f["kind"] == "jackson_default_typing"]
    assert len(jfacts) == 5  # 2 calls + class ann + field ann + method ann
    assert all(f["location"]["class"] == "com.acme.JsonSetup" for f in jfacts)


_TYPE_INFO = [("Lcom/fasterxml/jackson/annotation/JsonTypeInfo;",
               [("use", ("Lcom/fasterxml/jackson/annotation/JsonTypeInfo$Id;", "CLASS"))])]


def _calling(kind: int, owner: str, name: str, descriptor: str) -> bytes:
    pool = _Pool()
    code = (b"\xb2" if kind == 9 else b"\xb6") + _u2(pool.member(kind, owner, name, descriptor)) + b"\xb1"
    return _build_custom_class("com/acme/One", methods=[(0x0001, "run", "()V", code, [])], pool=pool)


@pytest.mark.parametrize("data, kind", [
    (_calling(10, "com/fasterxml/jackson/databind/ObjectMapper", "setDefaultTyping", "()V"), "jackson_default_typing"),
    (_build_custom_class("com/acme/One", class_annotations=_TYPE_INFO), "jackson_default_typing"),
    (_build_custom_class("com/acme/One", fields=[(2, "held", "Ljava/lang/Object;", _TYPE_INFO)]), "jackson_default_typing"),
    (_calling(10, "com/alibaba/fastjson/parser/ParserConfig", "setAutoTypeSupport", "(Z)V"), "fastjson_autotype"),
    (_calling(10, "com/alibaba/fastjson/parser/ParserConfig", "addAccept", "(Ljava/lang/String;)V"), "fastjson_autotype"),
    (_calling(9, "com/alibaba/fastjson2/JSONReader$Feature", "SupportAutoType", "Ljava/lang/Object;"), "fastjson_autotype"),
], ids=range(6))
def test_a_class_with_one_of_the_names_alone_is_read(tmp_path, data, kind):
    out_dir, _ = _scan_war(tmp_path, {"WEB-INF/classes/com/acme/One.class": data})
    service = _service(tmp_path)
    found = service.get_facts(service.open_result(str(out_dir))["scan_id"])["facts"]
    assert [fact["kind"] for fact in found] == [kind]


def test_fastjson_autotype_positive_and_negative_never_leaks_prefixes(tmp_path):
    p = _Pool()
    # iconst_1 -> setAutoTypeSupport(true), iconst_0 -> setAutoTypeSupport(false), iload_1 -> unknown,
    # 2x addAccept("com.acme.secret.prefix.") -> count 2 (prefix NEVER leaked), fastjson2 SupportAutoType getstatic,
    # System.setProperty("fastjson.parser.autoTypeSupport", "true")
    c_fj = (
        b"\x04\xb6" + _u2(p.member(10, "com/alibaba/fastjson/parser/ParserConfig", "setAutoTypeSupport", "(Z)V"))
        + b"\x03\xb6" + _u2(p.member(10, "com/alibaba/fastjson/parser/ParserConfig", "setAutoTypeSupport", "(Z)V"))
        + b"\x1b\xb6" + _u2(p.member(10, "com/alibaba/fastjson/parser/ParserConfig", "setAutoTypeSupport", "(Z)V"))
        + b"\x13" + _u2(p.string("com.acme.secret.prefix.one."))
        + b"\xb6" + _u2(p.member(10, "com/alibaba/fastjson/parser/ParserConfig", "addAccept", "(Ljava/lang/String;)V"))
        + b"\x13" + _u2(p.string("com.acme.secret.prefix.two."))
        + b"\xb6" + _u2(p.member(10, "com/alibaba/fastjson/parser/ParserConfig", "addAccept", "(Ljava/lang/String;)V"))
        + b"\xb2" + _u2(p.member(9, "com/alibaba/fastjson2/JSONReader$Feature", "SupportAutoType", "Lcom/alibaba/fastjson2/JSONReader$Feature;"))
        + b"\x57"
        + b"\x13" + _u2(p.string("fastjson.parser.autoTypeSupport"))
        + b"\x13" + _u2(p.string("true"))
        + b"\xb8" + _u2(p.member(10, "java/lang/System", "setProperty", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"))
        + b"\x57\xb1"
    )
    cls_fj = _build_custom_class("com/acme/FastjsonInit", methods=[(0x0009, "init", "()V", c_fj, [])], pool=p)
    out_dir, _ = _scan_war(tmp_path, {
        "WEB-INF/classes/com/acme/FastjsonInit.class": cls_fj,
        "WEB-INF/classes/fastjson.properties": "fastjson.parser.safeMode=true\n",
    })
    srv = _service(tmp_path, code_access="full")
    sid = srv.open_result(str(out_dir))["scan_id"]
    res = srv.get_facts(sid)
    fj = [f for f in res["facts"] if f["kind"] == "fastjson_autotype"]
    assert any(f.get("call") == "ParserConfig.setAutoTypeSupport" and f["value"] is True for f in fj)
    assert any(f.get("call") == "ParserConfig.setAutoTypeSupport" and f["value"] is False for f in fj)
    assert any(f.get("call") == "ParserConfig.setAutoTypeSupport" and f["value"] == "unknown" for f in fj)
    assert any(f.get("call") == "ParserConfig.addAccept" and f["count"] == 2 for f in fj)
    assert any(f.get("reference") == "JSONReader$Feature.SupportAutoType" for f in fj)
    assert any(f.get("source") == "System.setProperty" and f["value"] is True for f in fj)
    assert any(f.get("source") == "configuration" and f["property"] == "fastjson.parser.safeMode" and f["value"] is True for f in fj)
    # Accepted prefixes MUST NEVER appear
    blob = json.dumps(res)
    assert "secret.prefix" not in blob


def test_facts_access_levels_and_resource_tools(tmp_path):
    p = _Pool()
    c_enable = (
        b"\xb6" + _u2(p.member(10, "com/fasterxml/jackson/databind/ObjectMapper", "enableDefaultTyping", "()Lcom/fasterxml/jackson/databind/ObjectMapper;"))
        + b"\x57\xb1"
    )
    cls_bytes = _build_custom_class("com/acme/web/ApiConfig", methods=[(0x0001, "customMapper", "()V", c_enable, [])], pool=p)
    big_props = "\n".join(f"acme.item{i} = secret_val_{i}" for i in range(600))
    out_dir, _ = _scan_war(tmp_path, {
        "WEB-INF/classes/com/acme/web/ApiConfig.class": cls_bytes,
        "WEB-INF/classes/application.properties": "spring.port=8080\nacme.token=supersecret\n",
        "WEB-INF/classes/config/internal-huge.properties": big_props,
    })

    # none refuses all three tools
    srv_none = _service(tmp_path / "n", code_access="none")
    sid_n = srv_none.open_result(str(out_dir))["scan_id"]
    for fn in (
        lambda: srv_none.get_facts(sid_n),
        lambda: srv_none.list_resources(sid_n),
        lambda: srv_none.read_resource(sid_n, "application.properties"),
    ):
        with pytest.raises(Refused, match="--code-access"):
            fn()

    # library allows get_facts (without method), refuses list_resources / read_resource
    srv_lib = _service(tmp_path / "l", code_access="library")
    sid_l = srv_lib.open_result(str(out_dir))["scan_id"]
    fl = srv_lib.get_facts(sid_l)
    assert fl["facts"][0]["id"] == "F1"
    assert "method" not in fl["facts"][0]["location"]
    with pytest.raises(Refused, match="masked"):
        srv_lib.list_resources(sid_l)
    with pytest.raises(Refused, match="masked"):
        srv_lib.read_resource(sid_l, "application.properties")

    # masked allows get_facts (with masked tokens + method), list_resources & read_resource (masked)
    srv_mask = _service(tmp_path / "m", code_access="masked")
    sid_m = srv_mask.open_result(str(out_dir))["scan_id"]
    fm = srv_mask.get_facts(sid_m)
    assert fm["facts"][0]["id"] == "F1"  # stable ID matches library
    assert fm["facts"][0]["location"]["class"].startswith("C")
    assert fm["facts"][0]["location"]["method"].startswith("m")
    assert "ApiConfig" not in json.dumps(fm) and "customMapper" not in json.dumps(fm)

    lr = srv_mask.list_resources(sid_m)
    res_names = [r["resource"] for r in lr["resources"]]
    assert "application.properties" in res_names
    custom_tok = [r for r in res_names if r.startswith("R") and r.endswith(".properties")][0]
    assert "internal-huge" not in json.dumps(lr)

    rr = srv_mask.read_resource(sid_m, "application.properties")
    assert "spring.port" in rr["content"]
    assert "acme.token" not in rr["content"] and "supersecret" not in rr["content"]

    rr_big = srv_mask.read_resource(sid_m, custom_tok)
    assert "secret_val_" not in rr_big["content"]
    assert "acme" not in rr_big["content"]
    with pytest.raises(Refused, match="unknown"):
        srv_mask.read_resource(sid_m, "R999.properties")

    # full shows raw paths, raw content, truncation with not_shown > 0, and lowering to masked works
    srv_full = _service(tmp_path / "f", code_access="full")
    sid_f = srv_full.open_result(str(out_dir))["scan_id"]
    ff = srv_full.get_facts(sid_f)
    assert ff["facts"][0]["id"] == "F1"
    assert ff["facts"][0]["location"]["class"] == "com.acme.web.ApiConfig"
    assert ff["facts"][0]["location"]["method"] == "customMapper"
    rr_raw_big = srv_full.read_resource(sid_f, "config/internal-huge.properties")
    assert "secret_val_0" in rr_raw_big["content"]
    # Read on from where each part says, and the parts are the file.
    parts, numbers = [rr_raw_big], []
    while "next_line" in parts[-1]:
        on = {"line": parts[-1]["next_line"], "character": parts[-1].get("next_character", 0)}
        parts.append(srv_full.read_resource(sid_f, "config/internal-huge.properties", **on))
    for part in parts:
        numbers += [int(line.split(":", 1)[0]) for line in part["content"].splitlines()]
    assert len(parts) > 1 and sorted(set(numbers)) == list(range(1, rr_raw_big["total_lines"] + 1))
    rr_lowered = srv_full.read_resource(sid_f, custom_tok, access="masked")
    assert "secret_val_" not in rr_lowered["content"]
