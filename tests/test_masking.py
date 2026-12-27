"""Tests for section 5 masking rules: names, literals, instructions, annotations, resources, scrubbing."""
import re

import pytest

from binwitness import classfile, disassembly
from binwitness.masking import (
    Masker,
    UnknownToken,
    build_masker,
    classify_string,
    is_well_known_resource,
)


def _sample_class(
    name: str = "com/acme/app/OrderService",
    fields: tuple[disassembly.FieldInfo, ...] = (),
    methods: tuple[disassembly.MethodInfo, ...] = (),
    annotations: tuple[disassembly.Annotation, ...] = (),
    source_file: str | None = "OrderService.java",
    signature: str | None = "Ljava/lang/Object;Lcom/acme/app/Marker;",
) -> disassembly.DisassembledClass:
    return disassembly.DisassembledClass(
        name=name,
        super_name="java/lang/Object",
        interfaces=(),
        flags=classfile.ACC_PUBLIC,
        major_version=61,
        minor_version=0,
        fields=fields,
        methods=methods,
        annotations=annotations,
        source_file=source_file,
        signature=signature,
    )


def _build_basic_masker() -> Masker:
    cls = _sample_class(
        fields=(
            disassembly.FieldInfo("secretKey", "Ljava/lang/String;", classfile.ACC_PRIVATE,
                                  constant_value=disassembly.ConstValue("string", "super-secret-value")),
            disassembly.FieldInfo("serialVersionUID", "J", classfile.ACC_PRIVATE | classfile.ACC_STATIC,
                                  constant_value=disassembly.ConstValue("long", 42)),
            disassembly.FieldInfo("BIG_LIMIT", "I", classfile.ACC_PUBLIC | classfile.ACC_STATIC,
                                  constant_value=disassembly.ConstValue("int", 999999)),
        ),
        methods=(
            disassembly.MethodInfo("<init>", "()V", classfile.ACC_PUBLIC, ()),
            disassembly.MethodInfo("<clinit>", "()V", classfile.ACC_STATIC, ()),
            disassembly.MethodInfo("doGet", "()V", classfile.ACC_PUBLIC, ()),
            disassembly.MethodInfo("run", "()V", classfile.ACC_PRIVATE, ()),  # private callback -> masked!
            disassembly.MethodInfo("processOrder", "(Lcom/acme/app/OrderService;Ljava/lang/String;)V",
                                   classfile.ACC_PUBLIC, ()),
        ),
    )
    sibling_ref = _sample_class(name="com/acme/app/Helper")
    shared_pkg_app = _sample_class(name="org/vendor/app/CustomAdapter")
    return build_masker(
        application_classes={"com/acme/app/OrderService", "com/acme/app/Helper", "org/vendor/app/CustomAdapter"},
        library_packages={"org/vendor/lib", "org/apache/shiro/web/mgt", "org/apache/logging/log4j"},
        holds_library_class={"org/vendor/lib/Parser", "org/vendor/lib/Parser$Inner"}.__contains__,
        application_jars={"acme-core-1.0.jar"},
        disassembled_classes=[cls, sibling_ref, shared_pkg_app],
        resource_entries=[
            ("WEB-INF/web.xml", "<web-app/>"),
            ("config/internal-billing.properties", "billing.secret = hunter2\nspring.profiles.active = prod\n"),
        ],
    )


def test_5_1_kept_vs_masked_classes_and_packages():
    m = _build_basic_masker()
    # Platform prefixes kept
    for platform in (
        "java/lang/String", "javax/servlet/Servlet", "jakarta/servlet/Filter",
        "jdk/internal/misc/Unsafe", "sun/misc/Unsafe", "com/sun/rowset/JdbcRowSetImpl",
        "org/w3c/dom/Document", "org/xml/sax/SAXException",
        "org/ietf/jgss/GSSName", "org/omg/CORBA/Object",
    ):
        assert m.is_kept_class(platform)
        assert m.mask_class(platform) == platform
    # A package that only begins as those of the platform do is somebody's own.
    for own in ("javax/acme/Payroll", "jakarta/acme/Payroll", "com/sun/acme/Payroll", "org/w3c/acme/Payroll", "org/omg/acme/Payroll",
                "sun/Ledger", "jdk/acme/Ledger", "javax/servletacme/Payroll"):
        assert not m.is_kept_class(own) and re.fullmatch(r"C[0-9]+", m.mask_class(own)), own
    # Library packages kept
    assert m.is_kept_class("org/vendor/lib/Parser")
    assert m.mask_class("org/vendor/lib/Parser") == "org/vendor/lib/Parser"
    # Application classes masked
    tok = m.mask_class("com/acme/app/OrderService")
    assert tok.startswith("C") and tok[1:].isdigit()
    # Unknown class (absent from delivery, not platform, not library package) masked
    unknown_tok = m.mask_class("com/other/sibling/ExternalService")
    assert unknown_tok.startswith("C") and unknown_tok != "com/other/sibling/ExternalService"
    # Application-only packages become P<n>; shared/platform parent prefixes (com, org, org/vendor) do NOT
    assert "com/acme/app" in m.packages
    assert "com/acme" in m.packages
    assert "com" not in m.packages  # platform root (com/sun)
    assert "org/vendor/app" in m.packages
    assert "org/vendor" not in m.packages
    assert "org" not in m.packages


def test_the_names_of_coordinates_learnt_later_get_no_token_that_is_taken():
    masker = _build_basic_masker()
    taken = {name: token for name, token in (masker.packages | masker.config_keys).items()}
    masker.learn_purls(["pkg:maven/net.ledger/ledger-core@1.0", "pkg:maven/net.teller/teller-core@1.0"])
    now = masker.packages | masker.config_keys
    assert taken and taken.items() <= now.items() and len(now) > len(taken)
    assert all(len(set(held.values())) == len(held) for held in (masker.packages, masker.config_keys))


def test_5_1_members_callbacks_specials_and_descriptors():
    m = _build_basic_masker()
    cls = "com/acme/app/OrderService"
    assert m.mask_method_name(cls, "<init>", classfile.ACC_PUBLIC) == "<init>"
    assert m.mask_method_name(cls, "<clinit>", classfile.ACC_STATIC) == "<clinit>"
    assert m.mask_field_name(cls, "serialVersionUID") == "serialVersionUID"
    # Non-private callback kept, private callback masked
    assert m.mask_method_name(cls, "doGet", classfile.ACC_PUBLIC) == "doGet"
    priv_run = m.mask_method_name(cls, "run", classfile.ACC_PRIVATE)
    assert priv_run.startswith("m") and priv_run != "run"
    # Ordinary app method and field masked per class
    pm = m.mask_method_name(cls, "processOrder", classfile.ACC_PUBLIC)
    pf = m.mask_field_name(cls, "secretKey")
    assert pm.startswith("m") and pf.startswith("f")
    # Library members always kept
    assert m.mask_method_name("org/vendor/lib/Parser", "parse", classfile.ACC_PRIVATE) == "parse"
    assert m.mask_field_name("org/vendor/lib/Parser", "secret", ) == "secret"
    # Descriptor masking
    c_tok = m.mask_class(cls)
    desc = m.mask_descriptor("(Lcom/acme/app/OrderService;Ljava/lang/String;Lorg/vendor/lib/Parser;)V")
    assert desc == f"(L{c_tok};Ljava/lang/String;Lorg/vendor/lib/Parser;)V"


def test_5_1_drops_source_file_and_signature_and_roundtrips_json():
    m = _build_basic_masker()
    raw = _sample_class(source_file="OrderService.java", signature="Ljava/lang/Object;")
    masked = m.mask_class_ast(raw)
    assert masked.source_file is None
    assert masked.signature is None
    # Deterministic JSON round-trip
    m2 = Masker.from_json(m.to_json(), m.application_classes, m.library_packages)
    assert m2.classes == m.classes
    assert m2.methods == m.methods
    assert m2.fields == m.fields
    assert m2.jars == m.jars
    assert m2.resources == m.resources
    assert m2.config_keys == m.config_keys


def test_5_1_scrubber_boundary_matching_and_chain_how_and_unscrub():
    m = _build_basic_masker()
    c_tok = m.mask_class("com/acme/app/OrderService")
    m_tok = m.mask_method_name("com/acme/app/OrderService", "processOrder", classfile.ACC_PUBLIC)
    j_tok = m.jars["acme-core-1.0.jar"]
    r_tok = m.resources["config/internal-billing.properties"]

    # Exact dotted, slashed, descriptor, class.member, jar, resource all scrubbed
    assert m.scrub_text("calls com.acme.app.OrderService.processOrder in acme-core-1.0.jar") == (
        f"calls {c_tok}.{m_tok} in {j_tok}"
    )
    assert m.scrub_text("Lcom/acme/app/OrderService;") == f"L{c_tok};"
    assert m.scrub_text("from config/internal-billing.properties") == f"from {r_tok}"

    # Boundary matching: must NOT corrupt longer identifiers that merely contain a prefix/substring
    unrelated = "xcom.acme.app.OrderService and com.acme.app.OrderServiceExtra"
    scrubbed_unrelated = m.scrub_text(unrelated)
    # Neither should produce partial token splice like "xC1" or "C1Extra"
    assert f"x{c_tok}" not in scrubbed_unrelated
    assert f"{c_tok}Extra" not in scrubbed_unrelated

    # Chain step `how` scrubbed with knowledge of step's class
    step = {
        "class": "com.acme.app.OrderService",
        "unit": "acme-core-1.0.jar",
        "how": "calls processOrder",
        "in": "WEB-INF/lib/acme-core-1.0.jar",
    }
    scrubbed_step = m.scrub_chain_step(step)
    assert scrubbed_step["class"] == c_tok
    assert scrubbed_step["unit"] == j_tok
    assert "processOrder" not in scrubbed_step["how"]
    assert m_tok in scrubbed_step["how"]
    assert "acme-core-1.0.jar" not in scrubbed_step["in"]
    # Unattributable text in `how` does not carry an app member name through
    unattr = m.scrub_chain_step({"class": "com.acme.app.OrderService", "how": "weird mysterySecretMethod"})
    assert "mysterySecretMethod" not in unattr["how"]

    # Unscrub round-trip & unknown token refusal
    assert m.unscrub_class(c_tok) == "com/acme/app/OrderService"
    assert m.unscrub_method("com/acme/app/OrderService", m_tok) == "processOrder"
    assert m.unscrub_resource(r_tok) == "config/internal-billing.properties"
    assert m.unscrub_text(f"{c_tok}.{m_tok} in {j_tok}") == "com.acme.app.OrderService.processOrder in acme-core-1.0.jar"
    for bad in ("C999", "P999", "J999.jar", "R999.properties", f"{c_tok}.m999"):
        with pytest.raises(UnknownToken):
            m.unscrub_text(bad)


def test_5_2_string_kinds_and_allowlists():
    m = _build_basic_masker()
    kinds = {
        "": "empty",
        "https://internal.corp.example/api": "url",
        "10.20.30.40": "ip",
        "ops@internal.example": "email",
        "jdbc:mysql://db.internal:3306/orders": "jdbc",
        "/var/secrets/private.pem": "path",
        "kPH+bIxk5D2deZiIxcaaaA==": "base64",
        "deadbeef0123456789abcdef": "hex",
        "550e8400-e29b-41d4-a716-446655440000": "uuid",
        "SELECT * FROM accounts WHERE id = 1": "sql",
        "内部测试账户": "cjk_text",
        "9876543210": "number",
        "internalOrderFlag": "identifier",
        "Welcome to Acme internal portal!": "text",
    }
    for s, expected in kinds.items():
        assert classify_string(s) == expected, f"for {s!r}"
        assert m.mask_string(s) == f"<string:{expected}>", f"for {s!r}"

    # Application class name inside a string becomes its token
    assert m.mask_string("com.acme.app.OrderService") == m.mask_class("com/acme/app/OrderService")

    # Allowlisted values kept raw
    for allowed in (
        "java.lang.String",
        "org.vendor.lib.",
        "org.vendor.lib.Parser$Inner",
        "org.vendor.lib.Parser.class",
        "%s %d {} {0}",
        "true",
        "false",
        "0",
        "-1024",
        "1024",
        "UTF-8",
        "INFO",
        "POST",
        "application/json",
        "AES",
        "AES/CBC/PKCS5Padding",
        "SHA-256",
        "HmacSHA256",
        "yyyy-MM-dd HH:mm:ss",
    ):
        assert m.mask_string(allowed) == allowed, f"should allow {allowed!r}"

    # Boundaries: >32 char format/punct string and |n| > 1024 are NOT allowlisted
    assert m.mask_string("-" * 40).startswith("<string:")
    assert m.mask_string("1025") == "<string:number>"
    assert m.mask_string("-1025") == "<string:number>"


def test_5_2_numbers_and_array_store_rule_and_invokedynamic_and_annotations():
    m = _build_basic_masker()
    # Numbers
    assert m.mask_number(1024) == 1024
    assert m.mask_number(-1024) == -1024
    assert m.mask_number(1025) == "<number>"
    assert m.mask_number(-2000) == "<number>"

    # Array-store rule: iconst_*, bipush, sipush, ldc, with and without i2b before bastore/iastore
    ins = (
        disassembly.Instruction(0, "iconst_3", None),
        disassembly.Instruction(1, "bastore", None),
        disassembly.Instruction(2, "bipush", 42),
        disassembly.Instruction(4, "bastore", None),
        disassembly.Instruction(5, "sipush", 130),
        disassembly.Instruction(8, "i2b", None),
        disassembly.Instruction(9, "bastore", None),
        disassembly.Instruction(10, "ldc", disassembly.ConstValue("int", 7)),
        disassembly.Instruction(12, "iastore", None),
        # Non-array-store small number stays, large number -> <number>
        disassembly.Instruction(13, "bipush", 12),
        disassembly.Instruction(15, "istore_1", None),
        disassembly.Instruction(16, "sipush", 2000),
        disassembly.Instruction(19, "istore_2", None),
    )
    masked_ins = m.mask_instructions(ins)
    for idx in (0, 2, 4, 7):
        assert masked_ins[idx].opcode == "const"
        assert masked_ins[idx].operand == disassembly.ConstValue("masked", "<masked>")
    assert masked_ins[9].opcode == "bipush" and masked_ins[9].operand == 12
    assert masked_ins[11].operand == disassembly.ConstValue("masked", "<number>")

    # invokedynamic StringConcatFactory recipe & static args masked
    indy = disassembly.InvokeDynamic(
        name="makeConcatWithConstants",
        descriptor="(Ljava/lang/String;)Ljava/lang/String;",
        bootstrap=disassembly.MethodHandle(
            kind="invokeStatic",
            member=disassembly.MemberRef(
                "java/lang/invoke/StringConcatFactory",
                "makeConcatWithConstants",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;",
            ),
        ),
        static_args=(
            disassembly.ConstValue("string", "SecretPrefix:\x01"),
            disassembly.ConstValue("int", 99999),
        ),
    )
    masked_indy_ins = m.mask_instructions((disassembly.Instruction(0, "invokedynamic", indy),))
    out_indy = masked_indy_ins[0].operand
    assert out_indy.static_args[0].value == "<string:text>"
    assert out_indy.static_args[1].value == "<number>"

    # Annotation values: string, large number, app class, library enum kept, app enum masked
    ann = disassembly.Annotation(
        type_descriptor="Lorg/vendor/lib/Endpoint;",
        elements=(
            ("path", disassembly.AnnotationValue("string", "/admin/secret-portal")),
            ("limit", disassembly.AnnotationValue("primitive", ("I", 50000))),
            ("target", disassembly.AnnotationValue("class", "Lcom/acme/app/OrderService;")),
            ("libEnum", disassembly.AnnotationValue("enum", ("Lorg/vendor/lib/Mode;", "STRICT"))),
            ("appEnum", disassembly.AnnotationValue("enum", ("Lcom/acme/app/OrderService;", "secretKey"))),
        ),
    )
    masked_ann = m.mask_annotation(ann)
    vals = dict(masked_ann.elements)
    assert vals["path"].value == "<string:path>"
    assert vals["limit"].value == "<number>"
    assert vals["target"].value == f"L{m.mask_class('com/acme/app/OrderService')};"
    assert vals["libEnum"].value == ("Lorg/vendor/lib/Mode;", "STRICT")
    assert vals["appEnum"].value[0] == f"L{m.mask_class('com/acme/app/OrderService')};"
    assert vals["appEnum"].value[1].startswith("f")


def test_5_3_resources_properties_ini_yaml_xml_json_services_and_paths():
    xml_doc = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE beans [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<!-- secret comment: AcmeSecret -->
<beans>
  <bean id="myRememberMe" class="org.apache.shiro.web.mgt.CookieRememberMeManager">
    <property name="cipherKey" value="kPH+bIxk5D2deZiIxcaaaA=="/>
  </bean>
  <bean id="myCustomBean" class="com.acme.app.OrderService">
    <property name="secretProp" ref="myRememberMe"/>
    <property name="note"><![CDATA[Acme internal payload]]></property>
  </bean>
</beans>
"""
    props_doc = "# secret comment\nspring.datasource.url = jdbc:mysql://db/acme\nacme.api.token = supersecret\n"
    ini_doc = "; ini comment\n[main]\nshiro.loginUrl = /login\nsecretManager.key = kPH+bIxk5D2deZiIxcaaaA==\n"
    yaml_doc = (
        "# yaml comment\n"
        "spring:\n"
        "  application:\n"
        "    name: AcmeBilling\n"
        "acme:\n"
        "  secret: topsecret123\n"
        "  endpoints:\n"
        "    - https://internal.acme/v1\n"
    )
    json_doc = '{"spring": {"port": 8080}, "acme": {"token": "deadbeef0123456789abcdef"}}'
    svc_doc = "com.acme.app.OrderService\norg.vendor.lib.Parser\n"
    fac_doc = "org.vendor.lib.AutoConfig=com.acme.app.OrderService\n"

    m = build_masker(
        application_classes={"com/acme/app/OrderService"},
        library_packages={"org/vendor/lib", "org/apache/shiro/web/mgt"},
        holds_library_class={"org/vendor/lib/Parser", "org/vendor/lib/AutoConfig",
                             "org/apache/shiro/web/mgt/CookieRememberMeManager"}.__contains__,
        application_jars=set(),
        disassembled_classes=[_sample_class()],
        resource_entries=[
            ("applicationContext.xml", xml_doc),
            ("application.properties", props_doc),
            ("shiro.ini", ini_doc),
            ("application.yml", yaml_doc),
            ("config/custom.json", json_doc),
            ("META-INF/services/org.vendor.lib.Spi", svc_doc),
            ("META-INF/spring.factories", fac_doc),
        ],
    )

    # Well-known paths vs R<n>.<ext>
    assert is_well_known_resource("application.properties")
    assert is_well_known_resource("WEB-INF/web.xml")
    assert is_well_known_resource("META-INF/shiro.ini")
    assert is_well_known_resource("log4j2.xml")
    assert not is_well_known_resource("config/custom.json")
    assert m.mask_resource_path("application.properties") == "application.properties"
    assert m.mask_resource_path("config/custom.json").startswith("R")
    assert m.mask_resource_path("config/custom.json").endswith(".json")

    # Properties
    mp = m.mask_resource_content("application.properties", props_doc)
    assert "secret comment" not in mp
    assert "spring.datasource.url = <string:jdbc>" in mp
    assert "acme.api.token" not in mp
    assert "supersecret" not in mp

    # INI
    mi = m.mask_resource_content("shiro.ini", ini_doc)
    assert "ini comment" not in mi
    assert "[main]" in mi
    assert "shiro.loginUrl = <string:path>" in mi
    assert "secretManager" not in mi
    assert "kPH+" not in mi

    # YAML
    my = m.mask_resource_content("application.yml", yaml_doc)
    assert "yaml comment" not in my
    assert "spring:" in my
    assert "AcmeBilling" not in my
    assert "acme" not in my
    assert "topsecret123" not in my
    assert "<string:url>" in my

    # XML: DOCTYPE/ENTITY/comment gone; id/ref/name consistent K<n>; kept bean's <property name> preserved
    mx = m.mask_resource_content("applicationContext.xml", xml_doc)
    assert "DOCTYPE" not in mx and "ENTITY" not in mx and "AcmeSecret" not in mx
    assert "Acme internal payload" not in mx
    assert "myRememberMe" not in mx and "myCustomBean" not in mx and "secretProp" not in mx
    assert "org.apache.shiro.web.mgt.CookieRememberMeManager" in mx
    assert 'name="cipherKey"' in mx
    assert "kPH+" not in mx
    assert m.mask_class("com/acme/app/OrderService") in mx
    rem_tok = m.config_keys["myRememberMe"]
    assert f'id="{rem_tok}"' in mx and f'ref="{rem_tok}"' in mx

    # JSON
    mj = m.mask_resource_content("config/custom.json", json_doc)
    assert '"spring"' in mj and "8080" not in mj and "<number>" in mj
    assert "acme" not in mj and "deadbeef" not in mj

    # Service & factories
    c_tok = m.mask_class("com/acme/app/OrderService")
    ms = m.mask_resource_content("META-INF/services/org.vendor.lib.Spi", svc_doc)
    assert c_tok in ms and "org.vendor.lib.Parser" in ms and "OrderService" not in ms
    mf = m.mask_resource_content("META-INF/spring.factories", fac_doc)
    assert f"org.vendor.lib.AutoConfig = {c_tok}" in mf


def test_5_3_xml_id_name_ref_bean_tokens_and_kept_bean_property_exception():
    """SPEC 5.3 (revised 2026-12-17): XML id/name/ref/bean -> consistent K<n> across the store,
    except <property name=...> inside a <bean> whose class is a kept library class.
    """
    xml_a = """<beans>
  <bean id="sharedRememberMe" name="sharedRememberMeAlias" class="org.apache.shiro.web.mgt.CookieRememberMeManager">
    <property name="cipherKey" value="kPH+bIxk5D2deZiIxcaaaA=="/>
    <property name="serializer" ref="customSerializerBean"/>
  </bean>
  <bean id="customSerializerBean" class="com.acme.app.OrderService">
    <property name="vaultTarget">
      <ref bean="sharedRememberMe"/>
    </property>
  </bean>
  <bean id="untypedBean">
    <property name="untypedProp" value="secret"/>
  </bean>
</beans>"""
    xml_b = """<beans>
  <bean id="webFacade" class="com.acme.app.OrderService">
    <property name="rememberMeRef" ref="sharedRememberMe"/>
    <property name="aliasRef">
      <ref bean="sharedRememberMeAlias"/>
    </property>
  </bean>
</beans>"""
    m = build_masker(
        application_classes={"com/acme/app/OrderService"},
        library_packages={"org/apache/shiro/web/mgt"},
        holds_library_class={"org/apache/shiro/web/mgt/CookieRememberMeManager"}.__contains__,
        application_jars=set(),
        disassembled_classes=[],
        resource_entries=[
            ("applicationContext.xml", xml_a),
            ("spring-web.xml", xml_b),
        ],
    )
    out_a = m.mask_resource_content("applicationContext.xml", xml_a)
    out_b = m.mask_resource_content("spring-web.xml", xml_b)

    # All application-chosen id/name/ref/bean identifiers are masked (never leaked).
    for leaked in (
        "sharedRememberMe",
        "sharedRememberMeAlias",
        "customSerializerBean",
        "vaultTarget",
        "untypedBean",
        "untypedProp",
        "webFacade",
        "rememberMeRef",
        "aliasRef",
    ):
        assert leaked not in out_a
        assert leaked not in out_b

    # Same value gets the exact same K<n> token across id, name, ref, bean and across XML files.
    tok_rem = m.config_keys["sharedRememberMe"]
    tok_alias = m.config_keys["sharedRememberMeAlias"]
    tok_ser = m.config_keys["customSerializerBean"]
    assert tok_rem.startswith("K") and tok_alias.startswith("K") and tok_ser.startswith("K")
    assert f'id="{tok_rem}"' in out_a
    assert f'name="{tok_alias}"' in out_a
    assert f'bean="{tok_rem}"' in out_a
    assert f'ref="{tok_ser}"' in out_a
    assert f'id="{tok_ser}"' in out_a
    assert f'ref="{tok_rem}"' in out_b
    assert f'bean="{tok_alias}"' in out_b

    # Exception: <property name=...> inside a kept library <bean> stays raw.
    assert 'name="cipherKey"' in out_a
    assert 'name="serializer"' in out_a
    assert "org.apache.shiro.web.mgt.CookieRememberMeManager" in out_a

