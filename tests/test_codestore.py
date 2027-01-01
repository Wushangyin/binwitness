"""Tests for binwitness code store writing, reading, and --keep-code CLI integration."""
from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile

import pytest

from binwitness import archive, classfile, cli, codesearch, codestore, disassembly
from binwitness.localdb import LocalDb
from binwitness.net import Net
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, as_bnd_copies, make_class, make_jar, make_zip
from test_zip_names import field, packed


def _sample_war_and_net(tmp_path, packed=lambda data: data):
    """Build a synthetic WAR whose application class reaches a vulnerable library target class."""
    target_cls = make_class("org/vulnlib/Parser", declares=("parse",))
    target_inner = make_class("org/vulnlib/Parser$Helper", declares=("assist",))
    unrelated_lib = make_class("org/vulnlib/Unrelated", declares=("noop",))
    lib_jar = make_jar(
        "org.vulnlib", "vulnlib", "1.0.0",
        extra={
            "org/vulnlib/Parser.class": target_cls,
            "org/vulnlib/Parser$Helper.class": target_inner,
            "org/vulnlib/Unrelated.class": unrelated_lib,
            "META-INF/lib-note.properties": "lib.key=lib-val\n",
        },
    )
    lib_jar = packed(lib_jar)
    lib_sha1 = hashlib.sha1(lib_jar).hexdigest()

    app_entry = make_class(
        "com/acme/web/EntryController",
        calls=(("org/vulnlib/Parser", "parse"),),
        strings=("https://internal.invalid/secret",),
    )
    app_other = make_class("com/acme/web/UnusedHelper", declares=("work",))
    war_bytes = make_zip({
        "WEB-INF/classes/com/acme/web/EntryController.class": app_entry,
        "WEB-INF/classes/com/acme/web/UnusedHelper.class": app_other,
        "WEB-INF/classes/application.properties": "spring.profiles.active=prod\ncustom.token=xyz123\n",
        "WEB-INF/classes/config/extra.json": '{"customKey": "secretValue"}',
        "WEB-INF/web.xml": "<web-app><servlet-class>com.acme.web.EntryController</servlet-class></web-app>",
        "WEB-INF/lib/vulnlib-1.0.0.jar": lib_jar,
    })
    war_path = tmp_path / "demo-app.war"
    war_path.write_bytes(packed(war_bytes))

    osv_response = {
        "results": [{
            "vulns": [{"id": "GHSA-test-0001"}],
        }]
    }
    osv_record = {
        "id": "GHSA-test-0001",
        "aliases": ["CVE-2099-0001"],
        "summary": "Remote flaw in org.vulnlib.Parser",
        "details": "A flaw in org.vulnlib.Parser allows abuse.",
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "org.vulnlib:vulnlib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
        }],
        "references": [],
        "database_specific": {"severity": "HIGH"},
    }
    transport = ScriptedTransport({
        "/org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0.jar.sha1": f"{lib_sha1}  vulnlib-1.0.0.jar".encode(),
        "solrsearch": {"response": {"docs": []}},
        "api.osv.dev/v1/querybatch": osv_response,
        "api.osv.dev/v1/vulns/GHSA-test-0001": osv_record,
        "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
    })
    net = Net(cache_dir=tmp_path / "cache", transport=transport)
    return war_path, net, lib_sha1


@pytest.mark.parametrize("classes, version", [("", "1.0"), ("", "1.0-SNAPSHOT"), ("BOOT-INF/classes/", "1.0")])
def test_a_module_merged_into_the_delivery_s_own_jar_is_shown_no_more_than_the_rest_of_it(tmp_path, classes, version):
    """What is shaded into a jar is told by names (core), and an own module has them as a library does."""
    war_path, net, _ = _sample_war_and_net(tmp_path)
    with zipfile.ZipFile(war_path) as war:
        library = war.read("WEB-INF/lib/vulnlib-1.0.0.jar")
    net.transport.routes["api.osv.dev/v1/querybatch"] = lambda method, url, body: {"results": [
        {"vulns": [{"id": "GHSA-test-0001"}]} if "vulnlib" in json.dumps(query) else {} for query in json.loads(body)["queries"]]}
    app = make_jar("com.acme", "app", version, {
        "META-INF/maven/com.acme/core/pom.properties": f"groupId=com.acme\nartifactId=core\nversion={version}\n",
        f"{classes}com/acme/Main.class": make_class("com/acme/Main", calls=(("com/acme/core/SecretBilling", "chargeSecret"),)),
        f"{classes}com/acme/core/SecretBilling.class": make_class(
            "com/acme/core/SecretBilling", declares=("chargeSecret",), calls=(("org/vulnlib/Parser", "parse"),)),
        f"{classes}com/acme/core/Unused.class": make_class("com/acme/core/Unused"),
        # In a package of the published library, as a patch is.
        "META-INF/maven/com.acme/vulnlib/pom.properties": f"groupId=com.acme\nartifactId=vulnlib\nversion={version}\n",
        f"{classes}org/vulnlib/OwnPatch.class": make_class("org/vulnlib/OwnPatch"),
        f"{classes}org/vulnlib/Unrelated.class": make_class("org/vulnlib/Unrelated"),
        "org/springframework/boot/loader/JarLauncher.class": make_class("org/springframework/boot/loader/JarLauncher"),
        **({"BOOT-INF/lib/vulnlib-1.0.0.jar": library} if classes else {})})
    (tmp_path / "delivery.zip").write_bytes(make_zip({f"app-{version}.jar": app, **({} if classes else {"vulnlib-1.0.0.jar": library})}))
    result = scan([tmp_path / "delivery.zip"], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True),
                  log=lambda _: None, code_dir=tmp_path / "out" / "code")
    assert "com.acme:core" in {item["name"] for item in result["components"]}
    found = result["vulnerabilities"]["CVE-2099-0001"]["affects"]["pkg:maven/org.vulnlib/vulnlib@1.0.0"]["reachability"]
    assert [step["class"] for step in found["chain"]] == ["com.acme.Main", "com.acme.core.SecretBilling", "org.vulnlib.Parser"]

    store = codestore.CodeStore.open(tmp_path / "out")
    assert not any(package.startswith("com/acme") for package in store.library_packages)
    assert ("org/springframework/boot/loader" in store.library_packages) is bool(classes)
    needed = {name: store.required_access(store.classes_by_name[name][0], name)
              for name in ("com/acme/Main", "com/acme/core/SecretBilling", "org/vulnlib/Parser")}
    assert needed == {"com/acme/Main": "masked", "com/acme/core/SecretBilling": "masked", "org/vulnlib/Parser": "library"}
    said = store.masker.scrub_text("com.acme.core.SecretBilling.chargeSecret() and com.acme.core.Unused in com.acme, "
                                    "org.vulnlib.OwnPatch, org.vulnlib.Unrelated, org.vulnlib.Parser")
    assert not any(word in said for word in ("acme", "Secret", "Unused", "OwnPatch"))
    assert "org.vulnlib.Unrelated" in said and "org.vulnlib.Parser" in said

    index = json.loads((tmp_path / "out" / "code" / "index.json").read_text("utf-8"))
    (tmp_path / "out" / "code" / "index.json").write_text(json.dumps({**index, "format": 1}), "utf-8")
    if classes:
        codestore.CodeStore.open(tmp_path / "out")
    else:
        # The MCP server goes on as without a store: what this says makes it withhold the names.
        with pytest.raises(codestore.StoreMissing, match="no code store.* scan again"):
            codestore.CodeStore.open(tmp_path / "out")


def test_a_merged_library_with_known_vulnerabilities_is_no_module_of_the_application_though_the_index_lacks_it(tmp_path, monkeypatch):
    """Of other repositories than Maven Central the index has nothing."""
    _, net, _ = _sample_war_and_net(tmp_path)
    net.transport.routes["api.osv.dev/v1/querybatch"] = lambda method, url, body: {"results": [
        {"vulns": [{"id": "GHSA-test-0001"}]} if "vulnlib" in json.dumps(query) else {} for query in json.loads(body)["queries"]]}
    (tmp_path / "app-1.0.jar").write_bytes(make_jar("com.acme", "app", "1.0", {
        "META-INF/maven/org.vulnlib/vulnlib/pom.properties": "groupId=org.vulnlib\nartifactId=vulnlib\nversion=1.0.0\n",
        "com/acme/Main.class": make_class("com/acme/Main", calls=(("org/vulnlib/Parser", "parse"),)),
        "org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse",))}))
    db = LocalDb(tmp_path / "db")
    monkeypatch.setattr(db, "has", lambda name: name == "maven-hashes")
    monkeypatch.setattr(db, "coordinates_for_sha1", lambda sha1: [])
    monkeypatch.setattr(db, "maven_versions", lambda group, artifact: [])
    result = scan([tmp_path / "app-1.0.jar"], net, Options(scan_js=False, licenses=False, upgrades=False), log=lambda _: None, db=db)
    found = result["vulnerabilities"]["CVE-2099-0001"]["affects"]["pkg:maven/org.vulnlib/vulnlib@1.0.0"]["reachability"]
    assert [step["class"] for step in found["chain"]] == ["com.acme.Main", "org.vulnlib.Parser"]
    assert result["reachability"]["entry_classes"] == 1


def test_keep_code_preserves_binwitness_json_and_writes_expected_store(tmp_path):
    war_path, net, lib_sha1 = _sample_war_and_net(tmp_path)

    opts_plain = Options(scan_js=False, licenses=False, upgrades=False, keep_code=False)
    res_plain = scan([war_path], net, opts_plain, log=lambda _: None)

    out_dir = tmp_path / "scan_out"
    opts_keep = Options(scan_js=False, licenses=False, upgrades=False, keep_code=True)
    res_keep = scan([war_path], net, opts_keep, log=lambda _: None, code_dir=out_dir / "code")

    # binwitness.json must be identical except which scan it is of, timestamps and options.keep_code.
    assert "keep_code" not in res_plain["options"]
    assert res_keep["options"]["keep_code"] is True
    plain_cmp = {k: v for k, v in res_plain.items() if k not in ("identity", "started", "finished")}
    keep_cmp = {k: v for k, v in res_keep.items() if k not in ("identity", "started", "finished")}
    keep_cmp["options"] = {k: v for k, v in keep_cmp["options"].items() if k != "keep_code"}
    # The second is answered from the cache.
    for one in (plain_cmp, keep_cmp):
        one["summary"] = {k: v for k, v in one["summary"].items() if k != "requests"}
    assert plain_cmp == keep_cmp

    # No leftover temporary directories beside code/.
    assert [p.name for p in out_dir.iterdir()] == ["code"]

    store = codestore.CodeStore.open(out_dir)
    # Application classes kept (both chain step and unused app class).
    assert "com/acme/web/EntryController" in store.classes_by_name
    assert "com/acme/web/UnusedHelper" in store.classes_by_name
    # Library target and its nested class kept; unrelated library class omitted.
    assert "org/vulnlib/Parser" in store.classes_by_name
    assert "org/vulnlib/Parser$Helper" in store.classes_by_name
    assert "org/vulnlib/Unrelated" not in store.classes_by_name

    # Library packages include org/vulnlib.
    assert "org/vulnlib" in store.library_packages
    assert "com/acme/web" not in store.library_packages

    # Required access levels.
    entry_uid = store.classes_by_name["com/acme/web/EntryController"][0]
    unused_uid = store.classes_by_name["com/acme/web/UnusedHelper"][0]
    assert store.required_access(lib_sha1, "org/vulnlib/Parser") == "library"
    assert store.required_access(lib_sha1, "org/vulnlib/Parser$Helper") == "library"
    assert store.required_access(entry_uid, "com/acme/web/EntryController") == "masked"
    assert store.required_access(unused_uid, "com/acme/web/UnusedHelper") == "full"

    # Disassembly from the store works.
    parsed = store.disassemble(entry_uid, "com/acme/web/EntryController")
    assert isinstance(parsed, disassembly.DisassembledClass)
    assert parsed.name == "com/acme/web/EntryController"

    # Application text resources kept (including .json); library resources excluded.
    res_paths = {meta["path"] for meta in store.resources.values()}
    assert "application.properties" in res_paths
    assert "config/extra.json" in res_paths
    assert "WEB-INF/web.xml" in res_paths
    assert "META-INF/lib-note.properties" not in res_paths

    # Deterministic names.json on a second run.
    out_dir_2 = tmp_path / "scan_out_2"
    scan([war_path], net, opts_keep, log=lambda _: None, code_dir=out_dir_2 / "code")
    assert (out_dir / "code" / "names.json").read_text("utf-8") == (
        out_dir_2 / "code" / "names.json"
    ).read_text("utf-8")


def test_the_code_of_a_jar_whose_extra_fields_do_not_parse_is_kept(tmp_path):
    war_path, net, lib_sha1 = _sample_war_and_net(tmp_path, as_bnd_copies)
    scan([war_path], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None,
         code_dir=tmp_path / "out" / "code")
    store = codestore.CodeStore.open(tmp_path / "out")
    assert {"com/acme/web/EntryController", "org/vulnlib/Parser"} <= store.classes_by_name.keys()


def _unread(opened):
    """The names as zipfile has them, which every version before 1.23.0 took."""
    opened.read_as_gbk = 0


# (the name as it is stored, the one in UTF-8 in the field beside it, what the class says that it is)
@pytest.mark.parametrize("entries", [
    [("测试资料/类.class".encode("gbk"), None, "测试资料/类")],
    [("测试资料/类.class".encode(), None, "测试资料/类")],
    [("测试资料/类.class".encode("gbk"), "测试资料/类.class", "测试资料/类")],
    [("表示.class".encode("cp932"), "表示.class", "表示"), ("ò/Äª.class".encode(), "ò/Äª.class", "ò/Äª")],
    [("表示/類.class".encode("cp932"), "表示/類.class", "表示/類")],
    [(b"B.class", "A.class", "A")],
    [(b"B.class", "A.class", "A"), (b"A.class", "B.class", "B")],
    [(b"B.class", "A.class", "A"), (b"A.class", "X.class", "C")],
    [(b"B.class", "A.class", "A"), (b"B.class", None, "B")],
    [(b"B.class", "A.class", "A"), (b"B.class", "C.class", "C"), (b"D.class", "B.class", "D")],
    [(b"A_.class", None, "A_"), (b"A_.class", "A甲.class", "A甲"), ("A甲.class".encode(), "A甲.class", "A甲")],
    [(b"T.CLASS", "X.class", "A"), (b"T.CLASS", "Y.class", "B")],
    [(b"T.txt", "X.class", "A"), (b"T.txt", None, "B")],
    [(b"META-INF/A.class", "A.class", "A")],
    [(b"A.txt", "A.class", "A")],
    [(b"META-INF/versions/9/A.class", "A.class", "A")],
    [(b"A.class", "META-INF/versions/9/A.class", "A"), (b"old/Moved.class", None, "now/Moved")]])
def test_the_classes_of_a_jar_are_found_as_they_were_before_the_names_were_read(tmp_path, monkeypatch, entries):
    """A store of an earlier version is read as that version read it, and one that is written now is the same: what a class is
    called is in the class, and by which name its entry is opened is no matter of whoever reads the result."""
    def with_more(data):
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            held = [(info.filename.encode(), jar.read(info)) for info in jar.infolist()]
        more = [] if any(name == b"WEB-INF/web.xml" for name, _ in held) else entries
        return packed(*held, *((raw, make_class(own, declares=("noop",)), 0, field(called, raw) if called else b"") for raw, called, own in more))

    def found(store):
        out = {}
        with codestore.ClassReader(store) as reader:
            for name, entry in store.entries_in_jars()[lib_sha1].items():
                try:
                    out[name] = entry, reader.outline(lib_sha1, name).name
                except codestore.StoreError as error:
                    out[name] = entry, str(error)
        return out, codesearch.held_names(store, "full"), {own: codesearch.copies(store, own, "full") for *_, own in entries}

    war_path, net, lib_sha1 = _sample_war_and_net(tmp_path, with_more)
    options = Options(scan_js=False, licenses=False, upgrades=False, keep_code=True)
    with monkeypatch.context() as patched:
        patched.setattr(archive, "_name_entries", _unread)
        scan([war_path], net, options, log=lambda _: None, code_dir=tmp_path / "then" / "code")
        as_it_was = found(codestore.CodeStore.open(tmp_path / "then"))
    scan([war_path], net, options, log=lambda _: None, code_dir=tmp_path / "now" / "code")
    assert found(codestore.CodeStore.open(tmp_path / "then")) == found(codestore.CodeStore.open(tmp_path / "now")) == as_it_was
    then, now = (json.loads((tmp_path / when / "code/index.json").read_text("utf-8")) for when in ("then", "now"))
    assert then["jars"] == now["jars"] and then["for_java"] == now["for_java"]


@pytest.mark.parametrize("entries, called, has", [
    ([("A", "A", "of_a"), ("A", "B", "twice"), ("B", "B", "of_b")], "B", "of_b"),
    ([("D", "B\0", "odd"), ("D", "D", "of_d")], None, None)])
def test_an_entry_twice_in_an_application_costs_no_class_that_has_one_of_its_own(tmp_path, entries, called, has):
    """What the second of two entries with one name says it is must not take the place of the class that has its own entry, and a
    name that no entry can have must not end the scan."""
    war = packed(*((f"WEB-INF/classes/{at}.class".encode(), make_class("XYZ", declares=(method,)).replace(
        classfile.text_constant("XYZ"), classfile.text_constant(own))) for at, own, method in entries))
    (tmp_path / "app.war").write_bytes(war)
    scan([tmp_path / "app.war"], Net(tmp_path / "cache", transport=ScriptedTransport({}), sleep=lambda _: None), Options(scan_js=False, licenses=False, upgrades=False, keep_code=True, vulnerabilities=False),
         log=lambda _: None, code_dir=tmp_path / "out" / "code")
    store = codestore.CodeStore.open(tmp_path / "out")
    with codestore.ClassReader(store) as reader:
        held = {entry["class"]: [method for method, *_ in reader.outline(entry["unit"], entry["class"]).methods] for entry in store.classes.values()}
    assert has in held[called] if called else held


def test_the_files_of_a_library_are_shown_by_their_right_names(tmp_path):
    def with_more(data):
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            held = [(info.filename.encode(), jar.read(info)) for info in jar.infolist()]
        return packed(*held, ("项目资料/说明.txt".encode("gbk"), b"x"))
    war_path, net, lib_sha1 = _sample_war_and_net(tmp_path, with_more)
    scan([war_path], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None, code_dir=tmp_path / "out" / "code")
    store = codestore.CodeStore.open(tmp_path / "out")
    assert "项目资料/说明.txt" in json.dumps(codesearch.search(store, "file", "说明", unit=lib_sha1), ensure_ascii=False, default=str)


@pytest.mark.parametrize("version", ["0000000009", "1000000000"])
def test_a_folder_for_a_java_of_ten_digits_is_one_as_before(tmp_path, version):
    def with_more(data):
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            held = [(info.filename.encode(), jar.read(info)) for info in jar.infolist()]
        return packed(*held, (f"META-INF/versions/{version}/A.class".encode(), make_class("A", declares=("of_version",))), (b"A.class", make_class("A", declares=("of_all",))))
    war_path, net, lib_sha1 = _sample_war_and_net(tmp_path, with_more)
    scan([war_path], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None, code_dir=tmp_path / "out" / "code")
    store = codestore.CodeStore.open(tmp_path / "out")
    assert int(version) in store.index["for_java"][lib_sha1]
    with codestore.ClassReader(store) as reader:
        assert "of_all" in [method for method, *_ in reader.outline(lib_sha1, "A").methods]


@pytest.mark.parametrize("name", ["项目资料/说明.txt", "说明.class.txt", "说明.classpath"])
def test_the_name_of_a_resource_costs_the_store_no_second_reading_of_the_classes(tmp_path, monkeypatch, name):
    def with_more(data):
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            held = [(info.filename.encode(), jar.read(info)) for info in jar.infolist()]
        return packed(*held, (name.encode(), b"x"))
    war_path, net, lib_sha1 = _sample_war_and_net(tmp_path, with_more)
    opened, read_anew = [], []
    as_is, facts = codestore.open_zip, codestore.jar_facts
    monkeypatch.setattr(codestore, "open_zip", lambda source, *more, **named: opened.append(codestore.file_digests(source)[0]) or as_is(source, *more, **named))
    monkeypatch.setattr(codestore, "jar_facts", lambda *more, **named: read_anew.append(more) or facts(*more, **named))
    scan([war_path], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None, code_dir=tmp_path / "out" / "code")
    assert opened.count(lib_sha1) == 2 and not read_anew        # for what it holds, and for the classes that are targets


def test_a_folder_for_a_java_of_more_digits_than_there_are_is_none(tmp_path):
    def with_more(data):
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            held = [(info.filename.encode(), jar.read(info)) for info in jar.infolist()]
        return packed(*held, (b"META-INF/versions/" + b"1" * 4301 + b"/A.class", make_class("A", declares=("noop",))))
    war_path, net, lib_sha1 = _sample_war_and_net(tmp_path, with_more)
    scan([war_path], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None, code_dir=tmp_path / "out" / "code")
    store = codestore.CodeStore.open(tmp_path / "out")
    with codestore.ClassReader(store) as reader:
        assert reader.outline(lib_sha1, "A").name == "A"


def test_store_open_refuses_missing_and_unknown_format(tmp_path):
    with pytest.raises(codestore.StoreMissing):
        codestore.CodeStore.open(tmp_path)

    code_dir = tmp_path / "code"
    code_dir.mkdir()
    (code_dir / "index.json").write_text(json.dumps({"format": 999}), "utf-8")
    (code_dir / "names.json").write_text("{}", "utf-8")
    with pytest.raises(codestore.StoreError, match="unsupported code store format"):
        codestore.CodeStore.open(tmp_path)


def test_store_enforces_size_caps(tmp_path, monkeypatch):
    war_path, net, _ = _sample_war_and_net(tmp_path)
    out_dir = tmp_path / "scan_out"
    scan([war_path], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True),
         log=lambda _: None, code_dir=out_dir / "code")
    store = codestore.CodeStore.open(out_dir)

    uid = store.classes_by_name["com/acme/web/EntryController"][0]
    monkeypatch.setattr(codestore, "CLASS_MAX", 10)
    with pytest.raises(codestore.StoreError, match="exceeds"):
        store.read_class_bytes(uid, "com/acme/web/EntryController")

    res_key = next(iter(store.resources))
    monkeypatch.setattr(codestore, "RESOURCE_MAX", 5)
    with pytest.raises(codestore.StoreError, match="exceeds"):
        store.read_resource_bytes(res_key)


def test_cli_keep_code_with_no_reachability_is_error(tmp_path):
    dummy = tmp_path / "empty.jar"
    dummy.write_bytes(make_jar())
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(dummy), "-o", str(tmp_path / "out"), "--keep-code", "--no-reachability"])
    assert exc.value.code == 2


def test_classes_zip_holds_exact_entry_bytes(tmp_path):
    war_path, net, lib_sha1 = _sample_war_and_net(tmp_path)
    out_dir = tmp_path / "scan_out"
    scan([war_path], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True),
         log=lambda _: None, code_dir=out_dir / "code")
    with zipfile.ZipFile(out_dir / "code" / "classes.zip", "r") as zf:
        names = set(zf.namelist())
    assert f"{lib_sha1}/org/vulnlib/Parser.class" in names
    assert f"{lib_sha1}/org/vulnlib/Parser$Helper.class" in names


@pytest.mark.parametrize("file, damage", [
    ("index.json", lambda index: index["classes"].update({next(iter(index["classes"])): None})),
    ("index.json", lambda index: index["units"].update({next(iter(index["units"])): []})),
    ("index.json", lambda index: next(iter(index["units"].values())).clear()),
    ("index.json", lambda index: index["resources"].update({"R": {"unit": 7, "path": "a"}})),
    ("index.json", lambda index: index["left_out"].append("a")),
    ("index.json", lambda index: index["targets"].append(7)),
    ("index.json", lambda index: index["application_classes"].append(None)),
    ("names.json", lambda names: []),
    ("names.json", lambda names: 7),
])
def test_a_damaged_code_store_is_refused_and_not_stumbled_over(tmp_path, file, damage):
    war_path, net, _ = _sample_war_and_net(tmp_path)
    scan([war_path], net, Options(licenses=False, upgrades=False, scan_js=False, keep_code=True), log=lambda _: None,
         code_dir=tmp_path / "out/code")
    codestore.CodeStore.open(tmp_path / "out")
    path = tmp_path / "out/code" / file
    content = json.loads(path.read_text("utf-8"))
    changed = damage(content)
    path.write_text(json.dumps(content if changed is None else changed), "utf-8")
    with pytest.raises(codestore.StoreError, match="damaged"):
        codestore.CodeStore.open(tmp_path / "out")


@pytest.mark.parametrize("files", [[], {"a": "b"}])
def test_a_damaged_list_of_files_is_refused(tmp_path, files):
    war_path, net, _ = _sample_war_and_net(tmp_path)
    scan([war_path], net, Options(licenses=False, upgrades=False, scan_js=False, keep_code=True), log=lambda _: None,
         code_dir=tmp_path / "out/code")
    store = codestore.CodeStore.open(tmp_path / "out")
    assert isinstance(store.file_names(), dict)
    (tmp_path / "out/code/files.json").write_text(json.dumps(files), "utf-8")
    with pytest.raises(codestore.StoreError, match="damaged"):
        store.file_names()


def test_a_store_is_told_by_its_files_and_not_by_the_time_of_a_folder(tmp_path):
    """Windows shows the new time of a folder only once something has opened it, without a change to anything in it."""
    war_path, net, _ = _sample_war_and_net(tmp_path)
    code_dir = tmp_path / "out/code"
    scan([war_path], net, Options(licenses=False, upgrades=False, scan_js=False, keep_code=True), log=lambda _: None,
         code_dir=code_dir)
    before = codestore.signature(code_dir)
    os.utime(code_dir / "jars", (1, 1))
    assert codestore.signature(code_dir) == before
    [jar] = (code_dir / "jars").iterdir()
    assert jar.name in {name for name, *_ in before}
    os.utime(jar, (1, 1))
    assert codestore.signature(code_dir) != before


def test_a_file_name_that_is_not_utf8_does_not_cost_the_code(tmp_path):
    # What names with the bytes FE and FF read as on Linux, and names with half a surrogate pair on Windows.
    delivery = tmp_path / "delivery"
    application, server = delivery / "app-\udcff" / "WEB-INF", delivery / "server-\udcff"
    try:
        for folder in (application / "classes" / "com" / "acme", server / "lib", server / "conf"):
            folder.mkdir(parents=True)
    except (OSError, ValueError):
        pytest.skip("the file system takes only names that are Unicode")
    (application / "classes" / "com" / "acme" / "Main.class").write_bytes(make_class("com/acme/Main"))
    (application / "classes" / "one-\udcff.xml").write_text("<first/>", "utf-8")
    (application / "classes" / "one-\udcfe.xml").write_text("<second/>", "utf-8")
    (application / "classes" / "picture-\udcff.png").write_bytes(b"\x89PNG")
    (server / "lib" / "own-\udcff.jar").write_bytes(make_jar("com.acme", "own", "1.0", {"com/acme/Own.class": make_class("com/acme/Own")}))
    (server / "conf" / "server-\udcff.xml").write_text("<server/>", "utf-8")

    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({"solrsearch": {"response": {"docs": []}}}), offline=True)
    scan([delivery], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None,
         code_dir=tmp_path / "out" / "code")

    store = codestore.CodeStore.open(tmp_path / "out")
    kept = {entry["path"]: store.read_resource_bytes(key) for key, entry in store.index["resources"].items()}
    assert kept["conf/server-\ufffd.xml"] == b"<server/>"
    # Two names that are written alike are one in the store, and the other one is on record.
    assert kept["one-\ufffd.xml"] in (b"<first/>", b"<second/>")
    assert [entry["name"] for entry in store.index["left_out"]] == ["one-\ufffd.xml"]
    assert any(name.endswith("picture-\ufffd.png") for names in store.file_names().values() for name in names)


def test_half_a_surrogate_pair_in_a_json_file_does_not_cost_the_code(tmp_path):
    war = make_zip({"WEB-INF/classes/com/acme/Main.class": make_class("com/acme/Main"),
                    "WEB-INF/classes/own.json": '{"acmeKey\\ud800": "acmeValue\\udfff", "after": "\\udfff"}'})
    (tmp_path / "own.war").write_bytes(war)
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({"solrsearch": {"response": {"docs": []}}}), offline=True)
    scan([tmp_path / "own.war"], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None,
         code_dir=tmp_path / "out" / "code")

    store = codestore.CodeStore.open(tmp_path / "out")
    text = next(store.read_resource_text(key) for key, entry in store.index["resources"].items() if entry["path"] == "own.json")
    shown = "\n".join(line for _, line in store.masker.mask_resource_lines("own.json", text))
    assert "acme" not in shown.encode("utf-8").decode("utf-8") and '"K1"' in shown
