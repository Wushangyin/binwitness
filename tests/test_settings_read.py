"""Which files of a delivery a search of the settings reads, and what an answer says of those that it did not."""
import dataclasses
import io
import json
import random
import re
import stat
import tarfile
import zipfile

import pytest

from binwitness import codesearch, codestore
from binwitness.codestore import CodeStore
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_image, make_jar, make_tar, make_zip
from test_basis import CVE, PURL, Delivery, searched

APP = make_jar("com.acme", "shop-app", "1.0", extra={
    "com/acme/shop/Main.class": make_class("com/acme/shop/Main", main=True), "application.properties": "shop.inner=yes\n"})


def kept(tmp_path, name, data):
    (tmp_path / name).write_bytes(data)
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({
        "solrsearch": {"response": {"docs": []}}, "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
        "api.osv.dev/v1/querybatch": lambda method, url, body: {"results": [{} for _ in json.loads(body)["queries"]]}}))
    out = tmp_path / "out"
    result = scan([tmp_path / name], net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=True), log=lambda _: None,
                  code_dir=out / "code")
    write_all(result, out)
    return CodeStore.of_scan(out, result)


def served(tmp_path, access="full"):
    service = Service(Config(results=tmp_path / "results", lookup="local", code_access=access),
                      net=Net(cache_dir=tmp_path / "srv", transport=ScriptedTransport({}), offline=True))
    return service, service.open_result(str(tmp_path / "out"))["scan_id"]


def found(store, query):
    """The files that have it, without what stands for their unit."""
    return sorted(hit["resource"].partition("/")[2] for hit in codesearch.search(store, "config", query).hits)


def names_of_gaps(answer):
    return sorted(name for names in answer.names.values() for name in names)


# ---- images

SYSTEM = {"etc/passwd": "root:x:0:0::/root:/bin/sh\n", "etc/ssl/openssl.cnf": "mark = system\n", "etc/init.d/cron": "#!/bin/sh\n# mark\n",
          "etc/hosts.allow": "# mark\n", "usr/share/mime/packages/all.xml": "<mark/>", "usr/bin/ldd": "#!/bin/bash\n# mark\n", "usr/lib/os/release.conf": "mark=1\n",
          "lib/udev/rules.conf": "mark=1\n", "var/lib/dpkg/info/base.conf": "mark=1\n"}
PROGRAM = {"opt/shop/conf/shop.yml": "mark: 1\n", "srv/shop.json": '{"mark": 1}', "usr/local/shop/run.conf": "mark=1\n",
           "var/www/shop.ini": "mark=1\n", "entry.sh": "#!/bin/sh\n# mark\n", "opt/shop/bin/shop": "#!/bin/sh\n# mark\n",
           "opt/shop/shop.service": "[Service]\n# mark\n", "opt/shop/shop.vmoptions": "-Dmark=1\n"}


@pytest.mark.parametrize("last", [True, False])
def test_what_a_system_brings_in_an_image_is_counted_and_what_is_in_etc_or_a_program_brings_is_read(tmp_path, last):
    """Wherever in the image the file is that says there is a system."""
    layers = [{**PROGRAM, "opt/shop/shop-app-1.0.jar": APP}, SYSTEM]
    store = kept(tmp_path, "shop.tar", make_image(layers if last else layers[::-1]))
    assert found(store, "mark") == sorted([
        "conf/shop.yml", "bin/shop", "shop.service", "shop.vmoptions",
        *(f"shop.tar!/<example/app:1.0>/{name}" for name in ("etc/ssl/openssl.cnf", "etc/init.d/cron", "entry.sh", "srv/shop.json", "usr/local/shop/run.conf", "var/www/shop.ini"))])
    answer = codesearch.search(store, "config", "nowhere")
    assert answer.complete and not answer.gaps
    # The scripts without an extension are not known for settings by their names.
    assert answer.other_files["installed"] == len([name for name in SYSTEM if name.endswith((".xml", ".conf"))])
    assert answer.other_files["kinds"] == {"": 1, ".allow": 1}          # with passwd
    assert any("configuration files of what is installed" in note for note in answer.notes)


def test_that_there_is_a_system_may_be_seen_after_its_files(tmp_path, monkeypatch):
    """And after more of them than there is room for."""
    monkeypatch.setattr(codestore, "CONFIG_MAX", 1000)
    monkeypatch.setattr(codestore, "RESOURCE_MAX", 2000)
    files = {**{f"usr/share/tool/{number}.xml": f"<mark>{'x' * 300}</mark>" for number in range(11)},
             "usr/share/tool/large.xml": f"<mark>{'x' * 3000}</mark>", "etc/passwd": SYSTEM["etc/passwd"],
             "opt/shop/shop-app-1.0.jar": APP, "opt/shop/conf/shop.yml": "mark: 1\n"}
    store = kept(tmp_path, "shop.tar", make_image([files]))
    assert found(store, "mark") == ["conf/shop.yml"]
    answer = codesearch.search(store, "config", "nowhere")
    assert answer.complete and answer.other_files == {"installed": 12, "kinds": {"": 1}}


def test_a_folder_etc_of_a_program_is_not_a_systems(tmp_path):
    store = kept(tmp_path, "shop.zip", make_zip({"shop/etc/shop.conf": "mark=1\n", "shop/lib/shop-app-1.0.jar": APP,
                                                "shop/usr/share/shop.xml": "<mark/>"}))
    assert len(found(store, "mark")) == 2 and not codesearch.search(store, "config", "nowhere").other_files


def test_beside_a_program_at_the_root_of_an_image_the_system_s_folders_are_the_system_s(tmp_path):
    store = kept(tmp_path, "shop.tar", make_image([SYSTEM, {"shop-app-1.0.jar": APP, "conf/shop.yml": "mark: 1\n", "bin/tool": "#!/bin/sh\n# mark\n"}]))
    assert found(store, "mark") == ["conf/shop.yml", *(f"shop.tar!/<example/app:1.0>/{name}" for name in ("etc/init.d/cron", "etc/ssl/openssl.cnf"))]
    assert codesearch.search(store, "config", "nowhere").complete


SERVICE = {"etc/shop/application.yml": "mark: 1\n", "etc/shop/jvm.options": "-Dmark=1\n", "etc/default/shop": "JAVA_OPTS=-Dmark=1\n",
           "etc/sysconfig/shop": "JAVA_OPTS=-Dmark=1\n", "etc/conf.d/shop.initd": "mark=1\n", "etc/default/more/shop.txt": "mark=1\n",
           "etc/systemd/system/shop.service": "[Service]\nEnvironment=mark\n"}


@pytest.mark.parametrize("system", [SYSTEM, {}])
@pytest.mark.parametrize("jar", ["opt/shop/lib/shop-app-1.0.jar", "shop-app-1.0.jar", "etc/shop/shop-app-1.0.jar"])
def test_what_a_program_that_is_installed_as_a_service_has_in_etc_is_read(tmp_path, jar, system):
    store = kept(tmp_path, "shop.tar", make_image([system, {jar: APP, **SERVICE, "etc/shop/table.zqxkind": "mark\n"}]))
    shown = [name.rpartition("etc/")[2] if name.count("/") > 1 else name for name in found(store, "mark")]
    for name in SERVICE:
        name = name.removeprefix("etc/")
        assert name in shown or name.rpartition("/")[2] in shown or f"etc/{name}" in shown, (name, shown)
    answer = codesearch.search(store, "config", "nowhere")
    assert answer.complete and answer.other_files["kinds"][".zqxkind"] == 1


def test_a_jar_in_etc_default_is_a_jar(tmp_path):
    store = kept(tmp_path, "shop.tar", make_image([SYSTEM, {"etc/default/shop-app-1.0.jar": APP, "etc/default/packed": make_zip({"in/shop.yml": "mark: 1\n"})}]))
    assert codesearch.search(store, "class", "com.acme.shop.Main").found
    assert "in/shop.yml" in [name.rpartition("!/")[2] for name in found(store, "mark")]


def test_what_is_in_etc_comes_after_all_that_is_the_program_s_or_may_be(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "CONFIG_MAX", 4000)
    store = kept(tmp_path, "shop.tar", make_image([{
        "etc/passwd": SYSTEM["etc/passwd"], "etc/a.conf": f"mark={'x' * 300}\n", "etc/b.conf": f"mark={'x' * 900}\n",
        "opt/shop/shop-app-1.0.jar": APP, "opt/shop/conf/shop.yml": f"mark: {'x' * 1200}\n", "srv/more.yml": f"mark: {'x' * 1800}\n"}]))
    assert [name.rpartition("/")[2] for name in found(store, "mark")] == ["shop.yml", "a.conf", "more.yml"]
    answer = codesearch.search(store, "config", "nowhere")
    assert not answer.complete and names_of_gaps(answer) == ["shop.tar!/<example/app:1.0>/etc/b.conf"]


def test_the_many_files_of_a_system_take_no_room_from_those_in_etc(tmp_path, monkeypatch):
    """While it is not known yet that there is one."""
    monkeypatch.setattr(codestore, "CONFIG_MAX", 1000)
    store = kept(tmp_path, "shop.tar", make_image([{
        **{f"a/usr/share/tool/{number}.xml": f"<mark>{'x' * 300}</mark>" for number in range(11)}, "a/etc/default/shop": "mark=1\n",
        "a/etc/passwd": SYSTEM["etc/passwd"], "opt/shop/shop-app-1.0.jar": APP}]))
    assert [name.rpartition("/")[2] for name in found(store, "mark")] == ["shop"]
    assert codesearch.search(store, "config", "nowhere").complete


@pytest.mark.parametrize("access", ["masked", "full"])
def test_what_a_service_is_called_is_not_shown_at_masked(tmp_path, access):
    """Where its files are is, as it is the same on every system."""
    kept(tmp_path, "shop.tar", make_image([SYSTEM, {"opt/zqxshop/shop-app-1.0.jar": APP, "etc/default/zqxshop": "JAVA_OPTS=-Dfile.encoding=UTF-8\n",
                                                    "etc/zqxshop/zqxsite.conf": "zqxuser=zqxname\n"}]))
    service, scan_id = served(tmp_path, access)
    entries = service.list_resources(scan_id)["resources"]
    texts = [service.read_resource(scan_id, entry["resource"]) for entry in entries]
    assert ("zqx" in json.dumps([entries, texts])) == (access == "full")
    assert any("/etc/default/" in entry["resource"] for entry in entries) and len(texts) == len(entries)


def test_a_program_in_a_folder_of_the_system_has_its_settings_there(tmp_path):
    store = kept(tmp_path, "shop.tar", make_image([SYSTEM, {
        "usr/share/shop/lib/shop-app-1.0.jar": APP, "usr/share/shop/conf/shop.yml": "mark: 1\n", "usr/share/other/conf/other.yml": "mark: 1\n"}]))
    assert [name for name in found(store, "mark") if "/etc/" not in name] == ["conf/shop.yml"]


# ---- links

LINKS = {"etc/default/shop": "/opt/shop/raw.txt", "etc/systemd/system/shop.service": "/usr/lib/systemd/system/shop.unit",
         "opt/shop/conf/live.yml": "versions/7.txt", "opt/shop/start.sh": "gone/start.sh", "usr/bin/again.conf": "/opt/shop/raw.txt"}
LINKED = {"opt/shop/raw.txt": "JAVA_OPTS=-Dmark=yes\n", "usr/lib/systemd/system/shop.unit": "[Service]\nEnvironment=mark\n",
          "opt/shop/conf/versions/7.txt": "mark: 1\n", "opt/shop/shop-app-1.0.jar": APP}


def linked(files, links):
    packed = io.BytesIO(make_tar(files))
    with tarfile.open(fileobj=packed, mode="a") as archive:
        for name, target in links.items():
            link = tarfile.TarInfo(name)
            link.type, link.linkname = tarfile.SYMTYPE, target
            archive.addfile(link)
    return packed.getvalue()


def linked_in_zip(files, links):
    packed = io.BytesIO(make_zip(files))
    with zipfile.ZipFile(packed, "a") as archive:
        for name, target in links.items():
            link = zipfile.ZipInfo(name)
            link.create_system, link.external_attr = 3, (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, target)
    return packed.getvalue()


@pytest.mark.parametrize("access", ["full", "masked"])
def test_settings_that_a_link_leads_to_are_read_under_the_link_s_name(tmp_path, access):
    """What they are called where they lie says nothing: which file is the service's, the link does."""
    layers = {"layer0/layer.tar": make_tar(SYSTEM), "layer1/layer.tar": linked(LINKED, LINKS)}
    store = kept(tmp_path, "shop.tar", make_tar({**layers, "config.json": "{}", "manifest.json": json.dumps([
        {"Config": "config.json", "RepoTags": ["example/app:1.0"], "Layers": list(layers)}])}))
    names = [name.rpartition(":1.0>/")[2] for name in found(store, "mark")]
    assert set(names) == {"etc/default/shop", "etc/systemd/system/shop.service", "conf/live.yml", "etc/ssl/openssl.cnf", "etc/init.d/cron"}
    service, scan_id = served(tmp_path, access)
    # A link that the delivery has is a file of it, whether it is read or not.
    for name in ("etc/default/shop", "usr/bin/again.conf") if access == "full" else ():
        assert service.search_code(scan_id, "file", name)["found"], name


@pytest.mark.parametrize("name, packed", [("shop.tar", linked), ("shop.zip", linked_in_zip)])
def test_settings_that_a_link_leads_to_are_read_in_any_archive(tmp_path, name, packed):
    links = {name: "/".join([".."] * name.count("/") + [target.lstrip("/")]) if target.startswith("/") else target for name, target in LINKS.items()}
    store = kept(tmp_path, name, packed(LINKED, links))
    names = {name.rpartition("!/")[2] for name in found(store, "mark")}
    assert {"etc/default/shop", "etc/systemd/system/shop.service", "conf/live.yml"} <= names, names


def test_settings_that_a_link_leads_to_and_the_delivery_does_not_hold_are_a_gap(tmp_path):
    store = kept(tmp_path, "shop.tar", linked(LINKED, {"opt/shop/conf/live.yml": "/srv/live.yml", "opt/shop/notes.txt": "/srv/notes.txt"}))
    answer = codesearch.search(store, "config", "nowhere")
    assert not answer.complete and names_of_gaps(answer) == ["conf/live.yml"]
    assert codesearch.search(store, "file", "live.yml").found and codesearch.search(store, "class", "com.acme.shop.Gone").complete


# ---- what starts a jar

LAUNCHER = "#!/bin/bash\n# starts it\nJAVA_OPTS=-Dmark=yes\n" + "exec java -jar \"$0\"\n" * 40


@pytest.mark.parametrize("name, size", [("opt/shop/shop-app-1.0.jar", 0), ("opt/shop/shop-app-1.0.jar", 40_000), ("opt/shop/shop", 40_000)])
def test_the_script_in_front_of_a_jar_is_read(tmp_path, name, size):
    started = LAUNCHER.encode() + make_jar("com.acme", "shop-app", "1.0", extra={
        "com/acme/shop/Main.class": make_class("com/acme/shop/Main", main=True), "filling.bin": random.Random(1).randbytes(size)})
    store = kept(tmp_path, "shop.zip", make_zip({name: started}))
    assert codesearch.search(store, "class", "com.acme.shop.Main").found
    read, = [entry for entry in store.resources if entry.endswith(name.rpartition("/")[2])]
    assert store.read_resource_bytes(read) == LAUNCHER.encode()
    assert found(store, "mark")
    answer = codesearch.search(store, "config", "nowhere")
    assert answer.complete and answer.other_files["kinds"] == {".bin": 1}       # and not the jar


def test_a_script_in_front_of_a_jar_that_is_too_large_is_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "RESOURCE_MAX", len(LAUNCHER) - 1)
    store = kept(tmp_path, "shop.zip", make_zip({"opt/shop/shop-app-1.0.jar": LAUNCHER.encode() + APP}))
    answer = codesearch.search(store, "config", "mark")
    assert not answer.found and not answer.complete and names_of_gaps(answer) == ["shop-app-1.0.jar"]


JAVA = {"opt/java/jre/release": 'JAVA_VERSION="17"\n', "opt/java/jre/lib/rt.jar": make_zip({"java/lang/Object.class": b"x"}),
        "opt/java/jre/bin/java": b"\x7fELF", "opt/java/jre/lib/security/java.policy": "// mark\n"}
PACKAGES = {"opt/shop/web/node_modules/left/package.json": '{"name": "left", "version": "1.0.0", "mark": 1}',
            "opt/shop/web/node_modules/left/tool.yml": "mark: 1\n", "opt/shop/py/site-packages/left/setup.cfg": "mark = 1\n"}


@pytest.mark.parametrize("packed", [make_zip, lambda files: make_image([files])])
def test_what_is_installed_for_the_program_is_counted_and_not_read(tmp_path, packed):
    store = kept(tmp_path, "shop.tar" if packed is not make_zip else "shop.zip", packed({
        **JAVA, **PACKAGES, "opt/shop/shop-app-1.0.jar": APP, "opt/shop/conf/shop.yml": "mark: 1\n", "opt/shop/table.zqxkind": "mark\n",
        "opt/shop/conf/shop.yml.template.bak": "mark: 1\n"}))
    assert found(store, "mark") == ["conf/shop.yml", "conf/shop.yml.template.bak"]
    answer = codesearch.search(store, "config", "nowhere")
    assert answer.complete and answer.other_files["installed"] == 1 + len(PACKAGES) and answer.other_files["kinds"][".zqxkind"] == 1


# ---- limits

def test_what_has_no_room_is_a_gap_by_name_and_a_program_s_own_comes_first(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "CONFIG_MAX", 4000)
    store = kept(tmp_path, "shop.zip", make_zip({
        "shop/lib/shop-app-1.0.jar": APP, "shop/conf/own.yml": f"mark: {'x' * 2000}\n",
        "away/data/small.xml": f"<mark>{'x' * 500}</mark>", "away/data/middle.xml": f"<mark>{'x' * 1000}</mark>",
        "away/data/large.xml": f"<mark>{'x' * 1500}</mark>"}))
    assert found(store, "mark") == ["conf/own.yml", "shop.zip!/away/data/middle.xml", "shop.zip!/away/data/small.xml"]
    answer = codesearch.search(store, "config", "nowhere")
    assert not answer.complete and names_of_gaps(answer) == ["shop.zip!/away/data/large.xml"]


def test_what_is_in_etc_takes_no_room_from_the_program_s_files(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "CONFIG_MAX", 1000)
    store = kept(tmp_path, "shop.tar", make_image([{
        "etc/passwd": SYSTEM["etc/passwd"], **{f"etc/tool/{number}.xml": f"<mark>{'x' * 300}</mark>" for number in range(11)},
        "opt/shop/shop-app-1.0.jar": APP, "opt/shop/conf/shop.yml": "mark: 1\n"}]))
    assert "conf/shop.yml" in found(store, "mark")


def outside(monkeypatch, own=(), room=10):
    monkeypatch.setattr(codestore, "CONFIG_MAX", room)
    return codestore._SettingsOutside(lambda location: location in own, io.BytesIO())


def test_what_is_in_etc_and_what_may_be_a_system_s_take_no_room_from_each_other(monkeypatch):
    # The system's accounts, which tell what is its own, may come after both.
    settings = outside(monkeypatch)
    settings.hold("usr/share/tool/a.xml", b"x" * 20)
    settings.hold("etc/shop/shop.yml", b"y" * 10)
    settings.told_of("etc/passwd")
    assert list(settings.kept()) == [("etc/shop/shop.yml", b"y" * 10)] and settings.not_held == []


def test_what_may_be_a_system_s_takes_no_room_from_a_program_s_files(monkeypatch):
    settings = outside(monkeypatch)
    settings.hold("usr/share/tool/a.xml", b"x" * 20)
    settings.hold("opt/shop/shop.yml", b"y" * 10)
    settings.told_of("etc/passwd")
    assert list(settings.kept()) == [("opt/shop/shop.yml", b"y" * 10)] and settings.not_held == []


def test_what_is_in_etc_takes_no_room_from_a_file_that_is_seen_after_it(monkeypatch):
    settings = outside(monkeypatch)
    settings.hold("etc/tool/a.xml", b"x" * 20)
    settings.hold("opt/shop/shop.yml", b"y" * 10)
    settings.told_of("etc/passwd")
    assert list(settings.kept()) == [("opt/shop/shop.yml", b"y" * 10)] and settings.not_held == [("etc/tool/a.xml", codestore.CONFIG_FULL)]


def test_what_a_program_has_in_a_folder_called_etc_is_not_pushed_out_by_what_may_be_a_system_s(monkeypatch):
    settings = outside(monkeypatch)
    settings.hold("usr/share/tool/a.xml", b"x" * 20)
    settings.hold("shop/etc/shop.yml", b"y" * 10)
    assert ("shop/etc/shop.yml", b"y" * 10) in settings.kept() and settings.not_held == []


def test_settings_whose_size_was_not_known_before_are_not_held_without_end(monkeypatch):
    settings = outside(monkeypatch)
    for name in "abc":
        settings.hold(f"opt/{name}.yml", b"x" * 9)
    assert settings.held.tell() == 18 and settings.not_held == [("opt/c.yml", codestore.CONFIG_FULL)]


def test_a_program_that_is_in_etc_has_its_settings_read_as_any_other(monkeypatch):
    settings = outside(monkeypatch, own=("etc/shop/shop.yml", "opt/shop/shop.yml"))
    settings.told_of("etc/passwd")
    for name, size in (("opt/shop/shop.yml", 7), ("etc/tool.yml", 1), ("etc/shop/shop.yml", 4)):
        settings.hold(name, b"x" * size)
    # The smaller first, and then no room for the other.
    assert [name for name, _ in settings.kept()] == ["etc/shop/shop.yml", "etc/tool.yml"] and settings.not_held == [("opt/shop/shop.yml", codestore.CONFIG_FULL)]


def test_a_script_with_an_extension_that_is_none_of_settings_is_counted_and_not_read(tmp_path):
    store = kept(tmp_path, "shop.zip", make_zip({"opt/shop/shop-app-1.0.jar": APP, **{f"opt/shop/bin/{name}": "#!/bin/sh\njava -Dmark=1\n" for name in (
        "start", "start.run", "start.bin", "start.zqxkind")}}))
    assert found(store, "mark") == ["bin/start"]
    assert codesearch.search(store, "config", "nowhere").other_files["kinds"] == {".run": 1, ".bin": 1, ".zqxkind": 1}


OF_CODE = (("call", "com.acme.shop.Main.main"), ("type", "com.acme.shop.Gone"), ("string", "nowhere"), ("class", "com.acme.shop.Gone"))
OF_FILES = (("file", "nowhere.txt"), ("config", "nowhere"))


@pytest.mark.parametrize("name", ["parts.zip", "parts.7z", "parts.exe", "parts.sh", "parts.rpm"])
def test_what_an_archive_that_is_not_opened_may_hold_is_a_gap_of_every_search(tmp_path, monkeypatch, name):
    monkeypatch.setattr("binwitness.archive.shutil.which", lambda tool: None)
    data = {"zip": make_zip({"lib/more.jar": APP})[:-30], "7z": b"7z\xbc\xaf\x27\x1cjunk", "exe": b"MZ" + b"\0" * 20_000 + b"rDlPtS02\x87eVx",
            "sh": b"#!/bin/sh\nexit 0\n" + b"\x1f\x8b\0\0junk" * 200_000, "rpm": b"\xed\xab\xee\xdb\0"}[name.partition(".")[2]]
    store = kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": APP, f"shop/more/{name}": data}))
    for kind, query in OF_CODE + OF_FILES:
        answer = codesearch.search(store, kind, query)
        assert not answer.found and not answer.complete and set(names_of_gaps(answer)) == {f"shop.zip!/shop/more/{name}"}, kind
    for kind, query in OF_CODE:
        # A search of one jar is not about it, and one of all libraries is.
        assert codesearch.search(store, kind, query, unit="shop-app-1.0.jar").complete, kind
        assert not codesearch.search(store, kind, query, unit=codesearch.LIBRARIES).complete, kind
    assert codesearch.search(store, "class", "com.acme.shop.Main").found


def test_a_delivery_that_ends_early_is_a_gap_though_some_of_it_was_read(tmp_path):
    data = make_tar({"shop/lib/shop-app-1.0.jar": APP, "shop/lib/more.jar": APP + b"x"})
    store = kept(tmp_path, "shop.tar", data[:data.index(b"shop/lib/more.jar")])
    assert codesearch.search(store, "class", "com.acme.shop.Main").found
    for kind, query in OF_CODE + OF_FILES:
        assert names_of_gaps(codesearch.search(store, kind, query)) == ["shop.tar"], kind


@pytest.mark.parametrize("name, data", [("scans.csv.gz", b"\x1f\x8b\x08\0junk"), ("photo.png", b"\x89PNGjunk"), ("notes.txt", b"PK\3\4junk"),
                                        ("package-lock.json", b"{" + b" " * 2000 + b"}")])
def test_what_is_no_archive_is_no_gap_of_a_search_of_code(tmp_path, monkeypatch, name, data):
    monkeypatch.setattr("binwitness.archive.MANIFEST_MAX_SIZE", 1000)
    store = kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": APP, f"shop/more/{name}": data}))
    assert all(codesearch.search(store, kind, query).complete for kind, query in OF_CODE)


def test_a_program_of_python_is_a_gap_for_files_and_not_for_classes(tmp_path):
    program = b"\x7fELF" + b"\0" * 2_000_000 + b"MEI\x0c\x0b\x0a\x0b\x0e" + b"\0" * 16 + b"libpython3.12.so"
    store = kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": APP, "shop/bin/tool": program}))
    assert all(codesearch.search(store, kind, query).complete for kind, query in OF_CODE)
    assert not any(codesearch.search(store, kind, query).complete for kind, query in OF_FILES)


@pytest.mark.parametrize("access", ["full", "masked", "library"])
def test_an_archive_that_is_not_opened_is_told_at_every_access_and_named_at_full(tmp_path, access):
    kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": APP, "shop/zqxmore/zqxparts.zip": make_zip({"a": "b"})[:-9]}))
    service, scan_id = served(tmp_path, access)
    answer = service.search_code(scan_id, "class", "org.apache.logging.log4j.core.Logger")
    assert not answer["found"] and not answer["complete"]
    gap, = [gap for gap in answer["not_searched"] if "not opened" in gap["why"]]
    assert "number" not in gap and ("zqxparts" in json.dumps(answer)) == (access == "full")


# ---- names

def test_a_script_without_an_extension_in_the_application_s_jar_is_read(tmp_path):
    own = make_jar("com.acme", "shop-app", "1.0", extra={
        "com/acme/shop/Main.class": make_class("com/acme/shop/Main", main=True), "tools/launch": "#!/bin/sh\n# mark\n", "tools/notes": "mark\n"})
    store = kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": own}))
    assert found(store, "mark") == ["tools/launch"]
    assert codesearch.search(store, "config", "nowhere").other_files["kinds"][""] == 1


def test_two_files_of_one_path_are_both_found_and_read(tmp_path):
    """Which of them is meant is in the name that a search gives."""
    war = make_zip({"WEB-INF/web.xml": "<web-app/>", "WEB-INF/classes/com/acme/shop/Main.class": make_class("com/acme/shop/Main"),
                    "WEB-INF/classes/package.json": '{"name": "mark-of-classes"}', "package.json": '{"name": "mark-of-pages"}'})
    kept(tmp_path, "shop.war", war)
    service, scan_id = served(tmp_path)
    by_name = {hit["resource"]: hit["file"] for hit in service.search_code(scan_id, "file", "package.json")["hits"]}
    assert sorted(by_name.values()) == ["WEB-INF/classes/package.json", "package.json"]
    for mark, file in (("mark-of-classes", "WEB-INF/classes/package.json"), ("mark-of-pages", "package.json")):
        hit, = service.search_code(scan_id, "config", mark)["hits"]
        assert by_name[hit["resource"]] == file and mark in service.read_resource(scan_id, hit["resource"])["content"]


@pytest.mark.parametrize("access", ["full", "masked"])
def test_every_file_that_is_listed_can_be_read(tmp_path, access):
    kept(tmp_path, "shop.tar", make_image([SYSTEM, {**PROGRAM, "opt/shop/shop-app-1.0.jar": APP, "opt/shop/.env": "MARK=1\n",
                                                    "opt/shop/.env.acme": "MARK=1\n", "opt/shop/.config/shop.config": "mark=1\n",
                                                    "srv/shop.conf": "mark=1\n", "srv/.conf": "mark=1\n", "srv/Dockerfile.bak": "ENV MARK=1\n"}]))
    service, scan_id = served(tmp_path, access)
    listed = service.list_resources(scan_id)["resources"]
    assert len(listed) > len(PROGRAM)
    for entry in listed:
        assert service.read_resource(scan_id, entry["resource"])["content"]
    named = {entry["resource"].rpartition("/")[2] for entry in listed}
    assert "Dockerfile.bak" in named and (access == "full") == ("shop.conf" in named)


def test_what_waits_for_its_turn_is_limited_as_well(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "CONFIG_MAX", 1000)
    store = kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": APP, **{
        f"shop/setup/{number}.yml": f"a: {'x' * 600}\n" for number in range(5)}, "shop/setup/z.yml": f"mark: {'x' * 300}\n"}))
    answer = codesearch.search(store, "config", "nowhere")
    # No more than twice the room is held at a time: when z comes, 0, 1 and 2 are, though it is the smallest.
    assert not answer.complete and len(names_of_gaps(answer)) == 5
    assert found(store, "mark") == []


def test_only_the_settings_of_a_framework_s_file_get_tokens_outside_a_jar(tmp_path):
    kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": APP, "shop/setup/application.properties": "zqxfirst.limit=1\n",
                                         "shop/setup/shop.properties": "zqxsecond.limit=1\n"}))
    service, scan_id = served(tmp_path, "masked")
    contents = {entry["resource"].rpartition("/")[2]: service.read_resource(scan_id, entry["resource"])["content"]
                for entry in service.list_resources(scan_id)["resources"] if entry["unit"] == "files outside any jar"}
    assert len(contents) == 2 and "zqx" not in str(contents)
    token = re.search(r"\bK[0-9]+\b", contents.pop("application.properties"))[0]
    later, scan_id = served(tmp_path, "masked")         # knows the token without having shown the file
    hit, = later.search_code(scan_id, "config", token)["hits"]
    assert hit["resource"].endswith("/application.properties")
    assert not re.search(r"\bK[0-9]+\b", str(contents))


def test_the_kinds_with_the_most_files_are_told_first():
    told = codesearch.other_files_told({"kinds": {**{f".k{number}": 1 for number in range(30)}, ".most": 40, ".css": 2}})
    assert "(40 .most, 1 .k0, " in told and told.index(".most") < told.index("2 .css") and " more kinds" in told


# ---- reviews

NOTHING = searched("config", "nowhere.at.all", False)
FLAW = {"record": "GHSA-base-0001", "text": "A flaw in org.vulnlib.Parser."}


def test_what_was_not_read_is_kept_with_the_review(tmp_path):
    delivery = Delivery(tmp_path).scan(beside={"conf/table.zqxkind": b"a", "conf/site.css": b"a"})
    saved = delivery.review([NOTHING, FLAW], "no", "configuration")
    assert saved["evidence"][0]["other_files"]["kinds"] == {".zqxkind": 1, ".css": 1, ".js": 1, ".java": 1}
    assert "1 .zqxkind" in saved["caution"] and "were not read" in saved["caution"]
    shown, = delivery.shown()
    assert shown["evidence"][0]["other_files"]["kinds"][".zqxkind"] == 1
    # The kind of a file can be the product's name.
    shown, = delivery.shown("masked")
    assert "zqxkind" not in json.dumps(shown)


def test_nothing_found_where_nothing_was_read_is_no_evidence(tmp_path):
    delivery = Delivery(tmp_path).scan(more={"assets/only.css": "a { }"})
    service, scan_id = delivery.server()
    answer = service.search_code(scan_id, "string", "nowhere", unit="otherlib-2.0.0.jar")
    assert not answer["complete"] and not answer["found"]
    with pytest.raises(Refused, match="not complete"):
        service.record_review(scan_id, CVE, PURL, "call", "no", "nothing there", [
            {"search": {"kind": "string", "query": "nowhere", "unit": "otherlib-2.0.0.jar"}, "found": False}, FLAW])


def test_a_search_that_read_nothing_is_refused_whatever_it_calls_itself(tmp_path, monkeypatch):
    delivery = Delivery(tmp_path).scan()
    empty = dataclasses.replace(codesearch.search(CodeStore.of_scan(delivery.out, json.loads((delivery.out / "binwitness.json").read_text("utf-8"))), "config", "nowhere"), classes=0, files=0)
    assert empty.complete and not empty.found
    monkeypatch.setattr(codesearch, "search", lambda *_, **__: empty)
    with pytest.raises(Refused, match="not complete"):
        delivery.review([NOTHING, FLAW], "no", "configuration")


def test_a_file_outside_any_jar_is_cited_by_the_name_that_is_shown(tmp_path):
    delivery = Delivery(tmp_path).scan(beside={"conf/zqxsite.yml": b"vulnlib:\n  mode: strict\n", "zqxstart.sh": b"#!/bin/sh\nexec java -Dvulnlib.mode=strict\n"})
    for access in ("full", "masked"):
        service, scan_id = delivery.server(access)
        for entry in service.list_resources(scan_id)["resources"]:
            saved = service.record_review(scan_id, CVE, PURL, "configuration", "yes", "it is set", [{"resource": entry["resource"], "line": 1}])
            assert saved["review"]["evidence"][0]["resource"] == entry["resource"]
        shown = service.list_reviews(scan_id)["reviews"]
        assert access == "full" or "zqx" not in json.dumps(shown)


# ---- stores of older versions

def as_format_4(out):
    index = json.loads((out / "code/index.json").read_text("utf-8"))
    index["format"] = 4
    for unit in index["units"].values():
        for key in ("not_read", "installed"):
            unit.pop(key, None)
    (out / "code/index.json").write_text(json.dumps(index), "utf-8")
    return out / "code/index.json"


def test_a_store_that_did_not_look_for_all_settings_says_so(tmp_path):
    store = kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": APP}))
    assert codesearch.search(store, "config", "nowhere").complete
    as_format_4(tmp_path / "out")
    service, scan_id = served(tmp_path)
    answer = service.search_code(scan_id, "config", "nowhere")
    assert not answer["complete"] and "older version" in json.dumps(answer["not_searched"])
    assert service.search_code(scan_id, "config", "shop.inner")["found"]
    assert all(service.search_code(scan_id, kind, query)["complete"] for kind, query in OF_CODE)


def test_a_store_that_does_not_tell_of_archives_goes_by_what_the_scan_did_not_read(tmp_path):
    kept(tmp_path, "shop.zip", make_zip({"shop/lib/shop-app-1.0.jar": APP, "shop/parts.zip": make_zip({"a": "b"})[:-9]}))
    path = as_format_4(tmp_path / "out")
    path.write_text(path.read_text("utf-8").replace('"kind": "archive"', '"kind": "nothing"'), "utf-8")
    service, scan_id = served(tmp_path)
    for kind, query in OF_CODE:
        answer = service.search_code(scan_id, kind, query)
        assert not answer["complete"] and "older version" in json.dumps(answer["not_searched"]), kind
        assert service.search_code(scan_id, kind, query, unit="shop-app-1.0.jar")["complete"], kind


# ---- the copies of a class

def test_a_copy_that_says_the_same_is_told_once(tmp_path):
    same = make_class("com/acme/shop/Main", main=True, strings=("mark",))
    store = kept(tmp_path, "shop.jar", make_jar(extra={
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nStart-Class: com.acme.shop.Main\r\n\r\n",
        "BOOT-INF/classes/com/acme/shop/Main.class": same, "com/acme/shop/Main.class": same}))
    hit, = codesearch.search(store, "string", "mark").hits
    assert "shadowed" not in hit


def test_each_copy_that_a_java_version_loads_is_found_read_and_cited(tmp_path):
    mode = "com/acme/web/Mode.class"
    marks = {"": "mark-base", "!/META-INF/versions/11": "mark-eleven", "!/META-INF/versions/17": "mark-seventeen"}
    folders = {unit: unit.removeprefix("!/") + "/" if unit else "" for unit in marks}
    delivery = Delivery(tmp_path).scan(code={
        "com/acme/web/Entry.class": make_class("com/acme/web/Entry", main=True), "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n",
        **{folders[unit] + mode: make_class("com/acme/web/Mode", strings=(mark,)) for unit, mark in marks.items()}})
    service, scan_id = delivery.server()
    for unit, mark in marks.items():
        hit, = service.search_code(scan_id, "string", mark)["hits"]
        assert hit["unit"] == f"shop-app-1.0.jar{unit}"
        assert mark in json.dumps(service.get_method(scan_id, hit["class"], hit["method"], hit["descriptor"], unit=hit["unit"]))
        cited = {name: hit[name] for name in ("unit", "class", "method", "descriptor", "at")}
        saved = service.record_review(scan_id, CVE, PURL, "input", "yes", "it is there", [cited])["review"]
        assert saved["evidence"][0]["unit"] == hit["unit"]
    delivery.scan()     # another code: none of the copies is there any more
    assert {review["evidence_now"] for review in delivery.shown()} == {"changed"}


def test_a_search_of_what_a_jar_has_for_a_later_java_is_of_all_that_it_has_for_it(tmp_path):
    folder = "META-INF/versions/{}/com/acme/web/"
    mode = [make_class("com/acme/web/Mode", strings=(mark,)) for mark in ("mark-base", "mark-later")]
    helper = make_class("com/acme/web/Helper", strings=("mark-helper",))
    delivery = Delivery(tmp_path).scan(code={
        "com/acme/web/Entry.class": make_class("com/acme/web/Entry", main=True), "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n",
        "com/acme/web/Mode.class": mode[0], folder.format(11) + "Mode.class": mode[1], folder.format(17) + "Mode.class": mode[1],
        folder.format(21) + "Mode.class": mode[0], folder.format(17) + "Helper.class": helper, folder.format(21) + "Other.class": make_class("com/acme/web/Other"),
        folder.format(11) + "Entry.class": make_class("com/acme/web/Entry", strings=("mark-entry",)), folder.format(21) + "Entry.class": make_class("com/acme/web/Entry")})
    service, scan_id = delivery.server()

    def ask(kind, query, version):
        unit = f"shop-app-1.0.jar!/META-INF/versions/{version}" if version else "shop-app-1.0.jar"
        answer = service.search_code(scan_id, kind, query, unit=unit)
        assert answer["complete"], (kind, query, version)
        return answer["found"]

    for query, versions in (("mark-base", (0, 21)), ("mark-later", (0, 11)), ("mark-helper", (0,)), ("mark-entry", (0, 11))):
        assert tuple(version for version in (0, 11, 21) if ask("string", query, version)) == versions, query
    for query, versions in (("Mode", (0, 11, 21)), ("Helper", (0,)), ("Other", (0, 21)), ("Entry", (0, 11, 21))):
        assert tuple(version for version in (0, 11, 21) if ask("class", query, version)) == versions, query
    hit, = service.search_code(scan_id, "string", "mark-helper")["hits"]
    assert hit["unit"] == "shop-app-1.0.jar" and hit["entry"] == folder.format(17) + "Helper.class"
    as_format_4(delivery.out)
    service, scan_id = delivery.server()
    for kind, query in (("string", "mark-none"), ("class", "None")):
        for version, complete in ((11, False), (0, True)):
            answer = service.search_code(scan_id, kind, query, unit=f"shop-app-1.0.jar{f'!/META-INF/versions/{version}' if version else ''}")
            assert answer["complete"] == complete and ("later Java" in json.dumps(answer.get("not_searched", ()))) != complete
