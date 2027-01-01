"""The scripts and pages of a delivery: that they are in the code store, are found and read there, and can be cited."""
import hashlib
import io
import json
import os
import shutil
import tarfile
import zipfile
import threading
import time
import types
import zlib

import pytest

from binwitness import archive, basis, codesearch, codestore, masking, mcp_server, pages, reviews, zip_names
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.reviews import ReviewError
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_jar, make_zip, without_links
from test_scripts import b64, hash_hit, versions
from test_zip_names import packed as zip_of

CVE, OF_JAVA = "CVE-2099-8001", "CVE-2099-8002"
JQUERY, VULNLIB = "pkg:npm/jquery@3.4.1", "pkg:maven/org.vulnlib/vulnlib@1.0.0"
FILTER = "htmlPrefilter:function(e){return e.replace(ht,\"<$1></$2>\")}"
LIBRARY = ("/*! jQuery v3.4.1 | (c) JS Foundation */\n!function(e){" + "e.x=1;" * 200 + f"k.extend({{{FILTER},clone:1}});"
           + "e.y=2;" * 200 + "}(window);\n").encode()
INDEX = """<%@ page contentType="text/html; charset=UTF-8" %>
<html><head>
<script src="${ctx}/js/lib/jquery-3.4.1.min.js"></script>
<script src="js/app.js"></script>
</head><body onload="showGreeting('x')"></body></html>
"""
APP = """// greeting of the shop
function showGreeting(name) {
  $('#greeting').html('<b>' + name + '</b>');
}
function showTotal(sum) { $('#total').text(sum); }
"""
OF_THE_SERVER = "function onServerOnly() {\n  return loadLedger('qzvledger');\n}\n"
OF_THE_ADMIN = "function showGreeting(name) {\n  $('#greeting').text(name);\n}\n"
SETTINGS = "server.port=8080\nacme.greeting=on\n"
JAR = {"org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse",)),
       "META-INF/resources/help/viewer.js": "function openViewer() { return 'viewer'; }\n"}
AT = "shop/shop-1.0.war!/"
SHOP = {"index.jsp": INDEX, "js/app.js": APP, "js/lib/jquery-3.4.1.min.js": LIBRARY, "WEB-INF/classes/js/app.js": OF_THE_SERVER,
        "WEB-INF/classes/application.properties": SETTINGS,
        "WEB-INF/classes/com/acme/web/Entry.class": make_class("com/acme/web/Entry", virtual=(("org/vulnlib/Parser", "parse"),), main=True)}
ADMIN = {"js/app.js": OF_THE_ADMIN, "index.html": "<html><script src='js/app.js'></script></html>\n"}


def advisory(number: str, cve: str, ecosystem: str, name: str, fixed: str) -> dict:
    return {"id": number, "aliases": [cve], "summary": "A flaw", "details": "htmlPrefilter passes on what it gets.",
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "SEMVER" if ecosystem == "npm" else "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
            "references": [], "database_specific": {"severity": "HIGH"}}


class Site:
    """Two web applications scanned into one directory again and again."""

    def __init__(self, directory):
        self.directory, self.out = directory, directory / "out"
        self.scans = len(list(directory.glob("cache*")))

    def scan(self, shop=None, admin=None, beside=None, names=("shop-1.0.war", "admin.war"), java=True, keep_code=True, **options):
        library = make_jar("org.vulnlib", "vulnlib", "1.0.0", extra=JAR)
        records = {("npm", "jquery"): advisory("GHSA-page-0001", CVE, "npm", "jquery", "3.5.0"),
                   ("Maven", "org.vulnlib:vulnlib"): advisory("GHSA-page-0002", OF_JAVA, "Maven", "org.vulnlib:vulnlib", "1.0.1")}

        def batch(_method, _url, body):
            asked = [q.get("package") or {} for q in json.loads(body)["queries"]]
            return {"results": [{"vulns": [{"id": records[of]["id"]}] if (of := (q.get("ecosystem"), q.get("name"))) in records else []}
                                for q in asked]}
        transport = ScriptedTransport({
            "/org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0.jar.sha1": f"{hashlib.sha1(library).hexdigest()}  x.jar".encode(),
            **dict([hash_hit(LIBRARY, "jquery", "3.4.1")]), "/lookup/hash/": None,
            "/packages/npm/jquery@3.4.1?": {"files": [{"name": "/dist/jquery.min.js", "hash": b64(LIBRARY)}]},
            "registry.npmjs.org/jquery": versions("3.4.1", "3.5.0"),
            "solrsearch": {"response": {"docs": []}}, "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
            "api.osv.dev/v1/querybatch": batch, **{f"api.osv.dev/v1/vulns/{record['id']}": record for record in records.values()}})
        root = self.directory / "shop"
        if root.exists():
            shutil.rmtree(root)
        root.mkdir()
        shop = {name: data for name, data in {**SHOP, **(shop or {})}.items()
                if data is not None and (java or not name.endswith(".class"))}
        (root / names[0]).write_bytes(make_zip({**shop, **({"WEB-INF/lib/vulnlib-1.0.0.jar": library} if java else {})}))
        if admin is not False:
            (root / names[1]).write_bytes(make_zip({name: data for name, data in {**ADMIN, **(admin or {})}.items() if data is not None}))
        for path, data in (beside or {}).items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(data if isinstance(data, bytes) else data.encode())
        self.scans += 1
        net = Net(cache_dir=self.directory / f"cache{self.scans}", transport=transport, sleep=lambda seconds: None)
        self.result = scan([root], net, Options(licenses=False, upgrades=False, keep_code=keep_code, **options), log=lambda _: None,
                           code_dir=self.out / "code" if keep_code else None, files_dir=self.out)
        write_all(self.result, self.out)
        return self

    def server(self, access="full"):
        service = Service(Config(results=self.directory / "results", lookup="auto", code_access=access, roots=(self.directory,)),
                          net=Net(cache_dir=self.directory / f"cache{self.scans}", transport=ScriptedTransport({}), offline=True))
        return service, service.open_result(str(self.out))["scan_id"]

    def store(self):
        return codestore.CodeStore.open(self.out)

    def search(self, query, unit=None, kind="script", **more):
        service, scan_id = self.server()
        return service.search_code(scan_id, kind, query, unit, **more)

    def review(self, evidence, verdict="yes", aspect="call", vulnerability=CVE, component=JQUERY, access="full", **more):
        service, scan_id = self.server(access)
        return service.record_review(scan_id, vulnerability, component, aspect, verdict, "because", evidence, **more)["review"]

    def shown(self, access="full"):
        service, scan_id = self.server(access)
        return service.list_reviews(scan_id)["reviews"]


@pytest.fixture(scope="module")
def of_two(tmp_path_factory):
    return Site(tmp_path_factory.mktemp("site")).scan()


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path)


@pytest.fixture
def scanned(of_two, tmp_path):
    """The same scan, in a directory of the test's own: reviews are written into it."""
    shutil.copytree(of_two.directory, tmp_path / "copy")
    return Site(tmp_path / "copy")


def places(answer):
    return [hit["resource"] for hit in answer["hits"]]


# ---- what is kept ----

def test_each_script_and_page_is_kept_by_its_place(of_two):
    """js/a.js and WEB-INF/classes/js/a.js are two files, and so are those of one name in two archives."""
    store = of_two.store()
    assert set(store.scripts) == {f"{AT}{name}" for name in ("index.jsp", "js/app.js", "js/lib/jquery-3.4.1.min.js", "WEB-INF/classes/js/app.js",
                                                             "WEB-INF/lib/vulnlib-1.0.0.jar!/META-INF/resources/help/viewer.js")} | {
        "shop/admin.war!/js/app.js", "shop/admin.war!/index.html"}
    assert [store.page_text(at)[0] for at in (f"{AT}js/app.js", f"{AT}WEB-INF/classes/js/app.js", "shop/admin.war!/js/app.js")] == [
        APP, OF_THE_SERVER, OF_THE_ADMIN]
    assert {at: entry.get("of") for at, entry in store.scripts.items() if "of" in entry} == {
        f"{AT}js/lib/jquery-3.4.1.min.js": JQUERY, f"{AT}WEB-INF/lib/vulnlib-1.0.0.jar!/META-INF/resources/help/viewer.js": VULNLIB}
    assert store.scripts_left_out == []


@pytest.mark.parametrize("ending, is_kept", [(ending, True) for ending in (
    ".js", ".mjs", ".cjs", ".html", ".htm", ".xhtml", ".jsp", ".jspx", ".jspf", ".tag", ".tagx", ".ftl", ".ftlh", ".vm", ".vue", ".JS")]
    + [(".css", False), (".txt", False)])
def test_what_kinds_of_file_are_kept(site, ending, is_kept):
    name = f"views/part{ending}"
    site.scan({name: "qzvmark here\n"}, admin=False, beside={f"static/part{ending}": "qzvmark here\n"})
    at = {f"{AT}{name}", f"shop/static/part{ending}"}
    assert (at <= set(site.store().scripts)) == is_kept and at.isdisjoint(site.store().scripts) != is_kept


def test_a_delivery_without_java_has_its_scripts_and_pages_in_the_store(site):
    site.scan(java=False)
    assert len(site.store().scripts) == 6 and places(site.search("showTotal(")) == [f"{AT}js/app.js"]


def test_pages_in_a_jar_with_classes_are_received(site):
    jar = make_zip({"com/acme/Own.class": make_class("com/acme/Own"), "templates/order.ftl": "${qzvorder}\n", "static/order.html": "qzvorder\n"})
    site.scan({"WEB-INF/lib/own.jar": jar}, admin=False)
    assert places(site.search("qzvorder")) == [f"{AT}WEB-INF/lib/own.jar!/static/order.html", f"{AT}WEB-INF/lib/own.jar!/templates/order.ftl"]


def test_what_belongs_to_a_java_runtime_is_counted_and_not_kept(site):
    help_of_java = make_zip({"com/vendor/Agent.class": make_class("com/vendor/Agent"), "help/agent.html": "qzvagent\n"})
    site.scan(admin=False, beside={"opt/jdk/jre/lib/rt.jar": make_jar(), "opt/jdk/jre/lib/ext/agent.jar": help_of_java,
                                   "opt/jdk/jre/lib/welcome.html": "qzvagent\n", "app/index.html": "qzvagent\n"})
    assert places(site.search("qzvagent")) == ["shop/app/index.html"]
    assert {"name": "", "why": pages.OF_JAVA, "number": 2, "of": "java"} in site.store().scripts_left_out


def test_a_page_that_cannot_be_read_is_told_of_and_one_that_is_too_large_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "PAGE_MAX_SIZE", 3000)
    packed = make_zip({"a.html": "whole\n", "broken.html": "qzvbroken\n" * 20, "huge.html": "x" * 3001})
    (tmp_path / "pages.zip").write_bytes(packed.replace(zlib.compress(b"qzvbroken\n" * 20)[2:-4], b"\xff" * len(zlib.compress(b"qzvbroken\n" * 20)[2:-4]))
                                         .replace(b"qzvbroken", b"qzvbrokem"))
    walker = archive.Walker(pages=lambda _: True)
    assert [item.location for item in walker.walk(tmp_path / "pages.zip") if item.kind == "page"] == ["pages.zip!/a.html"]
    told = dict(walker.skipped_pages)
    assert told.keys() == {"pages.zip!/broken.html", "pages.zip!/huge.html"} and "cannot be read" in told["pages.zip!/broken.html"]
    assert walker.warnings == []


def test_a_webjar_and_the_folder_beside_an_archive_are_received(site):
    webjar = make_jar("org.webjars", "qzvtable", "1.0", extra={"META-INF/resources/webjars/qzvtable/1.0/table.js": "function qzvTable() {}\n"})
    site.scan(beside={"static/index.html": "<html>qzvTable</html>\n"}, shop={"WEB-INF/lib/qzvtable-1.0.jar": webjar})
    assert places(site.search("qzvTable")) == [f"{AT}WEB-INF/lib/qzvtable-1.0.jar!/META-INF/resources/webjars/qzvtable/1.0/table.js",
                                               "shop/static/index.html"]


def test_no_search_among_the_configuration_files_finds_them(of_two):
    for kind, query in (("config", "showGreeting"), ("string", "greeting of the shop"), ("config", "text/html")):
        answer = of_two.search(query, kind=kind)
        assert (answer["found"], answer["hits"]) == (False, []), (kind, query)
    service, scan_id = of_two.server()
    listed = service.list_resources(scan_id)
    assert [each["resource"] for each in listed["resources"]] == ["application.properties"] and listed["scripts_and_pages"].startswith("7,")


INSTALLED = {
    "web/package.json": '{"name": "web", "dependencies": {"jquery": "3.4.1", "grid": "1.0.0", "other": "1.0.0"}}',
    "web/node_modules/jquery/package.json": '{"name": "jquery", "version": "3.4.1"}',
    "web/node_modules/jquery/dist/core.js": "function qzvcore() {}\n",
    "web/node_modules/grid/package.json": '{"name": "grid", "version": "1.0.0", "dependencies": {"jquery": "^3.0.0"}}',
    "web/node_modules/grid/grid.js": "function qzvgrid() {}\n",
    "web/node_modules/other/package.json": '{"name": "other", "version": "1.0.0"}',
    "web/node_modules/other/a.js": "function qzvother() {}\n", "web/node_modules/other/b.js": "function qzvother2() {}\n",
    "web/src/main.js": "import $ from 'jquery'; qzvcore();\n"}


def test_of_installed_packages_those_with_a_vulnerability_and_those_that_require_them(site):
    site.scan(beside=INSTALLED, admin=False)
    store = site.store()
    assert {at.removeprefix("shop/web/") for at in store.scripts if at.startswith("shop/web/")} == {
        "node_modules/jquery/dist/core.js", "node_modules/grid/grid.js", "src/main.js"}
    assert store.scripts_left_out == [{"name": "", "why": pages.INSTALLED, "number": 2, "of": "npm"}]


def test_a_search_of_the_libraries_says_how_many_installed_files_are_not_there(site):
    site.scan(beside=INSTALLED, admin=False)
    answer = site.search("qzvother", codesearch.LIBRARIES)
    assert (answer["found"], answer["complete"], answer["not_searched_total"]) == (False, False, 2)
    assert answer["not_searched"] == [{"why": pages.INSTALLED, "number": 2}]
    own = site.search("qzvcore")
    assert places(own) == ["shop/web/src/main.js"] and own["complete"]          # nothing of the application's own is missing


@pytest.mark.parametrize("room, kept", [
    # The one of the vulnerable library comes first, then the application's own, and a public one without a flaw last.
    (2500, ["jquery-3.4.1.min.js"]), (6000, ["jquery-3.4.1.min.js", "index.jsp", "app.js", "app.js"])])
def test_what_is_kept_first_where_there_is_no_room_for_all(site, monkeypatch, room, kept):
    monkeypatch.setattr(pages, "BESIDE_CODE_MAX", room)
    monkeypatch.setattr(pages, "OF_THE_STORE", 1 << 40)
    padding = "".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(400))      # does not get smaller when packed
    site.scan({"js/zz-large.js": f"var qzvlarge = '{padding}';\n"}, admin=False)
    store = site.store()
    names = [at.rpartition("/")[2] for at in store.scripts]
    assert "zz-large.js" not in names and names.count("jquery-3.4.1.min.js") == 1
    if room == 6000:
        assert sorted(names)[:4] == sorted(kept)
    answer = site.search("qzvlarge")
    assert not answer["found"] and not answer["complete"]
    assert {"place": f"{AT}js/zz-large.js", "why": pages.NO_ROOM} in answer["not_searched"]
    # Of a place that has all of its files the answer is whole, whatever is missing elsewhere.
    assert site.search("htmlPrefilter", f"{AT}js/lib")["complete"]


def test_without_java_the_scripts_take_no_more_than_the_delivery_does(site, monkeypatch):
    site.scan(java=False, admin=False)
    whole = sum(path.stat().st_size for path in (site.directory / "shop").rglob("*") if path.is_file())
    assert codestore._room_for_pages([site.directory / "shop"], site.out, False) == whole
    monkeypatch.setattr(pages, "ALL_MAX", 1000)
    assert codestore._room_for_pages([site.directory / "shop"], site.out, False) == 1000


def test_beside_java_the_scripts_take_a_twentieth_or_what_is_little_anyway(tmp_path, monkeypatch):
    monkeypatch.setattr(pages, "BESIDE_CODE_MAX", 1000)
    delivery, store = tmp_path / "delivery", tmp_path / "store"
    for folder in (delivery, store):
        folder.mkdir()
    (delivery / "a.war").write_bytes(b"x" * 50_000)
    (store / "scripts.zip").write_bytes(b"x" * 90_000)
    for rest, room in ((10_000, 1000), (40_000, 2000)):
        (store / "classes.zip").write_bytes(b"x" * rest)
        assert codestore._room_for_pages([delivery], store, True) == room
    (delivery / "a.war").write_bytes(b"x" * 700)
    assert codestore._room_for_pages([delivery], store, True) == 700


def of_npm(name, version, *locations, confidence="exact"):
    return {"purl": f"pkg:npm/{name}@{version}", "ecosystem": "npm", "name": name, "version": version, "confidence": confidence,
            "locations": list(locations)}


def of_maven(name, *locations, files=()):
    return {"purl": f"pkg:maven/g/{name}@1", "ecosystem": "maven", "name": f"g:{name}", "version": "1", "locations": list(locations),
            "files": list(files)}


WHOSE = {
    "components": [
        of_npm("flawed", "1.0.0", "d/js/flawed.js", "d/app.war!/WEB-INF/lib/both.jar!/flawed.js", "d/web/node_modules/flawed/package.json"),
        of_npm("sound", "1.0.0", "d/js/sound.js"),
        of_npm("sound", "2.0.0", "d/js/of-two-numbers.js"), of_npm("sound", "2.1.0", "d/js/of-two-numbers.js"),
        of_npm("one", "1.0.0", "d/js/of-two-names.js"), of_npm("two", "1.0.0", "d/js/of-two-names.js"),
        of_npm("said", "1.0.0", "d/js/said.js", "d/js/said-and-more.js", "d/js/said-and-bundled.js", "d/js/said-and-packed.js", confidence="declared"),
        of_npm("traced", "1.0.0", "d/js/traced.js", confidence="trace"),
        of_npm("asks", "1.0.0", "d/web/node_modules/asks/package.json"), of_npm("asks-not", "1.0.0", "d/web/node_modules/asks-not/package.json"),
        of_npm("within", "1.0.0", "d/web/node_modules/asks-not/node_modules/within/package.json"),
        of_npm("flawed", "2.0.0", "d/web/node_modules/has-its-own/node_modules/flawed/package.json"),
        of_npm("has-its-own", "1.0.0", "d/web/node_modules/has-its-own/package.json"),
        of_npm("linked", "1.0.0", "d/pn/node_modules/.pnpm/linked@1.0.0/node_modules/linked/package.json"),
        of_maven("flawed", "d/lib/flawed.jar", files=[{"sha1": "0" * 40}]), of_maven("planned", "d/pom.xml"),
        {"purl": "pkg:pypi/flawed-py@1", "ecosystem": "pypi", "name": "Flawed.Py", "version": "1", "locations": ["d/venv/lib/site-packages/flawed_py-1.dist-info"]},
        {"purl": "pkg:pypi/sound-py@1", "ecosystem": "pypi", "name": "sound-py", "version": "1", "locations": ["d/venv/lib/site-packages/sound_py-1.dist-info"]},
    ],
    "vulnerabilities": {"CVE-1": {"affects": dict.fromkeys(["pkg:npm/flawed@1.0.0", "pkg:maven/g/flawed@1", "pkg:maven/g/planned@1"])}},
    "candidates": {"CVE-2": {"affects": {"pkg:pypi/flawed-py@1": None}}},
    "unmatched_scripts": ["d/js/said-and-more.js"], "bundled_scripts": ["d/js/said-and-bundled.js"], "packed_scripts": {"d/js/said-and-packed.js": "00"},
    "scripts_without_version": [{"package": "@scope/unpinned", "locations": ["d/js/unpinned.js"]}]}
PUBLISHED = {"d/app.war!/WEB-INF/lib/both.jar": "pkg:maven/g/both@1", "d/app.war!/WEB-INF/lib/sound.jar": "pkg:maven/g/sound@1"}
REQUIRES = {"d/web/node_modules/asks": ["flawed", "x"], "d/web/node_modules/asks-not": ["x"], "d/web/node_modules/has-its-own": ["flawed"],
            "d/pn/node_modules/.pnpm/linked@1.0.0/node_modules/linked": ["flawed"]}
VULNERABLE, OWN, BESIDE, PUBLIC = pages.VULNERABLE, pages.OWN, pages.BESIDE_VULNERABLE, pages.PUBLIC


@pytest.mark.parametrize("at, rank, of", [
    ("d/js/app.js", OWN, None), ("d/js/flawed.js", VULNERABLE, "pkg:npm/flawed@1.0.0"), ("d/js/sound.js", PUBLIC, "pkg:npm/sound@1.0.0"),
    ("d/js/of-two-numbers.js", PUBLIC, "pkg:npm/sound@2.0.0"),      # the same file in both
    ("d/js/of-two-names.js", OWN, None),                            # two packages that somebody put into one file
    ("d/js/said.js", PUBLIC, "pkg:npm/said@1.0.0"), ("d/js/unpinned.js", PUBLIC, "pkg:npm/%40scope/unpinned"),
    # Where a library's name and number are, and more than the library: the application's own may be in it.
    ("d/js/said-and-more.js", OWN, None), ("d/js/said-and-bundled.js", OWN, None), ("d/js/said-and-packed.js", OWN, None), ("d/js/traced.js", OWN, None),
    # Installed packages: by the innermost, and by the copy that each gets.
    ("d/web/node_modules/flawed/a.js", VULNERABLE, "pkg:npm/flawed@1.0.0"), ("d/web/node_modules/asks/a.js", BESIDE, "pkg:npm/asks@1.0.0"),
    ("d/web/node_modules/asks-not/a.js", None, "pkg:npm/asks-not@1.0.0"),
    ("d/web/node_modules/asks-not/node_modules/within/a.js", None, "pkg:npm/within@1.0.0"),
    ("d/web/node_modules/has-its-own/a.js", None, "pkg:npm/has-its-own@1.0.0"),
    ("d/pn/node_modules/.pnpm/linked@1.0.0/node_modules/linked/a.js", BESIDE, "pkg:npm/linked@1.0.0"),
    ("d/web/node_modules/of-the-project/a.js", OWN, None),          # a link to a folder of the project
    ("d/venv/lib/site-packages/flawed_py/static/a.js", VULNERABLE, "pkg:pypi/flawed-py@1"),
    ("d/venv/lib/site-packages/sound_py/static/a.js", PUBLIC, "pkg:pypi/sound-py@1"), ("d/venv/lib/site-packages/of_the_project/a.js", OWN, None),
    ("d/lib/flawed.jar!/help/a.js", VULNERABLE, None), ("d/lib/flawed.jar!/inner.jar!/a.js", VULNERABLE, None),
    ("d/app.war!/WEB-INF/lib/both.jar!/flawed.js", VULNERABLE, "pkg:npm/flawed@1.0.0"),
    ("d/app.war!/WEB-INF/lib/both.jar!/calls-it.js", BESIDE, "pkg:maven/g/both@1"),
    ("d/app.war!/WEB-INF/lib/sound.jar!/a.js", PUBLIC, "pkg:maven/g/sound@1"), ("d/app.war!/WEB-INF/lib/own.jar!/a.js", OWN, None),
])
def test_whose_a_script_is_and_how_much_it_matters(at, rank, of):
    assert pages.Places(WHOSE, PUBLISHED, REQUIRES, {}).of(at) == (rank, of)


class Walked:
    def __init__(self, skipped=(), not_opened=(), runtime=0):
        self.skipped_pages, self.not_opened, self.skipped_runtime_pages = list(skipped), dict.fromkeys(not_opened, "archive"), runtime


@pytest.fixture
def keeper(tmp_path):
    return pages.Keeper(pages.Places(WHOSE, PUBLISHED, REQUIRES, {}), tmp_path / "scripts.zip")


def unpackable(seed, size=1000):
    return b"".join(hashlib.sha256(f"{seed}{i}".encode()).digest() for i in range(size // 32))


def test_a_second_file_of_a_path_is_not_kept_for_one_that_was_left_out(keeper):
    keeper.add("d/js/app.js", b"x" * (pages.PAGE_MAX_SIZE + 1))
    keeper.add("d/js/app.js", b"another one")
    assert not keeper.kept and [left["name"] for left in keeper.left_out] == ["d/js/app.js"]


def test_the_order_in_which_what_matters_less_is_left_out(keeper):
    order = ["d/js/flawed.js", "d/js/app.js", "d/js/examples/first.js", "d/web/node_modules/asks/a.js", "d/js/sound.js"]
    for at in sorted(order, reverse=True):
        keeper.add(at, unpackable(at))
    keeper.close(3 * 1500, Walked())
    assert set(keeper.kept) == set(order[:3])
    assert [(left["name"], left["why"], left.get("of")) for left in keeper.left_out] == [
        (order[3], pages.NO_ROOM, "pkg:npm/asks@1.0.0"), (order[4], pages.NO_ROOM, "pkg:npm/sound@1.0.0")]


def test_examples_and_documentation_come_after_the_rest_of_the_application(keeper):
    for at in ("d/docs/a.js", "d/js/z.js"):
        keeper.add(at, unpackable(at))
    keeper.close(1500, Walked())
    assert set(keeper.kept) == {"d/js/z.js"}


def test_a_content_that_is_there_already_takes_no_room(keeper):
    for number in range(4):
        keeper.add(f"d/js/{number}.js", unpackable("the same"))
    keeper.close(1000 + 4 * 350, Walked())
    assert len(keeper.kept) == 4 and keeper.left_out == []


def test_a_content_that_is_there_already_takes_no_room_where_others_have_to_go(keeper):
    for number in range(4):
        keeper.add(f"d/js/{number}.js", unpackable("the same"))
    keeper.add("d/js/sound.js", unpackable("another"))
    keeper.close(1000 + 4 * 350, Walked())
    assert sorted(keeper.kept) == [f"d/js/{number}.js" for number in range(4)] and [left["name"] for left in keeper.left_out] == ["d/js/sound.js"]


def test_a_second_file_of_the_same_path_is_a_gap_if_it_says_something_else(keeper):
    for data in (b"first();", b"first();", b"second();"):
        keeper.add("d/js/a.js", data)
    keeper.close(1 << 20, Walked())
    assert [left["name"] for left in keeper.left_out] == ["d/js/a.js"] and "says something else" in keeper.left_out[0]["why"]


def test_nothing_is_read_any_more_when_all_that_matters_as_much_fills_the_store(keeper, monkeypatch):
    monkeypatch.setattr(pages, "ALL_MAX", 1200)
    keeper.add("d/js/a.js", unpackable("a", 2000))
    assert keeper.wants("d/js/flawed.js") and not keeper.wants("d/js/b.js") and not keeper.wants("d/js/sound.js")
    assert [left["name"] for left in keeper.left_out] == ["d/js/b.js", "d/js/sound.js"]


def test_what_the_walk_did_not_read_is_accounted_for(keeper):
    keeper.add("d/js/a.js", b"a();")
    keeper.close(1 << 20, Walked([("d/js/sound.js", "a reason")], ["d/lib/broken.jar"], runtime=3))
    assert keeper.left_out == [
        {"name": "d/js/sound.js", "why": "a reason", "of": "pkg:npm/sound@1.0.0"}, {"name": "d/lib/broken.jar", "why": pages.NOT_OPENED},
        {"name": "", "why": pages.OF_JAVA, "number": 3, "of": "java"}]


def test_of_very_many_that_are_left_out_only_so_many_are_named(keeper, monkeypatch):
    monkeypatch.setattr(pages, "NAMES_LEFT_OUT", 2)
    keeper.close(1 << 20, Walked([(f"d/js/{number}.js", "a reason") for number in range(5)] + [("d/js/sound.js", "a reason")]))
    assert keeper.left_out == [{"name": "d/js/0.js", "why": "a reason"}, {"name": "d/js/1.js", "why": "a reason"},
                               {"name": "", "why": "a reason", "number": 3}, {"name": "", "why": "a reason", "number": 1, "of": "several"}]


def test_how_many_are_left_out_without_a_name_is_not_lost_where_there_are_very_many(keeper, monkeypatch):
    monkeypatch.setattr(pages, "NAMES_LEFT_OUT", 1)
    for number in range(4):
        assert not keeper.wants(f"d/web/node_modules/asks-not/{number}.js")
    keeper.close(1 << 20, Walked([("d/js/0.js", "a reason"), ("d/js/1.js", "a reason")], runtime=25))
    assert keeper.left_out[1:] == [{"name": "", "why": why, "number": number, **({"of": "several"} if of else {})} for why, number, of in (
        ("a reason", 1, False), (pages.OF_JAVA, 25, True), (pages.INSTALLED, 4, True))]


def test_a_place_is_a_file_a_folder_or_an_archive_and_not_the_beginning_of_a_name():
    assert all(pages.within("d/a.war!/js/x.js", place) for place in ("d", "d/a.war", "d/a.war!/js", "d/a.war!/js/x.js"))
    assert not any(pages.within("d/a.war!/js/x.js", place) for place in ("d/a", "d/a.war!/j", "d/a.war!/js/x"))


def test_the_lines_of_a_script_are_those_that_read_resource_counts():
    """A separator that only Unicode takes for the end of a line stands within one in a script."""
    text = "a = '\u2028';\r\nb();\x0cc();\rd();\n"
    lines = pages.LineStarts(text)
    assert [lines.place(text.index(call)) for call in ("a", "b()", "c()", "d()")] == [
        {"line": 1, "character": 0}, {"line": 2, "character": 0}, {"line": 2, "character": 5}, {"line": 3, "character": 0}]
    assert lines.line(1) == "a = '\u2028';" and lines.around(2, 5, 2) == "b();\x0cc();"


REFERRING = {
    "d/one.html": '<script src="js/lib/a.js"></script>\n<script\n src="../js/lib/a.js?v=1"></script>', "d/two.jsp": '<script src="<%=path%>/js/lib/a.js">',
    "d/tag.jsp": '<script src="<c:url value=\'/js/lib/b.js\'/>"></script>', "d/other.html": '<script src="other/a.js"></script><script src="a.js">',
    "d/docs/early.html": '<script src="b.js">', "d/js/lib/a.js": "", "d/js/lib/b.js": "", "d/js/old/a.js": ""}


@pytest.mark.parametrize("script, found", [
    ("d/js/lib/a.js", [("d/one.html", 1), ("d/one.html", 3), ("d/two.jsp", 1)]),        # not by a name that another has as well
    ("d/js/lib/b.js", [("d/tag.jsp", 1), ("d/docs/early.html", 1)]), ("d/js/old/a.js", [])])
def test_which_pages_refer_to_a_script(script, found):
    assert pages.References(REFERRING, REFERRING.__getitem__).to(script) == found


def test_a_script_that_is_too_large_is_told_of(site, monkeypatch):
    monkeypatch.setattr(archive, "PAGE_MAX_SIZE", 3000)
    monkeypatch.setattr(pages, "PAGE_MAX_SIZE", 3000)
    site.scan({"js/huge.js": "var a = 1;\n" * 400}, admin=False)
    answer = site.search("var a")
    assert (answer["found"], answer["complete"]) == (False, False)
    [gap] = answer["not_searched"]
    assert gap["place"] == f"{AT}js/huge.js" and "larger than" in gap["why"]
    # To read it is refused with that, and to read something else is not.
    assert codesearch.files_meant(site.store(), "huge.js") == ([], [(gap["place"], gap["why"])])
    assert codesearch.files_meant(site.store(), "other.js") == ([], [])
    service, scan_id = site.server()
    assert f"{gap['place']} ({gap['why']}), but the contents were not kept" in refused(service, scan_id, "huge.js")


def test_an_archive_that_cannot_be_opened_may_have_some(site):
    site.scan({"WEB-INF/lib/broken.jar": b"PK\x03\x04 and nothing else"}, admin=False)
    answer = site.search("nosuchtext")
    assert not answer["complete"] and pages.NOT_OPENED in {gap["why"] for gap in answer["not_searched"]}
    of_libraries = site.search("nosuchtext", codesearch.LIBRARIES)      # it may be a public one
    assert pages.NOT_OPENED in {gap["why"] for gap in of_libraries["not_searched"]}


@pytest.mark.parametrize("name, is_whole", [
    ("shop/shop-1.0.war!/js/huge.js", False), ("shop/shop-1.0.war", False), ("", False),      # in it, around it, somewhere
    ("shop/shop-1.0.war!/views/huge.js", True), ("shop/admin.war", True)])
def test_a_search_of_a_place_is_whole_unless_what_is_missing_may_be_there(of_two, name, is_whole):
    store = of_two.store()
    store.scripts_left_out = [{"name": name, "why": "a reason"}]
    assert codesearch.search(store, "script", "showTotal", f"{AT}js", "full").complete == is_whole


def test_a_large_configuration_file_is_searched_and_one_that_is_too_large_is_a_gap(site, monkeypatch):
    line = "acme.filler=" + "x" * 1000 + "\n"
    monkeypatch.setattr(codestore, "RESOURCE_MAX", 3 << 20)
    site.scan({"WEB-INF/classes/large.properties": line * 1500 + "acme.last=qzvend\n",
               "WEB-INF/classes/too-large.properties": line * 3500 + "acme.last=qzvend\n"}, admin=False)
    answer = site.search("qzvend", kind="config")
    assert [(hit["resource"], hit["line"]) for hit in answer["hits"]] == [("large.properties", 1501)] and not answer["complete"]
    assert answer["not_searched"] == [{"unit": "shop/shop-1.0.war", "why": f"larger than {3 << 20} bytes, not read",
                                       "names": ["shop/shop-1.0.war!/WEB-INF/classes/too-large.properties"]}]
    named = site.search("too-large.properties", kind="file")        # that it is there is known all the same
    assert named["found"] and named["complete"]


@pytest.mark.parametrize("name", ["settings.json", "settings.properties", "caf\udc80.properties"])
@pytest.mark.parametrize("is_unpacked", [False, True])
def test_a_configuration_file_that_is_too_large_is_told_of_once_and_why(site, monkeypatch, name, is_unpacked):
    """The scan reads no .json, so that it has none on record that it did not read."""
    monkeypatch.setattr(codestore, "RESOURCE_MAX", 2 << 20)
    data = b"acme.filler=" + b"x" * (3 << 20)
    if is_unpacked:
        try:
            site.scan({}, admin=False, beside={"app/WEB-INF/classes/com/acme/Shop.class": SHOP["WEB-INF/classes/com/acme/web/Entry.class"],
                                               f"app/WEB-INF/classes/{name}": data})
        except (OSError, UnicodeError):
            pytest.skip("no such names here")
    elif name.isascii():
        site.scan({f"WEB-INF/classes/{name}": data}, admin=False)
    else:
        pytest.skip("a zip has no such names")
    answer = site.search("qzvend", kind="config")
    assert not answer["complete"] and [gap["why"] for gap in answer["not_searched"]] == [f"larger than {2 << 20} bytes, not read"]


@pytest.mark.parametrize("where", ["WEB-INF/classes/{}.properties", "WEB-INF/lib/own.jar!/{}.properties"])
def test_all_large_configuration_files_of_a_store_have_a_limit_and_the_small_ones_theirs(site, monkeypatch, where):
    """Three of 1.5 MB where 4 MB are the limit: each that was not kept is told of once, and none that was."""
    monkeypatch.setattr(codestore, "LARGE_MAX", 4_000_000)
    monkeypatch.setattr(codestore, "CONFIG_MAX", 1_100_000)
    folder, _, name = where.rpartition("!/")
    files = {name.format(f"large{number}"): "acme.filler=" + "x" * 1_500_000 + "\nacme.last=qzvend\n" for number in range(3)}
    files[name.format("small")] = "acme.small=qzvend\n"
    jar = make_zip({"com/acme/Own.class": make_class("com/acme/Own"), **files})
    site.scan({folder: jar} if folder else files, admin=False)
    answer = site.search("qzvend", kind="config")
    assert len(answer["hits"]) == 3 and not answer["complete"], answer
    [gap] = answer["not_searched"]
    assert "reached" in gap["why"] and "number" not in gap


def test_a_configuration_file_is_masked_once_for_all_of_its_pages(site, monkeypatch):
    site.scan(admin=False, beside={"conf/one.properties": "".join(f"acme.key{number}=qzvvalue{number}\n" for number in range(900)),
                                   "conf/two.properties": "acme.other=qzvother\n"})
    masked = []
    mask = masking.Masker.mask_resource_lines
    monkeypatch.setattr(masking.Masker, "mask_resource_lines", lambda self, path, text: masked.append(path) or mask(self, path, text))
    service, scan_id = site.server("masked")
    [one, two] = [resource["resource"] for resource in service.list_resources(scan_id)["resources"] if resource["unit"] == "conf"]
    first, later = service.read_resource(scan_id, one), service.read_resource(scan_id, one, line=500)
    assert len(masked) == 1 and first["content"] != later["content"]
    other = service.read_resource(scan_id, two)
    assert len(masked) == 2 and other["content"] not in (first["content"], later["content"])
    assert "qzv" not in json.dumps([first, later, other])


def test_large_configuration_files_take_no_room_from_the_small_ones(site, monkeypatch):
    monkeypatch.setattr(codestore, "CONFIG_MAX", 1_000_000)
    site.scan(admin=False, beside={"conf/a-large.properties": "acme.filler=" + "x" * 1_500_000 + "\nacme.last=qzvend\n", "conf/small.properties": "a=qzvend\n"})
    answer = site.search("qzvend", kind="config")
    assert len(answer["hits"]) == 2 and answer["complete"]


# ---- stores of older versions, and damaged ones ----

def older(site, format_number=3):
    path = site.out / "code" / "index.json"
    index = json.loads(path.read_text("utf-8"))
    index["format"] = format_number
    del index["scripts"], index["scripts_left_out"]
    path.write_text(json.dumps(index), "utf-8")
    (site.out / "code" / "scripts.zip").unlink()
    return site


@pytest.mark.parametrize("access", ["masked", "library"])
def test_at_lower_access_it_is_not_told_that_a_store_has_no_scripts(scanned, access):
    service, scan_id = older(scanned).server(access)
    told = []
    for name in ("js/app.js", "js/app.zzz"):
        with pytest.raises(Refused) as caught:
            service.read_resource(scan_id, name)
        told.append(str(caught.value).replace(name, ""))
    assert told[0] == told[1] and "script" not in told[0]


def test_a_store_of_an_older_version_is_read_and_says_that_it_has_no_scripts(scanned):
    asked = [("call", "org.vulnlib.Parser#parse"), ("config", "acme.greeting"), ("file", "application.properties"), ("class", "Entry")]
    def answers():
        return [{**scanned.search(query, kind=kind), "scan_id": ""} for kind, query in asked]
    before = answers()
    older(scanned)
    after = answers()
    for (kind, _), was, now in zip(asked, before, after):
        if kind in ("config", "file"):      # of an older store these say that it has not the names of all files, nor all settings
            assert was.pop("complete") and not now.pop("complete")
            assert "new scan with --keep-code" in str(now.pop("not_searched"))
        assert now == was and was["found"]
    with pytest.raises((Refused, codesearch.SearchRefused), match="new scan with --keep-code"):
        scanned.search("showGreeting")
    service, scan_id = scanned.server()
    with pytest.raises((Refused, codesearch.SearchRefused), match="new scan with --keep-code"):
        service.list_resources(scan_id, kind="script")
    with pytest.raises((Refused, ReviewError), match="new scan with --keep-code"):
        scanned.review([{"resource": f"{AT}js/app.js", "line": 2, "text": "function showGreeting(name)"}])
    with pytest.raises(Refused, match="new scan with --keep-code"):
        service.read_resource(scan_id, "js/app.js")
    with pytest.raises(Refused, match="is not in this scan's code store"):
        service.read_resource(scan_id, "other.properties")
    assert "scripts" not in service.get_vulnerability(scan_id, CVE)["affects"][0]


@pytest.mark.parametrize("unopened", [b"7z\xbc\xaf\x27\x1cjunk", None])
def test_a_store_that_does_not_tell_of_archives_leaves_a_gap_among_the_scripts(site, unopened):
    """What was not opened may have had a page in it."""
    site.scan(beside={"parts.7z": unopened} if unopened else {"notes.txt": "nothing"})
    path = site.out / "code" / "index.json"
    path.write_text(json.dumps({**json.loads(path.read_text("utf-8")), "format": 4}), "utf-8")
    answer = site.search("nowhereAtAll")
    assert not answer["found"] and answer["complete"] == (not unopened)
    assert ("older version" in json.dumps(answer.get("not_searched", ()))) == bool(unopened)


def test_what_one_script_has_is_known_whatever_a_store_does_not_tell_of_archives(site):
    site.scan(beside={"parts.7z": b"7z\xbc\xaf\x27\x1cjunk"})
    path = site.out / "code" / "index.json"
    path.write_text(json.dumps({**json.loads(path.read_text("utf-8")), "format": 4}), "utf-8")
    assert site.search("nowhereAtAll", unit=f"{AT}js/app.js")["complete"] and not site.search("nowhereAtAll")["complete"]


def test_of_two_scripts_of_one_path_the_one_that_an_unpacked_archive_has_is_kept(site):
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as archive, pytest.warns(UserWarning, match="Duplicate name"):
        for word in ("earlierOne", "laterOne"):
            archive.writestr("js/twice.js", f"function {word}() {{ return 1; }}\n")
    site.scan(beside={"pages.zip": packed.getvalue()})
    assert site.search("laterOne")["found"] and not site.search("earlierOne")["found"]


@pytest.mark.parametrize("damage", [
    lambda index: index.pop("scripts"), lambda index: index.pop("scripts_left_out"), lambda index: index["scripts"].popitem(),
    lambda index: index["scripts"].update(x={"content": "0" * 32, "size": 1}), lambda index: index["scripts"].update(x={"content": 1, "size": 1}),
    lambda index: index["scripts_left_out"].append({"name": 1, "why": ""})])
def test_a_damaged_list_of_scripts_is_refused(scanned, damage):
    path = scanned.out / "code" / "index.json"
    index = json.loads(path.read_text("utf-8"))
    damage(index)
    path.write_text(json.dumps(index), "utf-8")
    with pytest.raises(Refused, match="damaged"):
        scanned.search("showGreeting")


# ---- searching ----

def test_a_hit_has_its_place_and_what_is_around_it(of_two):
    answer = of_two.search("htmlPrefilter", codesearch.LIBRARIES)
    [hit] = answer["hits"]
    line = LIBRARY.decode().split("\n")[1]
    at = line.index("htmlPrefilter")
    assert hit == {"resource": f"{AT}js/lib/jquery-3.4.1.min.js", "line": 2, "character": at, "of": JQUERY,
                   "text": line[at - 200:at + len("htmlPrefilter") + 200]}
    assert answer["found"] and answer["complete"]


def test_several_hits_in_one_line_are_told_one_by_one_and_paged(of_two):
    unit = f"{AT}js/lib/jquery-3.4.1.min.js"
    first, second = (of_two.search("e.y=2;", unit, offset=offset, limit=2) for offset in (0, 2))
    assert first["total"] == 200 and len(first["hits"]) == len(second["hits"]) == 2
    at = [hit["character"] for hit in (*first["hits"], *second["hits"])]
    assert at == [at[0] + 6 * i for i in range(4)]


def test_the_application_s_own_and_the_libraries_are_searched_apart(of_two):
    own = of_two.search("function")
    assert {hit["resource"] for hit in own["hits"]} == {f"{AT}js/app.js", f"{AT}WEB-INF/classes/js/app.js", "shop/admin.war!/js/app.js"}
    assert any("libraries" in note for note in own["notes"])
    assert set(places(of_two.search("function", codesearch.LIBRARIES))) == {
        f"{AT}js/lib/jquery-3.4.1.min.js", f"{AT}WEB-INF/lib/vulnlib-1.0.0.jar!/META-INF/resources/help/viewer.js"}


@pytest.mark.parametrize("unit, found", [
    (f"{AT}js/app.js", [f"{AT}js/app.js"]), ("shop/admin.war", ["shop/admin.war!/js/app.js"]), ("admin.war!/", ["shop/admin.war!/js/app.js"]),
    (f"{AT}js", [f"{AT}js/app.js"]), (f"{AT}WEB-INF", []), ("classes/js/app.js", [])])
def test_a_search_of_one_place(of_two, unit, found):
    answer = of_two.search("showGreeting(name)", unit)
    assert places(answer) == found and answer["complete"]


@pytest.mark.parametrize("unit, told", [("js/app.js", "is the name of 3"), ("js/nosuch.js", "is not a place"), ("pp.js", "is not a place")])
def test_a_place_that_is_none_or_several_is_refused(of_two, unit, told):
    with pytest.raises((Refused, codesearch.SearchRefused), match=told):
        of_two.search("showGreeting", unit)


@pytest.mark.parametrize("query, found", [
    ("$('#greeting').html(", True), ('$( "#greeting" ).HTML(', True), ("$('#greeting').html ( '<b>'", True), ("$('#Greeting')\u00a0.html(", True),
    ("$('greeting').html(", False), ("function showgreeting", True), ("functionshowGreeting", False),
    ("show Greeting(", False)])
def test_what_differs_in_capital_letters_spaces_and_quotes_only_is_told_as_such(of_two, query, found):
    answer = of_two.search(query, f"{AT}js/app.js")
    assert answer["found"] == found
    exact = query in APP
    assert any("differ from it" in note for note in answer.get("notes", ())) == (found and not exact)


def test_a_query_is_a_text_and_no_pattern(of_two):
    assert not of_two.search("show.*")["found"] and any("not as a pattern" in note for note in of_two.search("show*")["notes"])
    with pytest.raises((Refused, codesearch.SearchRefused), match="within one line"):
        of_two.search("function\nshow")


def test_a_search_with_too_many_hits_is_not_whole(of_two, monkeypatch):
    monkeypatch.setattr(codesearch, "HITS_LISTED", 50)
    answer = of_two.search("e.x=1;", codesearch.LIBRARIES)
    assert answer["total"] == 50 and not answer["complete"]
    assert [gap["why"][:30] for gap in answer["not_searched"]] == ["the search was stopped after 50"[:30]] and answer["not_searched_total"] == 1
    monkeypatch.setattr(codesearch, "HITS_LISTED", 200)
    assert of_two.search("e.x=1;", codesearch.LIBRARIES)["complete"]        # there are just as many


def test_a_search_with_more_files_of_one_content_than_hits_are_listed_finds_something(site, monkeypatch):
    site.scan({f"js/{number}/same.js": "openLedger();\n" for number in range(5)}, admin=False)
    monkeypatch.setattr(codesearch, "HITS_LISTED", 3)
    answer = site.search("openLedger")
    assert (answer["found"], answer["complete"], answer["total"]) == (True, False, 3) and answer["not_searched_total"] == 1


def test_a_script_that_can_no_longer_be_read_at_the_second_look_is_a_gap(of_two, monkeypatch):
    """What is looked for in another writing is looked for in the same texts, which may not be held any more."""
    store, real, asked = of_two.store(), codestore.CodeStore.page_text, []

    def once(self, location, reader=None):
        asked.append(location)
        if asked.count(location) > 1:
            raise codestore.StoreError("gone")
        return real(self, location, reader)
    monkeypatch.setattr(codestore.CodeStore, "page_text", once)
    answer = codesearch.search(store, "script", "SHOWGREETING", f"{AT}js", "full")
    assert not answer.found and dict(answer.gaps) == {(f"{AT}js/{name}", "scripts and pages that cannot be read"): 1
                                                      for name in ("app.js", "lib/jquery-3.4.1.min.js")}


def test_a_script_that_cannot_be_read_is_one_gap_though_it_is_looked_for_twice(of_two, monkeypatch):
    def broken(self, location, reader=None):
        raise codestore.StoreError("damaged")
    monkeypatch.setattr(codestore.CodeStore, "page_text", broken)
    answer = codesearch.search(of_two.store(), "script", "SHOWGREETING", f"{AT}js/app.js", "full")
    assert not answer.found and dict(answer.gaps) == {(f"{AT}js/app.js", "scripts and pages that cannot be read"): 1}


def test_spaces_around_a_query_count_in_a_script(site):
    site.scan({"js/a.js": "a in b;\njoin(c);\n"}, admin=False)
    at = f"{AT}js/a.js"
    assert [(hit["line"], hit["character"]) for hit in site.search(" in ", at)["hits"]] == [(1, 1)]
    assert "notes" not in site.search(" in ", at) and "nothing has the query exactly" in site.search(" join ", at)["notes"][0]
    for query in ("in\n", "\nin"):
        with pytest.raises((Refused, codesearch.SearchRefused), match="within one line"):
            site.search(query)


@pytest.mark.parametrize("head, encoding, is_known", [
    ('<%@ page pageEncoding="GBK" %>\n', "gbk", True), ('<meta charset="gb2312">\n', "gb18030", True), ("<html>\n", "gbk", False), ("<html>\n", "utf-8", True),
    ('<?xml version="1.0" encoding="GBK"?>\n', "gbk", True), ('<#ftl encoding="GBK">\n', "gbk", True),
    # What a script does with other files is not what it is written in, and what was read as ASCII is not in one of those.
    ("function toText(data, encoding = 'gbk') {}\n", "gbk", False), ('<meta charset="utf-16"> \n', "gbk", False), ('<meta charset="utf-16">\n', "gbk", False),
    ('<meta charset="unicode_escape">\n', "gbk", False), ('<meta charset="base64">\n', "gbk", False)])
def test_a_page_in_another_encoding(site, head, encoding, is_known):
    site.scan({"views/old.jsp": (head + "<p>欢迎光临本店</p><p>qzvmark</p>\n").encode(encoding)}, admin=False)
    answer = site.search("欢迎光临")
    assert (answer["found"], answer["complete"]) == (is_known, is_known)
    service, scan_id = site.server()
    assert ("encoding" in service.read_resource(scan_id, f"{AT}views/old.jsp")) != is_known
    plain = site.search("qzvmark")
    assert plain["found"] and plain["complete"]         # what is ASCII is read either way


@pytest.mark.parametrize("data, doubt", [("start();".encode("utf-16-le"), ""), ("start();".encode("utf-16-be"), ""),
                                         ("start();".encode("utf-32-le"), "all"), (b"\0" * 1024, "all"), (b"start();\0\0\0\0", "all")])
def test_what_has_a_zero_among_its_letters_is_not_read_as_a_text(data, doubt):
    assert codestore.page_decoded(data)[1] == codestore.decoded(data, "a.properties")[1] == doubt


def test_a_page_that_says_gb2312_has_letters_that_only_the_larger_one_has(site):
    site.scan({"views/old.jsp": '<meta charset="gb2312">\n<p>经办人朱镕喆</p>\n'.encode("gb18030")}, admin=False)
    assert site.search("朱镕喆")["complete"] and places(site.search("朱镕喆")) == [f"{AT}views/old.jsp"]


def test_the_texts_of_scripts_that_are_held_have_a_limit(of_two, monkeypatch):
    monkeypatch.setattr(codestore, "PAGES_IN_MEMORY", len(LIBRARY) + 100)
    store = of_two.store()
    texts = {at: store.page_text(at)[0] for at in store.scripts}
    assert sum(len(text) for text, _ in store._pages.values()) <= len(LIBRARY) + 100
    assert {at: store.page_text(at)[0] for at in store.scripts} == texts


# ---- reading and listing ----

def test_a_script_is_read_from_a_line_and_a_character_on(of_two):
    service, scan_id = of_two.server()
    at = f"{AT}js/lib/jquery-3.4.1.min.js"
    hit = of_two.search("htmlPrefilter", at)["hits"][0]
    answer = service.read_resource(scan_id, at, line=hit["line"], character=hit["character"])
    assert "htmlPrefilter:function(e)" in answer["content"] and (answer["of"], answer["total_lines"]) == (JQUERY, 2)
    assert service.read_resource(scan_id, "WEB-INF/classes/js/app.js")["resource"] == f"{AT}WEB-INF/classes/js/app.js"
    assert "server.port" in service.read_resource(scan_id, "application.properties")["content"]
    with pytest.raises(Refused, match="is in 3 places"):
        service.read_resource(scan_id, "js/app.js")
    with pytest.raises(Refused):
        service.read_resource(scan_id, "js/nosuch.js")


def test_the_scripts_are_listed_with_the_application_s_own_first(site):
    site.scan(beside=INSTALLED)
    service, scan_id = site.server()
    first = service.list_resources(scan_id, kind="script", limit=3)
    rest = service.list_resources(scan_id, kind="script", offset=3, limit=100)
    listed = [*first["resources"], *rest["resources"]]
    assert first["total"] == len(listed) == len(site.store().scripts)
    assert ["of" in each for each in listed] == sorted("of" in each for each in listed)
    assert {"resource": f"{AT}js/app.js", "size": len(APP)} in listed and first["not_in_the_code_store"] == {pages.INSTALLED: 2}
    with pytest.raises(Refused, match="kind is 'script'"):
        service.list_resources(scan_id, kind="config")


@pytest.mark.parametrize("text, named", [
    ('<script src=\n  "js/a.js">', ["js/a.js"]), ("<script src = 'js/a.js'>", ["js/a.js"]), ("<script src=js/a.js defer>", ["js/a.js"]),
    ("<script src=js/a.js></script>b.js", ["js/a.js"]), ("<script SRC=\"js/a.min.js?v=1.2#x\">", ["js/a.min.js"]), ('src="js/a.js"', ["js/a.js"]),
    ('<img src="logo.png" alt="a.js">', []), ('<img data-src="a.js">', []), ('<img src="logo.png" title=\'see a.js\'>', []),
    ('<b xsrc="a.js" x-src="a.js" x:src="a.js">', []), ('if (script.src == "a.js")', []),
    ('<script th:src="@{/js/a.js}">', ["/js/a.js"]), ('<script data-th-src="@{/js/a.js}">', ["/js/a.js"]), ('<script :src="\'/js/a.js\'">', ["/js/a.js"]),
    ('<script v-bind:src="\'/js/a.js\'">', ["/js/a.js"]), ('<script src="<c:url value="/js/a.js"/>">', ["/js/a.js"]),
    ('<script src="<%=request.getAttribute("x")%>/js/a.js">', ["/js/a.js"]), ('<script src="${f("x > y")}/js/a.js">', ["/js/a.js"]),
    ('<script src="#springUrl("/js/a.js")">', ["/js/a.js"]), ('<script src="[@spring.url "/js/a.js" /]">', ["/js/a.js"]),
    ('<script src="<@spring.url "/js/a.js"/>">', ["/js/a.js"]), ('<script src="{{ url("x", "js/a.js") }}">', ["js/a.js"]),
    ('<script src=<%=root + "x"%>/js/a.js>', ["/js/a.js"]), ('tag.src = root + "/js/a.js"; load("b.js");', ["/js/a.js"]),
    ('tag.src = root\nload("b.js")', []), ('w("<script src=\\"" + root + "/js/a.js\\"></script> b.js")', ["/js/a.js"]),
    ("w('<script src=\"' + root + '/js/a.js\"></script> b.js')", ["/js/a.js"]), ('<script src="https://cdn.example.org/a.js">', []),
    ('<script src="//cdn.example.org/a.js">', []), ('tag.src = "//cdn.example.org/a.js"', []), ('<script src="${root}//js/a.js">', ["//js/a.js"]),
    ('<script src="' + "x" * 600 + ' a.js">', []), ('<script src="js/a.json">', []), ('<script src="js/a.js', [])])
def test_what_is_a_source_and_where_it_ends(text, named):
    assert [path for _, path in pages.sources(text)] == named


@pytest.mark.parametrize("page, script, is_meant", [
    ("d/shop.war!/x.html", "d/shop.war!/js/a.js", True), ("d/admin.war!/x.html", "d/shop.war!/js/a.js", False),
    ("d/shop.war!/x.html", "d/shop.war!/WEB-INF/lib/ui.jar!/META-INF/resources/js/a.js", True),
    ("d/shop.war!/WEB-INF/lib/ui.jar!/META-INF/resources/x.html", "d/shop.war!/js/a.js", True),
    ("d/shop.war!/WEB-INF/lib/ui.jar!/x.html", "d/shop.war!/WEB-INF/lib/more.jar!/js/a.js", True),
    ("d/all.ear!/admin.war!/x.html", "d/all.ear!/shop.war!/js/a.js", False), ("d/one.jar!/x.html", "d/other.jar!/js/a.js", False),
    ("d/shop/x.html", "d/shop/WEB-INF/lib/ui.jar!/js/a.js", True), ("d/x.html", "d/shop.war!/js/a.js", False)])
def test_a_page_refers_to_a_script_of_its_own_application(page, script, is_meant):
    texts = {page: '<script src="js/a.js"></script>', script: ""}
    assert pages.References(texts, texts.__getitem__).to(script) == ([(page, 1)] if is_meant else [])


def test_a_page_refers_to_the_script_that_lies_where_it_says():
    texts = {"d/admin/x.html": '<script src="js/a.js"></script>', "d/admin/js/a.js": "", "d/shop/js/a.js": "", "d/shop/x.html": '<script src="js/a.js">'}
    refer = pages.References(texts, texts.__getitem__)
    assert {at: refer.to(at) for at in texts if at.endswith("a.js")} == {"d/admin/js/a.js": [("d/admin/x.html", 1)], "d/shop/js/a.js": [("d/shop/x.html", 1)]}
    left_out = texts.pop("d/admin/js/a.js", None) is not None and ["d/admin/js/a.js"]
    assert pages.References(texts, texts.__getitem__, left_out).to("d/shop/js/a.js") == [("d/shop/x.html", 1)]


def test_a_page_does_not_refer_to_the_script_of_another_application_where_its_own_was_not_kept(site, monkeypatch):
    monkeypatch.setattr(pages, "PAGE_MAX_SIZE", 3000)
    site.scan({"js/a.js": "own();\n", "index.jsp": None}, {"js/a.js": "x" * 4000, "index.html": '<script src="js/a.js"></script>'})
    assert site.store().script_references().to(f"{AT}js/a.js") == []


def test_a_vulnerability_names_the_script_and_the_pages_that_refer_to_it(of_two):
    service, scan_id = of_two.server()
    [affected] = service.get_vulnerability(scan_id, CVE)["affects"]
    at = f"{AT}js/lib/jquery-3.4.1.min.js"
    assert affected["scripts"]["in_the_code_store"] == [at]
    assert affected["scripts"]["static_references"] == [{"script": at, "resource": f"{AT}index.jsp", "line": 3}]
    assert "does not mean" in affected["scripts"]["meaning"].replace("\n", " ")
    queued = {entry["component"]: entry for entry in service.review_queue(scan_id)["queue"]}
    assert queued[JQUERY]["scripts"]["static_references"][0]["resource"] == f"{AT}index.jsp" and "scripts" not in queued[VULNLIB]


def test_the_scripts_of_a_jar_are_its_component_s_where_it_has_no_classes(site):
    """Of a library in Java the scripts in its jar are not what its advisory is about, as a rule."""
    script = {"META-INF/resources/webjars/qzv/1.0/qzv.js": "qzv();\n"}
    site.scan({"WEB-INF/lib/webjar.jar": make_zip(script), "WEB-INF/lib/own.jar": make_zip({"com/acme/Own.class": make_class("com/acme/Own"), **script})},
              admin=False)
    store = site.store()
    places = {name: f"{AT}WEB-INF/lib/{name}.jar" for name in ("webjar", "own")}
    assert all(store.scripts_in(at) for at in places.values())
    assert {name: pages.of_component({"ecosystem": "maven", "locations": [at]}, store) for name, at in places.items()} \
        == {"webjar": [places["webjar"]], "own": []}


def test_how_many_places_and_pages_are_not_shown_is_told(site, monkeypatch):
    monkeypatch.setattr(mcp_server, "SCRIPTS_SHOWN", 2)
    pages_of_it = {f"p{number}.html": '<script src="js/lib/jquery-3.4.1.min.js"></script>\n' for number in range(4)}
    site.scan({"js/a/jquery.min.js": LIBRARY, "js/b/jquery.min.js": LIBRARY, **pages_of_it}, admin=False)
    service, scan_id = site.server()
    [affected] = service.get_vulnerability(scan_id, CVE)["affects"]
    told = affected["scripts"]
    assert (len(told["in_the_code_store"]), told["places_not_shown"]) == (2, 1)
    assert (len(told["static_references"]), told["static_references_not_shown"]) == (2, 3)      # index.jsp has the fifth


def test_a_vulnerable_script_that_was_not_kept_is_said_not_to_be_there(site, monkeypatch):
    monkeypatch.setattr(pages, "PAGE_MAX_SIZE", 2000)
    site.scan(admin=False)
    service, scan_id = site.server()
    [affected] = service.get_vulnerability(scan_id, CVE)["affects"]
    [missing] = affected["scripts"]["not_in_the_code_store"]
    assert missing["resource"] == f"{AT}js/lib/jquery-3.4.1.min.js" and "larger than" in missing["why"]


@pytest.mark.parametrize("written, script, is_meant", [
    ("js/a.js", "w.war!/js/a.js", True), ("../js/a.js", "w.war!/js/a.js", True), ("/shop/js/a.js", "w.war!/js/a.js", False),
    ("/js/a.js?v=3", "w.war!/js/a.js", True), ("a.js", "w.war!/js/a.js", False), ("${ctx}/js/a.js", "w.war!/js/a.js", True),
    ("<c:url value='/js/a.js'/>", "w.war!/js/a.js", True), ("<%=root%>/js/a.js", "w.war!/js/a.js", True), ("JS/A.js", "w.war!/js/a.js", True)])
def test_which_script_a_page_can_only_mean(written, script, is_meant):
    texts = {"w.war!/x.jsp": f'<html>\n<script type="text/javascript" src="{written}"></script>', script: "", "v.war!/lib/a.js": ""}
    assert pages.References(texts, texts.__getitem__).to(script) == ([("w.war!/x.jsp", 2)] if is_meant else [])
    alone = {at: text for at, text in texts.items() if not at.startswith("v.war")}
    assert pages.References(alone, alone.__getitem__).to(script) == [("w.war!/x.jsp", 2)]      # there is no other of the name


# ---- citing ----

QUOTE = {"resource": f"{AT}js/app.js", "line": 3, "text": "$('#greeting').html('<b>' + name + '</b>')"}
PREFILTER = {"resource": f"{AT}js/lib/jquery-3.4.1.min.js", "line": 2, "text": FILTER}


def test_a_quote_is_kept_with_the_whole_place_of_its_file(scanned):
    review = scanned.review([{**QUOTE, "resource": "shop-1.0.war!/js/app.js"}, PREFILTER])
    assert review["evidence"] == [QUOTE, PREFILTER]
    [shown] = scanned.shown()
    assert shown["evidence"] == [QUOTE, PREFILTER] and shown["evidence_now"] == basis.UNCHANGED


@pytest.mark.parametrize("item, told", [
    ({**QUOTE, "line": 4}, "it is in line 3"), ({**QUOTE, "text": "$('#greeting').text('<b>'"}, "quote it exactly"),
    ({**QUOTE, "text": "$('#gree"}, "16 to 1000"), ({**QUOTE, "text": "function showGreeting(name) {\n  $('#gr"}, "16 to 1000"),
    ({**QUOTE, "text": "x" * 1001}, "16 to 1000"), ({**QUOTE, "text": 7}, "16 to 1000"), ({**QUOTE, "line": 99}, "has 5 lines"),
    ({**QUOTE, "text": "}); }); }); }); });"}, "with a letter or digit"), ({**QUOTE, "text": "$('#greeting').\ufffd\ufffd('<b>'"}, "cannot be read"),
    ({**PREFILTER, "text": "e.x=1;" * 4}, "in 50 places"), ({"resource": QUOTE["resource"], "line": 3}, "quote with text"),
    ({**QUOTE, "resource": "js/app.js"}, "in 3 places"), ({**QUOTE, "resource": "js/nosuch.js"}, "is not in this scan"),
    ({**QUOTE, "resource": "application.properties"}, "cited without text"), ({**QUOTE, "line": 0}, "positive integer")])
def test_a_quote_that_is_not_there_or_says_too_little_is_refused(scanned, item, told):
    with pytest.raises((Refused, ReviewError), match=told):
        scanned.review([item])
    assert scanned.shown() == []


def test_a_whole_line_that_the_file_has_twice_can_be_quoted(site):
    """No longer quote exists of it."""
    site.scan({"js/twice.js": "startTheGreeting(1);\nif (a) {\n  startTheGreeting(1);\n}\nstartTheGreeting(1); stop();\n"}, admin=False)
    item = {"resource": f"{AT}js/twice.js", "line": 3, "text": "startTheGreeting(1);"}
    assert site.review([item])["evidence"] == [item]
    with pytest.raises((Refused, ReviewError), match="in 3 places"):
        site.review([{**item, "line": 5}])


def test_a_part_of_a_long_line_of_the_project_s_own_file(site):
    packed = "var a=0;" * 200 + "callTheLibrary($('#qzv').html());" + "var b=0;" * 200
    site.scan(beside={"static/packed.js": f"{packed}\nvar shortLine = readTheLibrary();\n"})
    item = {"file": "shop/static/packed.js", "line": 1, "text": "callTheLibrary($('#qzv').html());"}
    assert site.review([item])["evidence"][0]["line"] == 1
    for changed, told in (({"text": "callTheLibrary("}, "16 to 1000"), ({"text": "var a=0;var a=0;"}, "places"), ({"line": 2}, "line 2 of"),
                          ({"line": 2, "text": "readTheLibrary();"}, "line 2 of")):       # of a short line all of it is quoted, as ever
        with pytest.raises((Refused, ReviewError), match=told):
            site.review([{**item, **changed}])
    assert site.review([{**item, "line": 2, "text": "var shortLine = readTheLibrary();"}])["id"]


# ---- when a no is accepted ----

SAYS_LITTLE = {
    "a search that found": {"search": {"kind": "script", "query": "showGreeting"}, "found": True},
    "a search that found nothing": {"search": {"kind": "script", "query": "nosuchthing"}, "found": False},
    "a search for a file": {"search": {"kind": "file", "query": "application.properties"}, "found": True},
    "the advisory": {"record": CVE, "text": "htmlPrefilter passes on what it gets."},
    "a name that is absent": {"absent": "qzvNowhere"},
    "a text about it": {"file": "shop/README.md", "line": 1, "text": "The greeting is shown by jQuery."},
    "a text without an ending": {"file": "shop/static/NOTICE", "line": 1, "text": "This has a copy of jQuery."}}
SHOWS_IT = {"a script": QUOTE, "a page": {"resource": f"{AT}index.jsp", "line": 5, "text": "<body onload=\"showGreeting('x')\">"},
            "a setting": {"resource": "application.properties", "line": 2}, "code": {"class": "com.acme.web.Entry", "method": "run"},
            "a file of the project": {"file": "shop/static/one.js", "line": 1, "text": "showTotal(1);"},
            "a script that is named as a text": {"file": "shop/static/license.js", "line": 1, "text": "showTotal(2);"}}


@pytest.fixture
def judged(site):
    return site.scan(beside={"static/one.js": "showTotal(1);\n", "README.md": "The greeting is shown by jQuery.\n",
                             "static/NOTICE": "This has a copy of jQuery.\n", "static/license.js": "showTotal(2);\n"})


@pytest.mark.parametrize("aspect", ["call", "input", "configuration"])
def test_a_no_about_a_script_needs_something_of_what_is_there(judged, aspect):
    judged.server()[0]      # the store is one for all of these
    little = list(SAYS_LITTLE.values())
    for items in (*([item] for item in little), little[:3], little):
        with pytest.raises((Refused, ReviewError), match="at least one line of what is there|nothing shows that a thing is not there"):
            judged.review(items, "no", aspect)
        judged.review(items, "unsure", aspect, missing="other")
    for name, item in SHOWS_IT.items():
        assert judged.review([item], "no", aspect)["verdict"] == "no", name
        assert judged.review([little[0], item], "no", aspect)["verdict"] == "no", name


def test_a_text_is_known_by_its_name():
    texts = ["README", "docs/readme.MD", "Licence", "static/LICENSE", "COPYING", "notice", "ChangeLog", "CHANGES", "HISTORY", "AUTHORS",
             "CONTRIBUTING", "a.markdown", "a.mdx", "a.rst", "a.adoc", "a.asciidoc", "a.txt", "a.text", "logs/a.log"]
    others = ["readme.js", "license.html", "history.sql", "a-readme", "changes/a.js", "txt", "a.txt.js", "notice.properties"]
    assert [name for name in texts + others if reviews._PROSE.search(name)] == texts


def test_the_rule_is_for_scripts_and_not_for_whether_an_advisory_applies(judged):
    record = SAYS_LITTLE["the advisory"]
    assert judged.review([record], "no", "applies")["verdict"] == "no"
    nothing = {"search": {"kind": "call", "query": "org.vulnlib.Parser#run"}, "found": False}
    assert judged.review([{"class": "com.acme.web.Entry", "method": "run"}], "no", "call", OF_JAVA, VULNLIB)["verdict"] == "no"
    assert judged.review([{**record, "record": OF_JAVA}, nothing], "no", "call", OF_JAVA, VULNLIB)["verdict"] == "no"


def test_a_flag_of_a_candidate_shows_nothing_of_the_scripts(judged):
    resolved = [{"flag": "dev_only"}, {"record": CVE, "text": "passes on"}]
    component = {"purl": JQUERY, "ecosystem": "npm", "locations": [PREFILTER["resource"]]}
    of_a_list = {**component, "locations": ["shop/web/package-lock.json"]}

    def about(one):
        return reviews.Judged(one, "call", None, lambda _: [], {})
    with pytest.raises(ReviewError, match="at least one line of what is there"):
        reviews.evidence_for(resolved, CVE, "no", about(component))
    assert reviews.evidence_for(resolved, CVE, "no", about(of_a_list)) == resolved


def packed(entries):
    """A tar archive: name -> bytes, the target of a symbolic link, or None for a hard link to what is not in it."""
    archived = io.BytesIO()
    with tarfile.open(fileobj=archived, mode="w") as archive:
        for name, data in entries.items():
            entry = tarfile.TarInfo(name)
            if isinstance(data, bytes):
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            else:
                entry.type, entry.linkname = (tarfile.LNKTYPE, "app/none") if data is None else (tarfile.SYMTYPE, data)
                archive.addfile(entry)
    return archived.getvalue()


def stored(given, out):
    """The code store of one input."""
    scan([given], Net(cache_dir=out / "cache", offline=True), Options(licenses=False, upgrades=False, lookup="local", keep_code=True),
         log=lambda _: None, code_dir=out / "out/code")
    return codestore.CodeStore.open(out / "out")


@pytest.mark.parametrize("ending", [".html", ".class", ".properties"])
def test_a_link_to_what_an_archive_does_not_hold_does_not_end_the_walk(tmp_path, ending):
    (tmp_path / "app.tar").write_bytes(packed({
        "app/lib/a.jar": make_zip({"com/acme/A.class": make_class("com/acme/A")}), f"app/conf/x{ending}": None,
        "app/lib/b.jar": make_zip({"com/acme/B.class": make_class("com/acme/B")}), "app/conf/z.html": b"<p>last</p>"}))
    store = stored(tmp_path / "app.tar", tmp_path)
    assert set(store.scripts) == {"app.tar!/app/conf/z.html"} and {"a.jar", "b.jar"} <= {meta["label"] for meta in store.units.values()}
    [left] = store.scripts_left_out if ending == ".html" else store.left_out
    assert left["name"].endswith(f"conf/x{ending}") and "cannot be read" in left["why"]


def test_the_scripts_and_pages_of_an_image_are_kept(tmp_path):
    layers = [packed({"srv/www/index.html": b"<script src=app.js></script>", "srv/www/app.js": b"old();", "srv/www/gone.js": b"gone();"}),
              packed({"srv/www/app.js": b"start();", "srv/www/.wh.gone.js": b"", "srv/www/main.jsp": b"<p>", "srv/www/start.js": "app.js",
                      "opt/node_modules/safe/package.json": b'{"name": "safe", "version": "1.0.0"}', "opt/node_modules/safe/index.js": b"safe();"})]
    (tmp_path / "image.tar").write_bytes(packed({
        "manifest.json": json.dumps([{"Config": "c.json", "RepoTags": ["web:1"], "Layers": ["0/layer.tar", "1/layer.tar"]}]).encode(),
        "c.json": b"{}", **{f"{number}/layer.tar": layer for number, layer in enumerate(layers)}}))
    store = stored(tmp_path / "image.tar", tmp_path)
    assert {at.rpartition("/")[2]: store.page_text(at)[0] for at in store.scripts} == {
        "index.html": "<script src=app.js></script>", "app.js": "start();", "main.jsp": "<p>", "start.js": "start();"}
    assert [(left["why"], left["number"]) for left in store.scripts_left_out] == [(pages.INSTALLED, 1)]


@pytest.mark.parametrize("in_an_archive", [True, False])
def test_a_script_that_a_link_names_is_there_by_that_name_as_well(tmp_path, in_an_archive):
    text = "<p>main</p>" * 100
    files = {"templates/main.html": text.encode(), "public/index.html": "../templates/main.html", "public/gone.js": "../../outside/app.js",
             ".git/gone.js": "nowhere.js"}
    if in_an_archive:
        (tmp_path / "app").write_bytes(packed(files))
    else:
        for name, data in files.items():
            (tmp_path / "app" / name).parent.mkdir(parents=True, exist_ok=True)
            if isinstance(data, bytes):
                (tmp_path / "app" / name).write_bytes(data)
            else:
                link(tmp_path / "app" / name, data)
    store = stored(tmp_path / "app", tmp_path)
    inside = "app!/" if in_an_archive else "app/"
    assert {at: store.page_text(at)[0] for at in store.scripts} == dict.fromkeys(
        [f"{inside}public/index.html", f"{inside}templates/main.html"], text)
    assert [(left["name"], left["why"]) for left in store.scripts_left_out] == [
        (f"{inside}public/gone.js", "a symbolic link to what the delivery does not hold")]


def link(at, target):
    try:        # Windows follows its own slashes only, and a link to a folder has to say so there
        at.symlink_to(target.replace("/", os.sep), target_is_directory=(at.parent / target).is_dir())
    except OSError:
        without_links()


# As Yarn installs with nodeLinker: pnpm.
YARN = {f"app/node_modules/{at}": data for name, version, more in (
            ("jquery", "3.4.1", {}), ("safe", "1.0.0", {}), ("widget", "2.0.0", {"dependencies": {"jquery": "3"}}))
        for folder in [f".store/{name}-npm-{version}-0123456789"]
        for at, data in ((f"{folder}/package/package.json", json.dumps({"name": name, "version": version, **more}).encode()),
                         (f"{folder}/package/lib/{name}.js", f"{name}();".encode()), (name, f"{folder}/package"))}


def test_the_packages_that_yarn_keeps_in_a_place_of_its_own_are_told_from_the_application(site):
    site.scan(java=False, admin=False, beside={"yarn.tar": packed({**YARN, "app/index.js": b"own();"})})
    store = site.store()
    assert {at.rpartition("/")[2]: entry.get("of") for at, entry in store.scripts.items() if "yarn.tar" in at} == {
        "index.js": None, "jquery.js": "pkg:npm/jquery@3.4.1", "widget.js": "pkg:npm/widget@2.0.0"}
    assert [(left["why"], left["number"]) for left in store.scripts_left_out] == [(pages.INSTALLED, 1)]
    component = next(c for c in site.result["components"] if c["purl"] == "pkg:npm/jquery@3.4.1")
    assert "shop/yarn.tar!/app/node_modules/.store/jquery-npm-3.4.1-0123456789/package" in pages.of_component(component, store)
    assert "yarn.tar" not in str(pages.of_component({**component, "purl": "pkg:npm/safe@1.0.0", "locations": [
        "shop/yarn.tar!/app/node_modules/safe/package.json"]}, store))


def test_what_lies_behind_a_link_to_a_folder_counts_for_the_room_there_is(tmp_path):
    (tmp_path / "release").mkdir()
    (tmp_path / "release/a.js").write_text("start();" * 200, "utf-8")
    (tmp_path / "app").mkdir()
    link(tmp_path / "app/web", "../release")
    link(tmp_path / "app/again", "../app")
    store = stored(tmp_path / "app", tmp_path)
    assert (list(store.scripts), store.scripts_left_out) == (["app/web/a.js"], [])
    assert [at.name for at in codestore._files_below(tmp_path / "app")] == ["a.js"]     # not once more for each round


# ---- after another scan ----

MOVED = {"js/app.js": "// one more line\n" + APP}
AFTER = {
    "nothing changed": ([QUOTE], {}, basis.UNCHANGED),
    "it moved in its file": ([QUOTE], {"shop": MOVED}, basis.UNCHANGED),
    "the rest of its line changed": ([QUOTE], {"shop": {"js/app.js": APP.replace("</b>');", "</b>'); count += 1;")}}, basis.UNCHANGED),
    "it is gone": ([QUOTE], {"shop": {"js/app.js": APP.replace(".html(", ".text(")}}, basis.CHANGED),
    "the library itself is another": (
        [PREFILTER], {"shop": {PREFILTER["resource"].removeprefix(AT): LIBRARY.replace(b"e.x=1;", b"e.z=1;")}}, basis.CHANGED),
    "it is in the file of that name elsewhere": ([QUOTE], {"shop": {"js/app.js": OF_THE_ADMIN}, "admin": {"js/app.js": APP}}, basis.CHANGED),
    "the file is gone": ([QUOTE], {"shop": {"js/app.js": None}}, basis.CHANGED),
    "the archive has another version": ([QUOTE], {"names": ("shop-1.1.war", "admin.war")}, basis.UNCHANGED),
    "the archive has another version, and it is gone": (
        [QUOTE], {"names": ("shop-1.1.war", "admin.war"), "shop": {"js/app.js": OF_THE_ADMIN}}, basis.CHANGED),
    "a search finds it lines further down": ([{"search": {"kind": "script", "query": ".html("}, "found": True}], {"shop": MOVED}, basis.UNCHANGED),
    "a search finds it once more": ([{"search": {"kind": "script", "query": ".html("}, "found": True}],
                                    {"admin": {"js/more.js": "$('#a').html(b);\n"}}, basis.CHANGED),
    "a search finds another call": ([{"search": {"kind": "script", "query": ".html("}, "found": True}],
                                    {"shop": {"js/app.js": APP.replace("#greeting", "#farewell")}}, basis.CHANGED),
    "a search finds now what was nowhere": ([{"search": {"kind": "script", "query": "qzvnew"}, "found": False}],
                                            {"shop": {"js/new.js": "qzvnew();\n"}}, basis.CHANGED),
    "a search of one file": ([{"search": {"kind": "script", "query": ".html(", "unit": QUOTE["resource"]}, "found": True}],
                             {"admin": {"js/more.js": "$('#a').html(b);\n"}}, basis.UNCHANGED),
    "a search of one archive that has another version": (
        [{"search": {"kind": "script", "query": ".html(", "unit": AT[:-2]}, "found": True}],
        {"names": ("shop-1.1.war", "admin.war"), "shop": MOVED}, basis.UNCHANGED),
    "a search finds it in another file": (
        [{"search": {"kind": "script", "query": ".html("}, "found": True}], {"shop": {"js/app.js": None, "js/other.js": APP}}, basis.CHANGED),
    "the file that was searched is gone": ([{"search": {"kind": "script", "query": ".html(", "unit": QUOTE["resource"]}, "found": True}],
                                           {"shop": {"js/app.js": None}}, basis.CHANGED),
}


@pytest.mark.parametrize("name", AFTER)
def test_what_is_cited_of_scripts_is_compared_with_the_next_scan(site, name):
    evidence, change, state = AFTER[name]
    site.scan()
    site.review(evidence, "unsure", missing="other")
    [shown] = site.scan(**change).shown()
    assert shown["evidence_now"] == state, shown["evidence_now"]


SEARCHED = {"search": {"kind": "script", "query": ".html("}, "found": True}


@pytest.mark.parametrize("evidence", [[QUOTE], [SEARCHED], [{**SEARCHED, "search": {**SEARCHED["search"], "unit": QUOTE["resource"]}}]],
                         ids=["a quote", "a search", "a search of one file"])
@pytest.mark.parametrize("why", ["an older version wrote the store", "no store", "not kept"])
def test_what_the_store_does_not_have_cannot_be_compared(site, monkeypatch, evidence, why):
    site.scan()
    site.review(evidence, "unsure", missing="other")
    if why == "not kept":
        monkeypatch.setattr(archive, "PAGE_MAX_SIZE", 100)
        monkeypatch.setattr(pages, "PAGE_MAX_SIZE", 100)
    site.scan(keep_code=why != "no store")
    if why == "an older version wrote the store":
        older(site)
    [shown] = site.shown()
    assert shown["evidence_now"] == basis.NOT_CHECKABLE, shown["evidence_now"]


def test_an_older_version_is_told_that_it_cannot_compare_what_is_of_a_script(scanned):
    """It would look for what it keeps of a configuration file or a search of classes, and that is not there."""
    scanned.review([QUOTE, SEARCHED, {"record": CVE, "text": "htmlPrefilter passes on what it gets."}])
    [kept] = json.loads((scanned.out / "reviews.json").read_text("utf-8"))["reviews"]
    assert ["not_taken" in item for item in kept["basis"]["evidence"]] == [True, True, False]


def test_time_spent_waiting_for_another_search_is_not_counted(monkeypatch):
    def after_an_hour(*_, waited):
        waited(3600)
        return codesearch.Answer("string", "x", "", ())
    monkeypatch.setattr(codesearch, "search", after_an_hour)
    until = time.monotonic() + 10
    seen = types.SimpleNamespace(until=until, slowest=0.0, store=None, known={}, scan="")
    basis._searched(seen, "string", "x", None, "full")
    assert seen.until == until + 3600 and seen.slowest <= 0         # so that the next one is made as well


ONE, TWO = "shop-1.0.war", "shop-2.0.war"


@pytest.mark.parametrize("before, after, in_the_other, state", [
    ((ONE, "admin.war"), (ONE, TWO), OF_THE_ADMIN, basis.UNCHANGED),                        # it is where it was, whatever came beside it
    ((ONE, TWO), (TWO, "admin.war"), APP, basis.CHANGED),                                   # what is left was the other one before
    ((ONE, "admin.war"), ("shop-1.1.war", TWO), OF_THE_ADMIN, basis.NOT_CHECKABLE),         # which of the two it is now is open
    ((ONE, "admin.war"), ("shop-1.1.war", TWO), APP, basis.UNCHANGED)])                     # and makes no difference here
def test_of_archives_that_differ_in_their_versions_the_right_one_is_compared(site, before, after, in_the_other, state):
    others = {"js/app.js": in_the_other}
    site.scan(names=before, admin=others)
    site.review([QUOTE])
    if TWO == after[0]:             # what was the second is the first now
        site.scan(names=after, shop=others)
    else:
        site.scan(names=after, admin=others)
    assert site.shown()[0]["evidence_now"] == state


HAS, LACKS = "openLedger(17, 'all');\n", "closeLedger();\n"
AT_HAND = {"resource": "shop/web/lib-1.0/a-1.0.js", "line": 1, "text": "openLedger(17, 'all');"}
FOLLOWED = {        # what lies there before and after, and what that says of the first one
    "a new version of the file": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.0/a-1.1.js": HAS}, basis.UNCHANGED),
    "a new version of the folder and of the file": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.1/a-1.1.js": HAS}, basis.UNCHANGED),
    "a new version that lacks it": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.1/a-1.1.js": LACKS}, basis.CHANGED),
    "the file that was beside it": ({"lib-1.0/a-1.0.js": HAS, "lib-1.0/a-2.0.js": HAS}, {"lib-1.0/a-2.0.js": HAS}, basis.CHANGED),
    "the folder that was beside it": ({"lib-1.0/a-1.0.js": HAS, "lib-2.0/b.js": HAS}, {"lib-2.0/a-1.0.js": HAS}, basis.CHANGED),
    "the file is gone and its folder is there": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.0/b.js": HAS, "lib-1.1/a-1.0.js": HAS}, basis.CHANGED),
    "one of two new versions has it": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.1/a-1.1.js": HAS, "lib-1.2/a-1.1.js": LACKS}, basis.NOT_CHECKABLE),
    "one of two new versions has the file": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.1/a-1.1.js": HAS, "lib-1.2/b.js": LACKS}, basis.NOT_CHECKABLE),
    "both new versions have it": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.1/a-1.1.js": HAS, "lib-1.2/a-1.1.js": HAS}, basis.UNCHANGED),
    "both new versions lack it": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.1/a-1.1.js": LACKS, "lib-1.2/b.js": HAS}, basis.CHANGED),
    "a folder has the name of the file": ({"lib-1.0/a-1.0.js": HAS}, {"lib-1.0/a-1.0.js/b.js": HAS}, basis.CHANGED),
}


@pytest.mark.parametrize("name", FOLLOWED)
def test_a_quote_is_looked_for_where_the_file_is_now(site, name):
    before, after, state = FOLLOWED[name]
    site.scan(beside={f"web/{path}": text for path, text in before.items()})
    site.review([AT_HAND], "unsure", missing="other")
    [shown] = site.scan(beside={f"web/{path}": text for path, text in after.items()}).shown()
    assert shown["evidence_now"] == state, shown


IN_ONE, IN_TWO = ({"web/lib-1.0.jar": make_zip({"META-INF/resources/a.js": text}), "web/lib-2.0.jar": make_jar("org.other", "lib", "2.0")}
                  for text in (HAS, LACKS))
OF_A_JAR = {"resource": "shop/web/lib-1.0.jar!/META-INF/resources/a.js", "line": 1, "text": "openLedger(17, 'all');"}


@pytest.mark.parametrize("name, after, state", [
    ("it is as it was", IN_ONE, basis.UNCHANGED),
    ("it changed", IN_TWO, basis.CHANGED),
    ("the archive that had no scripts has some", {"web/lib-2.0.jar": make_zip({"META-INF/resources/a.js": HAS})}, basis.CHANGED),
    ("a new version cannot be opened", {"web/lib-1.1.jar": b"PK\3\4 no archive"}, basis.NOT_CHECKABLE),
    ("it cannot be opened", {"web/lib-1.0.jar": b"PK\3\4 no archive"}, basis.NOT_CHECKABLE),
    ("another one cannot be opened", {"web/other-1.0.jar": b"PK\3\4 no archive"}, basis.CHANGED)])
def test_a_quote_of_a_file_in_an_archive_is_looked_for_where_that_is_now(site, name, after, state):
    site.scan(beside=IN_ONE)
    site.review([OF_A_JAR], "unsure", missing="other")
    [shown] = site.scan(beside=after).shown()
    assert shown["evidence_now"] == state, (name, shown)


@pytest.mark.parametrize("after, state", [
    ({"web/lib-1.0/a-1.0.js": LACKS}, basis.CHANGED),           # it is there, whatever else is not
    ({"web/lib-1.0/a-1.1.js": HAS}, basis.NOT_CHECKABLE),       # another one may be as near to it
    ({}, basis.NOT_CHECKABLE)])
def test_where_not_all_that_is_missing_has_a_name_only_what_is_there_is_certain(site, monkeypatch, after, state):
    site.scan(beside={"web/lib-1.0/a-1.0.js": HAS})
    site.review([AT_HAND], "unsure", missing="other")
    monkeypatch.setattr(archive, "PAGE_MAX_SIZE", 3000)
    monkeypatch.setattr(pages, "NAMES_LEFT_OUT", 0)
    [shown] = site.scan(beside={**after, "web/large.js": "x" * 5000}).shown()
    assert site.store().scripts_left_out[0]["name"] == "" and shown["evidence_now"] == state, shown


@pytest.mark.parametrize("before, after, state", [
    ({"项目/a.js": HAS}, {"项目/a.js": HAS}, basis.UNCHANGED), ({"项目/a.js": HAS}, {"项目/a.js": LACKS}, basis.CHANGED),
    ({"项目-1.0/a.js": HAS}, {"项目-1.1/a.js": HAS}, basis.UNCHANGED), ({"js/项目.js": HAS}, {"js/项目.js": HAS}, basis.UNCHANGED),
    ({"项目/a.js": HAS}, {"文档/a.js": HAS}, basis.CHANGED)])
def test_a_quote_is_found_again_where_the_names_of_an_archive_are_read_right_now(site, monkeypatch, before, after, state):
    with monkeypatch.context() as patched:
        patched.setattr(zip_names, "encoding_of", lambda raws: None)        # as versions before 1.23.0 had them
        site.scan(beside={"web/d.zip": zip_of(*((name.encode("gbk"), text) for name, text in before.items()))})
    [at] = before
    site.review([{**AT_HAND, "resource": f"shop/web/d.zip!/{at.encode('gbk').decode('cp437')}"}], "unsure", missing="other")
    [shown] = site.scan(beside={"web/d.zip": zip_of(*((name.encode("gbk"), text) for name, text in after.items()))}).shown()
    assert shown["evidence_now"] == state, shown


OWN, OF_A_PACKAGE = {"at": "js/a.js", "public": False}, {"at": "web/node_modules/left/a.js", "public": True}


@pytest.mark.parametrize("left, was, is_so", [
    ({"why": "large"}, OWN, True), ({"why": "large", "name": "shop/js/b.js"}, OWN, False), ({"why": "large", "of": "several"}, OWN, False),
    ({"why": "large", "of": "several"}, OF_A_PACKAGE, True), ({"why": "large"}, OF_A_PACKAGE, False), ({"why": pages.OF_JAVA, "of": "java"}, OF_A_PACKAGE, False),
    ({"why": pages.INSTALLED, "of": "npm"}, OF_A_PACKAGE, True),
    ({"why": pages.INSTALLED, "of": "npm"}, {"at": "web/node_modules/kept/a.js", "public": True}, False),
    ({"why": pages.INSTALLED, "of": "npm"}, {"at": "js/a.js", "public": True}, False)])
def test_what_was_left_out_without_a_name_may_be_what_was_cited_or_not(left, was, is_so):
    tree = types.SimpleNamespace(named={"web/node_modules/kept": ""})       # of an installed package all is kept, or nothing
    assert basis._Tree._may_be_of(tree, {"name": "", **left}, was) == is_so


EVERYWHERE = {"search": {"kind": "script", "query": "openLedger("}, "found": True}
WITH_HITS = {       # which of the files have what is searched for, before and after
    "the other of the two has it now": ({"lib-1.0/a.js": HAS, "lib-2.0/a.js": LACKS}, {"lib-1.0/a.js": LACKS, "lib-2.0/a.js": HAS}, basis.CHANGED),
    "one came that lacks it": ({"lib-1.0/a.js": HAS}, {"lib-1.0/a.js": HAS, "lib-2.0/a.js": LACKS}, basis.UNCHANGED),
    "a new version of the only one": ({"lib-1.0/a.js": HAS}, {"lib-1.1/a.js": HAS}, basis.UNCHANGED),
    "which of the new ones it was is open": (
        {"lib-1.0/a.js": HAS, "lib-2.0/a.js": LACKS}, {"lib-1.1/a.js": LACKS, "lib-2.1/a.js": HAS}, basis.NOT_CHECKABLE),
    "one of two new ones has it": ({"lib-1.0/a.js": HAS}, {"lib-1.1/a.js": HAS, "lib-2.0/a.js": LACKS}, basis.NOT_CHECKABLE),
}


@pytest.mark.parametrize("name", WITH_HITS)
def test_a_search_that_finds_the_same_in_another_version_is_told_from_one_that_finds_it_where_it_was(site, name):
    before, after, state = WITH_HITS[name]
    site.scan(beside={f"web/{path}": text for path, text in before.items()})
    site.review([EVERYWHERE], "unsure", missing="other")
    [shown] = site.scan(beside={f"web/{path}": text for path, text in after.items()}).shown()
    assert shown["evidence_now"] == state, shown


def test_a_search_of_a_folder_tells_its_files_by_their_place_in_it(site):
    """That there are other versions of the folder makes no difference for a search of that one."""
    of_one = {**EVERYWHERE, "search": {**EVERYWHERE["search"], "unit": "shop/web/lib-1.0"}}
    site.scan(beside={"web/lib-1.0/a.js": HAS, "web/lib-2.0/a.js": LACKS})
    site.review([of_one], "unsure", missing="other")
    [shown] = site.scan(beside={"web/lib-1.1/a.js": HAS, "web/lib-2.0/a.js": LACKS}).shown()
    assert shown["evidence_now"] == basis.UNCHANGED, shown
    [shown] = site.scan(beside={"web/lib-1.1/a.js": LACKS, "web/lib-2.0/a.js": HAS}).shown()
    assert shown["evidence_now"] == basis.CHANGED, shown


@pytest.mark.parametrize("after", [{"lib-1.1/a-1.1.js": HAS}, {"lib-1.1/a-1.0.js": HAS, "lib-1.1/a-2.0.js": LACKS}],
                         ids=["the file has a new version too", "another version came beside the file"])
def test_a_folder_that_has_a_new_version_makes_no_difference_for_what_is_in_it(site, after):
    of_one = {**EVERYWHERE, "search": {**EVERYWHERE["search"], "unit": "shop/web/lib-1.0"}}
    site.scan(beside={"web/lib-1.0/a-1.0.js": HAS, "web/lib-2.0/a-1.0.js": LACKS})
    site.review([of_one], "unsure", missing="other")
    [shown] = site.scan(beside={"web/lib-2.0/a-1.0.js": LACKS, **{f"web/{path}": text for path, text in after.items()}}).shown()
    assert shown["evidence_now"] == basis.UNCHANGED, shown


IN_CHINESE = "\u5f00\u542f\u5168\u90e8\u8d26\u672c\u660e\u7ec6\u5e76\u4e14\u663e\u793a\u7ed9\u6240\u6709\u7528\u6237"


@pytest.mark.parametrize("text, doubt, quote, state", [
    (b"var a;\n", "", IN_CHINESE, basis.CHANGED), (b"// \x81\xff\n", "letters", "openLedger(17, 'all');", basis.CHANGED),
    (b"// \x81\xff\n", "letters", IN_CHINESE, basis.NOT_CHECKABLE), (b"va\0\0r a; // text", "all", "openLedger(17, 'all');", basis.NOT_CHECKABLE)])
def test_that_a_quote_is_not_in_a_text_that_could_not_be_decoded_says_nothing(site, text, doubt, quote, state):
    site.scan(beside={"web/lib-1.0/a-1.0.js": quote})
    site.review([{**AT_HAND, "text": quote}], "unsure", missing="other")
    [shown] = site.scan(beside={"web/lib-1.0/a-1.0.js": text}).shown()
    assert site.store().page_text(AT_HAND["resource"])[1] == doubt and shown["evidence_now"] == state, shown


def test_a_script_that_cannot_be_read_from_the_store_cannot_be_compared(site):
    site.scan()
    site.review([QUOTE])
    site.scan()
    (site.out / "code" / "scripts.zip").write_bytes(b"no archive")
    assert site.shown()[0]["evidence_now"] == basis.NOT_CHECKABLE


def test_a_part_of_a_long_line_is_compared_by_itself(site):
    def packed(call, filler="var a=0;"):
        return {"static/packed.js": filler * 200 + call + "var b=0;" * 200 + "\n"}
    call = "callTheLibrary($('#qzv').html());"
    site.scan(beside=packed(call))
    site.review([{"file": "shop/static/packed.js", "line": 1, "text": call}])
    assert site.scan(beside=packed(call, "var c=9;")).shown()[0]["evidence_now"] == basis.UNCHANGED
    assert site.scan(beside=packed("callTheLibrary('');")).shown()[0]["evidence_now"] == basis.CHANGED


# ---- what is told at lower access ----

@pytest.mark.parametrize("access", ["masked", "library", "none"])
def test_neither_a_quote_nor_a_place_is_told_at_lower_access(scanned, access):
    scanned.review([QUOTE, PREFILTER, {"search": {"kind": "script", "query": "showGreeting", "unit": QUOTE["resource"]}, "found": True}])
    service, scan_id = scanned.server(access)
    answers = [service.list_reviews(scan_id), service.get_vulnerability(scan_id, CVE), service.review_queue(scan_id)]
    if access == "masked":
        answers.append(service.list_resources(scan_id))
    told = json.dumps(answers)
    [review] = answers[0]["reviews"]
    assert review["evidence"][:2] == [{"withheld": "needs 'full' access"}] * 2 and "withheld" in review["evidence"][2]
    for name in ("greeting", "showGreeting", "js/app.js", "index.jsp", "htmlPrefilter:", "scripts_and_pages", "static_references", "in_the_code_store"):
        assert name not in told, name


@pytest.mark.parametrize("access", ["masked", "library"])
def test_a_public_script_is_not_read_at_lower_access_either(scanned, access):
    service, scan_id = scanned.server(access)
    for name in (PREFILTER["resource"], "jquery-3.4.1.min.js"):
        with pytest.raises(Refused) as caught:
            service.read_resource(scan_id, name)
        assert "line must be" not in str(caught.value) and "htmlPrefilter" not in str(caught.value)


def test_judging_by_scripts_is_explained_where_they_can_be_read():
    assert {level: "kind script" in mcp_server._code_access_instructions(level) for level in mcp_server.CODE_ACCESS} \
        == {"none": False, "library": False, "masked": False, "full": True}


def test_what_a_search_and_a_reading_of_scripts_told_is_written_down(scanned):
    service, scan_id = scanned.server()
    hit = service.search_code(scan_id, "script", "htmlPrefilter", PREFILTER["resource"])["hits"][0]
    service.read_resource(scan_id, PREFILTER["resource"], line=2)
    searched, read = [json.loads(line) for line in (scanned.out / "disclosures.jsonl").read_text("utf-8").splitlines()[-2:]]
    assert searched["items"][0] == {"search": "script", "query": "htmlPrefilter", "unit": PREFILTER["resource"]}
    assert {"resource": hit["resource"], "line": hit["line"], "character": hit["character"]} in searched["items"]
    assert read["tool"] == "read_resource" and PREFILTER["resource"] in json.dumps(read["items"])


@pytest.mark.parametrize("access", ["masked", "library"])
@pytest.mark.parametrize("kind", ["script", "config", "file", "string"])
@pytest.mark.parametrize("length", [299, 300, 301])
def test_at_lower_access_a_long_query_is_not_refused_for_a_name_that_is_guessed_right(site, access, kind, length):
    """In place of a name that there is, the search gets a longer word."""
    site.scan({"WEB-INF/classes/ledger.properties": "ledger.size=3\n"}, admin=False)
    service, scan_id = site.server(access)

    def told(name):
        asked = f"{name}.size {'-' * 400}"[:length]
        answers = []
        for ask in (lambda: service.search_code(scan_id, kind, asked), lambda: service.record_review(
                scan_id, OF_JAVA, VULNLIB, "call", "no", "because", [{"search": {"kind": kind, "query": asked}, "found": False}])):
            try:
                answers.append({key: value for key, value in ask().items() if key != "review"})
            except (Refused, ReviewError, codesearch.SearchRefused) as refusal:
                answers.append(str(refusal))
        return [json.dumps(answer).replace(name, "") for answer in answers]
    assert told("ledger") == told("ledgar") and ["a text of 1 to 300" in answer for answer in told("ledger")] == [length > 300] * 2


@pytest.mark.parametrize("access", ["masked", "library"])
def test_at_lower_access_the_answer_is_the_same_whether_there_is_such_a_file_or_not(scanned, access):
    service, scan_id = scanned.server(access)

    def refusal(call):
        with pytest.raises((Refused, ReviewError, codesearch.SearchRefused)) as caught:
            call()
        return str(caught.value)
    for call in (
            lambda at, text: service.search_code(scan_id, "script", text), lambda at, text: service.search_code(scan_id, "script", "a", at),
            lambda at, text: service.read_resource(scan_id, at), lambda at, text: service.list_resources(scan_id, kind="script"),
            lambda at, text: service.record_review(scan_id, CVE, JQUERY, "call", "yes", "r", [{"resource": at, "line": 3, "text": text}]),
            lambda at, text: service.record_review(scan_id, CVE, JQUERY, "call", "yes", "r", [{"resource": at, "line": 3}])):
        right, wrong = refusal(lambda: call(QUOTE["resource"], QUOTE["text"])), refusal(lambda: call("shop/x.war!/js/qzv.js", "qzvwrongtext(12345)"))
        assert right.replace(QUOTE["resource"], "PLACE") == wrong.replace("shop/x.war!/js/qzv.js", "PLACE")
        assert "greeting" not in right.lower().replace(QUOTE["resource"], "")


# ---- a second look at what was unsure ----

def unsure(site, aspect="call", missing="unreadable", vulnerability=CVE, component=JQUERY, **more):
    return site.review([], "unsure", aspect, vulnerability, component, missing=missing, **more)


def emptied(site):
    """Every finding of the scan has an answer."""
    first = unsure(site)
    other = unsure(site, vulnerability=OF_JAVA, component=VULNLIB, missing="deployment")
    return first, other


def test_an_empty_queue_says_how_many_answers_of_unsure_can_be_looked_at_again(scanned):
    unsure(scanned)
    service, scan_id = scanned.server()
    assert "unsure_to_look_at_again" not in service.review_queue(scan_id)       # there is one without an answer
    unsure(scanned, vulnerability=OF_JAVA, component=VULNLIB, missing="deployment")
    queue = service.review_queue(scan_id)
    assert (queue["total"], queue["unsure_to_look_at_again"]["answers"], queue["unsure_to_look_at_again"]["missing"]) == (0, 1, {"unreadable": 1})
    unsure(scanned, "input", missing="advisory")
    assert service.review_queue(scan_id)["unsure_to_look_at_again"]["missing"] == {"unreadable": 1, "advisory": 1}


def test_a_filter_does_not_make_the_queue_empty(scanned):
    unsure(scanned)
    service, scan_id = scanned.server()
    queue = service.review_queue(scan_id, text="jquery")
    assert queue["total"] == 0 and "unsure_to_look_at_again" not in queue
    of_kinds = {kind: service.review_queue(scan_id, kind=kind) for kind in mcp_server.QUEUE_KINDS}
    assert sorted(queue["total"] for queue in of_kinds.values()) == [0] * (len(of_kinds) - 1) + [1]
    assert not any("unsure_to_look_at_again" in queue for queue in of_kinds.values())


def test_those_to_look_at_again_are_listed_and_answered_once(scanned):
    first, _ = emptied(scanned)
    service, scan_id = scanned.server()
    assert [r["id"] for r in service.list_reviews(scan_id, to_recheck=True)["reviews"]] == [first["id"]]
    again = unsure(scanned, recheck=True)
    assert again["recheck_of"] == first["id"]
    assert service.list_reviews(scan_id, to_recheck=True)["reviews"] == [] and "unsure_to_look_at_again" not in service.review_queue(scan_id)
    assert scanned.review([QUOTE], recheck=True)["recheck_of"] == again["id"]


def test_only_the_latest_answer_of_a_question_counts(scanned):
    emptied(scanned)
    scanned.review([QUOTE])
    service, scan_id = scanned.server()
    assert service.list_reviews(scan_id, to_recheck=True)["reviews"] == []
    with pytest.raises((Refused, ReviewError), match="nothing to look at again"):
        unsure(scanned, recheck=True)


def test_a_second_look_is_refused_where_another_answer_came_meanwhile(scanned, monkeypatch):
    first, _ = emptied(scanned)
    take = basis.take

    def slowly(seen, record):
        monkeypatch.setattr(basis, "take", take)
        scanned.review([QUOTE])
        return take(seen, record)
    monkeypatch.setattr(basis, "take", slowly)
    with pytest.raises((Refused, ReviewError), match="another answer was written meanwhile"):
        unsure(scanned, recheck=True)
    assert [r["id"] for r in scanned.shown() if r["vuln_id"] == CVE] == [first["id"], "R3"]


def test_an_answer_about_a_candidate_is_none_about_a_finding(scanned):
    unsure(scanned)
    path = scanned.out / "reviews.json"
    kept = json.loads(path.read_text("utf-8"))
    kept["reviews"][0]["kind"] = "candidate"
    path.write_text(json.dumps(kept), "utf-8")
    service, scan_id = scanned.server()
    assert service.list_reviews(scan_id, to_recheck=True)["reviews"] == []
    with pytest.raises((Refused, ReviewError), match="nothing to look at again"):
        unsure(scanned, recheck=True)


def test_what_was_never_answered_cannot_be_looked_at_again(scanned):
    unsure(scanned)
    for more in ({"aspect": "input"}, {"vulnerability": OF_JAVA, "component": VULNLIB}):
        with pytest.raises((Refused, ReviewError), match="nothing to look at again"):
            unsure(scanned, recheck=True, **more)
    assert len(scanned.shown()) == 1


def test_an_answer_whose_evidence_is_another_now_is_in_the_queue_and_not_among_those_to_look_at_again(site):
    site.scan()
    site.review([QUOTE], "unsure", missing="other")
    unsure(site, vulnerability=OF_JAVA, component=VULNLIB)
    site.scan({"js/app.js": OF_THE_ADMIN})
    service, scan_id = site.server()
    assert [entry["component"] for entry in service.review_queue(scan_id)["queue"]] == [JQUERY]
    assert [r["vuln_id"] for r in service.list_reviews(scan_id, to_recheck=True)["reviews"]] == [OF_JAVA]


def test_a_finding_that_the_scan_no_longer_has_is_not_to_be_looked_at_again(site):
    site.scan()
    emptied(site)
    site.scan({"js/lib/jquery-3.4.1.min.js": None}, admin=False)
    service, scan_id = site.server()
    assert service.list_reviews(scan_id, to_recheck=True)["reviews"] == []


@pytest.mark.parametrize("by_an_older_version", [False, True])
def test_a_finding_that_was_withdrawn_is_not_to_be_looked_at_again(scanned, by_an_older_version):
    """The files are the same, and so is all that the answer rests on; an older version did not write down what that was."""
    emptied(scanned)
    if by_an_older_version:
        path = scanned.out / "reviews.json"
        kept = json.loads(path.read_text("utf-8"))
        for review in kept["reviews"]:
            del review["basis"]
        path.write_text(json.dumps(kept), "utf-8")
        service, scan_id = scanned.server()
        assert len(service.list_reviews(scan_id, to_recheck=True)["reviews"]) == 1
    path = scanned.out / "binwitness.json"
    result = json.loads(path.read_text("utf-8"))
    del result["vulnerabilities"][CVE]
    path.write_text(json.dumps(result), "utf-8")
    service, scan_id = scanned.server()
    assert service.list_reviews(scan_id, to_recheck=True)["reviews"] == []


# ---- several searches at once ----

def together(*calls):
    answers = [None] * len(calls)

    def run(i, call):
        answers[i] = call()
    threads = [threading.Thread(target=run, args=(i, call)) for i, call in enumerate(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    return answers


def test_searches_that_read_the_libraries_run_one_at_a_time_and_the_wait_is_not_their_time(of_two, monkeypatch):
    store, running, most, waits = of_two.store(), [], [], []
    run = codesearch._Search.run

    def slow(self):
        running.append(1)
        most.append(len(running))
        time.sleep(0.15)        # what a search of a large delivery takes, of which only the order is judged
        answer = run(self)
        running.pop()
        return answer
    monkeypatch.setattr(codesearch._Search, "run", slow)
    alone = [codesearch.search(of_two.store(), "string", f"text {i}", "libraries", "full") for i in range(4)]
    running.clear(), most.clear()
    # Three before it take longer than the last one may.
    answers = together(*(lambda i=i: codesearch.search(store, "string", f"text {i}", "libraries", "full", seconds=0.4, waited=waits.append)
                         for i in range(4)))
    assert max(most) == 1 and len(waits) == 4 and max(waits) > 0.4
    assert not any(answer.late for answer in answers)
    assert [(a.hits, a.gaps, a.complete) for a in answers] == [(a.hits, a.gaps, a.complete) for a in alone]


def test_a_question_that_was_answered_while_a_search_waited_is_not_searched_again(of_two, monkeypatch):
    store, runs = of_two.store(), []
    run = codesearch._Search.run

    def counted(self):
        runs.append(1)
        time.sleep(0.05)
        return run(self)
    monkeypatch.setattr(codesearch._Search, "run", counted)
    first, second, third = together(*[lambda: codesearch.search(store, "string", "strict", "libraries", "full")] * 3)
    assert first is second is third and len(runs) == 1


def test_light_searches_do_not_wait(of_two):
    store = of_two.store()
    with codesearch._ONE_AT_A_TIME:
        [answer] = together(lambda: codesearch.search(store, "script", "showGreeting", None, "full"))
    assert answer is not None and answer.hits


def test_calls_that_come_together_open_the_store_once(of_two, monkeypatch):
    service, scan_id = of_two.server()
    opened = []
    of_scan = codestore.CodeStore.of_scan.__func__

    def counted(cls, directory, result):
        opened.append(directory)
        time.sleep(0.05)
        return of_scan(cls, directory, result)
    monkeypatch.setattr(codestore.CodeStore, "of_scan", classmethod(counted))
    service._stores.clear()
    answers = together(*[lambda: service.search_code(scan_id, "script", "showGreeting")] * 4)
    assert len(opened) == 1 and all(answer == answers[0] and answer["found"] for answer in answers)


# ---- a file that is there and was not kept ----

def refused(service, scan_id, resource, **more):
    with pytest.raises(Refused) as told:
        service.read_resource(scan_id, resource, **more)
    return str(told.value)


def test_a_file_whose_contents_were_not_kept_is_said_to_be_there(site):
    site.scan(beside={"logo.png": b"\x89PNG", "docs/guide.txt": "text"}, shop={"WEB-INF/classes/big.properties": "a=1\n" * (9 << 18)})
    service, scan_id = site.server()
    for asked, place in (("logo.png", "logo.png"), ("./logo.png", "logo.png"), ("docs/guide.txt", "guide.txt"), ("guide.txt", "guide.txt"), ("shop/docs/guide.txt", "guide.txt"),
                         ("WEB-INF/classes/big.properties", "big.properties"), ("big.properties", "big.properties")):
        said = refused(service, scan_id, asked)
        assert said.startswith("the delivery has ") and place in said and "the contents were not kept" in said, asked
        assert "is not in this scan's code store" not in said
    # Named once, with why, though it is on record by its place and by its name in the archive.
    assert refused(service, scan_id, "big.properties") == (
        "the delivery has shop/shop-1.0.war!/WEB-INF/classes/big.properties (larger than 8388608 bytes, not read), but the contents were not kept, "
        "so that they cannot be read here")
    assert refused(service, scan_id, "guide.txt").startswith("the delivery has shop/docs/guide.txt, but ")
    # A name that is the end of another one's is another file, and what nobody delivered is not there.
    for absent in ("uide.txt", "nowhere.txt", "other/guide.txt", "a!/b"):
        assert "is not in this scan's code store; list_resources shows what can be read" in refused(service, scan_id, absent), absent


def test_a_large_configuration_file_that_was_not_kept_is_told_of_where_it_is(site, monkeypatch):
    """It is on record by the name that Java finds it by, which two in one archive can have."""
    monkeypatch.setattr(codestore, "LARGE_MAX", 1_000_000)
    large, small = "acme.filler=" + "x" * 1_500_000, "acme.small=1\n"

    def places_told(asked, **delivered):
        service, scan_id = site.scan(admin=False, **delivered).server()
        said = refused(service, scan_id, asked)
        assert said.startswith("the delivery has ") and "the contents were not kept" in said
        return [part.partition(" (")[0] for part in said.removeprefix("the delivery has ").partition(", but the contents")[0].split("), ")], said

    in_web, in_boot = (f"{folder}-INF/classes/big.properties" for folder in ("WEB", "BOOT"))
    assert places_told("big.properties", shop={in_web: large})[0] == [f"shop/shop-1.0.war!/{in_web}"]
    assert places_told("big.properties", shop={in_web: large, in_boot: large})[0] == [f"shop/shop-1.0.war!/{in_boot}", f"shop/shop-1.0.war!/{in_web}"]
    assert places_told("large.yml", beside={"conf/large.yml": large})[0] == ["conf/large.yml"]
    # Which of the two is there is not on record: that one is not is said beside the one that can be read.
    for delivered in ({in_web: small, in_boot: large}, {in_web: large, in_boot: small}):
        service, scan_id = site.scan(admin=False, shop=delivered).server()
        can_be_read, not_kept = codesearch.files_meant(site.store(), "big.properties")
        assert len(can_be_read) == 1 and [place for place, _ in not_kept] == ["shop/shop-1.0.war!/big.properties"]
        assert "acme.small" in str(service.read_resource(scan_id, "big.properties"))
    assert "is not in this scan's code store" in refused(service, scan_id, "other.properties")
    # In a jar in there, asked for with all that leads to it.
    own = make_zip({"com/acme/Own.class": make_class("com/acme/Own"), "big.properties": large})
    assert places_told("shop/shop-1.0.war!/WEB-INF/lib/own.jar!/big.properties", shop={"WEB-INF/lib/own.jar": own})[0] == ["own.jar!/big.properties"]


@pytest.mark.parametrize("folder", ["conf/", "server/conf/", "a/b/etc/", "server/plugins/own.jar!/", "server/own-dist/own.jar!/"])
def test_a_file_that_was_not_kept_is_found_by_every_name_that_one_that_was_is_found_by(site, folder, monkeypatch):
    """Both lie side by side. Below 'full' neither is told of by where it is."""
    monkeypatch.setattr(codestore, "LARGE_MAX", 1_000_000)
    small, large = "acme.small=1\n", "acme.filler=" + "x" * 1_500_000
    outer, is_jar, _ = folder.rpartition("!/")
    files = {"small.properties": small, "large.properties": large}
    beside = {outer: make_zip({"com/acme/Own.class": make_class("com/acme/Own")} | files)} if is_jar else {folder + name: data for name, data in files.items()}
    service, scan_id = site.scan(admin=False, beside=beside).server()
    asked = {end for start in range(len(folder)) if start == 0 or folder[start - 1] == "/" for end in [folder[start:]]} | {""}
    asked |= {"./" + folder, "/" + folder, folder.replace("!/", "/"), folder.replace("!/", "/").replace("/", "\\"), "shop/" + folder}
    for front in sorted(asked):
        assert "acme.small" in str(service.read_resource(scan_id, front + "small.properties")), front
        said = refused(service, scan_id, front + "large.properties")
        assert said.startswith("the delivery has ") and said.endswith("the contents were not kept, so that they cannot be read here"), (front, said)
        said = refused(service, scan_id, front + "none.properties")
        assert "is not in this scan's code store" in said
    assert "is not in this scan's code store" in refused(service, scan_id, "other/" + folder + "large.properties")
    for access in ("masked", "library"):
        for front in sorted(asked):
            there, not_there = (refused(service, scan_id, front + name, access=access).replace(name, "") for name in ("large.properties", "none.properties"))
            assert there == not_there, (access, front)


def test_a_file_that_was_not_kept_is_found_by_the_numbered_name_of_its_jar(site, monkeypatch):
    monkeypatch.setattr(codestore, "LARGE_MAX", 1_000_000)
    beside = {f"{folder}/own.jar": make_zip({f"com/acme/{folder.title()}.class": make_class(f"com/acme/{folder.title()}"),
                                             f"{folder}.properties": "acme.filler=" + "x" * 1_500_000}) for folder in ("first", "second")}
    service, scan_id = site.scan(admin=False, beside=beside).server()
    store = site.store()
    names = {store.unit_name(unit): meta["locations"][0].split("/")[1] for unit, meta in store.units.items() if meta["label"] == "own.jar"}
    assert sorted(names) == ["own.jar (1)", "own.jar (2)"]
    for name, folder in names.items():
        other = {"first": "second", "second": "first"}[folder]
        assert refused(service, scan_id, f"{name}!/{folder}.properties").startswith(f"the delivery has {name}!/{folder}.properties ")
        assert "is not in this scan's code store" in refused(service, scan_id, f"{name}!/{other}.properties")


def test_what_is_told_of_a_file_is_not_what_another_of_its_name_has(site):
    """Java finds both by one name."""
    in_root, in_boot = "x.properties", "BOOT-INF/classes/x.properties"
    site.scan(admin=False, beside={"own.jar": make_zip({"BOOT-INF/classes/com/acme/Own.class": make_class("com/acme/Own"), in_root: "acme.at=root\n", in_boot: "acme.at=boot\n"})})
    service, scan_id = site.server()
    assert "acme.at=root" in str(service.read_resource(scan_id, f"own.jar/{in_root}"))
    assert "acme.at=boot" in str(service.read_resource(scan_id, f"own.jar/{in_boot}"))
    site.scan(admin=False, shop={in_root: "a=1\n" * (9 << 18), "WEB-INF/classes/x.properties": "acme.at=web\n"})
    service, scan_id = site.server()
    assert "larger than" in refused(service, scan_id, f"shop-1.0.war!/{in_root}")
    assert "acme.at=web" in str(service.read_resource(scan_id, "shop-1.0.war!/WEB-INF/classes/x.properties"))


@pytest.mark.parametrize("names_kept", [0, 200_000])
def test_a_place_that_is_on_record_whole_is_told_as_it_is(site, monkeypatch, names_kept):
    monkeypatch.setattr(codestore, "FILE_NAMES_MAX", names_kept)
    site.scan(admin=False, beside={"conf/large.yml": "a: 1\n" * (9 << 18)}, shop={"WEB-INF/classes/large.xml": "<a/>\n" * (9 << 18)})
    service, scan_id = site.server()
    for asked in ("large.yml", "large.xml"):
        said = refused(service, scan_id, asked)
        assert "larger than" in said and said.count(asked) == 1 and said.count("shop-1.0.war") == (asked == "large.xml"), said


def test_a_file_is_read_by_where_it_is_in_the_delivery_too(site):
    """What the store has under its name among the classes was said not to be kept when it was asked for by its place in the archive."""
    site.scan(shop={"WEB-INF/classes/app/ledger.properties": "a=1\n", "WEB-INF/classes/big.properties": "a=1\n" * (9 << 18)},
              beside={"conf/app.yml": "b: 2\n", "conf/big.properties": "c=3\n"})
    service, scan_id = site.server()
    for asked in ("app/ledger.properties", "WEB-INF/classes/app/ledger.properties", "ledger.properties",
                  "shop/shop-1.0.war!/WEB-INF/classes/app/ledger.properties", "shop-1.0.war!/WEB-INF/classes/app/ledger.properties"):
        answer = service.read_resource(scan_id, asked)
        assert answer["resource"] == "app/ledger.properties" and "a=1" in str(answer), asked
    assert "b: 2" in str(service.read_resource(scan_id, "app.yml"))
    said = refused(service, scan_id, "big.properties")
    assert "WEB-INF/classes/big.properties (larger than" in said and said.endswith("cannot be read here; conf/big.properties can be read")


def test_a_file_in_a_library_is_there_too(scanned):
    service, scan_id = scanned.server()
    said = refused(service, scan_id, "vulnlib-1.0.0.jar!/META-INF/maven/org.vulnlib/vulnlib/pom.properties")
    assert "pom.properties" in said and "the contents were not kept" in said


@pytest.mark.parametrize("access", ["library", "masked"])
def test_below_full_access_only_a_name_that_frameworks_define_is_told_of(site, access):
    """Whether there is a file of a name that somebody guessed would tell what the application's files are called."""
    site.scan(beside={"qzvledger.txt": "text"}, shop={"WEB-INF/classes/hazelcast.xml": "<a/>\n" * (9 << 18)})
    service, scan_id = site.server(access)
    if access == "library":
        with pytest.raises(Refused):
            service.read_resource(scan_id, "hazelcast.xml")
        return
    there, guessed, absent = (refused(service, scan_id, name) for name in ("hazelcast.xml", "qzvledger.txt", "qzvnothing.txt"))
    assert "has a file of the name hazelcast.xml, but what is in it was not kept" in there
    assert guessed.replace("qzvledger", "") == absent.replace("qzvnothing", "") and "cannot be read at 'masked' access" in guessed


def test_the_place_of_a_file_is_no_way_to_find_out_what_an_archive_is_called(site):
    """That there is such a file is told with a place only as this access shows it: a name that is guessed right gets the answer of a wrong one."""
    site.scan(shop={"WEB-INF/classes/hazelcast.xml": "<a/>\n" * (9 << 18)})
    service, scan_id = site.server("masked")
    [hit] = service.search_code(scan_id, "file", "hazelcast.xml")["hits"]
    assert "shop" not in hit["unit"]
    for shown in ("hazelcast.xml", f"{hit['unit']}!/{hit['file']}", f"{hit['unit']}/{hit['file']}"):
        assert "has a file of the name hazelcast.xml, but" in refused(service, scan_id, shown), shown
    in_full, its_scan = site.server()
    assert "is not in this scan's code store" in refused(in_full, its_scan, "shop/shop-1.0.war!/hazelcast.xml")       # it lies elsewhere in there
    for place in ("shop-1.0.war!/WEB-INF/classes/hazelcast.xml", "shop/shop-1.0.war!/WEB-INF/classes/hazelcast.xml", "shop/hazelcast.xml"):
        guessed, wrong = refused(service, scan_id, place), refused(service, scan_id, place.replace("shop", "shap"))
        assert guessed.replace("shop", "shap") == wrong and "cannot be read at 'masked' access" in wrong


def test_what_was_kept_is_not_said_to_be_missing_at_masked_access(site):
    """A search finds it however its letters are written, and to be read it takes the name as it is."""
    site.scan(shop={"WEB-INF/classes/hazelcast.xml": "<a/>\n"})
    service, scan_id = site.server("masked")
    [hit] = service.search_code(scan_id, "file", "HAZELCAST.xml")["hits"]
    assert "resource" in hit and service.read_resource(scan_id, "hazelcast.xml")["resource"] == "hazelcast.xml"
    assert "was not kept" not in refused(service, scan_id, "HAZELCAST.xml")
