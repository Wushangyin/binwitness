"""Searches of the code store: what is found, what an answer says it did not read, and what each access level is told."""
import hashlib
import io
import json
import re
import shutil
import warnings
import zipfile

import pytest

from binwitness import classfile, codesearch, codestore, masking, mcp_server, reviews
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_jar, make_zip

PURL = "pkg:maven/org.vulnlib/vulnlib@1.0.0"
CVE = "CVE-2099-4321"
LIBRARY = {
    "org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse", "parse(I)V", "static create", "close")),
    "org/vulnlib/StrictParser.class": make_class("org/vulnlib/StrictParser", "org/vulnlib/Parser", strings=("strict-mode",)),
    "org/vulnlib/Source.class": make_class("org/vulnlib/Source", interface=True, declares=("abstract read",)),
    "org/vulnlib/FileSource.class": make_class("org/vulnlib/FileSource", interfaces=("org/vulnlib/Source",), declares=("read",)),
    "org/vulnlib/defaults.properties": "vulnlib.depth=5\n",
}


def _calling(*members):
    return lambda pool, _: b"".join(b"\x01\xb6" + pool.member(10, *member).to_bytes(2, "big") for member in members) + b"\xb1"


PLATFORM = (("java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;"),
            ("java/util/Map$Entry", "getValue", "()Ljava/lang/Object;"), ("java/io/File", "<init>", "(Ljava/lang/String;)V"),
            ("java/util/AbstractMap$SimpleEntry", "<init>", "(Ljava/lang/Object;Ljava/lang/Object;)V"),
            ("java/util/List", "add", "(Ljava/lang/Object;)Z"), ("java/util/List", "add", "(ILjava/lang/Object;)V"),
            ("java/util/ArrayList", "add", "(Ljava/lang/Object;)Z"), ("java/io/InputStream", "read", "([BII)I"),
            ("java/util/Collections", "sort", "(Ljava/util/List;Ljava/util/Comparator;)V"),
            ("java/lang/String", "format", "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;"),
            ("java/util/Map", "ofEntries", "([Ljava/util/Map$Entry;)Ljava/util/Map;"),
            ("java/util/concurrent/Callable", "call", "()Ljava/lang/Object;"))
OTHER = {"org/otherlib/Bridge.class": make_class("org/otherlib/Bridge", virtual=(("org/vulnlib/StrictParser", "parse"),)),
         "org/otherlib/Platform.class": make_class("org/otherlib/Platform", extra_methods=(_calling(*PLATFORM),))}
APPLICATION = {
    "com/acme/hidden/Rows.class": make_class(
        "com/acme/hidden/Rows", "java/util/ArrayList", declares=("add(Lcom/acme/web/Entry;)Z",),
        extra_methods=(_calling(("com/acme/hidden/Rows", "add", "(Lcom/acme/web/Entry;)Z")),)),
    "com/acme/web/Entry.class": make_class("com/acme/web/Entry", virtual=(("org/vulnlib/StrictParser", "parse"),), main=True),
    "com/acme/web/Entry$Row.class": make_class("com/acme/web/Entry$Row"),
    # On no chain: below full access it is not said that this is there, only which jar it is in.
    "com/acme/hidden/NightJob.class": make_class(
        "com/acme/hidden/NightJob", interface_calls=(("org/vulnlib/Source", "read"),), declares=("sweepLedger",),
        strings=("jdbc:acme:ledger", "org.vulnlib.StrictParser")),
    "com/acme/hidden/AcmeParser.class": make_class("com/acme/hidden/AcmeParser", "org/vulnlib/Parser", declares=("parse",)),
    "com/acme/hidden/Feeder.class": make_class("com/acme/hidden/Feeder", virtual=(("com/acme/hidden/AcmeParser", "parse"),)),
    "com/acme/hidden/Stranger.class": make_class("com/acme/hidden/Stranger", virtual=(("net/gone/Reader", "close"),)),
}
# A library built into the application's own jar.
MERGED = {"org/mergedlib/Tool.class": make_class("org/mergedlib/Tool", virtual=(("org/vulnlib/Parser", "parse"),))}
SETTINGS = "server.port=8080\nacme.ledger.secret=hunter2pass\nspring.jackson.default-property-inclusion=non_null\n"


def _scan(tmp_path, delivery: dict, second_advisory: str = "", **options):
    tmp_path.mkdir(exist_ok=True)
    vulnlib = make_jar("org.vulnlib", "vulnlib", "1.0.0", extra=LIBRARY)
    otherlib = make_jar("org.otherlib", "otherlib", "2.0.0", extra=OTHER)
    routes = {
        f"/{path}.jar.sha1": f"{hashlib.sha1(data).hexdigest()}  x.jar".encode()
        for path, data in (("org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0", vulnlib), ("org/otherlib/otherlib/2.0.0/otherlib-2.0.0", otherlib))}
    advisory = {
        "id": "GHSA-srch-0001", "aliases": [CVE], "summary": "Flaw in org.vulnlib.StrictParser", "details": "Flaw in org.vulnlib.StrictParser",
        "affected": [{"package": {"ecosystem": "Maven", "name": "org.vulnlib:vulnlib"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}],
        "references": [], "database_specific": {"severity": "HIGH"}}
    advisories = {advisory["id"]: advisory}
    if second_advisory:
        advisories["GHSA-srch-0002"] = {**advisory, "id": "GHSA-srch-0002", "aliases": [second_advisory],
                                        "summary": "Another flaw", "details": "Another flaw"}
    transport = ScriptedTransport({
        **routes, "solrsearch": {"response": {"docs": []}}, "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
        "api.osv.dev/v1/querybatch": lambda method, url, body: {"results": [
            {"vulns": [{"id": name} for name in advisories] if (q.get("package") or {}).get("name") == "org.vulnlib:vulnlib" else []}
            for q in json.loads(body)["queries"]]},
        **{f"api.osv.dev/v1/vulns/{name}": record for name, record in advisories.items()}})
    path = tmp_path / "shop-1.0.zip"
    path.write_bytes(make_zip({"shop/lib/vulnlib-1.0.0.jar": vulnlib, "shop/lib/otherlib-2.0.0.jar": otherlib, **delivery}))
    out = tmp_path / "out"
    result = scan([path], Net(cache_dir=tmp_path / "cache", transport=transport),
                  Options(scan_js=False, licenses=False, upgrades=False, keep_code=True, **options), log=lambda _: None,
                  code_dir=out / "code")
    write_all(result, out)
    return out


def _delivery(**changed):
    return {"shop/lib/shop-app-1.0.jar": make_jar(extra={**APPLICATION, "application.properties": SETTINGS}),
            "shop/conf/shop.yml": "server:\n  port: 9090\nacme:\n  ledger:\n    pin: 4711\n",
            "shop/conf/logback.xml": "<configuration><root level='INFO'/></configuration>",
            "shop/bin/start.sh": "java -cp lib/* com.acme.web.Entry\n", **changed}


@pytest.fixture(scope="module")
def shop(tmp_path_factory):
    return _scan(tmp_path_factory.mktemp("shop"), _delivery())


def _server(out, tmp_path, access):
    service = Service(Config(results=tmp_path / "results", lookup="local", code_access=access),
                      net=Net(cache_dir=tmp_path / "srv", transport=ScriptedTransport({}), offline=True))
    scan_id = service.open_result(str(out))["scan_id"]
    return service, scan_id


@pytest.fixture
def full(shop, tmp_path):
    service, scan_id = _server(shop, tmp_path, "full")
    return lambda kind, query, **more: service.search_code(scan_id, kind, query, **more)


@pytest.fixture
def masked(shop, tmp_path):
    service, scan_id = _server(shop, tmp_path, "masked")
    return lambda kind, query, **more: service.search_code(scan_id, kind, query, **more)


def _classes(answer):
    return {hit["class"] for hit in answer["hits"]}


def test_calls_are_found_through_what_a_class_extends_and_implements(full):
    answer = full("call", "org.vulnlib.Parser.parse")
    through = {hit["class"]: (hit["through"], hit.get("overridden_in")) for hit in answer["hits"]}
    assert through == {"com.acme.web.Entry": ("subtype", None),
                       "com.acme.hidden.Feeder": ("subtype", "com.acme.hidden.AcmeParser")}
    assert answer["found"] and answer["searched"]["classes"] == len(APPLICATION)
    assert all(hit["at"] > 0 and hit["method"] for hit in answer["hits"])
    # Through the interface it implements: which class the call runs is not in the call.
    implemented = full("call", "org.vulnlib.FileSource.read")
    assert [(hit["class"], hit["through"]) for hit in implemented["hits"]] == [("com.acme.hidden.NightJob", "supertype")]
    # A static method and a constructor are not called through a supertype.
    assert not full("call", "org.vulnlib.StrictParser.<init>")["found"]


def test_a_descriptor_narrows_and_a_wrong_name_gets_the_right_ones(full):
    assert not full("call", "org.vulnlib.Parser.parse(I)V")["found"]
    with pytest.raises(Refused, match=r"no method prase.*close, create, parse"):
        full("call", "org.vulnlib.Parser.prase")
    with pytest.raises(Refused, match=r"no descriptor \(J\)V.*\(I\)V"):
        full("call", "org.vulnlib.Parser.parse(J)V")
    with pytest.raises(Refused, match="class.method"):
        full("call", "parse")


@pytest.mark.parametrize("exact, others", [(exact, others) for exact, *others in [
    ("java.lang.Class.forName(Ljava/lang/String;)Ljava/lang/Class;", "java.lang.Class.forName(java.lang.String)",
     "java.lang.Class.forName(String)", "java.lang.Class.forName( final String name )", "java.lang.Class.forName(Ljava/lang/String;)",
     "java/lang/Class.forName:(Ljava/lang/String;)Ljava/lang/Class;", "java.lang.Class#forName(String)", "java.lang.Class::forName"),
    ("java.util.Map.ofEntries([Ljava/util/Map$Entry;)Ljava/util/Map;", "java.util.Map.ofEntries(java.util.Map.Entry<?, ?>...)",
     "java.util.Map.ofEntries(Map.Entry[])", "java.util.Map.ofEntries(java.util.Map$Entry...)", "java.util.Map.ofEntries([Ljava.util.Map$Entry;)Ljava.util.Map;"),
    ("java.util.Map$Entry.getValue()Ljava/lang/Object;", "java.util.Map.Entry.getValue()", "java.util.Map.Entry.getValue",
     "java/util/Map$Entry.getValue()", "java/util/Map.Entry.getValue()"),
    ("java.io.File.<init>(Ljava/lang/String;)V", "java.io.File(java.lang.String)", "java.io.File.File(String)", "java.io.File.<init>(String)",
     "java.io.File::new", "java.io.File.new(String)", 'java/io/File."<init>":(Ljava/lang/String;)V'),
    ("java.util.AbstractMap$SimpleEntry.<init>(Ljava/lang/Object;Ljava/lang/Object;)V", "java.util.AbstractMap.SimpleEntry(Object, Object)",
     "java.util.AbstractMap$SimpleEntry.SimpleEntry(Object, Object)", "java.util.AbstractMap.SimpleEntry::new"),
    ("java.util.List.add(ILjava/lang/Object;)V", "java.util.List.add(int, java.lang.Object)", "java.util.List.add(int index, Object element)"),
    ("java.io.InputStream.read([BII)I", "java.io.InputStream.read(byte[], int, int)", "java.io.InputStream.read(byte b[], int off, int len)"),
    ("java.util.Collections.sort(Ljava/util/List;Ljava/util/Comparator;)V",
     "java.util.Collections.sort(java.util.List<T>, java.util.Comparator<? super Map.Entry<K, V>>)"),
    ("java.lang.String.format(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;", "java.lang.String.format(String, Object...)",
     "java.lang.String.format(java.lang.String, java.lang.Object[])"),
    ("org.vulnlib.Parser.parse(I)V", "org.vulnlib.Parser.parse(int)", "org.vulnlib.Parser.parse(int depth)", "org.vulnlib.Parser.parse(I)"),
]])
def test_a_method_is_the_same_one_however_its_parameters_are_written(full, exact, others):
    answer = full("call", exact, unit="libraries")
    assert answer["found"] is not exact.startswith("org.vulnlib") and answer["complete"]
    for query in others:
        other = full("call", query, unit="libraries")
        assert (other["hits"], other["complete"]) == (answer["hits"], True), query


@pytest.mark.parametrize("kind, query, told", [
    # Of a class that the delivery lacks nothing says which methods it has: it is called, and not with these parameters.
    ("call", "java.lang.Class.forName(java.lang.string)", r"no call.*\(Ljava/lang/String;\)Ljava/lang/Class;"),
    ("call", "java.lang.Class.forName()", r"\(Ljava/lang/String;\)Ljava/lang/Class;"),
    ("call", "java.lang.Class.forName(Ljava/lang/String;)V", r"\(Ljava/lang/String;\)Ljava/lang/Class;"),
    ("call", "java.util.List.add(java.lang.String)", r"whole descriptor only.*\(ILjava/lang/Object;\)V, \(Ljava/lang/Object;\)Z"),
    ("call", "java.util.List.add(bject)", r"\(Ljava/lang/Object;\)Z"), ("call", "java.util.List.add(E)", r"\(Ljava/lang/Object;\)Z"),
    ("call", "java.util.Map.ofEntries([Ljava/util/Map.Entry;)Ljava/util/Map;", r"those there are have: \(\[Ljava/util/Map\$Entry;\)"),
    ("call", "java.util.Collections.sort(Ljava/util/List,Ljava/util/Comparator;)V", "class.method"),
    ("call", "java.util.List.add(Ljava//lang/Object;)Z", "class.method"),
    ("call", "java.io.InputStream.read(byte, int, int)", r"\(\[BII\)I"),
    ("call", "java.lang.Class.forName(Ljava/lang/String)", "class.method"),
    ("call", "java.lang.Class.forName(String", "class.method"),
    ("call", "java.lang.Class.forName(java.lang.String)java.lang.Class", "class.method"),
    ("call", "java.lang.Class", "java.lang.Class is a class, which kind type takes"),
    ("call", "java.util.Map.Entry", "java.util.Map.Entry is a class, which kind type takes"),
    ("call", "Class.forName(java.lang.String)", "the query has no package"),
    ("call", "Parser.parse", "with one there are: org.vulnlib.Parser"),
    ("call", "java.awt.X11.Window.show()", "more than one class"),
    ("call", "org.vulnlib.Parser.parse(long)", r"no descriptor \(long\); it has: \(\)V, \(I\)V"),
    ("type", "java.util.List<String>", "full name of one class"), ("type", "Parser", "with one there are: org.vulnlib.Parser"),
    ("type", "java.util", "java.util is a package"), ("type", "java.util.Map::get", "full name of one class"),
    ("type", "java.util.List.add", "java.util.List.add is not one: a method is what kind call takes"),
    ("string", '"strict-mode"', "without the quotes"),
])
def test_a_query_written_wrong_is_refused_and_not_answered_with_none(full, kind, query, told):
    with pytest.raises(Refused, match=told):
        full(kind, query, unit="libraries")


@pytest.mark.parametrize("kind, query, told", [
    ("class", "Entry()", "part of a class's name"), ("class", "com.acme.*.Entry", "part of a class's name"),
    ("class", "Entry, Row", "part of a class's name"), ("file", "shop*yml", "without . and"), ("file", "sh?p.yml", "without . and"),
    ("config", "'server.port'", "without the quotes")])
def test_a_part_of_a_name_that_no_name_can_have_is_refused(full, kind, query, told):
    with pytest.raises(Refused, match=told):
        full(kind, query)


@pytest.fixture(scope="module")
def deployed(tmp_path_factory):
    """An application that refers to classes the delivery lacks, as those of the servlet container are."""
    return _scan(tmp_path_factory.mktemp("deployed"), _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar(extra={
        **APPLICATION, "com/acme/web/Front.class": make_class(
            "com/acme/web/Front", "javax/servlet/http/HttpServlet", new=("net/gone/Reader",),
            virtual=(("java/lang/Runtime", "exec"), ("java/util/ArrayList", "ensureCapacity"), ("com/acme/web/Entry$Row", "run"))),
        "com/acme/web/Entry$java.class": make_class("com/acme/web/Entry$java"), "com/acme/java/Beans.class": make_class("com/acme/java/Beans"),
        "com/acme/web/Front$JavaPages.class": make_class("com/acme/web/Front$JavaPages"),
        "com/acme/web/Last$.class": make_class("com/acme/web/Last$"),       # as Scala names the class of an object
        "com/acme/web/Last.class": make_class("com/acme/web/Last", new=("com/acme/web/Entry$java",))})}))


# How a name is written that has hits, and ways to write it that are not what the search takes.
MISWRITTEN = [
    ("type", "org.vulnlib.StrictParser", "@org.vulnlib.StrictParser", "org.vulnlib.StrictParser.java", "org/vulnlib/StrictParser.java",
     "org.vulnlib", "org/vulnlib", "org.vulnlib.strictparser", "org.vulnlib.Strictparser", "Org.Vulnlib.StrictParser", "org.vulnlib.StrictParser.parse",
     "src/main/java/org/vulnlib/StrictParser.java", "build/classes/org/vulnlib/StrictParser.class", "shop/lib/vulnlib-1.0.0.jar!/org/vulnlib/StrictParser.class",
     "org.vulnlib.StrictParser.kt", "@strictparser", "@org/vulnlib/StrictParser", "org.vulnlib.strictParser", "/org/vulnlib/StrictParser",
     "org.vulnlib.StrictParser."),
    ("type", "com.acme.web.Entry", "com.acme.web.entry", "WEB-INF/classes/com/acme/web/Entry.class", "com.acme", "@com.acme.web.Entry"),
    ("type", "com.acme.web.Entry$Row", "com.acme.web.Entry.row", "com.acme.web.entry$Row", "com.acme.web.Entry$Row.java", "com.acme.web.Entry.Row.java"),
    ("type", "com.acme.web.Entry$java", "com.acme.web.Entry.java", "com/acme/web/Entry.java"),
    # The delivery lacks the class, and what refers to it shows how it is written.
    ("type", "javax.servlet.http.HttpServlet", "javax.servlet.http.httpservlet", "javax.servlet.http", "@javax.servlet.http.HttpServlet",
     "javax.servlet.http.HttpServlet.java"),
    ("type", "net.gone.Reader", "net.gone", "net.gone.reader", "net/gone/Reader.java", "WEB-INF/classes/net/gone/Reader.class",
     "app.war!/WEB-INF/lib/gone.jar!/net/gone/Reader.class", "src/main/java/net/gone/Reader.java"),
    ("type", "java.lang.Runtime", "java.lang.runtime", "java.lang.RunTime", "java.lang", "java.lang.Runtime.java", "java/lang/runtime",
     "WEB-INF/classes/java/lang/Runtime.class", "build/classes/java/lang/Runtime.class", "src/main/java/java/lang/Runtime.java"),
    ("class", "org.vulnlib.StrictParser", "@org.vulnlib.StrictParser", "org.vulnlib.StrictParser.java", "org/vulnlib/StrictParser.java",
     "org.vulnlib.strictparser", "src/main/java/org/vulnlib/StrictParser.java", "BOOT-INF/classes/org/vulnlib/StrictParser.class",
     "org.vulnlib.StrictParser.parse", "org\\vulnlib\\StrictParser.java", "@org/vulnlib/StrictParser", "/org/vulnlib/StrictParser",
     "/org/vulnlib/StrictParser.java", "org.vulnlib.StrictParser.", "vulnlib.StrictParser.java"),
    ("class", "StrictParser", "@StrictParser", "StrictParser.java", "strictparser.class", "/StrictParser", "StrictParser."),
    # The file that a class is in, and the end of a sentence, though it has classes inside whose names go on like that.
    ("class", "com.acme.web.Entry", "com.acme.web.Entry.", "web.Entry.", "/com/acme/web/Entry."),
    ("class", "com.acme.web.Entry$Row", "com.acme.web.Entry.Row.java", "com.acme.web.Entry$Row.getName", "com.acme.web.Entry.Row.getName"),
    ("class", "com.acme.web.Front", "com.acme.web.Front.java"),
    ("class", "com.acme.web.Last", "com.acme.web.Last.", "Last.", "com/acme/web/Last.", "com.acme.web.Last.java"),
    ("class", "com.acme.web.Entry$java", "com.acme.web.Entry.java"),
    ("call", "org.vulnlib.Parser.parse", "org.vulnlib.Parser.Parse", "org.vulnlib.Parser.PARSE", "org.vulnlib.parser.parse", "org.vulnlib.Parser.java.parse",
     "org/vulnlib/Parser.java#parse", "@org.vulnlib.Parser.parse", "org.vulnlib.parse", "com.acme.hidden.AcmeParser.Parse"),
    # Of the platform's classes there is no list of methods: those that are called are what shows it.
    ("call", "java.lang.Runtime.exec", "java.lang.Runtime.Exec", "java.lang.runtime.exec", "java.lang.Runtime.EXEC"),
    ("call", "java.util.ArrayList.ensureCapacity", "java.util.ArrayList.ensurecapacity", "java.util.ArrayList.EnsureCapacity",
     "java.util.AbstractList.EnsureCapacity"),
]


@pytest.mark.parametrize("kind, right, wrong", [(kind, right, wrong) for kind, right, *ways in MISWRITTEN for wrong in ways])
def test_a_name_that_is_written_wrong_is_read_as_what_it_means_or_refused(deployed, tmp_path, kind, right, wrong):
    service, scan_id = _server(deployed, tmp_path, "full")
    hits = service.search_code(scan_id, kind, right)["hits"]
    assert hits
    try:
        answer = service.search_code(scan_id, kind, wrong)
        assert answer["hits"] == hits and (kind == "class" or answer["notes"])
    except Refused as refusal:
        assert "a query of kind" in str(refusal) or "it declares: " in str(refusal)
    evidence = [{"search": {"kind": kind, "query": wrong}, "found": False}, {"record": "GHSA-srch-0001", "text": "Flaw in org.vulnlib.StrictParser"}]
    with pytest.raises(Refused, match="a query of kind|it declares: |finds something"):
        service.record_review(scan_id, CVE, PURL, "call", "no", "nothing uses it", evidence)


@pytest.mark.parametrize("kind, query, told", [
    ("type", "org.vulnlib.strictparser", "what has the same letters is written org.vulnlib.StrictParser$"),
    ("type", "java.util.arraylist", "is written java.util.ArrayList$"), ("type", "javax.servlet.http.httpservlet", "is written javax.servlet.http.HttpServlet$"),
    ("type", "org.vulnlib", "org.vulnlib is a package$"), ("type", "jakarta.websocket", "jakarta.websocket is a package$"),
    ("type", "com.acme.java", "com.acme.java is a package$"), ("type", "net.gone", "net.gone is a package$"),
    ("type", "org.vulnlib.StrictParser.parse", "org.vulnlib.StrictParser is a class, and .* what kind call takes$"),
    ("call", "org.vulnlib.parse", "org.vulnlib is a package$"), ("call", "org.vulnlib.Parser.Parse", "it declares: parse, <init>, "),
    ("call", "java.util.ArrayList.ensurecapacity", "is written java.util.ArrayList.ensureCapacity$"),
    # Not all that the class extends is known, and it may have the method from there.
    ("call", "com.acme.web.Front.Run", "is written com.acme.web.Front.run$"),
    ("class", "org.vulnlib.StrictParser.parse", "org.vulnlib.StrictParser is one: a method is what kind call takes$")])
def test_the_refusal_says_how_the_name_is_written(deployed, tmp_path, kind, query, told):
    service, scan_id = _server(deployed, tmp_path, "full")
    with pytest.raises(Refused, match=told):
        service.search_code(scan_id, kind, query)


@pytest.mark.parametrize("kind, query", [
    ("type", "org.absent.Widget"), ("type", "org.absent.widget"), ("type", "org.absent"), ("type", "org.absent.Widget.java"), ("type", "org.vulnlib.Lexer"),
    ("type", "org.vulnlib.Parser.Lexer"), ("type", "org.shaded.org.vulnlib.Parser"), ("type", "java.util.LinkedTransferQueue"),
    ("class", "org.absent.Widget"), ("class", "Widget.java"), ("class", "org.vulnlib.Parser.Lexer"), ("call", "java.util.ArrayList.trimToSize"),
    # Something else has a method that is called nearly so.
    ("call", "java.util.ArrayList.parsE")])
def test_a_name_that_nothing_shows_to_be_written_wrong_gets_the_answer_that_there_is_none(deployed, tmp_path, kind, query):
    service, scan_id = _server(deployed, tmp_path, "full")
    answer = service.search_code(scan_id, kind, query)
    assert not answer["found"] and answer["complete"]
    assert kind != "type" or "check the name" in " ".join(answer["notes"])


def test_that_a_method_is_not_called_with_these_parameters_is_said_of_a_whole_descriptor_with_those_it_is_called_with(full):
    answer = full("call", "java.lang.Class.forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;", unit="libraries")
    assert not answer["found"] and answer["complete"]
    assert "with other parameters than those asked for: (Ljava/lang/String;)Ljava/lang/Class;" in " ".join(answer["notes"])
    # The same where some are found.
    some = full("call", "java.util.List.add(int, Object)", unit="libraries")
    assert some["found"] and "asked for: (Ljava/lang/Object;)Z" in " ".join(some["notes"])
    # No call at all: then nothing shows that the parameters are written wrong.
    assert full("call", "java.lang.Runtime.exec(java.lang.String)", unit="libraries")["complete"]


def test_a_nested_class_may_be_written_as_java_does_and_the_answer_says_how_it_was_read(full):
    assert full("type", "java.util.Map.Entry", unit="libraries")["hits"] == full("type", "java.util.Map$Entry", unit="libraries")["hits"]
    assert full("type", "java/util/Map.Entry", unit="libraries")["hits"] == full("type", "java.util.Map$Entry", unit="libraries")["hits"]
    assert full("type", "Ljava/util/Map$Entry;", unit="libraries")["hits"] == full("type", "java.util.Map$Entry", unit="libraries")["hits"]
    assert "java.util.One.Two.Three was taken as java.util.One$Two$Three" in " ".join(full("type", "java.util.One.Two.Three")["notes"])
    assert "java.util.Map.Entry was taken as java.util.Map$Entry" in " ".join(full("type", "java.util.Map.Entry")["notes"])
    assert _classes(full("class", "Entry.Row")) == _classes(full("class", "com.acme.web.Entry.Row")) == {"com.acme.web.Entry$Row"}
    assert not any("was taken as" in note for note in full("class", "com.acme.web.Entry$Row").get("notes", ()))
    assert full("class", "WEB-INF/classes/com/acme/web/Entry.class")["notes"] == [
        "WEB-INF/classes/com/acme/web/Entry was taken as com.acme.web.Entry"]
    for query in ("Entry$Row", "Lcom/acme/web/Entry$Row;", "com/acme/web/Entry$Row.class"):
        assert _classes(full("class", query)) == {"com.acme.web.Entry$Row"}, query
    # A class of the platform is not in the delivery: a wrong name of one looks as one that nothing uses.
    assert "nothing that was read names java.util.Lisst: check the name" in " ".join(full("type", "java.util.Lisst")["notes"])


ODD = {
    "com/acme/odd/Money.class": make_class(
        "com/acme/odd/Money", interfaces=("java/lang/Comparable",),
        declares=("compareTo(Lcom/acme/odd/Money;)I", "bridge compareTo(Ljava/lang/Object;)I", "Money(I)V")),
    "com/acme/odd/Till.class": make_class("com/acme/odd/Till", extra_methods=(_calling(
        ("com/acme/odd/Money", "compareTo", "(Ljava/lang/Object;)I"), ("com/acme/odd/Money", "Money", "(I)V")),)),
    "com/acme/odd/lower$Part.class": make_class("com/acme/odd/lower$Part"),
    "com/acme/odd/Uses.class": make_class("com/acme/odd/Uses", new=("com/acme/odd/lower$Part",)),
    "com/acme/odd/box/Row.class": make_class("com/acme/odd/box/Row"), "com/acme/odd/Box$Row.class": make_class("com/acme/odd/Box$Row"),
    "javax/acme/Tool.class": make_class("javax/acme/Tool", declares=("work",)),
    "com/acme/odd/Names.class": make_class("com/acme/odd/Names", "java/util/ArrayList", declares=("ForName",), new=("Sun/Ledger", "Sun/misc/Ledger")),
    "Sun/Ledger.class": make_class("Sun/Ledger"), "Sun/misc/Ledger.class": make_class("Sun/misc/Ledger"),
    "com/acme/odd/Asks.class": make_class("com/acme/odd/Asks", virtual=(
        ("com/acme/odd/Names", "ForName"), ("net/gone/Link", "getUrl"), ("net/gone/Link", "getURL"))),
}


@pytest.fixture(scope="module")
def odd_shop(tmp_path_factory):
    return _scan(tmp_path_factory.mktemp("odd"), _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar(extra={**APPLICATION, **ODD})}))


def test_names_that_are_not_written_as_java_s_usually_are(odd_shop, tmp_path):
    service, scan_id = _server(odd_shop, tmp_path, "full")
    full = lambda kind, query: service.search_code(scan_id, kind, query)  # noqa: E731
    # A nested class in one whose name begins with a small letter, and a package that begins with a capital one.
    assert _classes(full("type", "com.acme.odd.lower.Part")) == {"com.acme.odd.Uses"}
    assert not full("type", "java/awt/X11/Window")["found"]
    # A method called as its class is, which is no constructor, and one with a capital that a class at hand does not have.
    assert _classes(full("call", "com.acme.odd.Money.Money(int)")) == {"com.acme.odd.Till"}
    with pytest.raises(Refused, match="has no method Work; it declares: .*work"):
        full("call", "javax.acme.Tool.Work")
    # What is written like the query comes before what only may be meant by it.
    assert _classes(full("class", "box.Row")) == {"com.acme.odd.box.Row"}


def test_two_methods_that_differ_in_capital_letters_only_are_both_found(odd_shop, tmp_path):
    service, scan_id = _server(odd_shop, tmp_path, "full")
    for name in ("getUrl", "getURL"):
        assert [hit["calls"] for hit in service.search_code(scan_id, "call", f"net.gone.Link.{name}")["hits"]] == [f"net.gone.Link.{name}()V"]


def test_what_the_application_has_in_other_capitals_is_not_told_where_its_names_are_not(odd_shop, tmp_path):
    """A library calls forName, so anybody may ask for it; that a list of the application's has a ForName is its own affair.
    So is a package that is called nearly as one of the platform's."""
    queries = [("call", "java.util.ArrayList.forName", "ForName"), ("type", "sun.misc.Ledger", "Sun.misc.Ledger")]
    service, scan_id = _server(odd_shop, tmp_path, "full")
    for kind, query, there in queries:
        with pytest.raises(Refused, match=f"is written .*{there}"):
            service.search_code(scan_id, kind, query)
    service, scan_id = _server(odd_shop, tmp_path / "2", "masked")
    for kind, query, there in queries:
        assert not service.search_code(scan_id, kind, query)["found"]
    # The platform has no class right in the folder sun: one that is asked about there is refused, whatever the delivery has.
    refused = set()
    for query in ("sun.Ledger", "sun.Gone"):
        with pytest.raises(Refused) as refusal:
            service.search_code(scan_id, "type", query)
        refused.add(str(refusal.value))
    assert len(refused) == 1


def test_what_a_library_refers_to_is_told_in_a_search_of_the_libraries(tmp_path):
    otherlib = {"org/otherlib/Late.class": make_class("org/otherlib/Late", new=("net/far/Reader",), virtual=(("net/far/Reader", "drain"),))}
    monkey = {**OTHER, **otherlib}
    with pytest.MonkeyPatch.context() as patched:
        patched.setitem(globals(), "OTHER", monkey)
        out = _scan(tmp_path / "scan", _delivery())
    service, scan_id = _server(out, tmp_path, "masked")
    for kind, right, wrong in (("type", "net.far.Reader", "net.far.reader"), ("call", "net.far.Reader.drain", "net.far.Reader.Drain")):
        assert service.search_code(scan_id, kind, right, unit="libraries")["found"]
        with pytest.raises(Refused, match=f"is written {right}$"):
            service.search_code(scan_id, kind, wrong, unit="libraries")


def test_a_call_of_the_method_that_the_compiler_added_is_one_of_the_method_it_calls(odd_shop, tmp_path):
    service, scan_id = _server(odd_shop, tmp_path, "full")
    for query in ("com.acme.odd.Money.compareTo(Money)", "com.acme.odd.Money.compareTo(Lcom/acme/odd/Money;)I"):
        [hit] = service.search_code(scan_id, "call", query)["hits"]
        assert (hit["class"], hit["through"]) == ("com.acme.odd.Till", "the class itself")


def test_what_the_calls_through_other_classes_have_for_parameters_is_told_as_well(full):
    """Rows extends the platform's ArrayList, and nothing calls the list's own."""
    with pytest.raises(Refused, match=r"whole descriptor only.*\(Lcom/acme/web/Entry;\)Z"):
        full("call", "java.util.ArrayList.add(String)")
    # What net.gone.Reader extends is not known: it may be a stream, whose close may have been written wrong.
    assert not full("call", "java.io.InputStream.close(int)")["complete"]
    assert full("call", "java.io.InputStream.close(I)V")["complete"]


@pytest.mark.parametrize("query, files", [
    ("*.yml", {"conf/shop.yml"}), ("conf\\shop.yml", {"conf/shop.yml"}), ("./conf/shop.yml", {"conf/shop.yml"}),
    ("/shop.yml", {"conf/shop.yml"}), ("shop/conf/shop.yml", {"conf/shop.yml"}), ("shop-1.0.zip!/shop/conf/shop.yml", {"conf/shop.yml"}),
    ("lib/shop-app-1.0.jar!/application.properties", {"application.properties"}), ("shap/conf/shop.yml", set()),
    ("shop-app-1.0.jar", {"shop-1.0.zip!/shop/lib/shop-app-1.0.jar"})])
def test_a_file_is_found_as_a_path_or_a_pattern_of_its_end(full, query, files):
    assert {hit["file"] for hit in full("file", query)["hits"]} == files


def test_a_setting_written_as_in_a_properties_file_is_found_in_yaml(full):
    assert [hit["text"] for hit in full("config", "server.port=9090")["hits"]] == ["port: 9090"]
    assert [hit["text"] for hit in full("config", "server.port=8080")["hits"]] == ["server.port=8080"]
    # What is written as asked for is the whole answer.
    assert [hit["text"] for hit in full("config", "port=")["hits"]] == ["server.port=8080"]
    assert not full("config", "server.port=9091")["found"]
    assert "not as a pattern" in " ".join(full("config", "server.*port")["notes"])
    assert "not as a pattern" in " ".join(full("string", "ldap|jdbc")["notes"])


def test_a_call_on_a_class_whose_supertypes_are_not_known_leaves_the_answer_open(full):
    """net.gone.Reader is not in the delivery: it may extend the class that is asked about."""
    answer = full("call", "org.vulnlib.Parser.close")
    assert not answer["found"] and not answer["complete"]
    assert answer["may_be_related"]["classes"] == "net.gone.Reader"
    assert full("call", "org.vulnlib.Parser.create")["complete"]


def test_types_strings_classes_files_and_configuration(full):
    kinds = {hit["class"]: hit["as"] for hit in full("type", "org.vulnlib.StrictParser")["hits"]}
    assert set(kinds) == {"com.acme.web.Entry", "com.acme.hidden.NightJob"} and "string" in kinds["com.acme.hidden.NightJob"]
    assert [hit["text"] for hit in full("string", "ACME:ledger")["hits"]] == ["jdbc:acme:ledger"]
    names = full("class", "Parser")["hits"]
    assert names[0]["class"] == "org.vulnlib.Parser" and {"com.acme.hidden.AcmeParser"} < {hit["class"] for hit in names}
    assert {hit["file"] for hit in full("file", "application.properties")["hits"]} == {"application.properties"}
    lines = full("config", "server.port")["hits"]
    assert {(hit["resource"].rpartition("/")[2], hit["line"]) for hit in lines} == {("application.properties", 1), ("shop.yml", 2)}
    # Spring reads maxHttpSize and max-http-size as one name.
    assert full("config", "defaultPropertyInclusion")["hits"][0]["line"] == 3
    assert not full("config", "no.such.setting")["found"] and full("config", "no.such.setting")["complete"]


def test_the_libraries_are_searched_when_they_are_named(full):
    own = full("call", "org.vulnlib.StrictParser.parse")
    assert "org.otherlib.Bridge" not in _classes(own) and any("libraries" in note for note in own["notes"])
    assert _classes(full("call", "org.vulnlib.StrictParser.parse", unit="libraries")) == {"org.otherlib.Bridge"}
    for name in ("otherlib-2.0.0.jar", "org.otherlib:otherlib", "pkg:maven/org.otherlib/otherlib@2.0.0"):
        assert _classes(full("call", "org.vulnlib.StrictParser.parse", unit=name)) == {"org.otherlib.Bridge"}
    assert full("string", "strict-mode", unit="libraries")["hits"][0]["class"] == "org.vulnlib.StrictParser"
    with pytest.raises(Refused, match="unit is not one"):
        full("call", "org.vulnlib.Parser.parse", unit="nolib")


def test_below_full_access_a_search_takes_public_names_only_and_tells_no_place_outside_a_chain(masked, shop):
    masker = codestore.CodeStore.open(shop).masker
    answer = masked("call", "org.vulnlib.Parser.parse")
    assert _classes(answer) == {masker.mask_class("com/acme/web/Entry", dotted=True)}
    assert answer["found"] and answer["hits_not_shown"]["units"] == [masker.scrub_text("shop-app-1.0.jar")]
    assert answer["total_shown"] == len(answer["hits"]) == 1 and "total" not in answer
    assert not {"Feeder", "AcmeParser", "acme"} & set(re.findall(r"\w+", json.dumps(answer)))
    hidden = masked("call", "org.vulnlib.Source.read")
    # "total: 0" was read as nothing found.
    assert hidden["found"] and hidden["hits"] == [] and "total" not in hidden and hidden["hits_not_shown"]["units"]
    configured = masked("config", "ledger")
    assert not configured["found"] and not configured["complete"]
    assert "hunter2pass" not in json.dumps(masked("config", "server.port"))
    for kind, query in (("string", "jdbc"), ("file", "shop.yml"), ("class", "x")):
        if kind != "class":
            with pytest.raises(Refused):
                masked(kind, query)


@pytest.mark.parametrize("access", ["library", "masked"])
def test_that_no_library_has_a_class_says_nothing_of_the_applications_own(shop, tmp_path, access):
    service, scan_id = _server(shop, tmp_path, access)
    for query in ("NoSuchClass", "com.acme.hidden.NightJob"):
        answer = service.search_code(scan_id, "class", query)
        assert (answer["found"], answer["complete"]) == (False, False)
        assert [left["why"] for left in answer["not_searched"]] == [codesearch._OWN_CLASSES] and "NightJob" not in json.dumps(answer["not_searched"])
        with pytest.raises(Refused, match="complete"):
            service.record_review(scan_id, CVE, "pkg:maven/org.vulnlib/vulnlib@1.0.0", "call", "no", "not there",
                                  [{"search": {"kind": "class", "query": query}, "found": False}])
    # What was asked about was looked at whole, and what is found is there whatever else is.
    for unit in ("libraries", "vulnlib-1.0.0.jar"):
        answer = service.search_code(scan_id, "class", "NoSuchClass", unit)
        assert (answer["found"], answer["complete"]) == (False, True) and not answer.get("not_searched")
    answer = service.search_code(scan_id, "class", "StrictParser")
    assert answer["found"] and not answer.get("not_searched")


def test_with_every_class_open_to_it_a_search_for_one_is_complete(full):
    assert full("class", "NoSuchClass")["complete"] and full("class", "NightJob")["found"]


@pytest.mark.parametrize("access", ["library", "masked"])
def test_a_delivery_with_nothing_but_published_libraries_has_no_classes_that_were_passed_over(tmp_path, access):
    for name, more, is_complete in (("alone", {}, True), ("another", {"shop/lib/inner-1.0.jar": make_jar("com.acme", "inner", "1.0", extra=MERGED)}, False)):
        service, scan_id = _server(_scan(tmp_path / name, more), tmp_path / name, access)
        answer = service.search_code(scan_id, "class", "NoSuchClass")
        assert not answer["found"] and answer["complete"] is is_complete and "inner" not in json.dumps(answer)
        # Whoever names the libraries is told of which.
        answer = service.search_code(scan_id, "class", "NoSuchClass", "libraries")
        assert (answer["found"], answer["complete"], answer["scope"]) == (False, True, "the libraries verified as published")


GUESSES = [
    ("com.acme.hidden.NightJob", "com.acme.hidden.NightJab"), ("com.acme.web.Entry", "com.acme.web.Entri"),
    ("com.acme.hidden.NightJob.sweepLedger", "com.acme.hidden.NightJab.sweepLodger"),
    ("com.acme.web.Entry$Row", "com.acme.web.Entry$Raw"), ("com.acme.web.Entry.Row", "com.acme.web.Entry.Raw"),
    ("com.acme.web.Entry.Row.run", "com.acme.web.Entry.Raw.run"), ("com.acme.web.Entry.Entry", "com.acme.web.Entri.Entri"),
    ("com.acme.web.Entry(int)", "com.acme.web.Entri(int)"), ("com.acme.web.Entry.run(Row)", "com.acme.web.Entri.run(Raw)"),
    ("com.acme.web.Entry.run()V", "com.acme.web.Entri.run()V"), ("Lcom/acme/web/Entry;", "Lcom/acme/web/Entri;"), ("Entry.Row", "Entry.Raw"),
    ("Entry.run", "Entri.run"), ("com.acme.web.Entry.class", "com.acme.web.Entri.class"), ("shop-app-1.0.jar", "shap-app-1.0.jar"),
    ("NightJob", "NightJab"), ("sweepLedger", "sweepLodger"), ("hunter2pass", "hunter3pass"), ("shop.yml", "shap.yml"),
    ("acme.ledger.secret", "acme.lodger.secret"), ("acme.ledger.secret=hunter2pass", "acme.ledger.secret=hunter3pass"), ("jdbc:acme:ledger", "jdbc:acme:lodger"), ("org.mergedlib.Tool", "org.mergedlib.Taol"),
    ("java.util.List.sweepLedger", "java.util.List.sweepLodger"),
    ("org.vulnlib.Parser.sweepLedger", "org.vulnlib.Parser.sweepLodger"),
    # Below a package of the application and below none, and no class in either.
    ("com.acme.web.Nope", "com.acne.web.Nope"), ("com.acme.web", "com.acne.web"), ("com/acme/web/Nope.class", "com/acne/web/Nope.class"),
    # As long as a query may be: what stands for a word of it is longer.
    ("com.acme.web" + ".a" * 144, "com.acne.web" + ".a" * 144),
    # Folders of the delivery.
    ("shop/lib", "shap/lib"), ("shop-1.0.zip!/shop/conf", "shop-1.0.zip!/shap/conf"),
    ("java.util.ArrayList.add(com.acme.web.Entry)", "java.util.ArrayList.add(com.acme.web.Entri)"),
    ("java.util.ArrayList.add(Entry)", "java.util.ArrayList.add(Entri)"),
    # A method that a library of the delivery has.
    ("org.vulnlib.Parser.parse(com.acme.web.Entry)", "org.vulnlib.Parser.parse(com.acne.web.Entri)"),
    ("org.vulnlib.Parser.parse(int, Entry[])", "org.vulnlib.Parser.parse(int, Entri[])"),
    ("org.vulnlib.Parser.parse(ILcom/acme/web/Entry;)V", "org.vulnlib.Parser.parse(ILcom/acne/web/Entri;)V"),
    ("java.util.ArrayList.add(Lcom/acme/web/Entry;)Z", "java.util.ArrayList.add(Lcom/acme/web/Entri;)Z"),
    # Written in a way that is read as another or refused.
    ("@com.acme.web.Entry", "@com.acme.web.Entri"), ("com.acme.web.Entry.java", "com.acme.web.Entri.java"), ("com.acme.web.entry", "com.acme.web.entri"),
    ("com/acme/web/Entry.java", "com/acme/web/Entri.java"), ("com.acme.web.entry.run", "com.acme.web.entri.run"), ("com.acme", "com.acne"),
    ("com.acme.web.Entry.Run", "com.acme.web.Entri.Run"), ("WEB-INF/classes/com/acme/web/Entry.class", "WEB-INF/classes/com/acme/web/Entri.class"),
    ("com.acme.web.Entry.java.run", "com.acme.web.Entri.java.run"), ("com/acme/web/Entry.java#run", "com/acme/web/Entri.java#run"),
    ("src/main/java/com/acme/web/Entry.java#run", "src/main/java/com/acme/web/Entri.java#run"), ("com.acme.web.Entry.", "com.acme.web.Entri."),
    ("org.mergedlib.tool", "org.mergedlib.taol"), ("org.mergedlib", "org.margedlib"), ("java.util.List.SweepLedger", "java.util.List.SweepLodger"),
    ("org.vulnlib.Parser.SweepLedger", "org.vulnlib.Parser.SweepLodger"), ("com.acme.hidden.AcmeParser.Parse", "com.acme.hidden.AcneParser.Parse"),
    ("shop-app", "shap-app"), ("(Lcom/acme/web/Entry;)V", "(Lcom/acme/web/Entri;)V"), ("COM.ACME.WEB.ENTRY", "COM.ACME.WEB.ENTRI"),
]


def _as_the_other(text, right, wrong):
    """The answer to the wrong guess with the words that only the right one has."""
    for there, here in zip(re.findall(r"\w+", right), re.findall(r"\w+", wrong), strict=True):
        if there != here:
            text = re.sub(rf"\b{here}\b", there, text)
    return text


def _asked(scan_id: str, guess: str) -> list[tuple[str, dict]]:
    """Every tool that takes a name, asked with a guess."""
    parser, on = "org.vulnlib.Parser", {"scan_id": scan_id}

    def review(item, component=PURL):
        return "record_review", {**on, "vuln_id": CVE, "component": component, "aspect": "call", "verdict": "yes", "reason": "a note",
                                 "evidence": [item]}
    return [
        *(("search_code", {**on, "kind": kind, "query": guess}) for kind in codesearch.KINDS),
        *(("search_code", {**on, "kind": kind, "query": guess, "unit": "libraries"}) for kind in codesearch.KINDS),
        ("search_code", {**on, "kind": "type", "query": parser, "unit": guess}),
        ("get_class", {**on, "class_name": guess}), ("get_class", {**on, "class_name": parser, "unit": guess}),
        ("get_method", {**on, "class_name": guess, "method": "run"}), ("get_method", {**on, "class_name": parser, "method": guess}),
        ("get_method", {**on, **dict(zip(("class_name", "method"), guess.rpartition(".")[::2]))}),
        ("get_method", {**on, "class_name": parser, "method": "parse", "descriptor": guess}),
        ("read_resource", {**on, "resource": guess}),
        *(review({"search": {"kind": kind, "query": guess}, "found": True}) for kind in codesearch.KINDS),
        review({"search": {"kind": "type", "query": parser, "unit": guess}, "found": True}),
        review({"class": guess, "method": "run"}), review({"resource": guess, "line": 1}),
        review({"class": parser, "method": "parse", "descriptor": "()V", "unit": guess}),
        review({"class": parser, "method": "parse", "descriptor": guess}), review({"flag": "x"}, guess),
        *((tool, {**on, name: guess}) for tool, name in (
            ("get_component", "purl"), ("get_vulnerability", "vuln_id"), ("get_candidate", "cve_id"), ("list_components", "text"),
            ("list_candidates", "text"), ("review_queue", "text"), ("list_reviews", "component"), ("list_reviews", "vuln_id"))),
        ("get_chain", {**on, "vuln_id": CVE, "component": guess}), ("open_result", {"path": guess}),
    ]


def _guesses(access: str) -> list[tuple[str, str]]:
    """At library access the chain of a finding names its classes and their jar as they are, and the coordinates of all jars
    are there: nothing is left to guess of them."""
    return [guess for guess in GUESSES if access == "masked" or "acme.web.Entry" not in guess[0].replace("/", ".")
            and guess[0] not in ("shop-app", "com.acme", "org.mergedlib")]


@pytest.mark.parametrize("access, right, wrong", [(access, *guess) for access in ("masked", "library") for guess in _guesses(access)])
def test_a_guess_that_is_right_gets_the_answer_of_one_that_is_wrong(merged_shop, tmp_path, access, right, wrong):
    service, scan_id = _server(merged_shop, tmp_path, access)

    def ask(tool, arguments):
        try:
            return json.dumps(getattr(service, tool)(**arguments), sort_keys=True)
        except Refused as refusal:
            return f"refused: {refusal}"

    for (tool, asked), (_, other) in zip(_asked(scan_id, right), _asked(scan_id, wrong), strict=True):
        assert ask(tool, asked) == _as_the_other(ask(tool, other), right, wrong), (tool, asked)


@pytest.mark.parametrize("right, wrong", _guesses("masked"))
def test_a_guess_gets_the_answer_of_one_that_is_wrong_where_no_code_is_kept_too(merged_shop, tmp_path, right, wrong):
    shutil.copytree(merged_shop, tmp_path / "bare")
    shutil.rmtree(tmp_path / "bare/code")
    service, scan_id = _server(tmp_path / "bare", tmp_path, "masked")

    def ask(tool, arguments):
        try:
            return json.dumps(getattr(service, tool)(**arguments), sort_keys=True)
        except Refused as refusal:
            return f"refused: {refusal}"

    for (tool, asked), (_, other) in zip(_asked(scan_id, right), _asked(scan_id, wrong), strict=True):
        assert ask(tool, asked) == _as_the_other(ask(tool, other), right, wrong), (tool, asked)


@pytest.mark.parametrize("guesses", [
    ("{}.sweepLedger", "{}.sweepLodger"), ("{}/acme.ledger.secret", "{}/acme.lodger.secret"), ("{}#sweepLedger", "{}#sweepLodger"),
    ("{}/shop.yml", "{}/shap.yml"), ("{}.NightJob", "{}.NightJab"), ("{}.run(Entry)", "{}.run(Entri)")])
def test_a_guess_beside_a_token_gets_the_answer_of_one_that_is_wrong(merged_shop, tmp_path, guesses):
    """A token that is known must not be the way to try what goes with it."""
    service, scan_id = _server(merged_shop, tmp_path, "masked")
    masker = codestore.CodeStore.open(merged_shop).masker
    known = [masker.mask_class("com/acme/web/Entry"), masker.packages["com/acme/web"], *sorted(masker.jars.values())[:1]]
    for token in known:
        right, wrong = (guess.format(token) for guess in guesses)
        for (tool, asked), (_, other) in zip(_asked(scan_id, right), _asked(scan_id, wrong), strict=True):
            answers = []
            for arguments in (asked, other):
                try:
                    answers.append(json.dumps(getattr(service, tool)(**arguments), sort_keys=True))
                except Refused as refusal:
                    answers.append(f"refused: {refusal}")
            assert answers[0] == _as_the_other(answers[1], right, wrong), (tool, asked)


def through_a_client(server, steps):
    """Run ``steps(client)`` against a server and return what it returns."""
    import anyio
    from mcp import Client

    async def main():
        async with Client(server) as client:
            return await steps(client)
    return anyio.run(main)


@pytest.mark.parametrize("access", ["masked", "library"])
def test_a_guess_gets_the_same_answer_from_the_server_that_clients_talk_to(merged_shop, tmp_path, access):
    """What refuses is one thing, and what tells the client another: the second once put the token of a right guess in its place."""
    pytest.importorskip("mcp")
    from binwitness.mcp_server import build_server
    service, scan_id = _server(merged_shop, tmp_path, access)

    async def steps(client):
        async def ask(tool, arguments):
            answer = await client.call_tool(tool, arguments)
            return answer.is_error, "".join(content.text for content in answer.content)
        return [(right, wrong, asked, await ask(tool, asked), await ask(tool, other)) for right, wrong in _guesses(access)
                for (tool, asked), (_, other) in zip(_asked(scan_id, right), _asked(scan_id, wrong), strict=True)]

    answers = through_a_client(build_server(service), steps)
    assert sum(refused for *_, (refused, _), _ in answers) > len(answers) / 4
    told_apart = [(asked, text) for right, wrong, asked, (refused, text), (as_well, other) in answers
                  if refused != as_well or text != _as_the_other(other, right, wrong)]
    assert not told_apart, f"{len(told_apart)} of {len(answers)}: {told_apart[:3]}"


@pytest.fixture(scope="module")
def merged_shop(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("merged")
    return _scan(tmp_path, _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar("com.acme", "shop-app", "1.0", extra={
        **APPLICATION, **MERGED, "application.properties": SETTINGS,
        "META-INF/maven/org.mergedlib/mergedlib/pom.properties": "groupId=org.mergedlib\nartifactId=mergedlib\nversion=3.0\n"})}))


def test_what_a_library_s_class_has_from_the_application_is_not_told(tmp_path, monkeypatch):
    """A refusal named the parameters of the method that the application's class has, and with them its classes."""
    monkeypatch.setitem(OTHER, "org/otherlib/Odd.class", make_class("org/otherlib/Odd", "com/acme/hidden/Base"))
    base = make_class("com/acme/hidden/Base", declares=("sweepLedger(Lcom/acme/web/Entry;)V",))
    out = _scan(tmp_path, _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar(extra={
        **APPLICATION, "com/acme/hidden/Base.class": base,
        "com/acme/hidden/Last.class": make_class("com/acme/hidden/Last", "org/otherlib/Odd", virtual=(("com/acme/hidden/Last", "sweepLedger"),))})}))
    for access, unit in (("masked", None), ("masked", "libraries"), ("library", "libraries")):
        service, scan_id = _server(out, tmp_path / f"{access}-{unit}", access)

        def ask(query):
            try:
                return json.dumps(service.search_code(scan_id, "call", query, unit=unit))
            except Refused as refusal:
                return str(refusal)

        for parameters in ("", "(int)"):
            right = ask(f"org.otherlib.Odd.sweepLedger{parameters}")
            assert right == ask(f"org.otherlib.Odd.sweepLodger{parameters}").replace("sweepLodger", "sweepLedger")
            assert "acme" not in right and ("name the class that has it" in right) is (unit is None)


def test_the_parameters_that_a_library_s_calls_have_from_the_application_are_not_told(tmp_path, monkeypatch):
    monkeypatch.setitem(OTHER, "org/otherlib/Odd.class", make_class("org/otherlib/Odd", extra_methods=(_calling(
        ("java/util/Vector", "add", "(Lcom/acme/web/Entry;)Z"), ("java/util/Vector", "add", "(Ljava/lang/Object;)Z")),)))
    out = _scan(tmp_path, _delivery())
    service, scan_id = _server(out, tmp_path / "masked", "masked")
    with pytest.raises(Refused, match=r"those there are have: \(Ljava/lang/Object;\)Z") as refusal:
        service.search_code(scan_id, "call", "java.util.Vector.add(int)", unit="libraries")
    assert "Entry" not in str(refusal.value)


def test_a_method_that_returns_one_of_the_application_s_classes_is_found_below_full_access(tmp_path):
    out = _scan(tmp_path, _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar(extra={
        **APPLICATION, "com/acme/web/Task.class": make_class(
            "com/acme/web/Task", interfaces=("java/util/concurrent/Callable",), declares=("call()Lcom/acme/web/Entry;",),
            extra_methods=(_calling(("com/acme/web/Task", "call", "()Lcom/acme/web/Entry;")),))})}))
    service, scan_id = _server(out, tmp_path / "masked", "masked")
    for query in ("java.util.concurrent.Callable.call", "java.util.concurrent.Callable.call()", "java.util.concurrent.Callable.call()Ljava/lang/Object;"):
        assert service.search_code(scan_id, "call", query)["found"], query


LAUNCHER = "org/springframework/boot/loader/JarLauncher"


def _packed(launcher: bytes, **further: bytes) -> dict:
    return _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar(extra={
        **{f"BOOT-INF/classes/{path}": data for path, data in APPLICATION.items()}, f"{LAUNCHER}.class": launcher, **further,
        "BOOT-INF/classes/application.properties": SETTINGS, "BOOT-INF/lib/otherlib-2.0.0.jar": make_jar(
            "org.otherlib", "otherlib", "2.0.0", extra=OTHER)})})


@pytest.fixture(scope="module")
def packed_shop(tmp_path_factory):
    """The application's jar as Spring Boot packs it: with the classes that start it."""
    return _scan(tmp_path_factory.mktemp("packed"), _packed(make_class(LAUNCHER, virtual=(("java/util/jar/JarFile", "entries"),))))


@pytest.mark.parametrize("access", ["full", "masked"])
def test_the_classes_that_start_a_packed_jar_are_searched_with_the_libraries(packed_shop, tmp_path, access):
    service, scan_id = _server(packed_shop, tmp_path, access)
    libraries = service.search_code(scan_id, "call", "org.vulnlib.Source.read", unit="libraries")
    assert libraries["complete"] and not libraries["found"] and "not_searched" not in libraries
    if access == "full":
        started = service.search_code(scan_id, "call", "java.util.jar.JarFile.entries", unit="libraries")
        assert _classes(started) == {LAUNCHER.replace("/", ".")} and started["complete"]
        assert service.search_code(scan_id, "call", "org.vulnlib.Source.read", unit="shop-app-1.0.jar")["complete"]
        # They are not the application's own.
        own = service.search_code(scan_id, "call", "java.util.jar.JarFile.entries")
        assert not own["found"] and own["complete"] and own["searched"]["classes"] == len(APPLICATION)


def _of_an_older_version(out, tmp_path, change=lambda index: None):
    """The store as 1.12.0 to 1.14.0 wrote it: without the launcher, and without a word of it."""
    old = tmp_path / "old"
    shutil.copytree(out, old)
    path = old / "code" / "index.json"
    index = json.loads(path.read_text("utf-8"))
    launcher = [key for key, meta in index["classes"].items() if meta["class"] == LAUNCHER]
    assert launcher
    for key in launcher:
        del index["classes"][key]
    with zipfile.ZipFile(old / "code" / "classes.zip") as classes:
        kept = {name: classes.read(name) for name in classes.namelist() if name not in launcher}
    (old / "code" / "classes.zip").write_bytes(make_zip(kept))
    change(index)
    path.write_text(json.dumps(index), "utf-8")
    return old


@pytest.mark.parametrize("access", ["full", "masked"])
def test_a_store_without_the_classes_that_start_a_packed_jar_is_complete_and_says_that_it_lacks_them(packed_shop, tmp_path, access):
    service, scan_id = _server(_of_an_older_version(packed_shop, tmp_path), tmp_path, access)
    answer = service.search_code(scan_id, "call", "org.vulnlib.Source.read", unit="libraries")
    assert answer["complete"]
    assert ("org.springframework.boot.loader" in json.dumps(answer.get("notes", []))) is (access == "full")


def test_a_class_that_is_missing_without_a_record_of_it_still_leaves_the_answer_open(packed_shop, tmp_path):
    def with_a_jar_left_out(index):
        unit = next(uid for uid, meta in index["units"].items() if meta["label"] == "shop-app-1.0.jar")
        index["left_out"].append({"unit": unit, "kind": "jar", "name": "shop-app-1.0.jar", "why": "too large"})

    service, scan_id = _server(_of_an_older_version(packed_shop, tmp_path, with_a_jar_left_out), tmp_path, "full")
    assert not service.search_code(scan_id, "call", "org.vulnlib.Source.read", unit="libraries")["complete"]


def test_of_a_store_that_does_not_say_what_it_lacks_it_is_not_known_that_only_the_launcher_is_missing(packed_shop, tmp_path):
    out = _of_an_older_version(packed_shop, tmp_path, lambda index: index.update(format=2))
    store = codestore.CodeStore.open(out)
    assert not any(codesearch.lacks_launcher(store, unit) for unit in store.units)
    store = codestore.CodeStore.open(_of_an_older_version(packed_shop, tmp_path / "next"))
    assert any(codesearch.lacks_launcher(store, unit) for unit in store.units)


@pytest.mark.parametrize("classes", [(b"\xca\xfe\xba\xbe damaged",), (make_class(LAUNCHER), b"\xca\xfe\xba\xbe damaged")], ids=["the only one", "one of two"])
def test_a_launcher_class_that_cannot_be_read_is_told(tmp_path, classes):
    out = _scan(tmp_path / "damaged", _packed(classes[0], **{"org/springframework/boot/loader/Handler.class": data for data in classes[1:]}))
    service, scan_id = _server(out, tmp_path, "full")
    answer = service.search_code(scan_id, "call", "org.vulnlib.Source.read", unit="libraries")
    assert not answer["complete"] and answer["not_searched"]
    # Nothing but that class is missing.
    store = codestore.CodeStore.open(out)
    assert not any(codesearch.not_whole(store, unit) for unit in store.units)


def test_the_launcher_of_a_jar_with_no_classes_of_its_own_is_told_as_well(tmp_path):
    out = _scan(tmp_path, _delivery(**{"shop/lib/shell.jar": make_jar(extra={
        f"{LAUNCHER}.class": b"\xca\xfe\xba\xbe damaged", "BOOT-INF/lib/otherlib-2.0.0.jar": make_jar(
            "org.otherlib", "otherlib", "2.0.0", extra=OTHER)})}))
    left = json.loads((out / "code" / "index.json").read_text("utf-8"))["left_out"]
    assert [one["name"] for one in left] == [f"{LAUNCHER}.class"]


def test_a_launcher_that_only_its_name_tells_of_is_not_taken_for_a_published_class(packed_shop):
    index = json.loads((packed_shop / "code" / "index.json").read_text("utf-8"))
    [entry] = [meta for meta in index["classes"].values() if meta["class"] == LAUNCHER]
    assert entry["unproven"] and not entry["application"]


def test_a_launcher_class_that_is_gone_when_the_store_is_written_is_told(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "_extract_from_jar", lambda *of: None)
    out = _scan(tmp_path, _packed(make_class(LAUNCHER)))
    left = json.loads((out / "code" / "index.json").read_text("utf-8"))["left_out"]
    assert LAUNCHER in {one["name"] for one in left if one["kind"] == "class"}


def test_what_is_merged_into_the_application_s_jar_is_searched_at_full_access_only(merged_shop, tmp_path):
    service, scan_id = _server(merged_shop, tmp_path, "full")
    found = service.search_code(scan_id, "call", "org.vulnlib.Parser.parse", unit="libraries")
    assert {hit["class"] for hit in found["hits"]} >= {"org.mergedlib.Tool", "org.otherlib.Bridge"}
    assert not {"com.acme.web.Entry", "com.acme.hidden.Feeder"} & _classes(found)
    service, scan_id = _server(merged_shop, tmp_path / "masked", "masked")
    assert "mergedlib.Tool" not in json.dumps(service.search_code(scan_id, "call", "org.vulnlib.Parser.parse", unit="libraries"))


def test_what_the_store_lacks_is_named_and_the_answer_is_not_complete(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "JARS_MAX", 1)
    out = _scan(tmp_path, _delivery())
    service, scan_id = _server(out, tmp_path, "full")
    answer = service.search_code(scan_id, "call", "org.vulnlib.Parser.parse", unit="org.otherlib:otherlib")
    assert not answer["found"] and not answer["complete"] and any("MiB" in left["why"] for left in answer["not_searched"])
    assert service.search_code(scan_id, "type", "org.vulnlib.Parser")["found"]


def test_the_limit_on_what_the_jars_unpack_to(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "JARS_UNPACKED_MAX", 1)
    store = codestore.CodeStore.open(_scan(tmp_path, _delivery()))
    assert not store.whole_jars and {left["kind"] for left in store.left_out} == {"jar"}
    # What findings are about is held all the same.
    assert store.units_holding("org/vulnlib/StrictParser")


def test_a_class_too_large_and_one_that_does_not_parse_are_named(tmp_path, monkeypatch):
    broken = {**APPLICATION, "com/acme/web/Broken.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00"}
    out = _scan(tmp_path, _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar(extra=broken)}))
    service, scan_id = _server(out, tmp_path, "full")
    answer = service.search_code(scan_id, "string", "never there")
    assert not answer["found"] and not answer["complete"]
    assert answer["not_searched"][0]["unit"] == "shop-app-1.0.jar"


def test_a_search_for_nothing_is_refused_whoever_asks(shop):
    """mcp_server looks at what a client typed. What is in a reviews.json that was edited by hand comes past it."""
    for query in ("", "  "):
        with pytest.raises(codesearch.SearchRefused):
            codesearch.search(codestore.CodeStore.open(shop), "string", query)


def test_a_search_that_runs_out_of_time_says_so(shop):
    answer = codesearch.search(codestore.CodeStore.open(shop), "string", "never there", seconds=0)
    assert not answer.found and not answer.complete and any("time limit" in why for _, why in answer.gaps)


def test_a_store_of_an_older_version_opens_and_is_never_complete(shop, tmp_path):
    old = tmp_path / "old"
    shutil.copytree(shop, old)
    index = json.loads((old / "code/index.json").read_text())
    index["format"] = 2
    for key in ("jars", "left_out"):
        del index[key]
    index["units"] = {uid: {k: v for k, v in unit.items() if k != "class_files"} for uid, unit in index["units"].items() if unit["kind"] != "config"}
    index["resources"] = {k: v for k, v in index["resources"].items() if v["unit"] in index["units"]}
    (old / "code/index.json").write_text(json.dumps(index))
    (old / "code/files.json").unlink()
    shutil.rmtree(old / "code/jars")
    service, scan_id = _server(old, tmp_path, "full")
    answer = service.search_code(scan_id, "call", "org.vulnlib.Parser.parse")
    assert answer["found"] and not answer["complete"] and "older version" in answer["not_searched"][0]["why"]
    assert service.get_class(scan_id, "com.acme.web.Entry")["methods"]
    with pytest.raises(Refused, match="not complete"):
        service.record_review(scan_id, CVE, PURL, "call", "no", "nothing", [
            {"search": {"kind": "call", "query": "org.vulnlib.Parser.create"}, "found": False}])


def test_a_search_is_evidence_that_is_made_again(shop, tmp_path):
    import shutil
    out = tmp_path / "copy"
    shutil.copytree(shop, out)
    service, scan_id = _server(out, tmp_path, "full")

    def record(verdict, *evidence):
        return service.record_review(scan_id, CVE, PURL, "call", verdict, "as the evidence shows", list(evidence))["review"]

    nothing = {"search": {"kind": "call", "query": "org.vulnlib.Parser.create"}, "found": False}
    flaw = {"record": "GHSA-srch-0001", "text": "Flaw in org.vulnlib.StrictParser"}
    saved = record("yes", {"search": {"kind": "call", "query": "org.vulnlib.Parser.parse"}, "found": True})
    assert saved["evidence"][0]["classes"] == len(APPLICATION) and saved["evidence"][0]["version"] == codesearch.VERSION
    with pytest.raises(Refused, match="finds something"):
        record("no", {**nothing, "search": {"kind": "call", "query": "org.vulnlib.Parser.parse"}}, flaw)
    with pytest.raises(Refused, match="finds nothing"):
        record("yes", {**nothing, "found": True})
    with pytest.raises(Refused, match="not complete"):
        record("no", {**nothing, "search": {"kind": "call", "query": "org.vulnlib.Parser.close"}}, flaw)
    with pytest.raises(Refused, match="not that it is what the flaw needs"):
        record("no", nothing)
    with pytest.raises(Refused, match="kind, query"):
        record("no", {"search": {"kind": "call"}, "found": False}, flaw)
    assert "reflection" in record("no", nothing, flaw)["caution"]

    # Asked at full access it may be of private names: a masked server says no more than its kind.
    record("yes", {"search": {"kind": "string", "query": "jdbc:acme:ledger"}, "found": True})
    below, below_id = _server(out, tmp_path / "masked", "masked")
    shown = json.dumps(below.list_reviews(below_id))
    assert "ledger" not in shown and "asked at a higher access" in shown


def test_evidence_from_a_class_with_differing_copies_names_the_copy(tmp_path):
    changed = {"org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse", "patched"))}
    out = _scan(tmp_path, _delivery(**{"shop/lib/patches.jar": make_jar(extra={**changed, "com/acme/web/Patch.class": make_class("com/acme/web/Patch")})}))
    service, scan_id = _server(out, tmp_path, "full")
    shown = service.get_class(scan_id, "org.vulnlib.Parser", unit="vulnlib-1.0.0.jar")
    assert "patched" not in json.dumps(shown["methods"])
    assert service.get_class(scan_id, "org.vulnlib.Parser")["other_copies"]
    assert "patched" in json.dumps(service.get_class(scan_id, "org.vulnlib.Parser", unit="patches.jar")["methods"])
    item = {"class": "org.vulnlib.Parser", "method": "parse", "descriptor": "()V"}
    with pytest.raises(Refused, match="cite one of them as unit"):
        service.record_review(scan_id, CVE, PURL, "call", "yes", "a note", [item])
    saved = service.record_review(scan_id, CVE, PURL, "call", "yes", "a note", [{**item, "unit": "patches.jar"}])["review"]
    assert saved["evidence"][0]["unit"] == "patches.jar"


def test_our_own_sentences_are_not_masked_whatever_an_application_calls_its_methods(tmp_path):
    """An application whose methods are called ``commit``, ``request`` and ``classes`` had these masked in every refusal."""
    import ast
    from pathlib import Path
    raised, words = {"Refused", "ReviewError", "SearchRefused", "StoreError", "EvidenceError", "UnknownToken",
                     "NotThere", "NotOfTheScan", "NotAsScanned", "NotKept", "NotRead"}, set()
    for path in Path(codestore.__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and getattr(node.exc.func, "id", "") in raised:
                for constant in ast.walk(node.exc):
                    if isinstance(constant, ast.Constant) and isinstance(constant.value, str):
                        words |= {word.lower() for word in re.findall(r"[A-Za-z_]{3,}", constant.value)}
    assert words and not words - masking._ERROR_SAFE_WORDS


@pytest.mark.parametrize("text", ["plain", "数据", "a\x00b", "\U0001f600 beyond the BMP", "half \ud83d alone", ""])
def test_a_text_is_looked_for_as_a_class_file_has_it(text):
    held = classfile.encoded(text)
    assert b"\x00" not in held and classfile.decoded(held) == text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    assert text in classfile.texts(make_class("a/B", strings=("plain", "数据", "a", "b"))).values() or text not in ("plain", "数据")


def test_the_outline_of_a_class_says_what_reading_all_of_it_says():
    for name, data in {**LIBRARY, **OTHER, **APPLICATION, **MERGED}.items():
        if not name.endswith(".class"):
            continue
        outline, info = classfile.outline(data), classfile.read(data)
        assert (outline.name, outline.supertypes) == (info.name, info.supertypes), name
        for size in range(len(data)):
            try:
                assert classfile.outline(data[:size]) == outline, (name, size)     # what follows the methods is not read
            except classfile.Malformed:
                assert size < len(data) - 2


def test_files_of_one_path_are_told_apart_and_none_is_chosen_in_silence(tmp_path):
    jar = make_jar(extra={"com/acme/two/Extra.class": make_class("com/acme/two/Extra"), "application.properties": "server.port=9999\n"})
    out = _scan(tmp_path, _delivery(**{"shop/lib/shop-extra-1.0.jar": jar, "shop/other/shop-extra-1.0.jar": jar + b""}))
    for access in ("full", "masked"):
        service, scan_id = _server(out, tmp_path / access, access)
        with pytest.raises(Refused) as refusal:
            service.read_resource(scan_id, "application.properties")
        names = set(re.findall(r"[^\s,;]+(?: \(\d+\))?!/application\.properties", str(refusal.value)))
        read = {name: service.read_resource(scan_id, name) for name in names}
        assert len(names) == 2 and all(name == f"{answer['unit']}!/application.properties" for name, answer in read.items())
        if access == "full":
            assert {re.search(r"port=(\d+)", json.dumps(answer))[1] for answer in read.values()} == {"8080", "9999"}


def test_the_folders_of_a_delivery_are_masked_but_not_the_ones_everybody_has(shop, tmp_path):
    service, scan_id = _server(shop, tmp_path, "masked")
    masker = service._store(scan_id).masker
    assert masker.scrub_text("shop-1.0.zip!/shop/lib/vulnlib-1.0.0.jar").endswith("!/<folder1>/lib/vulnlib-1.0.0.jar")
    assert masker.scrub_text("found in shop/conf/logback.xml") == "found in <folder1>/conf/logback.xml"
    assert masker.scrub_text("a shop is a shop") == "a shop is a shop"


ADVISORY_TEXT = {"record": "GHSA-srch-0001", "text": "Flaw in org.vulnlib.StrictParser"}


def _application(tmp_path, added: dict, access: str = "full", **beside):
    """A server on the shop whose application holds ``added`` too, and which has the files ``beside`` it."""
    jar = make_jar(extra={**APPLICATION, "application.properties": SETTINGS, **added})
    return _server(_scan(tmp_path, {"shop/lib/shop-app-1.0.jar": jar, **beside}), tmp_path / access, access)


def _review(service, scan_id, *evidence, verdict="yes", vulnerability=CVE, reason="a note"):
    return service.record_review(scan_id, vulnerability, PURL, "call", verdict, reason, list(evidence))


def _nothing(kind, query):
    return {"search": {"kind": kind, "query": query}, "found": False}


def _all_that_is_shown(service, scan_id):
    names = [one["resource"] for one in service.list_resources(scan_id)["resources"]]
    return json.dumps([names, [service.read_resource(scan_id, name) for name in names],
                       service.search_code(scan_id, "config", "logging.level")])


def test_names_that_an_application_gave_are_masked_wherever_a_known_format_has_them(tmp_path):
    service, scan_id = _application(tmp_path, {}, "masked", **{
        "shop/conf/application-northPlant.yml": "logging:\n  level:\n    com.acme.hidden.NightJob: DEBUG\n",
        "shop/conf/options.ini": "[OrchidProcessing]\nregion=Oslo\n[main]\nsecurityManager.orchidStaff=x\n",
        "shop/conf/layout.xml": '<config><orchidRule tenantCode="Oslo"/></config>',
        "shop/conf/format.xml": '<root xmlns:orchidTenant="urn:internal"><orchidTenant:item/></root>',
        "shop/conf/logback.xml": '<configuration><logger name="com.acme.hidden.NightJob" level="INFO"/>'
                                 '<logger name="org.vulnlib.Parser" level="INFO"/></configuration>',
        "shop/conf/application.properties": "logging.level.com.acme.hidden.NightJob=DEBUG\n"
                                            "logging.level.org.vulnlib.Parser=DEBUG\nlogging.level.orchidGroup=DEBUG\n"
                                            "spring.cloud.gateway.routes[0].id=northZone\nspring.orchidStaff.url=x\n"})
    shown = _all_that_is_shown(service, scan_id)
    for name in ("NightJob", "com.acme", "Orchid", "Oslo", "orchid", "tenantCode", "northPlant", "northZone"):
        assert name not in shown, name
    # What everybody knows is still there to be read.
    for name in ("logging.level.org.vulnlib.Parser", "spring.cloud.gateway.routes[0].id", "[main]", "<config>",
                 "<configuration>", '<logger name=\\"org.vulnlib.Parser\\" level=', "logback.xml", "conf/application.properties"):
        assert name in shown, name


def test_a_text_that_begins_like_a_public_name_is_public_only_if_a_library_has_it(tmp_path):
    service, scan_id = _application(tmp_path, {}, "masked", **{
        "shop/conf/application.properties": "a=java.util.Map<com.acme.web.Entry>\nb=java.util.Map.northOrchid\n"
                                            "c=org.vulnlib.ShiftCode\nd=org.vulnlib.Parser\ne=java.util.HashMap\n"})
    shown = service.read_resource(scan_id, "conf/application.properties")["content"]
    assert not re.search("Orchid|ShiftCode|acme|Entry", shown)
    assert "org.vulnlib.Parser" in shown and "java.util.HashMap" in shown


def test_a_file_has_the_same_tokens_in_whichever_order_the_files_are_read(tmp_path):
    service, scan_id = _application(tmp_path, {}, "masked", **{
        f"shop/conf/{name}.yml": f"{name}Key: 1\nshared{name}: 2\n" for name in ("birch", "maple", "willow")})
    names = [one["resource"] for one in service.list_resources(scan_id)["resources"]]
    again, scan_again = _server(tmp_path / "out", tmp_path / "again", "masked")
    backwards = {name: again.read_resource(scan_again, name)["content"] for name in reversed(names)}
    assert {name: service.read_resource(scan_id, name)["content"] for name in names} == backwards


def test_the_class_that_a_newer_java_runs_is_searched_too(tmp_path, monkeypatch):
    """In a multi-release jar, Java 17 runs another Worker, which has its method from Parent."""
    newer = "META-INF/versions/17/org/otherlib/"
    for name, data in {
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n",
            "org/otherlib/Parent.class": make_class("org/otherlib/Parent", declares=("route",)),
            "org/otherlib/Worker.class": make_class("org/otherlib/Worker", declares=("route",)),
            "org/otherlib/Stage.class": make_class("org/otherlib/Stage", declares=("detail",)),
            newer + "Worker.class": make_class("org/otherlib/Worker", "org/otherlib/Parent"),
            newer + "Stage.class": make_class("org/otherlib/Stage", declares=("newerDetail",), strings=("newer-setting",))}.items():
        monkeypatch.setitem(OTHER, name, data)
    service, scan_id = _application(tmp_path, {
        "com/acme/web/Caller.class": make_class("com/acme/web/Caller", virtual=(("org/otherlib/Worker", "route"),))})
    assert _classes(service.search_code(scan_id, "call", "org.otherlib.Parent.route")) == {"com.acme.web.Caller"}
    with pytest.raises(Refused, match="finds something"):
        _review(service, scan_id, _nothing("call", "org.otherlib.Parent.route"), ADVISORY_TEXT, verdict="no")
    hit, = service.search_code(scan_id, "string", "newer-setting", unit="libraries")["hits"]
    assert hit["unit"] == "otherlib-2.0.0.jar!/META-INF/versions/17"
    methods = lambda unit: {one["name"] for one in service.get_class(scan_id, "org.otherlib.Stage", unit=unit)["methods"]}  # noqa: E731
    assert "newerDetail" in methods(hit["unit"]) and "detail" in methods("otherlib-2.0.0.jar")
    cited = {name: hit[name] for name in ("unit", "class", "method", "descriptor", "at")}
    assert _review(service, scan_id, cited)["review"]["evidence"][0]["unit"] == hit["unit"]


def test_a_class_that_is_the_same_for_a_later_java_is_searched_once_there(tmp_path):
    """It is the application's, in a jar that is kept whole for the library merged into it."""
    shared = make_class("com/acme/web/Shared", strings=("rare-word",))
    out = _scan(tmp_path, _delivery(**{"shop/lib/shop-app-1.0.jar": make_jar("com.acme", "shop-app", "1.0", extra={
        **APPLICATION, **MERGED, "com/acme/web/Shared.class": shared, "META-INF/versions/17/com/acme/web/Shared.class": shared,
        "META-INF/maven/org.mergedlib/mergedlib/pom.properties": "groupId=org.mergedlib\nartifactId=mergedlib\nversion=3.0\n"})}))
    service, scan_id = _server(out, tmp_path, "full")
    there = "shop-app-1.0.jar!/META-INF/versions/17"
    assert [hit["unit"] for hit in service.search_code(scan_id, "string", "rare-word", unit=there)["hits"]] == [there]


def test_a_second_file_of_one_path_in_a_jar_is_named_and_a_second_class_is_searched(tmp_path):
    archive = io.BytesIO(make_jar(extra={**APPLICATION, "application.properties": "rate=first\n",
                                         "com/acme/web/Cost.class": make_class("com/acme/web/Cost", strings=("winter",))}))
    with warnings.catch_warnings(), zipfile.ZipFile(archive, "a") as jar:
        warnings.simplefilter("ignore", UserWarning)
        jar.writestr("application.properties", "rate=second\n")
        jar.writestr("com/acme/web/Cost.class", make_class("com/acme/web/Cost", strings=("summer",)))
    service, scan_id = _server(_scan(tmp_path, {"shop/lib/shop-app-1.0.jar": archive.getvalue()}), tmp_path, "full")
    answers = [service.search_code(scan_id, "config", query) for query in ("first", "second")]
    assert sorted(answer["found"] for answer in answers) == [False, True]     # Java reads one of the two
    for query, answer in zip(("first", "second"), answers):
        assert not answer["complete"] and "same path" in json.dumps(answer["not_searched"])
        assert answer["not_searched"][0]["names"] == ["application.properties"]
        if not answer["found"]:
            with pytest.raises(Refused, match="not complete"):
                _review(service, scan_id, _nothing("config", query), ADVISORY_TEXT, verdict="no")
    # Of a class both are searched, and which of them Java does not load is told.
    answers = [service.search_code(scan_id, "string", query) for query in ("winter", "summer")]
    assert all(answer["complete"] for answer in answers)
    assert sorted("shadowed" in hit for answer in answers for hit in answer["hits"]) == [False, True]


def test_a_static_call_on_a_class_that_is_not_there_may_run_an_inherited_method(tmp_path):
    service, scan_id = _application(tmp_path, {
        "com/acme/web/Base.class": make_class("com/acme/web/Base", declares=("static route",)),
        "com/acme/web/Caller.class": make_class("com/acme/web/Caller", calls=(("com/acme/gone/Tenant", "route"),))})
    answer = service.search_code(scan_id, "call", "com.acme.web.Base.route")
    assert not answer["found"] and not answer["complete"] and "com.acme.gone.Tenant" in answer["may_be_related"]["classes"]
    with pytest.raises(Refused, match="not complete"):
        _review(service, scan_id, _nothing("call", "com.acme.web.Base.route"), ADVISORY_TEXT, verdict="no")


def test_a_call_that_names_its_method_for_good_is_no_call_of_another_class_s(tmp_path):
    above = lambda pool, _: b"\x01\xb7" + pool.member(10, "com/acme/web/Base", "work", "()V").to_bytes(2, "big") + b"\xb1"  # noqa: E731
    service, scan_id = _application(tmp_path, {
        "com/acme/web/Base.class": make_class("com/acme/web/Base", declares=("static write", "work")),
        "com/acme/web/Child.class": make_class("com/acme/web/Child", "com/acme/web/Base", declares=("static write", "work"),
                                               extra_methods=(above,)),
        "com/acme/web/Caller.class": make_class("com/acme/web/Caller", calls=(("com/acme/web/Child", "write"),))})
    found = lambda query: _classes(service.search_code(scan_id, "call", query))  # noqa: E731
    assert found("com.acme.web.Child.write") == {"com.acme.web.Caller"} and not found("com.acme.web.Base.write")
    assert found("com.acme.web.Base.work") == {"com.acme.web.Child"} and not found("com.acme.web.Child.work")


def test_texts_of_annotations_are_found_whether_the_program_sees_them_or_not(tmp_path):
    service, scan_id = _application(tmp_path, {
        "com/acme/web/Setting.class": make_class("com/acme/web/Setting", interface=True, default="live-profile"),
        "com/acme/web/Marked.class": make_class("com/acme/web/Marked", marks=(("Lcom/acme/web/Marker;", "saved-profile"),))})
    for text, name in (("live-profile", "Setting"), ("saved-profile", "Marked")):
        hit, = service.search_code(scan_id, "string", text)["hits"]
        assert hit["class"] == f"com.acme.web.{name}" and hit["as"] == "a value of an annotation"


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "gbk"])
def test_an_xml_file_is_read_in_the_encoding_it_has(tmp_path, encoding):
    declared = encoding.partition("-le")[0].partition("-be")[0]
    text = f'<?xml version="1.0" encoding="{declared}"?><!-- 数据 --><rule class="org.vulnlib.FileSource"/>'
    service, scan_id = _application(tmp_path, {"rules.xml": text.encode(encoding)})
    for kind, query in (("config", "FileSource"), ("config", "数据"), ("type", "org.vulnlib.FileSource")):
        assert "rules.xml" in {hit.get("resource") for hit in service.search_code(scan_id, kind, query)["hits"]}, (kind, query)
    assert "数据" in service.read_resource(scan_id, "rules.xml")["content"]


def test_what_the_limits_left_out_is_named_in_every_search_it_bears_on(tmp_path, monkeypatch):
    monkeypatch.setattr(codestore, "JARS_MAX", 1)
    monkeypatch.setattr(codestore, "FILE_NAMES_MAX", 1)
    service, scan_id = _application(tmp_path, {"private.txt": "sample"}, **{
        "shop/conf/logback.xml": "<configuration>" + " " * codestore.RESOURCE_MAX + "</configuration>"})
    for kind, query, unit in (("class", "NoSuchSource", None), ("class", "NoSuchSource", "libraries"), ("config", "configuration", None),
                              ("file", "nowhere.txt", "shop-app-1.0.jar"), ("file", "nowhere.txt", None)):
        answer = service.search_code(scan_id, kind, query, unit)
        assert not answer["found"] and not answer["complete"] and answer["not_searched"], (kind, query, unit)


def test_the_stand_in_of_a_setting_is_not_found_in_a_longer_one(tmp_path):
    service, scan_id = _application(tmp_path, {}, **{"shop/conf/shop.properties": "".join(f"acme.s{n}={n}\n" for n in range(12))})
    masker = service._store(scan_id).masker
    first, longer = (next(token for token in masker._rev_config_keys if token == name) for name in ("K1", "K10"))
    texts = [hit["text"] for query in (first, longer) for hit in service.search_code(scan_id, "config", query, access="masked")["hits"]]
    assert len(texts) == 2 and [text.split(" ")[0] for text in texts] == [first, longer]


def test_a_file_too_large_to_be_read_is_still_found_by_its_name(tmp_path):
    service, scan_id = _application(tmp_path, {}, **{"shop/conf/logback.xml": "<configuration>" + " " * codestore.RESOURCE_MAX + "</configuration>"})
    assert service.search_code(scan_id, "file", "logback.xml")["found"]
    left, = service.search_code(scan_id, "config", "configuration")["not_searched"]
    assert left["unit"] == "conf" and "larger" in left["why"]


@pytest.mark.parametrize("table", ["resources", "classes", "units", "jars", "left_out", "for_java"])
def test_an_index_that_lacks_a_table_is_refused(shop, tmp_path, table):
    copy = tmp_path / "copy"
    shutil.copytree(shop, copy)
    index = json.loads((copy / "code/index.json").read_text())
    del index[table]
    (copy / "code/index.json").write_text(json.dumps(index))
    service, scan_id = _server(copy, tmp_path, "full")
    with pytest.raises(Refused, match="damaged"):
        service.search_code(scan_id, "config", "server.port")


def test_a_store_that_changes_after_a_search_is_no_evidence(shop, tmp_path):
    copy = tmp_path / "copy"
    shutil.copytree(shop, copy)
    service, scan_id = _server(copy, tmp_path, "full")
    query = {"kind": "config", "query": "server.port"}
    assert service.search_code(scan_id, **query)["found"]
    with zipfile.ZipFile(copy / "code/resources.zip", "w"):
        pass
    for reader, scanned in ((service, scan_id), _server(copy, tmp_path / "fresh", "full")):
        with pytest.raises(Refused, match="damaged"):
            _review(reader, scanned, {"search": query, "found": True})


def test_only_a_line_that_was_shown_can_be_cited(tmp_path):
    service, scan_id = _application(tmp_path, {"empty.properties": b""}, **{
        "shop/conf/application.properties": "# private note\r\n\fserver.port=88\r\nlogging.level.root=WARN\r\n"})
    lines = "conf/application.properties"
    line = lambda name, number: {"resource": name, "line": number}  # noqa: E731
    hit, = [one for one in service.search_code(scan_id, "config", "logging.level")["hits"] if one["resource"] == lines]
    assert hit["line"] == 3 and service.read_resource(scan_id, lines)["total_lines"] == 3
    assert _review(service, scan_id, line(lines, 3))["review"]["evidence"]
    with pytest.raises(Refused, match="out of range"):
        _review(service, scan_id, line(lines, 4))
    with pytest.raises(Refused, match="empty"):
        _review(service, scan_id, line("empty.properties", 1))
    masked, scanned = _server(tmp_path / "out", tmp_path / "lower", "masked")
    assert "private" not in masked.read_resource(scanned, lines)["content"]
    with pytest.raises(Refused, match="not shown"):
        _review(masked, scanned, line(lines, 1))


def test_a_review_of_several_vulnerabilities_needs_evidence_for_each(tmp_path):
    second = "CVE-2099-5555"
    service, scan_id = _server(_scan(tmp_path, _delivery(), second_advisory=second), tmp_path, "full")
    nothing = _nothing("call", "org.vulnlib.Parser.create")
    with pytest.raises(Refused, match=f"{second}.*what the flaw needs"):
        _review(service, scan_id, nothing, ADVISORY_TEXT, verdict="no", vulnerability=[CVE, second])
    assert not service.list_reviews(scan_id)["reviews"]       # neither of the two is saved
    also = {"record": "GHSA-srch-0002", "text": "Another flaw"}
    saved = _review(service, scan_id, nothing, ADVISORY_TEXT, also, verdict="no", vulnerability=[CVE, second])["reviews"]
    assert [one["verdict"] for one in saved] == ["no", "no"]


@pytest.mark.parametrize("access", ["none", "library", "masked"])
def test_a_review_written_at_a_higher_access_is_not_read_out_at_a_lower_one(shop, tmp_path, access):
    copy = tmp_path / "copy"
    shutil.copytree(shop, copy)
    service, scan_id = _server(copy, tmp_path, "full")
    _review(service, scan_id, {"search": {"kind": "string", "query": "jdbc:acme:ledger"}, "found": True},
            {"class": "com.acme.hidden.NightJob", "method": "sweepLedger"}, reason="jdbc:acme:ledger and hunter2pass")
    reader, scanned = _server(copy, tmp_path / access, access)
    review, = reader.list_reviews(scanned)["reviews"]
    assert review["verdict"] == "yes"
    assert not re.search("ledger|hunter2|NightJob|sweepLedger|shop-app", json.dumps(review), re.I)


def test_a_class_is_read_as_zipfile_reads_it_and_a_damaged_one_is_refused(tmp_path):
    data = LIBRARY[next(name for name in LIBRARY if name.endswith(".class"))]
    for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2):
        path = tmp_path / f"{method}.jar"
        with zipfile.ZipFile(path, "w", method) as archive:
            for name in ("a/Plain.class", "a/数据.class"):
                archive.writestr(name, data)
        sound = path.read_bytes()
        with codestore.ClassReader(None) as reader:
            assert [reader.entry_bytes(path, name) for name in ("a/Plain.class", "a/数据.class")] == [data, data]
        with zipfile.ZipFile(path) as archive:
            start = archive.getinfo("a/Plain.class").header_offset + 30 + len("a/Plain.class")
        for at in (start + 40, start - 3):      # in what is packed, and in the name before it
            damaged = tmp_path / f"{method}-{at}.jar"
            damaged.write_bytes(sound[:at] + bytes((sound[at] ^ 0x55,)) + sound[at + 1:])
            with codestore.ClassReader(None) as reader, pytest.raises(codestore.StoreError):
                reader.entry_bytes(damaged, "a/Plain.class")


COMMON_WORDS = ("server", "product", "conditions", "review", "module", "Flaw", "call", "input")


@pytest.mark.parametrize("named", ["package", "class", "group"])
def test_what_is_public_is_not_masked_where_the_application_has_names_of_common_words(tmp_path, monkeypatch, named):
    """A token in a sentence of binwitness's own, or in an advisory's, would tell which word it stands for."""
    monkeypatch.setattr(Service, "_advisory", lambda self, osv_id, packages: {
        "id": osv_id, "details": "A server of the product takes the call without review."})
    calls = {"virtual": (("org/vulnlib/StrictParser", "parse"),), "main": True}
    entry = {"com/acme/web/Entry.class": make_class("com/acme/web/Entry", **calls)}
    if named == "group":
        delivery = {f"lib/{word}-1.0.jar": make_jar(word, word, "1.0", extra=entry) for word in COMMON_WORDS}
    else:
        internal = "{}/Go" if named == "package" else "{}"
        delivery = {"lib/app.jar": make_jar(extra={
            **entry, **{f"{internal.format(word)}.class": make_class(internal.format(word), **calls) for word in COMMON_WORDS}})}
    delivered = _scan(tmp_path, delivery)
    masked, scan_id = _server(delivered, tmp_path / "masked", "masked")
    full, same_scan = _server(delivered, tmp_path / "full", "full")
    changed = {}

    def compare(shown, raw, at):
        if isinstance(shown, dict):
            for key in shown.keys() & raw.keys():
                compare(shown[key], raw[key], f"{at}.{key}")
        elif isinstance(shown, list):
            for one, other in zip(shown, raw):
                compare(one, other, at)
        elif isinstance(shown, str) and shown != raw and " " in raw:
            changed[at] = shown

    for tool, given in (("overview", ()), ("get_vulnerability", (CVE,)), ("get_component", (PURL,)), ("list_candidates", ()),
                        ("list_unidentified", ()), ("upgrade_plan", ()), ("review_queue", ())):
        compare(getattr(masked, tool)(scan_id, *given), getattr(full, tool)(same_scan, *given), tool)
    # The chains begin at a class of the application, and that name does not get out.
    assert changed and all("reachability" in at and re.search(r"\bC\d+ → StrictParser", text) for at, text in changed.items()), changed
    assert _review(masked, scan_id, ADVISORY_TEXT, verdict="no")["review"]["caution"] == reviews.ONLY_QUOTED
    with pytest.raises(Refused, match=r"^aspect is one of call, input, configuration, applies$"):
        masked.record_review(scan_id, CVE, PURL, "calls", "yes", "a note", [ADVISORY_TEXT])


def test_a_name_beside_the_words_of_binwitness_is_masked(tmp_path):
    words = min(part for parts in masking._own_words().values() for part in parts if re.match("[a-z]{4,} [a-z]", part))
    begins = words.split()[0]
    service, scan_id = _application(tmp_path, {
        f"{internal}.class": make_class(internal) for internal in ("server/Go", f"com/acme/{begins}/Go")}, "masked")
    masker = service._masked_context(scan_id)[0]
    sentence = next(iter(mcp_server.MATCHED_BY.split(". ")))
    text = masker.scrub_text(f"{sentence} server, com.acme.web.Entry")
    assert text.startswith(sentence) and not re.search("server|Entry|acme", text[len(sentence):])
    # A name can run into words that binwitness uses too.
    assert masker.scrub_text(words) == words and re.match(r"P\d+ ", masker.scrub_text(f"com.acme.{words}"))


def test_a_single_word_of_a_public_record_is_masked_where_it_is_a_name_of_the_application():
    record = {"summary": "Flaw in it", "status": "Analyzed", "references": ["https://example.org/a"], "cvss": 9.8}
    assert mcp_server._published(record) == {"Flaw in it", "https://example.org/a"}


def test_the_facts_are_read_without_opening_a_jar_once_per_class(tmp_path, monkeypatch):
    service, scan_id = _application(tmp_path, {f"com/acme/many/C{n}.class": make_class(f"com/acme/many/C{n}") for n in range(40)})
    opened = []
    monkeypatch.setattr(codestore, "open_zip", lambda path, *how, real=codestore.open_zip, **more: opened.append(path) or real(path, *how, **more))
    service.get_facts(scan_id)
    assert 0 < len(opened) < 10


WEB_XML = """<web-app xmlns="http://java.sun.com/xml/ns/javaee">
  <servlet>
    <servlet-name>ledgerGate</servlet-name>
    <servlet-class>org.vulnlib.GateServlet</servlet-class>
    <init-param><param-name>gateMode</param-name><param-value>ledgerValue</param-value></init-param>
    <init-param>
      <param-name>
        gatePath
      </param-name>
      <param-value>false</param-value>
    </init-param>
    <init-param><param-name>ledgerOfNight</param-name><param-value>1</param-value></init-param>
    <init-param><param-name>fieldOnly</param-name><param-value>1</param-value></init-param>
    <init-param><param-name>otherMode</param-name><param-value>1</param-value></init-param>
  </servlet>
  <servlet>
    <servlet-class>com.acme.web.Entry</servlet-class>
    <init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>
  </servlet>
  <servlet>
    <init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>
    <servlet-class>org.vulnlib.GateServlet</servlet-class>
  </servlet>
  <filter>
    <filter-class>org.vulnlib.GateServlet</filter-class>
    <init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>
  </filter>
  <filter>
    <filter-class>org.vulnlib.LedgerFilter</filter-class>
    <init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>
  </filter>
  <context-param><param-name>gateMode</param-name><param-value>1</param-value></context-param>
</web-app>
"""


@pytest.fixture
def gated(tmp_path, monkeypatch):
    """A delivery whose web.xml sets parameters of a published servlet, of its own one, and of one that is not there."""
    monkeypatch.setitem(LIBRARY, "org/vulnlib/GateServlet.class", make_class(
        "org/vulnlib/GateServlet", strings=("gateMode", "com.acme.hidden"), declares=("setGatePath(Ljava/lang/String;)V", "fieldOnly")))
    monkeypatch.setitem(OTHER, "org/otherlib/Modes.class", make_class("org/otherlib/Modes", strings=("otherMode",)))
    return _scan(tmp_path, {**_delivery(), "shop/web/WEB-INF/web.xml": WEB_XML})


def _masked_web_xml(store) -> list[str]:
    key = next(key for key, meta in store.resources.items() if meta["path"].endswith("web.xml"))
    shown = dict(store.masker.mask_resource_lines("WEB-INF/web.xml", store.read_resource_text(key)))
    return [shown.get(number, "") for number in range(1, len(masking.lines_of(WEB_XML)) + 1)]


def test_the_init_parameters_of_a_published_servlet_are_named_below_full_access(gated):
    store = codestore.CodeStore.open(gated)
    lines = _masked_web_xml(store)
    named = {number for number, line in enumerate(lines, 1) if "gateMode" in line or "gatePath" in line}
    # A string of its jar and a property of its classes; not under the application's servlet, nor under a class that no
    # published jar has, nor before the class is known, nor as a parameter of the whole application.
    assert named == {5, 8, 26}
    everything = "\n".join(lines)
    for own in ("ledgerGate", "ledgerOfNight", "ledgerValue", "fieldOnly", "otherMode", "LedgerFilter", "acme"):
        assert own not in everything
    assert "false" in lines[9]


@pytest.mark.parametrize("name, text", {
    "a class of another namespace": '<web-app xmlns:x="urn:private"><servlet>{own}<x:servlet-class>{theirs}</x:servlet-class>{set}</servlet></web-app>',
    "only one of another namespace": '<web-app xmlns:x="urn:private"><servlet><x:servlet-class>{theirs}</x:servlet-class>{set}</servlet></web-app>',
    "only one in another case": "<web-app><servlet><Servlet-Class>{theirs}</Servlet-Class>{set}</servlet></web-app>",
    "a setting in another case": "<web-app><servlet><servlet-class>{theirs}</servlet-class>"
                                 "<Init-Param><param-name>gateMode</param-name></Init-Param></servlet></web-app>",
    "two classes in different cases": "<web-app><servlet>{own}<SERVLET-CLASS>{theirs}</SERVLET-CLASS>{set}</servlet></web-app>",
    "a filter's class in a servlet": "<web-app><servlet>{own}<filter-class>{theirs}</filter-class>{set}</servlet></web-app>",
    "two classes": "<web-app><servlet>{own}<servlet-class>{theirs}</servlet-class>{set}</servlet></web-app>",
    "two classes, the library's first": "<web-app><servlet><servlet-class>{theirs}</servlet-class>{own}{set}</servlet></web-app>",
    "two classes around it": "<web-app><servlet><servlet-class>{theirs}</servlet-class>{set}{own}</servlet></web-app>",
    "deeper": "<web-app><servlet>{own}<more><servlet-class>{theirs}</servlet-class></more>{set}</servlet></web-app>",
    "another root": "<gateway><servlet><servlet-class>{theirs}</servlet-class>{set}</servlet></gateway>",
    "another namespace": '<web-app xmlns="urn:private"><servlet><servlet-class>{theirs}</servlet-class>{set}</servlet></web-app>',
    "another element": "<web-app><gate><servlet-class>{theirs}</servlet-class>{set}</gate></web-app>",
}.items())
def test_only_a_deployment_descriptor_tells_whose_a_parameter_is(gated, name, text):
    masker = codestore.CodeStore.open(gated).masker
    parts = {"own": "<servlet-class>com.acme.web.Entry</servlet-class>", "theirs": "org.vulnlib.GateServlet",
             "set": "<init-param><param-name>gateMode</param-name><param-value>1</param-value></init-param>"}
    shown = lambda text: "".join(line for _, line in masker.mask_resource_lines("WEB-INF/web.xml", text.format(**parts)))  # noqa: E731
    assert "gateMode" in shown("<web-app><servlet><servlet-class>{theirs}</servlet-class>{set}</servlet></web-app>")
    assert "gateMode" not in shown(text)


def test_a_name_of_the_application_s_own_stays_masked_though_a_library_has_it_too(gated):
    text = WEB_XML.replace("gatePath", "com.acme.hidden")
    masker = codestore.CodeStore.open(gated).masker
    assert "acme" not in "\n".join(line for _, line in masker.mask_resource_lines("WEB-INF/web.xml", text))


def test_a_library_that_is_not_verified_as_published_names_no_init_parameter(gated):
    store = codestore.CodeStore.open(gated)
    for meta in store.units.values():
        meta["published"] = False
    assert not [line for line in _masked_web_xml(store) if "gateMode" in line]


def test_what_only_a_changed_copy_of_the_library_reads_stays_masked(gated, tmp_path):
    """Beside the published jar the delivery has one of the same class that nobody published."""
    changed = make_jar(extra={"org/vulnlib/GateServlet.class": make_class("org/vulnlib/GateServlet", strings=("ledgerOfNight",))})
    text = "\n".join(_masked_web_xml(codestore.CodeStore.open(_scan(tmp_path / "changed", {
        **_delivery(), "shop/web/WEB-INF/web.xml": WEB_XML, "shop/lib/patched-gate.jar": changed}))))
    assert "ledgerOfNight" not in text
    # A class that the application's own jar brings along is the application's, and so are its parameters.
    own = make_jar(extra={**APPLICATION, "org/vulnlib/GateServlet.class": LIBRARY["org/vulnlib/GateServlet.class"]})
    store = codestore.CodeStore.open(_scan(tmp_path / "own", {**_delivery(), "shop/web/WEB-INF/web.xml": WEB_XML,
                                                              "shop/lib/shop-app-1.0.jar": own}))
    shown = "\n".join(_masked_web_xml(store))
    assert "GateServlet" not in shown and "gateMode" not in shown


def test_what_the_application_s_classes_say_beside_a_merged_library_names_no_init_parameter(gated, tmp_path):
    merged = make_jar("com.acme", "shop-app", "1.0", extra={
        **APPLICATION, "org/vulnlib/GateServlet.class": LIBRARY["org/vulnlib/GateServlet.class"],
        "com/acme/hidden/Night.class": make_class("com/acme/hidden/Night", strings=("ledgerOfNight",)),
        "META-INF/maven/org.vulnlib/vulnlib/pom.properties": "groupId=org.vulnlib\nartifactId=vulnlib\nversion=1.0.0\n"})
    store = codestore.CodeStore.open(_scan(tmp_path / "merged", {
        **_delivery(), "shop/web/WEB-INF/web.xml": WEB_XML, "shop/lib/shop-app-1.0.jar": merged}))
    shown = "\n".join(_masked_web_xml(store))
    assert "org.vulnlib.GateServlet" in shown and "gateMode" in shown and "ledgerOfNight" not in shown


def test_an_init_parameter_that_is_named_can_be_searched_for_and_cited(gated, tmp_path):
    server = Service(Config(results=tmp_path / "results", lookup="local", code_access="masked"),
                     net=Net(cache_dir=tmp_path / "c", transport=ScriptedTransport({}), offline=True))
    scan_id = server.open_result(str(gated))["scan_id"]
    assert {hit["line"] for hit in server.search_code(scan_id, "config", "gateMode")["hits"]} == {5, 26}
    assert not server.search_code(scan_id, "config", "ledgerOfNight")["found"]
