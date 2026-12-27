"""Whether a review says that what it rests on has changed, after a scan was written over the one it judged."""
import base64
import csv
import hashlib
import json
import shutil

import pytest

from binwitness import basis, codesearch, disassembly, evidence, reviews
from binwitness.cli import main
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net
from binwitness.output import write_all
from binwitness.scan import Options, scan
from helpers import ScriptedTransport, make_class, make_jar, without_links

PURL = "pkg:maven/org.vulnlib/vulnlib@1.0.0"
CVE = "CVE-2099-7001"
LIBRARY = {"org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse", "parse(I)V", "close")),
           "org/vulnlib/Mode.class": make_class("org/vulnlib/Mode", strings=("strict-mode",))}
CODE = {"com/acme/web/Entry.class": make_class("com/acme/web/Entry", virtual=(("org/vulnlib/Parser", "parse"),), main=True,
                                               strings=("first",)),
        "com/acme/web/Idle.class": make_class("com/acme/web/Idle", strings=("idle",))}
SETTINGS = "server.port=8080\nvulnlib.mode=strict\n"
YAML = "server:\n  port: 9090\nvulnlib:\n  safe:\n    enabled: true\n  old:\n    enabled: false\n"
DETAILS = "A flaw in org.vulnlib.Parser. It needs the lenient mode."


class Delivery:
    """One delivery scanned into the same directory again and again, as ``binwitness scan -o out`` does."""

    def __init__(self, directory):
        self.directory, self.out = directory, directory / "out"
        self.parts = {"code": CODE, "settings": SETTINGS, "yaml": YAML, "library": LIBRARY, "details": DETAILS,
                      "file": "const lib = require('vulnlib')\n", "source": "class Use { Parser parser; }\n", "keep_code": True,
                      "more": {}, "jar": "shop-app-1.0.jar", "directory": "shop", "beside": {}, "fixed": "1.0.1", "affects": "org.vulnlib:vulnlib"}

    def scan(self, **changed):
        parts = {**self.parts, **changed}
        library = make_jar("org.vulnlib", "vulnlib", "1.0.0", extra=parts["library"] or {})
        other = make_jar("org.otherlib", "otherlib", "2.0.0", extra=parts["more"] or {
            "org/otherlib/Bridge.class": make_class("org/otherlib/Bridge")})
        record = {"id": "GHSA-base-0001", "aliases": [CVE], "summary": "Flaw in org.vulnlib.Parser", "details": parts["details"],
                  "affected": [{"package": {"ecosystem": "Maven", "name": "org.vulnlib:vulnlib"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": parts["fixed"]}]}]}],
                  "references": [], "database_specific": {"severity": "HIGH"}}
        transport = ScriptedTransport({
            **{f"/{path}.jar.sha1": f"{hashlib.sha1(data).hexdigest()}  x.jar".encode() for path, data in (
                ("org/vulnlib/vulnlib/1.0.0/vulnlib-1.0.0", library), ("org/otherlib/otherlib/2.0.0/otherlib-2.0.0", other))},
            "solrsearch": {"response": {"docs": []}}, "known_exploited_vulnerabilities.json": {"vulnerabilities": []},
            "api.osv.dev/v1/querybatch": lambda method, url, body: {"results": [
                {"vulns": [{"id": record["id"]}] if (q.get("package") or {}).get("name") == parts["affects"] else []}
                for q in json.loads(body)["queries"]]},
            f"api.osv.dev/v1/vulns/{record['id']}": record})
        root = self.directory / parts["directory"]
        for before in self.directory.glob("shop*"):
            shutil.rmtree(before)
        (root / "lib").mkdir(parents=True)
        (root / "web").mkdir()
        if parts["library"]:
            (root / "lib/vulnlib-1.0.0.jar").write_bytes(library)
        (root / "lib/otherlib-2.0.0.jar").write_bytes(other)
        (root / "lib" / parts["jar"]).write_bytes(make_jar(extra={
            **parts["code"], "application.properties": parts["settings"], "application.yml": parts["yaml"]}))
        (root / "web/index.js").write_text(parts["file"], "utf-8")
        (root / "web/Use.java").write_text(parts["source"], "utf-8")
        for path, data in parts["beside"].items():
            (root / path).parent.mkdir(exist_ok=True)
            (root / path).write_bytes(data)
        self.net = Net(cache_dir=self.directory / "cache" / hashlib.sha1(json.dumps([record, parts["affects"]]).encode() + library + other).hexdigest(),
                       transport=transport)
        keep = parts["keep_code"]
        result = scan([root], self.net, Options(scan_js=False, licenses=False, upgrades=False, keep_code=keep), log=lambda _: None,
                      code_dir=self.out / "code" if keep else None, files_dir=self.out)
        write_all(result, self.out)
        return self

    def edited(self, edit):
        """The scan again, with a result that says something else."""
        self.scan()
        path = self.out / "binwitness.json"
        result = json.loads(path.read_text("utf-8"))
        edit(result)
        path.write_text(json.dumps(result), "utf-8")
        return self

    def server(self, code_access="full", roots=None):
        service = Service(Config(results=self.directory / "results", lookup="auto", code_access=code_access,
                                 roots=(self.directory,) if roots is None else roots), net=self.net)
        return service, service.open_result(str(self.out))["scan_id"]

    def review(self, evidence, verdict="yes", aspect="call", code_access="full"):
        service, scan_id = self.server(code_access)
        return service.record_review(scan_id, CVE, PURL, aspect, verdict, "because", evidence)["review"]

    def shown(self, code_access="full"):
        service, scan_id = self.server(code_access)
        return service.list_reviews(scan_id)["reviews"]


@pytest.fixture
def delivery(tmp_path):
    return Delivery(tmp_path).scan()


def entry(**changed):
    return {**CODE, "com/acme/web/Entry.class": make_class("com/acme/web/Entry", **{
        "virtual": (("org/vulnlib/Parser", "parse"),), "main": True, "strings": ("first",), **changed})}


def lambda_of(text, name="lambda$run$0"):
    return entry(lambdas=(("com/acme/web/Entry", name),), synthetic=((name, text),))


RUN = {"class": "com.acme.web.Entry", "method": "run"}
LINE = {"file": "shop/web/index.js", "line": 1, "text": "const lib = require('vulnlib')"}
QUOTE = {"record": CVE, "text": "It needs the lenient mode."}
LOOKUPS = {**CODE, "log4j2.component.properties": "log4j2.formatMsgNoLookups=true\n"}
BEANS = "<beans>\n  <bean class=\"org.vulnlib.Parser\">\n    <name>mode</name>\n    <value>strict</value>\n  </bean>\n</beans>\n"


def merged(text):
    return {"org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse",), strings=(text,)),
            "META-INF/maven/org.vulnlib/vulnlib/pom.properties": "groupId=org.vulnlib\nartifactId=vulnlib\nversion=1.0.0\n"}


def searched(kind, query, found):
    return {"search": {"kind": kind, "query": query}, "found": found}


# What is cited, what the delivery is before (beside what the fixture has), and what of it is another in the next one.
CHANGED = {
    "the code of a method": (RUN, {}, {"code": entry(strings=("second",))}),
    "what a method catches": (RUN, {"code": entry(catches="java/io/IOException")}, {"code": entry(catches="java/lang/Error")}),
    "that a method catches": (RUN, {"code": entry(catches="java/io/IOException")}, {}),
    "the body of a lambda": (RUN, {"code": lambda_of("one")}, {"code": lambda_of("two")}),
    "an annotation of the class": (RUN, {}, {"code": entry(annotations=("Lorg/vulnlib/On;",))}),
    "the superclass": (RUN, {}, {"code": entry(super_name="org/vulnlib/Mode")}),
    "an overload more": ({"class": "org.vulnlib.Parser", "method": "parse"}, {}, {"library": {
        **LIBRARY, "org/vulnlib/Parser.class": make_class("org/vulnlib/Parser", declares=("parse", "parse(I)V", "parse(J)V"))}}),
    "a method that is gone": ({"class": "com.acme.web.Entry", "method": "main"}, {}, {"code": entry(main=False)}),
    "a class that is gone": ({"class": "com.acme.web.Idle", "method": "run"}, {}, {"code": {
        k: v for k, v in CODE.items() if "Idle" not in k}}),
    "a line of a configuration": ({"resource": "application.properties", "line": 2}, {}, {
        "settings": SETTINGS.replace("strict", "loose")}),
    "a key that is set again": ({"resource": "application.properties", "line": 2}, {}, {"settings": SETTINGS + "vulnlib.mode=loose\n"}),
    "where a value goes on": ({"resource": "application.properties", "line": 1}, {"settings": "modes=a,\\\n  b\n"}, {
        "settings": "modes=a,\\\n  c\n"}),
    "what a line of YAML is under": ({"resource": "application.yml", "line": 5}, {}, {"yaml": YAML.replace("safe", "unsafe")}),
    "what is beside an element": ({"resource": "beans.xml", "line": 4}, {"code": {**CODE, "beans.xml": BEANS}}, {
        "code": {**CODE, "beans.xml": BEANS.replace("mode", "mood")}}),
    "a file that is gone": ({"resource": "beans.xml", "line": 4}, {"code": {**CODE, "beans.xml": BEANS}}, {}),
    "the library under its version": (RUN, {}, {"library": {**LIBRARY, "org/vulnlib/Mode.class": make_class(
        "org/vulnlib/Mode", strings=("lenient-mode",))}}),
    "the jar that the library is merged into": (QUOTE, {"library": None, "more": merged("one")}, {
        "library": None, "more": merged("two")}),
    "nothing found before": (searched("string", "third", False), {}, {"code": entry(strings=("first", "third"))}),
    "nothing found any more": (searched("string", "first", True), {}, {"code": entry(strings=("second",))}),
    "where something is found": (searched("string", "first", True), {}, {"code": {
        **entry(strings=("second",)), "com/acme/web/Idle.class": make_class("com/acme/web/Idle", strings=("first",))}}),
    "a line that is found": (searched("config", "vulnlib.mode", True), {}, {"settings": SETTINGS.replace("strict", "loose")}),
    "the unit that was searched": ({"search": {"kind": "string", "query": "strict-mode", "unit": "otherlib-2.0.0.jar"},
                                    "found": True}, {"more": {"org/otherlib/A.class": make_class(
                                        "org/otherlib/A", strings=("strict-mode",))}}, {}),
    "what the advisory says there": (QUOTE, {}, {"details": DETAILS + " Or none."}),
    "that the advisory says it": (QUOTE, {}, {"details": "Another text."}),
    "the version with the fix": (RUN, {}, {"fixed": "1.0.2"}),
    "a line of the project": (LINE, {}, {"file": "const lib = require('other')\n"}),
    "the space in a line of the project": (LINE, {}, {"file": "const lib  = require('vulnlib')\n"}),
    "a name that was not there": ({"absent": "Lenient"}, {}, {"source": "class Use { Lenient parser; }\n"}),
    "a fact": ({"fact": "F1"}, {"code": LOOKUPS}, {"code": {**CODE, "log4j2.component.properties": "log4j2.formatMsgNoLookups=false\n"}}),
    "that there is a fact": ({"fact": "F1"}, {"code": LOOKUPS}, {}),
    "that the scan finds it": (RUN, {}, {"affects": "org.vulnlib:other"}),
    "how the scan knows that the class is reached": (QUOTE, {}, {"code": entry(virtual=(), strings=("org.vulnlib.Parser",))}),
    "how often a thing is found, where not everything is read": (searched("string", "first", True), {}, {"code": {
        **entry(strings=("first", "first")), "com/acme/web/More.class": make_class("com/acme/web/More", strings=("first",)),
        "com/acme/web/Broken.class": CODE["com/acme/web/Idle.class"][:-40]}}),
}
MOVED = {
    "nothing": ({}, {}),
    "the lines of a class": ({"code": entry(first_line=10)}, {"code": entry(first_line=20)}),
    "the lines of a class, first told": ({}, {"code": entry(first_line=20)}),
    "the lines of the files": ({}, {"settings": "# a\n\nnew=1\n" + SETTINGS, "yaml": "new: 1\n" + YAML,
                                   "file": "// a\n\nconst lib = require('vulnlib')\n"}),
    "the numbers of lambdas": ({"code": lambda_of("one")}, {"code": lambda_of("one", "lambda$run$7")}),
    "the name of the jar": ({}, {"jar": "shop-app-1.1.jar"}),
    "code that nobody cited": ({}, {"code": {**CODE, "com/acme/web/New.class": make_class("com/acme/web/New")}}),
    "another passage of the advisory": ({"details": DETAILS + "\n\nCredits: a."}, {"details": DETAILS + "\n\nCredits: b."}),
}
EVERYTHING = [RUN, {"class": "org.vulnlib.Parser", "method": "parse", "descriptor": "()V"}, {"resource": "application.yml", "line": 5},
              {"resource": "application.properties", "line": 2}, searched("string", "first", True), searched("string", "third", False),
              searched("config", "vulnlib.safe.enabled", True), searched("call", "org.vulnlib.Parser.parse", True), QUOTE, LINE,
              {"absent": "Lenient"}]


@pytest.mark.parametrize("name", CHANGED)
def test_what_a_review_rests_on_has_changed(delivery, name):
    evidence, before, after = CHANGED[name]
    delivery.scan(**before).review([evidence])
    (review,) = delivery.shown()
    assert "evidence_now_because" not in review and review["evidence_now"] == "unchanged"
    delivery.scan(**{**before, **after} if after else {})
    (review,) = delivery.shown()
    assert review["evidence_now"] == "changed", review
    assert review["evidence_now_because"]


@pytest.mark.parametrize("name", MOVED)
def test_what_only_moved_is_the_same(delivery, name):
    before, after = MOVED[name]
    delivery.scan(**before).review(EVERYTHING)
    delivery.scan(**{**before, **after})
    (review,) = delivery.shown()
    assert (review["evidence_now"], review.get("evidence_now_because")) == ("unchanged", None)


def test_which_evidence_changed_is_told_by_its_number(delivery):
    delivery.review([LINE, RUN, {"resource": "application.properties", "line": 2}])
    (review,) = delivery.scan(code=entry(strings=("second",)), settings=SETTINGS.replace("strict", "loose")).shown()
    assert review["evidence_now_because"] == ("evidence[1]: the code of the method is not the same; "
                                              "evidence[2]: the line is no longer in the file")


def test_a_flag_that_the_scan_no_longer_sets(delivery):
    def dev(result):
        next(c for c in result["components"] if c["purl"] == PURL)["scope"] = "dev"
    delivery.edited(dev).review([{"flag": "dev_only"}])
    assert delivery.shown()[0]["evidence_now"] == "unchanged"
    assert delivery.scan().shown()[0]["evidence_now"] == "changed"


# ---- what cannot be compared

def not_checkable(delivery, **server):
    service, scan_id = delivery.server(**server)
    (review,) = service.list_reviews(scan_id)["reviews"]
    assert review["evidence_now"] == "not_checkable", review
    return review["evidence_now_because"]


def test_a_review_of_an_older_version_has_nothing_to_compare_with(delivery):
    delivery.review([RUN])
    path = delivery.out / "reviews.json"
    kept = json.loads(path.read_text("utf-8"))
    del kept["reviews"][0]["basis"]
    path.write_text(json.dumps({**kept, "format": 1}), "utf-8")
    assert "older version" in not_checkable(delivery)
    delivery.review([RUN])
    assert json.loads(path.read_text("utf-8"))["format"] == 2 == len(delivery.shown())
    assert [r["evidence_now"] for r in delivery.shown()] == ["not_checkable", "unchanged"]


@pytest.mark.parametrize("left", ["the code store of the scan before", "none"])
def test_a_scan_without_a_code_store(delivery, left):
    delivery.review([RUN, LINE])
    delivery.scan(keep_code=False)
    if left == "none":
        shutil.rmtree(delivery.out / "code")
    assert not_checkable(delivery) == "evidence[0]: this scan has no code store"
    delivery.scan(keep_code=False, file="const lib = 1\n")
    assert delivery.shown()[0]["evidence_now"] == "changed"     # which is told without it


def test_a_code_store_of_another_scan_is_none(delivery):
    delivery.scan(keep_code=False)
    service, scan_id = delivery.server()
    with pytest.raises(Exception, match="no code store"):
        service.get_method(scan_id, "com.acme.web.Entry", "run")


def test_a_search_that_did_not_read_everything(delivery):
    delivery.review([searched("string", "first", True)])
    delivery.scan()
    index = json.loads((delivery.out / "code/index.json").read_text("utf-8"))
    unit = next(k for k, meta in index["units"].items() if meta["label"] == "shop-app-1.0.jar")
    index["left_out"].append({"unit": unit, "kind": "class", "name": "com/acme/web/Big", "why": "larger than 1 MiB"})
    (delivery.out / "code/index.json").write_text(json.dumps(index), "utf-8")
    assert not_checkable(delivery) == "evidence[0]: the search could not read everything it is of"


def test_that_nothing_shows_a_fact_where_a_class_cannot_be_read(delivery):
    def with_shiro(result):
        next(c for c in result["components"] if "otherlib" in c["purl"])["name"] = "org.apache.shiro:shiro-core"
    delivery.edited(with_shiro).review([{"fact": "F1"}])
    assert delivery.edited(with_shiro).shown()[0]["evidence_now"] == "unchanged"
    delivery.parts["code"] = {**CODE, "com/acme/web/Broken.class": CODE["com/acme/web/Idle.class"][:-40]}
    assert "could not be read" in not_checkable(delivery.edited(with_shiro))


def test_a_project_that_is_not_at_hand(delivery):
    delivery.review([LINE])
    assert "project" in not_checkable(delivery, roots=())
    delivery.scan()
    shutil.rmtree(delivery.directory / "shop")
    assert "project" in not_checkable(delivery)


def test_an_advisory_that_is_not_on_this_machine(delivery):
    delivery.review([QUOTE])
    asked = []
    delivery.net = Net(cache_dir=delivery.directory / "empty", transport=lambda *a, **k: asked.append(a))
    assert "advisory" in not_checkable(delivery)
    assert not asked


def test_an_answer_without_evidence(delivery):
    delivery.review([], verdict="unsure")
    assert "no evidence" in not_checkable(delivery)
    assert delivery.scan(affects="org.vulnlib:other").shown()[0]["evidence_now"] == "changed"


# ---- the next version of a delivery

def test_a_delivery_whose_directory_and_jar_have_another_name(delivery):
    delivery.scan(directory="shop-1.0").review([
        {**LINE, "file": "shop-1.0/web/index.js"}, {"absent": "Lenient"}, {"absent": "Lenient", "in": "shop-1.0/web"}, RUN,
        {"resource": "application.properties", "line": 2},
        {"search": {"kind": "string", "query": "first", "unit": "shop-app-1.0.jar"}, "found": True}])
    delivery.scan(directory="shop-1.1", jar="shop-app-1.1.jar")
    (review,) = delivery.shown()
    assert (review["evidence_now"], review.get("evidence_now_because")) == ("unchanged", None)
    delivery.scan(directory="shop-1.1", jar="shop-app-1.1.jar", source="class Use { Lenient parser; }\n")
    assert delivery.shown()[0]["evidence_now_because"] == ("evidence[1]: the name now occurs in the project; "
                                                           "evidence[2]: the name now occurs in the project")


def test_a_search_of_a_jar_that_is_gone(delivery):
    delivery.review([{"search": {"kind": "string", "query": "first", "unit": "shop-app-1.0.jar"}, "found": True}])
    assert delivery.scan(jar="other.jar").shown()[0]["evidence_now"] == "unchanged"      # it is the same file
    delivery.scan(jar="other.jar", code=entry(marks=(("Lcom/acme/Other;", "x"),)))
    assert delivery.shown()[0]["evidence_now_because"] == "evidence[0]: the jar or folder that was searched is no longer there"


def test_what_could_not_be_read_then_and_is_the_same_file_now(delivery):
    big = {**CODE, "com/acme/web/Broken.class": CODE["com/acme/web/Idle.class"][:-40]}
    delivery.scan(code=big).review([searched("string", "first", True)])
    assert delivery.scan(code=big).shown()[0]["evidence_now"] == "unchanged"
    delivery.scan(code={**big, "com/acme/web/Idle.class": make_class("com/acme/web/Idle", strings=("other",))})
    assert not_checkable(delivery) == "evidence[0]: the search could not read everything it is of"


def test_a_file_in_an_encoding_that_is_not_known(delivery):
    known = {"conf/title.properties": "title=\u4e2d\n".encode()}
    beside = {**known, "conf/legacy.properties": "a.b=\u4e2d\n".encode("gbk")}
    delivery.scan(beside=beside).review([searched("config", "\u4e2d", True)])
    assert delivery.scan(beside=beside).shown()[0]["evidence_now"] == "unchanged"
    delivery.scan(beside={**known, "conf/legacy.properties": "a.b=\u4e2d\u56fd\n".encode("gbk")})
    assert not_checkable(delivery) == "evidence[0]: the search could not read everything it is of"


def test_a_search_for_calls_of_a_class_that_the_delivery_does_not_have(delivery):
    delivery.scan(code=entry(virtual=(("org/elsewhere/Client", "send"),))).review([searched("call", "org.elsewhere.Client.send", True)])
    delivery.scan(code=entry(virtual=(("org/elsewhere/Client", "send"),)))
    assert delivery.shown()[0]["evidence_now"] == "unchanged"
    assert delivery.scan(code=entry(virtual=())).shown()[0]["evidence_now"] == "changed"


def test_a_search_that_read_everything_now_and_finds_nothing(delivery):
    broken = {**CODE, "com/acme/web/Broken.class": CODE["com/acme/web/Idle.class"][:-40]}
    delivery.scan(code=broken).review([searched("string", "first", True)])
    assert delivery.scan(code=entry(strings=("other",))).shown()[0]["evidence_now"] == "changed"


def test_a_text_that_is_shown_cut_short_is_compared_whole(delivery):
    text = "select first " + "x" * 400
    delivery.scan(code=entry(strings=(text + "a",))).review([searched("string", "select first", True)])
    assert delivery.scan(code=entry(strings=(text + "a",))).shown()[0]["evidence_now"] == "unchanged"
    assert delivery.scan(code=entry(strings=(text + "b",))).shown()[0]["evidence_now"] == "changed"


def lacks(delivery, kind, name):
    """The scan as one that could not keep something of the application's jar."""
    index = json.loads((delivery.out / "code/index.json").read_text("utf-8"))
    unit = next(k for k, meta in index["units"].items() if meta["label"].startswith("shop-app"))
    index["left_out"].append({"unit": unit, "kind": kind, "name": name, "why": "larger than 1 MiB"})
    (delivery.out / "code/index.json").write_text(json.dumps(index), "utf-8")


def test_a_class_that_the_code_store_lacks_may_still_be_in_the_delivery(delivery):
    gone = "evidence[0]: the class is no longer there"
    delivery.review([RUN]) and delivery.scan(code={"com/acme/web/Idle.class": CODE["com/acme/web/Idle.class"]})
    assert gone in delivery.shown()[0]["evidence_now_because"]
    lacks(delivery, "class", "com/acme/web/Entry")
    assert gone not in delivery.shown()[0]["evidence_now_because"]


def test_a_file_that_the_code_store_lacks_may_still_be_in_the_delivery(delivery):
    more = {**CODE, "extra.properties": "a.b=1\n"}
    delivery.scan(code=more).review([{"resource": "extra.properties", "line": 1}])
    assert delivery.scan().shown()[0]["evidence_now_because"] == "evidence[0]: the file is no longer there"
    lacks(delivery, "resource", "extra.properties")
    assert not_checkable(delivery) == "evidence[0]: the file is not in the code store, which lacks some of what was scanned"


def two_jars(first, second, names=("shop-one.jar", "shop-two.jar"), lines=("a.b=1\n", "a.b=1\n")):
    return {"beside": {f"lib/{name}": make_jar(extra={
        "com/acme/both/Both.class": make_class("com/acme/both/Both", virtual=(("org/vulnlib/Parser", "parse"),), strings=(text,)),
        "both.properties": line}) for name, text, line in zip(names, (first, second), lines)}}


def test_two_jars_that_changed_their_copies_of_a_class(delivery):
    delivery.scan(**two_jars("one", "two")).review([{"class": "com.acme.both.Both", "method": "run", "unit": "shop-one.jar"}])
    assert delivery.scan(**two_jars("one", "two")).shown()[0]["evidence_now"] == "unchanged"
    assert delivery.scan(**two_jars("two", "one")).shown()[0]["evidence_now"] == "changed"


def test_a_line_that_two_jars_had_and_one_has(delivery):
    delivery.scan(**two_jars("one", "two")).review([{"resource": "shop-one.jar!/both.properties", "line": 1}])
    renamed = ("other.jar", "another.jar")
    assert delivery.scan(**two_jars("one", "two", renamed)).shown()[0]["evidence_now"] == "unchanged"       # the same files
    assert delivery.scan(**two_jars("three", "two", renamed)).shown()[0]["evidence_now"] == "changed"


def swapped(directory, names, texts, lines=("a.b=1\n", "a.b=1\n")):
    """Two jars that lie in a directory, each with a class, a setting and a switch of its own."""
    return {"beside": {f"lib/{name}": make_jar(extra={
        f"com/acme/{at}/One.class": make_class(f"com/acme/{at}/One"), "com/acme/both/Both.class": make_class("com/acme/both/Both", strings=(text,)),
        "both.properties": line, "log4j2.component.properties": f"log4j2.formatMsgNoLookups={'true' if text == 'hit' else 'false'}\n"})
        for name, at, text, line in zip(names, ("left", "right"), texts, lines)}}


@pytest.mark.parametrize("names", [("left.jar", "right.jar"), ("a-1.0.jar", "a-2.0.jar"), ("one/a.jar", "two/a.jar")])
@pytest.mark.parametrize("evidence", ["string", "config", "resource", "fact"])
def test_what_changed_places_between_two_jars(delivery, names, evidence):
    before = swapped(delivery, names, ("hit", "miss"), ("mode=hit\n", "mode=miss\n"))
    delivery.parts["beside"] = {f"lib/{name.partition('/')[0]}/x.txt": b"" for name in names if "/" in name}
    delivery.scan(**before)
    service, scan_id = delivery.server()
    store = service._store(scan_id)
    unit = store.units_holding("com/acme/left/One")[0]
    fact = next(fact["id"] for fact in service.get_facts(scan_id)["facts"] if fact["value"] is True)
    delivery.review([{"string": searched("string", "hit", True), "config": searched("config", "mode=hit", True), "fact": {"fact": fact},
                      "resource": {"resource": f"{store.unit_name(unit)}!/both.properties", "line": 1}}[evidence]])
    assert delivery.scan(**before).shown()[0]["evidence_now"] == "unchanged"
    after = swapped(delivery, names, ("miss", "hit"), ("mode=miss\n", "mode=hit\n"))
    assert delivery.scan(**after).shown()[0]["evidence_now"] == "changed"


def test_a_jar_that_is_named_by_its_number(delivery):
    beside = lambda text: {f"{at}/left.jar": make_jar(extra={  # noqa: E731
        f"com/acme/{at}/One.class": make_class(f"com/acme/{at}/One", strings=(text if at == "a" else "idle",))}) for at in "ab"}
    service, scan_id = delivery.scan(beside=beside("one")).server()
    name = service._store(scan_id).unit_name(service._store(scan_id).units_holding("com/acme/a/One")[0])
    assert name != "left.jar"
    delivery.review([{"search": {"kind": "string", "query": "two", "unit": name}, "found": False},
                     {"class": "com.acme.a.One", "method": "run", "unit": name}])
    assert delivery.scan(beside=beside("one")).shown()[0]["evidence_now"] == "unchanged"
    assert delivery.scan(beside=beside("two")).shown()[0]["evidence_now_because"] == (
        "evidence[0]: the search now finds something; evidence[1]: the code of the method is not the same")


def test_hits_that_moved_between_jars_of_one_name_and_are_as_many():
    was = {"all": "a", "count": 3, "each": ["x", "x", "y"]}
    assert basis._more_and_less({**was, "all": "b"}, was) == (True, True)
    assert basis._more_and_less(dict(was), was) == (False, False)
    assert basis._more_and_less({"all": "b", "count": 4, "each": ["x", "x", "y", "z"]}, was) == (True, False)


def test_a_host_of_a_component_that_has_files_of_its_own(delivery):
    def held(sha256):
        def edit(result):
            component = next(c for c in result["components"] if c["purl"] == PURL)
            assert component["files"]
            component["contained_in"] = ["shop-app.war"]
            result["first_party"].append({"filename": "shop-app.war", "sha256": sha256, "locations": ["shop/shop-app.war"]})
        return edit
    delivery.edited(held("a" * 64)).review([QUOTE])
    assert delivery.edited(held("a" * 64)).shown()[0]["evidence_now"] == "unchanged"
    assert delivery.edited(held("b" * 64)).shown()[0]["evidence_now_because"] == "the file that the component is merged into is not the same"


def test_a_class_more_is_reached_than_the_scan_lists(delivery):
    targets = [f"org/vulnlib/Target{n:02}" for n in range(23)]
    parts = {"library": {**LIBRARY, **{f"{name}.class": make_class(name, declares=("parse",)) for name in targets}},
             "details": " ".join(name.replace("/", ".") for name in targets)}
    reaching = lambda names: entry(virtual=tuple((name, "parse") for name in names))  # noqa: E731
    delivery.scan(**parts, code=reaching(targets[:21])).review([LINE])
    assert delivery.scan(**parts, code=reaching(targets[:21])).shown()[0]["evidence_now"] == "unchanged"
    for others in (targets[:22], [*targets[:20], targets[22]]):
        assert delivery.scan(**parts, code=reaching(others)).shown()[0]["evidence_now"] == "changed"


def test_what_a_scan_without_the_digest_says_of_the_classes_it_reached(delivery):
    def told(evidence, total=1):
        def edit(result):
            for one in result["vulnerabilities"][CVE]["affects"].values():
                one["reachability"].pop("reached_digest", None)
                one["reachability"] |= {"reached": [{"class": "org.vulnlib.Parser", "evidence": evidence}], "reached_total": total}
        return edit
    delivery.edited(told("bytecode")).review([LINE])
    assert delivery.edited(told("bytecode")).shown()[0]["evidence_now"] == "unchanged"
    for others in (told("name_rule"), told("bytecode", 2)):
        assert delivery.edited(others).shown()[0]["evidence_now_because"] == "what the scan says of the finding is not the same"


def test_what_the_scan_says_of_a_candidate(delivery):
    def candidate(**said):
        def edit(result):
            result["vulnerabilities"] = {}
            result["candidates"] = {CVE: {"id": CVE, "description": "An issue", "references": [], "cwe": [], "affects": {PURL: {
                "basis": "named", "cpe": "cpe:/a:b:c", "versions": "1.0.0", "corroborated": True, "conditional": False, **said}}}}
        return edit
    delivery.edited(candidate()).review([RUN])
    assert delivery.edited(candidate()).shown()[0]["evidence_now"] == "unchanged"
    for said in ({"corroborated": False}, {"conditional": True}, {"versions": "< 2"}, {"cpe": "cpe:/a:b:d"}):
        assert delivery.edited(candidate(**said)).shown()[0]["evidence_now_because"] == "what the scan says of the finding is not the same"


def test_an_advisory_that_takes_back_what_was_quoted(delivery):
    """Another source that still says it does not make up for that, and one that is no longer the finding's is none."""
    told = {"GHSA-base-0001": "It needs the lenient mode.", "GHSA-more-0002": "It needs the lenient mode."}

    def two(result):
        result["vulnerabilities"][CVE]["osv_ids"] = list(told)
    delivery.edited(two)

    def state():
        service, scan_id = delivery.server()
        service._advisories = None
        result = json.loads((delivery.out / "binwitness.json").read_text("utf-8"))
        seen = basis.Seen(result, None, evidence.Project(result, []), lambda one, *_: told[one] and {"id": one, "details": told[one]})
        if not (delivery.out / "reviews.json").exists():
            record = {"vuln_id": CVE, "component": PURL, "aspect": "call", "verdict": "yes", "reason": "r", "evidence": [QUOTE]}
            reviews.append_reviews(delivery.out, [{**record, "basis": basis.take(seen, record)}])
        return basis.compare_all(seen, reviews.load_reviews(delivery.out))[0]
    assert state() == ("unchanged", None)
    told["GHSA-more-0002"] = None
    assert state()[0] == "not_checkable"
    told["GHSA-more-0002"] = "Withdrawn."
    assert state() == ("changed", "evidence[0]: the advisory no longer says it")


def test_a_name_that_was_nowhere_is_looked_for_in_what_is_scanned_beside_it(delivery):
    delivery.review([{"absent": "Lenient"}])
    (delivery.directory / "other").mkdir()
    (delivery.directory / "other/Use.java").write_text("class Use { Lenient parser; }\n", "utf-8")

    def beside(result):
        result["inputs"].append({**result["inputs"][0], "name": "other"})
        result["components"][0]["locations"].append("other/Use.java")
    assert delivery.edited(beside).shown()[0]["evidence_now_because"] == "evidence[0]: the name now occurs in the project"


def test_a_scan_that_an_older_version_wrote_does_not_vouch_for_its_code_store(delivery):
    def older():
        for name in ("binwitness.json", "code/index.json"):
            document = json.loads((delivery.out / name).read_text("utf-8"))
            del document["identity"]
            (delivery.out / name).write_text(json.dumps(document), "utf-8")
    delivery.review([RUN])
    delivery.scan(code=entry(strings=("second",)))
    older()
    assert "does not say whether the code store is its own" in not_checkable(delivery)
    # Two of them are told apart though they began in the same second.
    delivery.review([QUOTE], aspect="input")
    assert delivery.shown()[1]["evidence_now"] == "unchanged"
    path = delivery.out / "binwitness.json"
    document = json.loads(path.read_text("utf-8"))
    for pair in document["vulnerabilities"][CVE]["affects"].values():
        pair["fixed"] = ["9.9.9"]
    path.write_text(json.dumps(document), "utf-8")
    assert delivery.shown()[1]["evidence_now_because"] == "what the scan says of the finding is not the same"


def test_a_code_store_that_is_gone_since_the_review(delivery):
    delivery.review([RUN])
    shutil.rmtree(delivery.out / "code")
    assert not_checkable(delivery) == "evidence[0]: this scan has no code store"


@pytest.mark.parametrize("damage", [
    ["x"], {"evidence": [None]}, {"evidence": []}, {"component": []}, {"says": None}, {"scan": "another"}, {"sum": None}])
def test_a_review_that_is_not_as_it_was_written(delivery, damage):
    delivery.review([RUN])
    path = delivery.out / "reviews.json"
    kept = json.loads(path.read_text("utf-8"))
    (review,) = kept["reviews"]
    review["basis"] = {**review["basis"], **damage} if isinstance(damage, dict) else damage
    path.write_text(json.dumps(kept), "utf-8")
    assert "written" in not_checkable(delivery) or "cannot be read" in not_checkable(delivery) or "not as" in not_checkable(delivery)
    service, scan_id = delivery.server()
    assert service.review_queue(scan_id)["reviews_of_an_earlier_scan"] == {"not_checkable": 1}


def test_two_reviews_of_one_number(delivery):
    delivery.review([RUN])
    delivery.scan(code=entry(strings=("second",))).review([RUN], aspect="input")
    path = delivery.out / "reviews.json"
    kept = json.loads(path.read_text("utf-8"))
    kept["reviews"][1]["id"] = kept["reviews"][0]["id"]
    path.write_text(json.dumps(kept), "utf-8")
    assert [review["evidence_now"] for review in delivery.shown()] == ["changed", "unchanged"]


def test_a_search_that_another_version_made(delivery, monkeypatch):
    delivery.review([searched("string", "first", True)])
    delivery.scan()
    monkeypatch.setattr(codesearch, "VERSION", codesearch.VERSION + 1)
    assert not_checkable(delivery).startswith("evidence[0]: another version of binwitness made the search")


def test_a_search_that_finds_something_now(delivery):
    delivery.review([searched("string", "second", False), RUN])
    delivery.scan(code={**CODE, "com/acme/web/New.class": make_class("com/acme/web/New", strings=("second",))})
    assert delivery.shown()[0]["evidence_now_because"] == "evidence[0]: the search now finds something"


def test_a_link_out_of_the_project_that_was_not_there(delivery):
    delivery.review([{"absent": "Lenient"}])
    delivery.scan()
    (delivery.directory / "elsewhere").mkdir()
    try:
        (delivery.directory / "shop/web/more").symlink_to(delivery.directory / "elsewhere", target_is_directory=True)
    except OSError:
        without_links()
    assert not_checkable(delivery) == "evidence[0]: more of the project's files cannot be read than when the review was recorded"


def test_a_package_that_is_one_script(tmp_path):
    def told(text, more=()):
        root = tmp_path / "site"
        shutil.rmtree(root, ignore_errors=True)
        for name, content in {"js/jquery.min.js": text, **dict(more)}.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(content, "utf-8")
        released = {"files": [{"name": "/dist/jquery.min.js", "hash": base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()}]}
        net = Net(cache_dir=tmp_path / "cache", sleep=lambda _: None,
                  transport=ScriptedTransport({"/lookup/hash/": None, "/packages/npm/jquery@3.4.1": released,
                                                     "registry.npmjs.org/jquery": {"versions": {"3.4.1": {}}}}))
        result = scan([root], net, Options(licenses=False, vulnerabilities=False), log=lambda _: None)
        (component,) = [c for c in result["components"] if c["name"] == "jquery"]
        return basis._content(basis.Seen(result, None, evidence.Project(result, []), lambda *_: None), component["purl"])
    script = "/*! jQuery v3.4.1 | (c) JS Foundation */" + "x" * 6000
    kept = told(script)
    assert kept[0] and told(script) == kept != told(script + "y")
    assert told(script, {"other/a.txt": "z"}.items()) == kept


# ---- while a review is recorded, the scan or a file may become another

def test_a_scan_that_is_written_while_a_review_is_checked(delivery, monkeypatch):
    service, scan_id = delivery.server()
    seen = service._seen
    monkeypatch.setattr(service, "_seen", lambda *more: delivery.scan(code=entry(strings=("second",))) and seen(*more))
    with pytest.raises(Refused, match="was changed while the review was checked"):
        service.record_review(scan_id, CVE, PURL, "call", "yes", "because", [RUN])
    assert not (delivery.out / "reviews.json").exists()


def test_a_scan_that_is_written_before_a_review_is_stored(delivery, monkeypatch):
    service, scan_id = delivery.server()
    taking = basis.take
    monkeypatch.setattr(basis, "take", lambda *arguments: delivery.scan(code=entry(strings=("second",))) and taking(*arguments))
    with pytest.raises(Refused, match="was changed while the review was checked"):
        service.record_review(scan_id, CVE, PURL, "call", "yes", "because", [RUN])
    assert not (delivery.out / "reviews.json").exists()


def test_a_line_that_is_edited_while_a_review_is_checked(delivery, monkeypatch):
    service, scan_id = delivery.server()
    taking = basis.take

    def edited(*arguments):
        (delivery.directory / "shop/web/index.js").write_text("const lib = 1\n", "utf-8")
        return taking(*arguments)
    monkeypatch.setattr(basis, "take", edited)
    with pytest.raises(Refused, match="was changed while the review was checked"):
        service.record_review(scan_id, CVE, PURL, "call", "yes", "because", [LINE])
    assert not (delivery.out / "reviews.json").exists()


# ---- who is shown what

OWN = ("com.acme", "com/acme", "Entry", "Idle", "shop-app", "application.properties", "vulnlib.mode", "lambda$")


def test_masked_access_compares_by_what_its_names_stand_for(delivery):
    code = {**CODE, "shop-app-rules.properties": "shop.limit=1\n"}
    delivery.scan(code=code)
    service, scan_id = delivery.server("masked")
    masker = service._store(scan_id).masker
    jar = next(token for token, name in masker._rev_jars.items() if name.startswith("shop"))
    settings = next(token for token, name in masker._rev_resources.items() if name.endswith("rules.properties"))
    delivery.review([{"search": {"kind": "call", "query": "org.vulnlib.Parser.parse", "unit": jar}, "found": True},
                     {"resource": settings, "line": 1}], code_access="masked")
    setting = masker.config_keys["shop.limit"]
    delivery.review([{"search": {"kind": "config", "query": setting}, "found": True}], aspect="input", code_access="masked")
    assert [r["evidence_now"] for r in delivery.shown("masked")] == ["unchanged"] * 2
    # Other files and settings take the numbers that these had.
    more = {**code, "aaa-rules.properties": "".join(f"shop.more{n}=1\n" for n in range(20)), "com/acme/aaa/First.class": make_class("com/acme/aaa/First")}
    beside = {f"lib/own-{n}.jar": make_jar(extra={f"com/acme/own{n}/One.class": make_class(f"com/acme/own{n}/One")}) for n in range(8)}
    delivery.scan(code=more, beside=beside)
    assert [r["evidence_now"] for r in delivery.shown("masked") + delivery.shown()] == ["unchanged"] * 4
    service, scan_id = delivery.server("masked")
    masker = service._store(scan_id).masker             # they are others now, or this would show nothing
    assert masker.config_keys["shop.limit"] != setting and not masker._rev_jars[jar].startswith("shop")
    delivery.scan(code={**more, "com/acme/web/Entry.class": make_class("com/acme/web/Entry", main=True),
                        "shop-app-rules.properties": "shop.limit=0\n"})
    answers = delivery.shown("masked")
    assert [r["evidence_now"] for r in answers] == ["changed"] * 2
    assert not [name for name in OWN if name in json.dumps(answers)]


@pytest.mark.parametrize("written", ["{} =", "{}", "lower"])
def test_a_search_for_the_stand_in_of_a_setting(delivery, written):
    service, scan_id = delivery.server("masked")
    setting = service._store(scan_id).masker.config_keys["vulnlib.mode"]
    delivery.review([searched("config", setting.lower() if written == "lower" else written.format(setting), True)], code_access="masked")
    more = "".join(f"another{n}.mode=1\n" for n in range(12))
    assert delivery.scan(settings=more + SETTINGS).shown("masked")[0]["evidence_now"] == "unchanged"
    service, scan_id = delivery.server("masked")
    assert service._store(scan_id).masker.config_keys["vulnlib.mode"] != setting
    assert delivery.scan(settings=more + SETTINGS.replace("strict", "loose")).shown("masked")[0]["evidence_now"] == "changed"


def test_the_names_of_an_earlier_scan_are_not_for_masked_access(delivery):
    """Its masker does not know them any more, and would leave them as they are."""
    delivery.scan(jar="ledger-app-1.0.jar")
    service, scan_id = delivery.server("masked")
    jar = service._store(scan_id).masker.scrub_text("ledger-app-1.0.jar")
    delivery.review([{"search": {"kind": "call", "query": "org.vulnlib.Parser.parse", "unit": jar}, "found": True}], code_access="masked")
    delivery.review([{"resource": "ledger-app-1.0.jar!/application.properties", "line": 1}, RUN, LINE])
    assert "ledger" in json.dumps(delivery.shown())
    for parts in ({"jar": "ledger-app-1.0.jar"}, {"jar": "teller-2.0.jar"}, {"code": {"com/acme/New.class": make_class("com/acme/New")}}):
        shown = json.dumps(delivery.scan(**parts).shown("masked"))
        assert not [name for name in ("ledger", "teller", "com.acme", "index.js") if name in shown]


def test_the_jar_of_a_file_of_an_earlier_scan_is_not_for_masked_access(delivery):
    delivery.scan(**two_jars("one", "two")).review([{"resource": "shop-one.jar!/both.properties", "line": 1}])
    assert "shop-one.jar!/both.properties" in json.dumps(delivery.shown())
    for names in (("shop-one.jar", "shop-two.jar"), ("teller.jar", "shop-two.jar")):
        shown = json.dumps(delivery.scan(**two_jars("one", "two", names)).shown("masked"))
        assert not [name for name in ("shop", "teller", "both") if name in shown]


def test_a_component_of_an_earlier_scan_is_not_for_masked_access(delivery):
    delivery.review([RUN])
    path = delivery.out / "reviews.json"
    kept = json.loads(path.read_text("utf-8"))
    another = [{**kept["reviews"][0], "id": f"R{n}", "component": purl, "caution": f"{purl} is another", "server_access": "masked"}
               for n, purl in enumerate(
        ["pkg:maven/com.acme/ledger-core@1.0", PURL.replace("1.0.0", "0.9.0"), PURL], 1)]
    path.write_text(json.dumps({**kept, "reviews": another}), "utf-8")
    shown = delivery.scan().shown("masked")
    assert [review["component"] for review in shown] == ["<withheld: not in this scan>", *(one["component"] for one in another[1:])]
    assert "ledger-core" not in json.dumps(shown)


def test_a_caution_that_names_the_application_s_own_is_masked(delivery):
    delivery.review([QUOTE], code_access="masked")
    path = delivery.out / "reviews.json"
    kept = json.loads(path.read_text("utf-8"))
    kept["reviews"][0]["caution"] = "com.acme.web.Entry is in shop-app-1.0.jar"
    path.write_text(json.dumps(kept), "utf-8")
    [shown] = delivery.shown("masked")
    assert " is in " in shown["caution"] and "acme" not in shown["caution"] and "shop" not in shown["caution"]


def test_what_a_client_without_the_code_wrote_is_not_for_masked_access(delivery):
    """At ``none`` a client knows the names of the project's own files, which the masked view keeps from its reader."""
    service, scan_id = delivery.server("none")
    service.record_review(scan_id, CVE, PURL, "call", "yes", "ledger.js calls it", [LINE], assumes="ledger.js is served")
    assert all("ledger.js" in json.dumps(delivery.shown(access)) for access in ("none", "library", "full"))
    shown = json.dumps(delivery.shown("masked"))
    assert "ledger.js" not in shown and "index.js" not in shown and "withheld" in shown


def test_what_else_the_file_of_reviews_holds_is_not_shown(delivery):
    delivery.review([RUN])
    path = delivery.out / "reviews.json"
    kept = json.loads(path.read_text("utf-8"))
    kept["reviews"][0] |= {"evidence_now": "unchanged", "evidence_now_because": "com.acme.Private", "note": "com.acme.Private"}
    path.write_text(json.dumps(kept), "utf-8")
    for access in ("none", "library", "masked", "full"):
        assert "Private" not in json.dumps(delivery.shown(access))
    kept["reviews"][0]["assumes"] = ["com.acme.Private"]
    path.write_text(json.dumps(kept), "utf-8")
    service, scan_id = delivery.server()
    with pytest.raises(Refused, match="reviews.json"):
        service.list_reviews(scan_id)


@pytest.mark.parametrize("access", ["none", "library", "masked", "full"])
def test_what_is_kept_to_compare_with_is_in_no_answer(delivery, access):
    recorded = delivery.review(EVERYTHING)
    delivery.scan(code=entry(strings=("second",)), settings=SETTINGS.replace("strict", "loose"))
    service, scan_id = delivery.server(access)
    answers = [service.list_reviews(scan_id), service.get_vulnerability(scan_id, CVE), service.review_queue(scan_id)]
    kept = json.loads((delivery.out / "reviews.json").read_text("utf-8"))["reviews"][0]["basis"]
    digests = [value for one in [kept, *kept["evidence"]] for value in one.values() if isinstance(value, str) and len(value) >= 32]
    assert len(digests) > 10
    for text in map(json.dumps, [recorded, *answers]):
        assert '"basis": {' not in text and not [d for d in digests if d in text]
    for review in (answers[0]["reviews"][0], answers[1]["reviews"][0]):
        assert review["evidence_now"] == "changed" and "evidence[0]" in review["evidence_now_because"]
        assert not [name for name in OWN if name in review["evidence_now_because"]]
    assert "does not say that the conclusion still holds" in answers[0]["evidence_now_means"]


# ---- the queue

def test_the_queue_asks_again_where_the_evidence_changed(delivery):
    delivery.review([RUN])
    delivery.review([QUOTE], aspect="input")
    service, scan_id = delivery.server()
    queue = service.review_queue(scan_id)
    assert queue["counts"]["potential_path"] == {"pairs": 1, "reviewed": 1} and not queue["queue"]
    assert "reviews_of_an_earlier_scan" not in queue        # nothing is compared before there is another scan
    service, scan_id = delivery.scan().server()
    queue = service.review_queue(scan_id)
    assert queue["reviews_of_an_earlier_scan"] == {"unchanged": 2} and not queue["queue"]
    service, scan_id = delivery.scan(code=entry(strings=("second",))).server()
    queue = service.review_queue(scan_id)
    assert queue["counts"]["potential_path"] == {"pairs": 1, "reviewed": 0}
    assert queue["reviews_of_an_earlier_scan"] == {"changed": 1, "unchanged": 1}
    assert queue["queue"][0]["findings"][0]["evidence_changed_for"] == ["call"]
    service.record_review(scan_id, CVE, PURL, "call", "yes", "because", [RUN])
    queue = service.review_queue(scan_id)
    assert queue["reviews_of_an_earlier_scan"] == {"unchanged": 1} and not queue["queue"]


def test_an_answer_is_asked_again_though_the_scan_finds_no_path_now(delivery):
    delivery.review([RUN])
    service, scan_id = delivery.scan(code=entry(virtual=(), strings=("second",))).server()
    queue = service.review_queue(scan_id)
    assert queue["counts"]["no_path_found"] == {"pairs": 1, "reviewed": 0}
    assert queue["queue"][0]["kind"] == "no_path_found" and queue["queue"][0]["findings"][0]["evidence_changed_for"] == ["call"]
    service.record_review(scan_id, CVE, PURL, "call", "no", "because", [RUN])
    assert not service.review_queue(scan_id)["queue"]


def test_what_cannot_be_compared_is_counted_and_not_asked_again(delivery):
    delivery.review([RUN])
    service, scan_id = delivery.scan(keep_code=False).server()
    queue = service.review_queue(scan_id)
    assert queue["reviews_of_an_earlier_scan"] == {"not_checkable": 1} and not queue["queue"]


# ---- a call takes only so long

def test_what_there_was_no_time_for_is_compared_in_the_next_call(delivery, monkeypatch):
    for text in ("first", "idle", "third"):
        delivery.review([searched("string", text, text != "third")])
    service, scan_id = delivery.scan().server()
    now = [0.0]
    monkeypatch.setattr(basis.time, "monotonic", lambda: now[0])
    asked, search = [], codesearch.search

    def slowly(*arguments, **more):
        now[0] += basis.SECONDS * 0.75
        asked.append(arguments[2])
        return search(*arguments, **more)
    monkeypatch.setattr(codesearch, "search", slowly)
    states = []
    for _ in range(3):
        answer = service.list_reviews(scan_id)
        states.append([r["evidence_now"] for r in answer["reviews"]])
        assert answer.get("not_compared_yet", 0) == states[-1].count("not_compared_yet")
    late = "not_compared_yet"
    assert states == [["unchanged", late, late], ["unchanged", "unchanged", late], ["unchanged"] * 3]
    assert asked == ["first", "idle", "third"]


def test_a_search_that_did_not_end_in_time(delivery, monkeypatch):
    """It is tried once more in the next call, and then it is known that it takes too long."""
    delivery.review([searched("string", "first", True)])
    service, scan_id = delivery.scan().server()
    monkeypatch.setattr(codesearch, "search", lambda *_, **__: codesearch.Answer("string", "first", "", (), late=True))
    states = [service.list_reviews(scan_id)["reviews"][0] for _ in range(3)]
    assert [review["evidence_now"] for review in states] == ["not_compared_yet", "not_checkable", "not_checkable"]
    assert "takes longer" in states[-1]["evidence_now_because"]


def test_reading_the_project_does_not_use_up_the_time_for_the_code(delivery, monkeypatch):
    delivery.review([LINE, RUN])
    service, scan_id = delivery.scan().server()
    now, copies = [0.0], evidence.Project.copies
    monkeypatch.setattr(basis.time, "monotonic", lambda: now[0])

    def slowly(*arguments):
        now[0] += basis.SECONDS * 2
        return copies(*arguments)
    monkeypatch.setattr(evidence.Project, "copies", slowly)
    assert service.list_reviews(scan_id)["reviews"][0]["evidence_now"] == "unchanged"


def test_the_time_that_opening_the_code_store_takes_counts_too(delivery, monkeypatch):
    delivery.review([RUN])
    service, scan_id = delivery.scan().server()
    now, opened = [0.0], service._try_store
    monkeypatch.setattr(basis.time, "monotonic", lambda: now[0])

    def slowly(*arguments):
        now[0] += basis.SECONDS
        return opened(*arguments)
    monkeypatch.setattr(service, "_try_store", slowly)
    assert [r["evidence_now"] for r in service.list_reviews(scan_id)["reviews"]] == ["not_compared_yet"]
    monkeypatch.setattr(service, "_try_store", opened)
    assert [r["evidence_now"] for r in service.list_reviews(scan_id)["reviews"]] == ["unchanged"]


# ---- the table and the summary of the command line

def test_the_command_line_says_what_changed(delivery, capsys):
    delivery.review([LINE])
    delivery.review([RUN], aspect="input")
    delivery.review([QUOTE], aspect="configuration")
    delivery.scan(code=entry(strings=("second",)))
    arguments = ["reviews", str(delivery.out), "-o", str(delivery.directory / "table"), "--cache-dir", str(delivery.net.cache_dir)]

    def told(*more):
        assert main([*arguments, *more]) == 0
        with (delivery.directory / "table/reviews.csv").open(encoding="utf-8-sig", newline="") as table:
            return capsys.readouterr().out, [(row["evidence now"], row["evidence now because"]) for row in csv.DictReader(table)]
    summary, rows = told("--root", str(delivery.directory))
    changed = "changed", "evidence[0]: the code of the method is not the same"
    assert rows == [("unchanged", ""), changed, ("unchanged", "")]
    assert "what the latest answers cite: 1 changed, 2 unchanged" in summary
    assert "does not say that the conclusion still holds" in summary
    summary, rows = told()
    assert [state for state, _ in rows] == ["not_checkable", "changed", "unchanged"] and "--root" in rows[0][1]


# ---- the digests themselves: with another one every review recorded before would look changed

def test_what_an_annotation_that_is_not_shown_is_on_counts():
    """A mark that moves to another parameter, or to another part of a type, is another; one whose instruction moves is not."""
    at = disassembly.AnnotatedAt
    parsed = disassembly.read(make_class("com/acme/Fixed"))
    mark = disassembly.Annotation("Lcom/acme/Checked;", ())
    second = parsed.methods[0].instructions[1].offset

    def told(*on):
        parsed.unshown = tuple(("run", "()V", mark, one) for one in on)
        return basis.method_digest(parsed, "run")
    places = [at("RuntimeInvisibleParameterAnnotations", 0), at("RuntimeInvisibleParameterAnnotations", 1),
              at("RuntimeInvisibleTypeAnnotations", 0x16, others=(0,)), at("RuntimeInvisibleTypeAnnotations", 0x16, others=(1,)),
              at("RuntimeInvisibleTypeAnnotations", 0x16, "0300", others=(0,)), at("RuntimeInvisibleTypeAnnotations", 0x44, offsets=(0,)),
              at("RuntimeInvisibleTypeAnnotations", 0x44, offsets=(second,))]
    assert len({told(place) for place in places}) == len(places)
    prefixed = disassembly.read(make_class("com/acme/Fixed", prefix=b"\x00"))      # of another length before the second one
    assert prefixed.methods[0].instructions[2].offset != second


def test_the_digest_of_a_method_stays_what_it_was():
    parsed = disassembly.read(make_class("com/acme/Fixed", virtual=(("org/vulnlib/Parser", "parse"),), strings=("one",),
                                         catches="java/io/IOException", annotations=("Lorg/vulnlib/On;",),
                                         lambdas=(("com/acme/Fixed", "lambda$run$0"),), synthetic=(("lambda$run$0", "two"),)))
    assert basis.method_digest(parsed, "run") == "56dcb432b1c9f1d86cd03509dcbc0f310cdd9dbac892981080485dbb2fd936e2"
