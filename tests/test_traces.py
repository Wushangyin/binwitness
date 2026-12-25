"""Version numbers that libraries leave in the jars they are merged into and the scripts they are packed into."""
import hashlib
import json

import pytest

from binwitness import traces, upgrades
from binwitness.comparison import compare_results
from binwitness.net import Net
from binwitness.output import render_summary
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, make_constants_class, make_jar, make_zip
from test_scan import published, routes as java_routes
from test_scripts import b64


def says(*texts: str) -> bytes:
    return make_constants_class("a/A", tuple((f"F{i}", text) for i, text in enumerate(texts)))


def databind(version: str, group: str = "com.fasterxml.jackson.core") -> bytes:
    return says(version, group, "jackson-databind", "/")


def http(module: str, release: str) -> str:
    return f"# a comment\ninfo.module    = {module}\ninfo.release   = {release}\ninfo.timestamp = ${{mvn.timestamp}}\n"


@pytest.mark.parametrize("entry, data, told", [
    ("com/fasterxml/jackson/databind/cfg/PackageVersion.class", databind("2.11.1"),
     ("com.fasterxml.jackson.core:jackson-databind", "2.11.1")),
    # What moves the packages rewrites the groupId in the class too.
    ("shaded/v2/com/fasterxml/jackson/databind/cfg/PackageVersion.class", databind("2.13.4.2", "shaded.v2.com.fasterxml.jackson.core"),
     ("com.fasterxml.jackson.core:jackson-databind", "2.13.4.2")),
    ("tools/jackson/databind/cfg/PackageVersion.class", databind("3.0.1", "tools.jackson.core"),
     ("tools.jackson.core:jackson-databind", "3.0.1")),
    # One of somebody else's, made as Jackson's are, one of a groupId that is not the library's, and one not filled in.
    ("org/acme/jackson/PackageVersion.class", says("1.2.0", "org.acme.jackson.ext", "jackson-ext", "/"), None),
    ("org/acme/jackson/PackageVersion.class", databind("1.2.0", "org.acme"), None),
    ("com/fasterxml/jackson/databind/cfg/PackageVersion.class", databind("@projectversion@"), None),
    ("x/okhttp3/internal/Util.class", says("okhttp/4.9.1", "UTF-8"), ("com.squareup.okhttp3:okhttp", "4.9.1")),
    ("okhttp3/internal/Version.class", says("okhttp/${project.version}"), None),
    ("com/squareup/okhttp/internal/Version.class", says("okhttp/2.7.5"), ("com.squareup.okhttp:okhttp", "2.7.5")),
    ("org/acme/okhttp3x/internal/Version.class", says("okhttp/4.9.1"), None),
    ("com/alibaba/fastjson/JSON.class", says("1.2.68", "@type"), ("com.alibaba:fastjson", "1.2.68")),
    ("com/alibaba/fastjson/JSON.class", says("1.2.68", "1.2.70"), None),
    # 1.2.80 says so too.
    ("com/alibaba/fastjson/JSON.class", says("1.2.76"), None),
    ("x/org/apache/http/client/version.properties", http("HttpClient", "4.5.3"), ("org.apache.httpcomponents:httpclient", "4.5.3")),
    ("net/acme/internal/apache/http/client/version.properties", http("HttpClient", "4.5.11"), ("org.apache.httpcomponents:httpclient", "4.5.11")),
    ("org/apache/http/version.properties", http("Httpcore", "4.4.6"), ("org.apache.httpcomponents:httpcore", "4.4.6")),
    ("org/apache/http/client/version.properties", http("HttpClient", "${project.version}"), None),
    ("org/acme/version.properties", http("HttpClient", "4.5.3"), None),
    ("org/codehaus/jackson/map/VERSION.txt", "1.9.13\n", ("org.codehaus.jackson:jackson-mapper-asl", "1.9.13")),
    ("com/fasterxml/jackson/databind/cfg/VERSION.txt", "2.1.4\ncom.fasterxml.jackson.core\njackson-databind\n",
     ("com.fasterxml.jackson.core:jackson-databind", "2.1.4")),
    ("org/acme/VERSION.txt", "1.9.13\n", None),
    ("okhttp3/internal/Version.class", b"\xca\xfe\xba\xbe\x00", None),
])
def test_what_an_entry_of_a_jar_tells(entry, data, told):
    data = data.encode() if isinstance(data, str) else data
    assert traces.wants(entry, len(data)) is not entry.startswith("org/acme/") or entry.endswith(("PackageVersion.class", "VERSION.txt"))
    assert traces.of_entry(entry, data) == told


PURIFY = 'function p(e){var n=function(e){return p(e)};return n.version="%s",n.removed=[],e.x?n:(n.isSupported=!1,n)}'
MOMENT = 'x._isAMomentObject;n.version="%s",e=Bt,n.fn=yn,n.min=function(){}'
# As webpack packs 0.22 to 0.27: the version is a module of its own.
AXIOS_26 = "a.CancelToken=n(26),a.isCancel=n(8),a.VERSION=n(10).version,a.all=q,a.isAxiosError=n(27);"
D3 = '!function(){var d3={version:"%s"};d3.ascending=a;d3.behavior={};d3.layout={}}()'


@pytest.mark.parametrize("script, told", [
    (PURIFY % "2.3.3", {("dompurify", "2.3.3")}),
    # Not minified, and with a version that is held by a name.
    ('const VERSION = "3.0.5";\nDOMPurify.version = VERSION;\n/**\n * What was removed.\n */\nDOMPurify.removed = [];\n', {("dompurify", "3.0.5")}),
    ('var a="3.0.5";var a="1.0.0";n.version=a,n.removed=[]', set()),
    # A version that is not beside what is DOMPurify's is of anything.
    ('n.version="2.3.3",n.added=[];q.removed=[]', set()),
    (MOMENT % "2.24.0", {("moment", "2.24.0")}),
    ((MOMENT % "2.24.0").replace("_isAMomentObject", "_isAnother"), set()),
    ('e.versionString="10.7.2",e.highlightAuto=a,e.registerLanguage=b', {("highlight.js", "10.7.2")}),
    ('e.versionString="10.7.2"', set()),
    ('var w="3.5.1 -ajax,-effects",S=function(){};S.fn=S.prototype={jquery:w,constructor:S,length:0};S.fn.init=1', {("jquery", "3.5.1")}),
    ('(r.VERSION="4.17.21",p(["bind","bindKey","curry"],function(){}))', {("lodash", "4.17.21")}),
    # Handlebars 4.0.6 to 4.0.12 say 4.0.5 as well.
    *[('e.VERSION="%s";e.COMPILER_REVISION=7' % version, told) for version, told in (("4.7.6", {("handlebars", "4.7.6")}), ("4.0.5", set()))],
    (D3 % "3.5.17", {("d3", "3.5.17")}),
    # Plotly's own, which goes on where the other ends.
    (D3 % "3.8.0", {("@plotly/d3", "3.8.0")}),
    (D3 % "0.2.2", set()),
    # Any module may give its version away like that.
    ((D3 % "3.5.17").replace("var d3=", "e.exports="), set()),
    ('tinymce={majorVersion:"5",minorVersion:"10.2",releaseDate:"2021-11-17"}', {("tinymce", "5.10.2")}),
    # What HugeRTE, which was made from it, says of itself.
    ('hugerte={majorVersion:"1",minorVersion:"0.9",releaseDate:"2025-03-15"}', set()),
    ('CKEDITOR={timestamp:"C6HH5UF",version:"3.6.4",revision:"7575"}', set()),
    ('CKEDITOR={timestamp:"P1TJ",version:"4.25.1-lts (Standard)",revision:"a"}', {("ckeditor4", "4.25.1")}),
    # There is a 3.10.2 of lodash-compat, and none of lodash.
    ('(r.VERSION="3.10.2",p(["bind","bindKey","curry"],function(){}))', set()),
    (AXIOS_26 + 'function(e,t){e.exports={version:"0.26.0"}}', {("axios", "0.26.0")}),
    # Two modules that say nothing but a version: which of them is that of axios is not known.
    (AXIOS_26 + 'function(e,t){e.exports={version:"0.26.0"}},function(e,t){e.exports={version:"0.24.0"}}', set()),
    (AXIOS_26 + AXIOS_26.replace("(10)", "(55)") + 'function(e,t){e.exports={version:"0.26.0"}},function(e,t){e.exports={version:"0.24.0"}}',
     {("axios", "0.26.0"), ("axios", "0.24.0")}),
    ('e.isAxiosError=a,e.CancelToken=b,e.isCancel=c,e.VERSION=d,e.toFormData=f;function(e,t){e.exports={version:"0.24.0"}}', set()),
    ('CKEDITOR={timestamp:"M6B9",version:"4.22.1 (Standard)",revision:"a"}', {("ckeditor4", "4.22.1")}),
    (PURIFY % "2.3.3" + MOMENT % "2.29.4" + PURIFY % "2.0.7", {("dompurify", "2.3.3"), ("dompurify", "2.0.7"), ("moment", "2.29.4")}),
    ("", set()),
])
def test_what_a_script_tells(script, told):
    assert traces.of_script(script.encode()) == told


@pytest.mark.parametrize("hard", ['n.version=a,' * 20_000 + ".removed", "a=" * 60_000 + ".removed .versionString highlightAuto registerLanguage",
                                  "n.version=a;" + "/* " * 40_000 + ".removed", "a" * 400_000 + ".removed .versionString highlightAuto "
                                  "registerLanguage _isAMomentObject bindKey .behavior .ascending .layout .bisectRight .variance .toFormData", ' {version:"3.' * 9_000 + ".behavior .ascending .layout",
                                  ".fn.init" + ",//" * 40_000, ".fn.init" + ",/*" * 40_000])
def test_a_script_made_to_be_slow_is_not(hard):
    import time
    started = time.perf_counter()
    assert traces.of_script(hard.encode()) == frozenset()
    assert time.perf_counter() - started < 5


HOST = "org.example:connector"
DATABIND_AT, HTTP_AT = "x/com/fasterxml/jackson/databind/cfg/PackageVersion.class", "x/org/apache/http/client/version.properties"


def connector(version: str, **entries) -> bytes:
    return make_zip({"org/example/C.class": b"\xca\xfe\xba\xbe" + version.encode(), **{k: v for k, v in entries.items()}})


def java_scan(tmp_path, files, *known, **options):
    """``known``: (jar, name, version) of those that the registry has."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "release.zip").write_bytes(make_zip(files))
    table = {}
    for jar in known:
        table |= published(*jar)
    flaw = {"id": "GHSA-0001", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2020-0001"], "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "Maven", "name": "com.fasterxml.jackson.core:jackson-databind"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.12.0"}]}]}]}

    def batch(method, url, body):
        return {"results": [{"vulns": [{"id": "GHSA-0001", "modified": flaw["modified"]}]}
                            if q["package"]["name"].endswith(":jackson-databind") and q["version"].startswith("2.11") else {}
                            for q in json.loads(body)["queries"]]}
    transport = ScriptedTransport({**table, **java_routes(querybatch=batch, **{
        "/v1/vulns/": lambda *a: flaw, "/v1/query": lambda *a: {"vulns": [flaw]}})})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    return scan([tmp_path / "release.zip"], net, Options(licenses=False, **options), log=lambda m: None)


def traced(result):
    return {(c["name"], c["version"]): c for c in result["components"] if c["confidence"] == "trace"}


def test_a_library_that_only_its_version_number_is_left_of_is_listed_apart(tmp_path):
    jar = connector("1", **{DATABIND_AT: databind("2.11.1"), HTTP_AT: http("HttpClient", "4.5.3")})
    result = java_scan(tmp_path, {"lib/connector-1.0.jar": jar}, (jar, HOST, "1.0"))
    found = traced(result)
    assert set(found) == {("com.fasterxml.jackson.core:jackson-databind", "2.11.1"), ("org.apache.httpcomponents:httpclient", "4.5.3")}
    item = found["com.fasterxml.jackson.core:jackson-databind", "2.11.1"]
    assert (item["contained_in"], item["files"]) == ([f"pkg:maven/{HOST.replace(':', '/')}@1.0"], [])
    assert DATABIND_AT in item["evidence"][0]["method"]
    assert item["vulnerabilities"] == ["CVE-2020-0001"]
    assert [caveat["code"] for caveat in item["upgrade"]["caveats"]].count("known-by-a-trace") == 1
    assert (result["summary"]["components"]["by_confidence"]["trace"], result["summary"]["vulnerabilities"]["known_by_a_trace"]) == (2, 1)
    summary = render_summary(result)
    assert "2 known only by a version number left in what they were merged or packed into (trace)\n" in summary
    assert "1 of them only in components known by a trace: high 1\n" in summary
    assert [line for line in summary.splitlines() if "CVE-2020-0001 " in line and line.endswith(" [trace]")]


def test_a_library_that_is_known_by_better_means_is_not_named_twice(tmp_path):
    """One with its pom.properties beside it, the jar's own, and one of the project's own groups."""
    pom = {"META-INF/maven/com.fasterxml.jackson.core/jackson-databind/pom.properties":
           "groupId=com.fasterxml.jackson.core\nartifactId=jackson-databind\nversion=2.11.1\n"}
    merged = connector("1", **pom, **{DATABIND_AT: databind("2.11.1")})
    itself = make_jar("com.fasterxml.jackson.core", "jackson-databind", "2.11.1", {DATABIND_AT[2:]: databind("2.11.1")})
    result = java_scan(tmp_path / "a", {"lib/connector-1.0.jar": merged, "lib/jackson-databind-2.11.1.jar": itself}, (merged, HOST, "1.0"))
    assert not traced(result) and len(result["components"]) == 2
    # Two copies, of which one has its pom.properties: the other is there too.
    both = connector("2", **pom, **{DATABIND_AT: databind("2.11.1"), "y" + DATABIND_AT[1:]: databind("2.10.0")})
    assert set(traced(java_scan(tmp_path / "b", {"lib/connector-1.0.jar": both}, (both, HOST, "1.0")))) == {
        ("com.fasterxml.jackson.core:jackson-databind", "2.10.0")}
    own = connector("3", **{DATABIND_AT: databind("2.11.1")})
    assert not traced(java_scan(tmp_path / "c", {"lib/own.jar": own}, first_party_groups=("com.fasterxml.",)))


def test_jackson_1_of_the_other_license_is_not_named_twice(tmp_path):
    """The same text is in jackson-core-asl and jackson-core-lgpl."""
    text = {"org/codehaus/jackson/impl/VERSION.txt": "1.9.13\n"}
    itself = connector("1", **text)
    result = java_scan(tmp_path, {"lib/jackson-core-lgpl-1.9.13.jar": itself}, (itself, "org.codehaus.jackson:jackson-core-lgpl", "1.9.13"))
    assert [c["name"] for c in result["components"]] == ["org.codehaus.jackson:jackson-core-lgpl"]


@pytest.mark.parametrize("now, known_now, status, reason", [
    ({"lib/connector-2.0.jar": {DATABIND_AT: databind("2.13.4")}}, True, "fixed", "version-changed"),
    ({"lib/connector-2.0.jar": {DATABIND_AT: databind("2.11.1")}}, True, "remaining", "same-version"),
    # The number may have been taken out, and the library not.
    ({"lib/connector-2.0.jar": {}}, True, "unconfirmed", "no-longer-stated"),
    ({"lib/connector-2.0.jar": {}}, False, "unconfirmed", "file-unidentified"),
    ({"lib/other-1.0.jar": {}}, True, "fixed", "component-removed"),
])
def test_what_became_of_a_library_known_by_its_version_number(tmp_path, now, known_now, status, reason):
    was = connector("1", **{DATABIND_AT: databind("2.11.1")})
    old = java_scan(tmp_path / "old", {"lib/connector-1.0.jar": was}, (was, HOST, "1.0"))
    jars = {at: connector(at, **entries) for at, entries in now.items()}
    new = java_scan(tmp_path / "new", jars, *[(jar, f"org.example:{at[4:-8]}", at[-7:-4]) for at, jar in jars.items() if known_now])
    (row,) = [f for f in compare_results(old, new)["findings"] if f["package"].endswith("databind")]
    assert (row["status"], row["reason"]) == (status, reason)


def test_what_an_earlier_version_did_not_look_for_is_not_called_a_new_component(tmp_path):
    jar = connector("1", **{DATABIND_AT: databind("2.11.1")})
    new = java_scan(tmp_path, {"lib/connector-1.0.jar": jar}, (jar, HOST, "1.0"))
    old = json.loads(json.dumps(new))
    old["components"] = [c for c in old["components"] if c["confidence"] != "trace"]
    old["vulnerabilities"] = {}
    assert [f["reason"] for f in compare_results(old, new)["findings"]] == ["new-component"]
    del old["summary"]["vulnerabilities"]["known_by_a_trace"]
    assert [(f["status"], f["reason"]) for f in compare_results(old, new)["findings"]] == [("new", "not-looked-for-before")]


def test_a_row_of_a_comparison_is_of_its_own_package(tmp_path):
    """A finding of two packages, of which one is known by better means."""
    jar = connector("1", **{DATABIND_AT: databind("2.11.1")})
    result = json.loads(json.dumps(java_scan(tmp_path, {"lib/connector-1.0.jar": jar}, (jar, HOST, "1.0"))))
    (left,), other = traced(result).values(), "pkg:maven/org.example/databind-fork@1.0"
    result["components"].append({**left, "purl": other, "name": "org.example:databind-fork", "version": "1.0", "confidence": "exact"})
    affects = result["vulnerabilities"]["CVE-2020-0001"]["affects"]
    affects[other] = affects[left["purl"]]
    assert {f["package"]: f["trace_only"] for f in compare_results(result, result)["findings"]} == {
        left["name"]: True, "org.example:databind-fork": False}


def bundle(*parts: str) -> bytes:
    return ("(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{" + "1:function(){}," * 1500 + ",".join(parts) + "}]);").encode()


def script_scan(tmp_path, files, table=None, **options):
    for name, data in files.items():
        target = tmp_path / "app" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data if isinstance(data, bytes) else data.encode())
    net = Net(cache_dir=tmp_path / "cache", sleep=lambda s: None, transport=ScriptedTransport(table or {"/lookup/hash/": None}))
    return scan([tmp_path / "app"], net, Options(licenses=False, vulnerabilities=False, **options), log=lambda m: None)


def test_a_library_packed_into_a_script_is_listed_apart(tmp_path):
    result = script_scan(tmp_path, {"dist/main.js": bundle(PURIFY % "2.3.3", MOMENT % "2.24.0")})
    found = traced(result)
    assert set(found) == {("dompurify", "2.3.3"), ("moment", "2.24.0")}
    assert all(item["contained_in"] == [] and item["locations"] == ["app/dist/main.js"] and item["scope"] == "runtime"
               for item in found.values())


def test_what_is_packed_into_an_installed_package_is_named_with_it(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {"node_modules/viewer": {"version": "4.1.0", "dev": True}}}
    files = {"package.json": '{"name": "shop", "version": "1.0.0"}', "package-lock.json": json.dumps(lock),
             "node_modules/viewer/package.json": '{"name": "viewer", "version": "4.1.0"}',
             "node_modules/viewer/dist/viewer.js": bundle(PURIFY % "2.3.3")}
    (item,) = traced(script_scan(tmp_path / "a", files)).values()
    assert (item["name"], item["contained_in"], item["scope"]) == ("dompurify", ["pkg:npm/viewer@4.1.0"], "dev")
    # The library's own files say what the lock file does.
    own = {"node_modules/dompurify/package.json": '{"name": "dompurify", "version": "2.3.3"}',
           "node_modules/dompurify/dist/purify.js": PURIFY % "2.3.3"}
    result = script_scan(tmp_path / "b", own)
    assert not traced(result) and [(c["name"], c["confidence"]) for c in result["components"]] == [("dompurify", "declared")]


def test_what_a_lock_file_names_is_not_there_as_a_part_of_another_alone(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {"node_modules/viewer": {"version": "4.1.0"}, "node_modules/dompurify": {"version": "2.3.3"}}}
    files = {"package.json": '{"name": "shop", "version": "1.0.0"}', "package-lock.json": json.dumps(lock),
             "node_modules/viewer/package.json": '{"name": "viewer", "version": "4.1.0"}',
             "node_modules/viewer/dist/viewer.js": bundle(PURIFY % "2.3.3", MOMENT % "2.24.0")}
    result = script_scan(tmp_path, files)
    found = {c["name"]: c for c in result["components"]}
    assert {name: (c["confidence"], c["contained_in"], c["only_in_hosts"]) for name, c in found.items()} == {
        "viewer": ("declared", [], False), "dompurify": ("declared", ["pkg:npm/viewer@4.1.0"], False),
        "moment": ("trace", ["pkg:npm/viewer@4.1.0"], True)}
    assert result["summary"]["components"]["contained_in_other_artifacts"] == 1
    assert [[x["code"] for x in upgrades.context_caveats(found[name], {})] for name in ("dompurify", "moment")] == [
        [], ["embedded-in-host", "known-by-a-trace"]]


def test_what_is_packed_into_a_published_script_is_named_with_its_release(tmp_path):
    viewer = bundle(PURIFY % "2.3.3")
    table = {f"/lookup/hash/{hashlib.sha256(viewer).hexdigest()}": {"type": "npm", "name": "viewer", "version": "4.1.0", "file": "/dist/v.js"},
             "/lookup/hash/": None, "/packages/npm/viewer@4.1.0?": {"files": [{"name": "/dist/v.js", "hash": b64(viewer)}]},
             "/packages/npm/viewer@": {"files": [{"name": "/dist/v.js", "hash": b64(b"other")}]},
             "registry.npmjs.org/viewer": {"versions": {"4.0.0": {}, "4.1.0": {}, "4.2.0": {}}}}
    result = script_scan(tmp_path, {"public/v.min.js": viewer}, table)
    assert {(c["name"], c["confidence"], *c["contained_in"]) for c in result["components"]} == {
        ("viewer", "exact"), ("dompurify", "trace", "pkg:npm/viewer@4.1.0")}


def test_the_projects_own_packages_are_not_named_by_a_trace(tmp_path):
    assert not traced(script_scan(tmp_path, {"dist/main.js": bundle(MOMENT % "2.24.0")}, first_party_npm=("moment",)))


def test_what_a_web_jar_holds_is_named_as_the_npm_package(tmp_path):
    """The advisories of jQuery name the npm package, not org.webjars:jquery."""
    jar = make_zip({"META-INF/resources/webjars/moment/2.24.0/moment.js": bundle(MOMENT % "2.24.0")})
    (item,) = traced(java_scan(tmp_path, {"lib/moment-2.24.0.jar": jar}, (jar, "org.webjars:moment", "2.24.0"))).values()
    assert (item["purl"], item["contained_in"]) == ("pkg:npm/moment@2.24.0", ["pkg:maven/org.webjars/moment@2.24.0"])
