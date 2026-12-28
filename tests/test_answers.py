"""A proxy's sign-in page, or an error body served as a success, is a lookup that failed: not "none found", and not
kept in the cache in the place of the answer."""
import hashlib

import pytest

from binwitness import maven, pypitree, staticjs, upgrades, vulns
from binwitness.net import Net, NetError, Unreadable
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, Served, make_jar

PAGE = b"<!DOCTYPE html><html><head><title>Sign in</title></head><body>Network access requires a login</body></html>"
ERROR = b'{"code": 14, "message": "upstream unavailable"}'
POM = b"""<?xml version="1.0"?><project><groupId>org.example</groupId><artifactId>lib</artifactId>
<version>1.0</version><packaging>jar</packaging><licenses><license><name>MIT</name></license></licenses></project>"""
METADATA = b"<metadata><versioning><versions><version>1.0</version></versions></versioning></metadata>"
LIB = ("org.example", "lib", "1.0")
PUBLISHED = make_jar(extra={"org/example/A.class": b"a"})
SHA1 = hashlib.sha1(PUBLISHED).hexdigest()
SCRIPT = b"/*! notjquery */" + b"x" * 40
WHEEL = "https://files.pythonhosted.org/packages/a/b/app-1.0-py3-none-any.whl"
RECORD = {"id": "GHSA-1", "modified": "2026-01-01T00:00:00Z", "affected": []}
RELOCATED = b"<project><distributionManagement><relocation><groupId>org.moved</groupId></relocation>" \
            b"</distributionManagement></project>"

# What is asked, the part of the URL that answers badly, the real answer to it, what else is asked, and what the
# lookup then gives.
LOOKUPS = {
    "checksum": (lambda net: maven.published_status(net, LIB, "lib-1.0.jar", SHA1), "lib-1.0.jar.sha1", SHA1.encode(), {},
                 ("identical", maven.CENTRAL)),
    "jar": (lambda net: maven.published_entries(net, "org.example:lib", "1.0"), "lib-1.0.jar", Served(PUBLISHED), {},
            lambda found: "org/example/A.class" in found),
    "jar compared": (lambda net: maven.compare_with_published(net, LIB, "lib-1.0.jar", {}), "lib-1.0.jar",
                     Served(PUBLISHED), {}, lambda found: found["published_entries"] >= 1),
    "pom": (lambda net: maven.published_pom(net, LIB), "lib-1.0.pom", POM, {}, (POM.decode(), maven.CENTRAL)),
    "relocation": (lambda net: upgrades.relocation(net, "org.example:lib", "1.0"), "lib-1.0.pom", RELOCATED, {},
                   ("org.moved:lib", "the POM of org.example:lib 1.0")),
    "packaging": (lambda net: upgrades.packaging(net, "org.example:lib", "1.0"), "lib-1.0.pom", POM, {}, "jar"),
    "versions": (lambda net: upgrades._maven_metadata(net, "org.example", "lib", ()), "maven-metadata.xml", METADATA, {},
                 (["1.0"], [maven.CENTRAL])),
    "deps.dev hash": (lambda net: maven._deps_dev(net, SHA1), "/query?hash", {"results": []}, {}, []),
    "deps.dev license": (lambda net: maven.registry_licenses(net, LIB), "/systems/maven/",
                         {"versionKey": {}, "licenses": ["MIT"]}, {}, ["MIT"]),
    "advisories of a package": (lambda net: upgrades.package_records(net, None, "npm", "lib"), "/v1/query",
                                {"vulns": [RECORD]}, {}, [RECORD]),
    "python requirements": (lambda net: pypitree.published_requirements(net, "app", "1.0"), "/app/1.0/json",
                            {"info": {"requires_dist": ["six"]}, "urls": []}, {}, (["six"], None)),
    "wheel metadata": (lambda net: pypitree.published_requirements(net, "app", "1.0"), ".whl.metadata",
                       b"Metadata-Version: 2.1\nName: app\nVersion: 1.0\nRequires-Dist: six\n",
                       {"/app/1.0/json": {"info": {"requires_dist": None},
                                          "urls": [{"packagetype": "bdist_wheel", "url": WHEEL}]}},
                       lambda found: len(found[0]) == 1),
    "script hash": (lambda net: staticjs.ask_the_index(staticjs.Releases(net), staticjs.read(SCRIPT)), "/lookup/hash/",
                    {"type": "gh", "name": "a/b", "version": "master"}, {}, lambda found: [hit["name"] for hit in found] == ["a/b"]),
    "script release": (lambda net: staticjs.Releases(net).files("jquery", "1.0.0"), "/packages/npm/jquery@1.0.0",
                       {"files": [{"name": "/a.js", "hash": "x"}]},
                       {"registry.npmjs.org/jquery": {"name": "jquery", "versions": {"1.0.0": {}}}}, {"x": ["/a.js"]}),
    "npm versions": (lambda net: staticjs.release_versions(net, "lib"), "registry.npmjs.org/lib",
                     {"name": "lib", "versions": {"1.0.0": {}}}, {}, ["1.0.0"]),
}


@pytest.mark.parametrize("bad", [PAGE, ERROR, b"[]", b'"busy"'], ids=["page", "error", "list", "text"])
@pytest.mark.parametrize("lookup", LOOKUPS)
def test_an_answer_that_is_not_the_service_s_is_a_failed_lookup_and_is_not_kept(tmp_path, lookup, bad):
    ask, part, good, others, expected = LOOKUPS[lookup]
    routes = {part: bad, **others}
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport(routes), sleep=lambda seconds: None)
    with pytest.raises(NetError, match="the answer is not"):
        ask(net)
    routes[part] = good
    found = ask(net)
    assert expected(found) if callable(expected) else found == expected


@pytest.mark.parametrize("bad", [PAGE, ERROR, b"[]"], ids=["page", "error", "list"])
def test_an_advisory_whose_record_is_an_error_body_leaves_its_package_unchecked(tmp_path, bad):
    routes = {"/querybatch": {"results": [{"vulns": [{"id": "GHSA-1", "modified": "2026-01-01T00:00:00Z"}]}]},
              "/vulns/GHSA-1": bad}
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport(routes), sleep=lambda seconds: None)
    package = ("npm", "lib", "1.0.0")
    results, failures, incomplete = vulns.query(net, [package])
    assert (results[package], incomplete) == ([], {package})
    assert failures[0].startswith("OSV record GHSA-1: ") and "the answer is not" in failures[0]
    routes["/vulns/GHSA-1"] = RECORD
    assert vulns.query(net, [package])[0][package] == [RECORD]


def test_an_advisory_that_the_cache_has_older_than_it_is_listed_leaves_its_package_unchecked_offline(tmp_path):
    package = ("npm", "lib", "1.0.0")
    listed = {"id": "GHSA-1", "modified": RECORD["modified"]}
    routes = {"/querybatch": {"results": [{"vulns": [listed]}]}, "/vulns/GHSA-1": RECORD}

    def query(**options):
        return vulns.query(Net(cache_dir=tmp_path, transport=ScriptedTransport(routes), sleep=lambda seconds: None, **options), [package])
    assert query()[0][package] == [RECORD]
    assert query(offline=True) == ({package: [RECORD]}, [], set())
    # Listed again as changed since, and the scan that would have fetched it could not.
    listed["modified"] = "2026-06-01T00:00:00Z"
    routes["/vulns/GHSA-1"] = (503, b"")
    assert query(max_age_hours=0)[2] == {package}
    results, (failure,), incomplete = query(offline=True)
    assert (results[package], incomplete) == ([RECORD], {package})
    assert "OSV record GHSA-1" in failure and "2026-06-01" in failure


def test_an_error_in_the_place_of_a_package_s_findings_leaves_it_unchecked(tmp_path):
    routes = {"/querybatch": {"results": [{}, {"code": 14, "message": "deadline exceeded"}]}}
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport(routes), sleep=lambda seconds: None)
    packages = [("npm", "a", "1.0.0"), ("npm", "b", "1.0.0")]
    _, failures, incomplete = vulns.query(net, packages)
    assert incomplete == {packages[1]} and len(failures) == 1


def test_a_script_filed_under_a_package_that_carries_the_library_is_the_library(tmp_path):
    jquery = b"/*! jQuery v3.4.1 | (c) JS Foundation */" + b"x" * 600
    digest = hashlib.sha256(jquery).digest()
    listed = {"files": [{"name": "/dist/jquery.min.js", "hash": staticjs.base64.b64encode(digest).decode()}]}
    routes = {"/lookup/hash/": {"type": "npm", "name": "some-theme", "version": "2.0.0", "file": "/js/jquery.js"},
              "/packages/npm/jquery@3.4.1": listed, "/packages/npm/some-theme@2.0.0": listed,
              "registry.npmjs.org/jquery": {"name": "jquery", "versions": {"3.4.1": {}}}, "registry.npmjs.org/some-theme": {"name": "some-theme", "versions": {"2.0.0": {}}}}
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport(routes), sleep=lambda seconds: None)
    script, place = staticjs.read(jquery), staticjs.Place("js/jquery.js")
    hit = staticjs.identify(staticjs.Releases(net), script, place)
    assert (hit["name"], hit["version"], hit["confidence"]) == ("jquery", "3.4.1", "exact")
    # A banner that names no release with this file does not take it from the one that has it.
    del routes["/packages/npm/jquery@3.4.1"], routes["registry.npmjs.org/jquery"]
    net = Net(cache_dir=tmp_path / "2", transport=ScriptedTransport(routes), sleep=lambda seconds: None)
    assert staticjs.identify(staticjs.Releases(net), script, place)["name"] == "some-theme"


def test_a_jar_whose_lookups_meet_a_sign_in_page_is_not_reported_as_unknown_to_the_registries(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "in/lib-1.0.jar").write_bytes(PUBLISHED)
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({"": PAGE}), sleep=lambda seconds: None)
    result = scan([tmp_path / "in"], net, Options(), log=lambda m: None)
    assert result["summary"]["incomplete"]["jars_not_looked_up"] == 1


@pytest.mark.parametrize("answer", [{"code": 14, "message": "upstream unavailable"}, {"results": []}])
def test_an_answer_that_does_not_cover_what_was_asked_is_not_kept(tmp_path, answer):
    asked = [("npm", "lodash", "4.17.20")]
    record = {"id": "GHSA-1", "modified": "2026-01-01T00:00:00Z", "affected": []}

    def query(routes):
        return vulns.query(Net(cache_dir=tmp_path, transport=ScriptedTransport(routes), sleep=lambda s: None), asked)
    found, (failure,), incomplete = query({"/querybatch": answer})
    assert not found and incomplete == set(asked) and "not one for every package asked" in failure
    found, failures, incomplete = query({"/querybatch": {"results": [{"vulns": [{"id": "GHSA-1", "modified": record["modified"]}]}]}, "/vulns/GHSA-1": record})
    assert [r["id"] for r in found[asked[0]]] == ["GHSA-1"] and not failures and not incomplete


def test_a_published_jar_that_cannot_be_read_is_told_from_a_service_that_did_not_answer(tmp_path):
    """Asking again is of use for the second alone."""
    zip64 = bytearray(PUBLISHED)
    end = PUBLISHED.rindex(b"PK\x05\x06")
    zip64[end + 8:end + 12] = b"\xff" * 4
    for served, raised in ((Served(bytes(zip64)), Unreadable), (503, NetError)):
        net = Net(cache_dir=tmp_path / raised.__name__, transport=ScriptedTransport({"lib-1.0.jar": served}), sleep=lambda seconds: None)
        with pytest.raises(NetError) as refused:
            maven.published_entries(net, "org.example:lib", "1.0")
        assert type(refused.value) is raised
