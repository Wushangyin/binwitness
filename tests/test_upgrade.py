"""Upgrade advice against real advisories and version lists (public OSV records and registry listings, trimmed:
see tests/data/upgrade/*.json "source")."""
import functools
import itertools
import json
import re
from pathlib import Path

import pytest

from binwitness import upgrades, vulns
from binwitness.maven import CENTRAL
from binwitness.net import Net, NetError
from binwitness.upgrades import Listing, advise, context_caveats, is_published, line_of, published_versions

from helpers import ScriptedTransport
from test_localdb import never

DATA = Path(__file__).parent / "data" / "upgrade"


def case(stem, version, **listing):
    data = json.loads((DATA / f"{stem}.json").read_text())
    found = Listing(data["versions"], frozenset(data["deprecated"]), {"source": "registry"}) if not listing else \
        Listing(**{"versions": data["versions"], **listing})
    return advise(data["ecosystem"], data["name"], version, data["records"], found)


def codes(block):
    return [c["code"] for c in block["caveats"]]


def advisory(osv_id, introduced, fixed, severity="HIGH", name="org.example:lib", ecosystem="Maven"):
    return {"id": osv_id, "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}]}]}


def test_the_nearest_release_outside_every_advisory_on_the_same_line():
    block = case("netty-codec-http", "4.1.42.Final")
    assert (block["verdict"], block["target"]) == ("upgrade", "4.1.137.Final")
    assert len(block["clears"]) == 23 and block["remaining"] == [] == block["introduced"]
    # "4.1.44" in the advisories is the release published as 4.1.44.Final.
    assert block["fix_versions_not_published"] == []


def test_a_later_release_inside_a_newer_advisory_is_no_target():
    records = [advisory("GHSA-old", "0", "1.2"), advisory("GHSA-new", "1.2", "1.3")]
    block = advise("maven", "org.example:lib", "1.1", records, Listing(["1.0", "1.1", "1.2", "1.3"]))
    assert (block["verdict"], block["target"]) == ("upgrade", "1.3")
    # Mutation: judged by the advisories of the version in use alone, 1.2 would look fixed.
    alone = advise("maven", "org.example:lib", "1.1", records[:1], Listing(["1.0", "1.1", "1.2", "1.3"]))
    assert alone["target"] == "1.2"
    # Trading one high-severity advisory for another is no improvement; trading it for a low one is.
    swap = advise("maven", "org.example:lib", "1.1", records, Listing(["1.0", "1.1", "1.2"]))
    assert (swap["verdict"], swap["target"]) == ("no-published-fix", None)
    milder = [records[0], advisory("GHSA-new", "1.2", "1.3", "LOW")]
    partial = advise("maven", "org.example:lib", "1.1", milder, Listing(["1.0", "1.1", "1.2"]))
    assert (partial["verdict"], partial["target"]) == ("partial", "1.2")
    assert partial["clears"] == ["GHSA-old"] and partial["introduced"] == ["GHSA-new"]


def test_the_same_line_comes_first_and_a_later_major_is_flagged():
    block = case("spring-web", "5.3.31")
    assert (block["verdict"], block["target"]) == ("upgrade-across-major", "6.1.21")
    assert "compatibility-not-assessed" in codes(block)
    assert block["same_line"]["target"] == "5.3.38"
    # Fixed for the 5.x line only by moving to 6.0.0.
    assert "CVE-2016-1000027" in block["same_line"]["remaining"]
    assert "CVE-2016-1000027" in block["clears"]


def test_a_vendor_suffix_release_publishes_the_fix_the_advisory_names_by_number():
    block = case("jetty-server", "9.4.53.v20231009")
    assert block["same_line"]["target"] == "9.4.57.v20241219"
    assert block["fix_versions_not_published"] == []
    assert is_published("maven", "9.4.56", ["9.4.56.v20240826"])
    assert is_published("maven", "33.7.2", ["33.7.2-jre"])
    # Mutation: a later patch release does not publish an earlier number.
    assert not is_published("maven", "9.4.5", ["9.4.56.v20240826"])
    assert not is_published("maven", "1.2", ["1.2.1"])


def test_fixed_versions_that_were_never_published_are_listed():
    block = case("jetty-security", "9.4.53.v20231009")
    assert block["fix_versions_not_published"] == [{"id": "CVE-2026-10050", "fixed": f}
                                                   for f in ("9.4.63", "10.0.31", "11.0.31")]
    assert (block["verdict"], block["target"]) == ("upgrade-across-major", "12.0.36")


def test_no_published_version_of_the_coordinate_leaves_the_advisories():
    block = case("log4j", "1.2.17")
    assert (block["verdict"], block["target"]) == ("no-published-fix", None)
    assert len(block["remaining"]) == 6
    # "2.0" is a release of org.apache.logging.log4j, never of log4j:log4j.
    assert block["fix_versions_not_published"] == [{"id": "CVE-2023-26464", "fixed": "2.0"}]
    assert block["osv_fixed"] == {"CVE-2023-26464": ["2.0"]}


def test_a_version_list_from_the_local_index_cannot_prove_a_fix_unpublished():
    block = case("log4j", "1.2.17", source={"source": "local Maven Central hash index", "as_of": "2026-10-01"})
    assert block["verdict"] == "unverified" and block["target"] is None
    assert "(2.0) is not in the local hash index (as of 2026-10-01)" in block["reason"]
    found = case("netty-codec-http", "4.1.42.Final", source={"source": "local", "as_of": "2026-10-01"})
    assert found["verdict"] == "upgrade" and "local-version-list" in codes(found)


def test_variants_stay_variants():
    jre = case("guava", "31.1-jre")
    assert jre["target"] == "33.7.2-jre" and "flavor-choice" not in codes(jre)
    android = case("guava", "31.1-android")
    assert android["target"] == "33.7.2-android"
    # Before 22.0 Guava had one build; the fixed releases come in two, and the advice does not pick for the user.
    plain = case("guava", "20.0")
    assert {plain["target"], *plain["alternatives"]} == {"33.7.2-android", "33.7.2-jre"}
    choice = next(c for c in plain["caveats"] if c["code"] == "flavor-choice")
    assert "33.7.2-android, 33.7.2-jre" in choice["text"]


def test_an_underscore_suffix_is_a_variant_build_too():
    records = [advisory("GHSA-rce", "1.2.68", "0", name="com.alibaba:fastjson")]
    records[0]["affected"][0]["ranges"][0]["events"] = [{"introduced": "1.2.68"}, {"last_affected": "1.2.83"}]
    block = advise("maven", "com.alibaba:fastjson", "1.2.80", records,
                   Listing(["1.2.80", "1.2.83", "1.2.83_noneautotype"]))
    assert block["target"] == "1.2.83_noneautotype" and "flavor-choice" in codes(block)


@pytest.mark.parametrize("version, verdict, target", [
    # The advisory names the builds for Java 11, which come after those for Java 8 of the same release.
    ("12.8.1.jre8", "upgrade", "12.8.2.jre8"), ("10.2.1.jre8", "upgrade", "10.2.4.jre8"), ("11.2.1.jre8", "upgrade", "11.2.4.jre8"),
    ("12.8.1.jre11", "upgrade", "12.8.2.jre11"),
    # Those for Java 17 ended before the fix. One for an older Java runs there.
    ("11.2.2.jre17", "upgrade", "11.2.4.jre11"), ("10.2.1.jre18", "upgrade", "10.2.4.jre11"),
    ("9.4.1.jre16", "upgrade-across-major", "10.2.4.jre11")])
def test_the_builds_of_a_driver_for_each_java_are_one_release(version, verdict, target):
    data = json.loads((DATA / "mssql-jdbc.json").read_text())
    # 12.7.0 is listed and was never put there: see the test of the versions without a POM.
    block = case("mssql-jdbc", version, versions=[v for v in data["versions"] if v != "12.7.0"])
    assert (block["verdict"], block["target"], block["remaining"]) == (verdict, target, [])
    assert ("flavor-dropped" in codes(block)) is (upgrades.variant("maven", version) != upgrades.variant("maven", target))


def test_a_release_is_affected_in_every_build_or_in_none():
    record, = json.loads((DATA / "mssql-jdbc.json").read_text())["records"]

    def affected(version):
        return vulns.affects(vulns.cleaned(record), "maven", "com.microsoft.sqlserver:mssql-jdbc", version)
    for release, expected in (("12.10.0", True), ("12.10.1", True), ("12.10.2", False), ("11.2.4", False), ("13.4.0", False)):
        assert {affected(f"{release}.jre8"), affected(f"{release}.jre11")} == {expected}, release
    # Builds for another platform are read as OSV reads them: a fix can be in one of them alone.
    guava = advisory("GHSA-g", "1.0", "32.0.0-jre")
    assert vulns.affects(guava, "maven", "org.example:lib", "32.0.0-android")


def test_a_build_for_a_later_java_is_no_target():
    records = [advisory("GHSA-x", "0", "1.1")]

    def told(version, *versions):
        block = advise("maven", "org.example:lib", version, records, Listing(list(versions)))
        return block["verdict"], block["target"]
    assert told("1.0.jre8", "1.0.jre8", "1.1.jre11") == ("no-published-fix", None)
    # Its own comes first, though later: it was made for that Java.
    assert told("1.0.jre17", "1.0.jre17", "1.1.jre11", "1.2.jre17") == ("upgrade", "1.2.jre17")
    # A build that says no Java is one for all.
    assert told("1.0.jre17", "1.0.jre17", "1.1", "1.1.jre11") == ("upgrade", "1.1")
    assert told("1.0-android", "1.0-android", "1.1-jre") == ("no-published-fix", None)


@pytest.mark.parametrize("version, versions, target, dropped", [
    # HBase is published for Hadoop 2 without a word on it, and for Hadoop 3 beside that.
    ("2.6.5-hadoop3", ["2.6.5-hadoop3", "2.6.6", "2.6.6-hadoop3"], "2.6.6-hadoop3", False),
    ("42.2.5.jre7", ["42.2.5.jre7", "42.2.6", "42.2.6.jre6", "42.2.6.jre7"], "42.2.6.jre7", False),
    # XStream ended the one for Java 7, and what came after does not run there.
    ("1.4.14-java7", ["1.4.14-java7", "1.4.15"], "1.4.15", True)])
def test_a_release_with_a_build_like_the_one_in_use_is_taken_in_that(version, versions, target, dropped):
    block = advise("maven", "org.example:lib", version, [advisory("GHSA-x", "0", versions[1])], Listing(versions))
    assert (block["verdict"], block["target"], "flavor-dropped" in codes(block)) == ("upgrade", target, dropped)


def test_the_family_and_the_new_coordinates_take_a_build_for_an_older_java_too():
    records = [rated("GHSA-1", "CVE-2026-0001", "HIGH", "one", "0", "1.1"), rated("GHSA-2", "CVE-2026-0001", "HIGH", "two", "0", "1.1")]
    versions = Listing(["1.0.jre17", "1.1.jre8", "1.1.jre11", "1.1.jre21"])
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0.jre17", records), versions) for name in ("one", "two")]
    block = upgrades.family_advice("maven", "org.example", "1.0.jre17", members, {})
    assert (block["verdict"], block["target"]) == ("upgrade", "1.1.jre11") and "flavor-dropped" in codes(block)
    _, old, _ = members[0]
    staying = advise("maven", "org.example:one", "1.0.jre17", records, Listing(["1.0.jre17"]))
    moved = upgrades.relocated("maven", "1.0.jre17", staying, old, "org.moved:one", [], Listing(["1.1.jre8", "1.1.jre11", "1.1.jre21"]), "x")
    assert moved["target"] == "1.1.jre11" and "flavor-dropped" in codes(moved)


def test_variant_rule_mutation_picks_the_other_platform(monkeypatch):
    monkeypatch.setattr(upgrades, "variant", lambda ecosystem, version: None)
    assert case("guava", "31.1-jre")["target"] == "33.7.2-android"


def test_a_suffix_that_graduates_away_is_still_followed():
    records = [advisory("GHSA-x", "0", "2.0.0")]
    block = advise("maven", "org.example:lib", "1.0.0-incubating", records,
                   Listing(["1.0.0-incubating", "1.1.0-incubating", "2.0.0"]))
    assert block["target"] == "2.0.0" and "flavor-dropped" in codes(block)


def test_deprecated_releases_are_skipped():
    block = case("lodash", "4.17.15")
    assert (block["verdict"], block["target"]) == ("upgrade", "4.18.1")
    assert case("lodash", "4.17.15", deprecated=frozenset())["target"] == "4.18.0"


def test_npm_zero_minor_versions_are_lines_of_their_own():
    zero = case("minimist", "0.0.8")
    assert (zero["verdict"], zero["target"]) == ("upgrade-across-major", "0.2.4")
    one = case("minimist", "1.2.0")
    assert (one["verdict"], one["target"]) == ("upgrade", "1.2.6")
    assert line_of("npm", "0.0.8") != line_of("npm", "0.2.4")
    assert line_of("maven", "0.9") == line_of("maven", "0.10")
    # A Python epoch starts the numbering anew.
    assert line_of("pypi", "2.0") != line_of("pypi", "1!2.0") == line_of("pypi", "1!2.4")
    assert line_of("pypi", "0!2.0") == line_of("pypi", "2.1")


def test_calendar_versions_are_one_line():
    records = [advisory("GHSA-json", "0", "20231013", name="org.json:json")]
    block = advise("maven", "org.json:json", "20180813", records, Listing(["20180813", "20230227", "20231013"]))
    assert (block["verdict"], block["target"]) == ("upgrade", "20231013")


def test_a_malicious_package_is_removed_not_upgraded():
    block = case("fs", "0.0.1-security")
    assert (block["verdict"], block["target"]) == ("remove-malicious", None)


def test_prereleases_only_when_already_on_one_and_otherwise_named():
    records = [advisory("GHSA-x", "0", "2.0.0-RC1")]
    listing = Listing(["1.0.0", "2.0.0-M1", "2.0.0-RC1"])
    block = advise("maven", "org.example:lib", "1.0.0", records, listing)
    assert block["verdict"] == "no-published-fix"
    assert next(c for c in block["caveats"] if c["code"] == "prerelease-only")["version"] == "2.0.0-RC1"
    on_milestone = advise("maven", "org.example:lib", "2.0.0-M1", records, listing)
    assert (on_milestone["verdict"], on_milestone["target"]) == ("upgrade", "2.0.0-RC1")


def test_the_severest_findings_weigh_first():
    records = [advisory("GHSA-crit", "0", "1.2", "CRITICAL"), advisory("GHSA-low1", "1.2", "9.0", "LOW"),
               advisory("GHSA-low2", "1.2", "9.0", "LOW"), advisory("GHSA-high", "0", "2.0", "HIGH")]
    block = advise("maven", "org.example:lib", "1.0", records, Listing(["1.0", "1.1", "1.2"]))
    assert (block["verdict"], block["target"]) == ("partial", "1.2")
    assert block["remaining"] == ["GHSA-high"] and block["introduced"] == ["GHSA-low1", "GHSA-low2"]


def test_findings_whose_ranges_cannot_be_read_never_count_as_fixed():
    records = [advisory("GHSA-a", "0", "1.2")]
    reported = {"GHSA-a": {"severity": "HIGH"}, "GHSA-odd": {"severity": "HIGH"}}
    block = advise("maven", "org.example:lib", "1.0", records, Listing(["1.0", "1.2"]), reported)
    assert block["verdict"] == "partial" and block["remaining"] == ["GHSA-odd"]
    assert "range-unreadable" in codes(block)
    alone = advise("maven", "org.example:lib", "1.0", [], Listing(["1.0", "1.2"]), {"GHSA-odd": {"severity": "HIGH"}})
    assert alone["verdict"] == "unverified" and "GHSA-odd" in alone["reason"]


def test_no_version_list_means_unverified_with_the_advisories_numbers():
    records = [advisory("GHSA-a", "0", "1.2")]
    block = advise("maven", "org.example:lib", "1.0", records, Listing(None, error="offline"))
    assert block["verdict"] == "unverified" and block["osv_fixed"] == {"GHSA-a": ["1.2"]}


def component(**extra):
    item = {"purl": "pkg:maven/org.example/lib@1.0", "ecosystem": "maven", "contained_in": [], "files": [{"published": "identical"}],
            "confidence": "exact", "scope": "runtime", "vulnerabilities": ["CVE-1"]}
    return item | extra


def test_where_the_component_was_found_qualifies_the_advice():
    table = {"CVE-1": {"affects": {"pkg:maven/org.example/lib@1.0": {"fixed": ["1.2"]}}},
             "CVE-2": {"affects": {"pkg:maven/org.example/lib@1.0": {"fixed": ["3.0"],
                                                                     "via": "pkg:maven/org.other/lib@1.0"}}}}
    assert context_caveats(component(), table) == []
    released, own = "pkg:maven/org.host/host@2.0", "pkg:maven/org.own/app@2.0"
    named = {released: {"files": [{"published": "differs"}, {"published": "not-on-central"}]}, own: {"files": [{"published": "not-on-central"}]}}
    inside = functools.partial(component, files=[], confidence="declared")
    embedded = context_caveats(inside(contained_in=[released]), table, named)
    assert [c["code"] for c in embedded] == ["embedded-in-host"] and released in embedded[0]["text"]
    # What nobody is known to publish has no next release to wait for: a file without a name, or coordinates that no repository has.
    for host in ("app.jar", own):
        merged = context_caveats(inside(contained_in=[host]), table, named)
        assert [c["code"] for c in merged] == ["merged-into-a-build"] and host in merged[0]["text"]
        both = context_caveats(inside(contained_in=[host, released]), table, named)
        assert [(c["code"], c["hosts"]) for c in both] == [("embedded-in-host", released), ("merged-into-a-build", host)]
    # A jar of its own beside the copy inside is changed by itself.
    assert context_caveats(component(contained_in=["app.jar"]), table, named) == []
    assert [c["code"] for c in context_caveats(component(files=[{"published": "differs"}]), table)] == ["modified-jar"]
    assert [c["code"] for c in context_caveats(component(confidence="declared"), table)] == ["coordinates-unverified"]
    # A lock file's name for a package is the one the registry was asked for.
    assert context_caveats(component(confidence="declared", ecosystem="npm"), table) == []
    assert context_caveats(component(confidence="declared", ecosystem="pypi"), table) == []
    assert [c["code"] for c in context_caveats(component(scope="dev"), table)] == ["dev-dependency"]
    via = context_caveats(component(vulnerabilities=["CVE-1", "CVE-2"]), table)
    assert [c["code"] for c in via] == ["via-alias"] and via[0]["via"] == "pkg:maven/org.other/lib@1.0"


# Our own wording: package names such as safe-buffer or clean-css are data, not claims.
FORBIDDEN = re.compile(r"\b(safe|safely|clean|secure)\b|no (known )?vulnerabilit", re.I)


@pytest.mark.parametrize("text", [*upgrades.VERDICT_TEXT.values(), *upgrades.CAVEATS.values(), upgrades.BELOW_ONE, *upgrades.BELOW_ONE_CAVEATS.values()])
def test_the_advice_never_vouches_for_a_version(text):
    assert not FORBIDDEN.search(text)


class IndexOnly:
    """A local store holding only the hash index, with these versions of every artifact."""

    def __init__(self, versions):
        self.versions = versions

    def has(self, name):
        return name == "maven-hashes"

    def maven_versions(self, group, artifact):
        return self.versions

    def data_as_of(self, name):
        return "2026-10-01T00:00:00Z"

    def names_as_of(self):
        return self.data_as_of("maven-hashes")


def metadata(*versions):
    listed = "".join(f"<version>{v}</version>" for v in versions)
    return f"<metadata><versioning><versions>{listed}</versions></versioning></metadata>".encode()


def test_a_build_named_by_its_day_is_no_later_release_than_the_numbered_ones(tmp_path):
    """The files of 2002 to 2004 that Maven Central took over: dom4j 20040902.021138 is older than 1.6.1."""
    def listed(*versions, index=None):
        net = Net(cache_dir=tmp_path / "-".join(versions), transport=ScriptedTransport({"maven-metadata.xml": metadata(*versions)}))
        return published_versions(net, IndexOnly(index) if index else None, "maven", "org.example:lib").versions
    assert listed("1.6", "1.6.1", "20040902.021138") == ["1.6", "1.6.1"]
    assert listed("x", index=["1.6", "1.6.1", "20040902.021138"]) == ["1.6", "1.6.1"]
    # A project that changed to such versions later on goes on with them, and one that has no others has them.
    assert listed("1.1", "20260101.1") == ["1.1", "20260101.1"]
    assert listed("20040616", "20050101") == ["20040616", "20050101"]


def test_the_registry_is_asked_only_when_the_local_index_lacks_a_fixed_version(tmp_path):
    transport = ScriptedTransport({"maven-metadata.xml": metadata("1.0", "1.1", "1.2")})
    net = Net(cache_dir=tmp_path / "cache", transport=transport)
    local = published_versions(net, IndexOnly(["1.0", "1.1"]), "maven", "org.example:lib", expected=("1.1",))
    assert transport.calls == [] and local.source["as_of"] == "2026-10-01T00:00:00Z"
    online = published_versions(net, IndexOnly(["1.0"]), "maven", "org.example:lib", expected=("1.1",))
    assert [url for _, url, _ in transport.calls] == [f"{CENTRAL}/org/example/lib/maven-metadata.xml"]
    assert online.versions == ["1.0", "1.1", "1.2"] and online.source["source"] == "maven-metadata.xml"
    # Offline, the index is what there is; the advice then says what it cannot tell (see the log4j case).
    assert published_versions(net, IndexOnly([]), "maven", "org.example:lib").versions == ["1.0", "1.1", "1.2"]
    offline = Net(cache_dir=tmp_path / "empty", offline=True, transport=transport)
    assert published_versions(offline, IndexOnly(["1.0"]), "maven", "org.example:lib", expected=("1.1",)).source["as_of"]
    assert published_versions(offline, None, "maven", "org.example:lib").error == \
        "maven-metadata.xml: not in the cache (offline)"


def test_version_lists_come_through_the_mirror_and_the_extra_repositories(tmp_path):
    transport = ScriptedTransport({"mirror.example/central/org/example/lib/": metadata("1.0", "1.1"),
                                   "milestones.example/org/example/lib/": metadata("1.2-M1", "1.1"),
                                   "repo1.maven.org": None})
    net = Net(cache_dir=tmp_path, transport=transport, mirrors={CENTRAL: "https://mirror.example/central"})
    found = published_versions(net, None, "maven", "org.example:lib", ("https://milestones.example",))
    assert found.versions == ["1.0", "1.1", "1.2-M1"]
    assert not any("repo1.maven.org" in url for _, url, _ in transport.calls)


def test_npm_versions_and_deprecations_come_from_the_abbreviated_document(tmp_path):
    document = {"name": "@scope/pkg", "versions": {"1.0.0": {}, "1.0.1": {"deprecated": "broken"}, "1.0.2": {}}}
    transport = ScriptedTransport({"registry.npmjs.org/@scope%2Fpkg": document})
    found = published_versions(Net(cache_dir=tmp_path, transport=transport), None, "npm", "@scope/pkg")
    assert found.versions == ["1.0.0", "1.0.1", "1.0.2"] and found.deprecated == {"1.0.1"}
    missing = published_versions(Net(cache_dir=tmp_path / "x", transport=ScriptedTransport({})), None, "npm", "nope")
    assert missing.versions is None and missing.error == "not in the npm registry"


def test_variant_builds_that_do_equally_well_are_both_named_in_the_text():
    from binwitness.output import upgrade_text
    plain = case("guava", "20.0")
    assert upgrade_text(plain).startswith("upgrade-across-major 33.7.2-android or 33.7.2-jre")
    assert upgrade_text(case("guava", "31.1-jre")) == "upgrade-across-major 33.7.2-jre"


def record(osv_id, name, events, severity="HIGH"):
    return {"id": osv_id, "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": "Maven", "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


class Store:
    """Local datasets: OSV records and the hash index's versions per package."""

    def __init__(self, records, versions):
        self.records, self.versions = records, versions

    def has(self, name):
        return name in ("osv-maven", "maven-hashes")

    def osv_records(self, ecosystem, name):
        return [r for r in self.records if any(a["package"]["name"] == name for a in r["affected"])]

    def maven_versions(self, group, artifact):
        return self.versions.get(f"{group}:{artifact}", [])

    def data_as_of(self, name):
        return "2026-10-01T00:00:00Z"

    def names_as_of(self):
        return self.data_as_of("maven-hashes")


def item(name, version, findings=(), **extra):
    group, artifact = name.split(":")
    return {"purl": f"pkg:maven/{group}/{artifact}@{version}", "ecosystem": "maven", "name": name,
            "version": version, "vulnerabilities": list(findings), "contained_in": [], "files": [{"published": "yes"}],
            "confidence": "exact", "scope": "runtime"} | extra


def table_for(items):
    table = {}
    for i in items:
        for key in i["vulnerabilities"]:
            table.setdefault(key, {"severity": "HIGH", "malicious": False, "affects": {}})["affects"][i["purl"]] = \
                {"fixed": []}
    return table


FAMILY_RECORDS = [record("CVE-2026-0001", "org.example:core", [{"introduced": "0"}, {"fixed": "1.1"}]),
                  record("CVE-2026-0002", "org.example:web", [{"introduced": "0"}, {"fixed": "1.3"}]),
                  # Only the member without findings has this one, and only from 1.2 on.
                  record("CVE-2026-0003", "org.example:jdbc", [{"introduced": "1.2"}, {"fixed": "1.4"}])]


def family_scan(tmp_path, jdbc_versions):
    versions = {"org.example:core": ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"],
                "org.example:web": ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"], "org.example:jdbc": jdbc_versions}
    items = [item("org.example:core", "1.0", ["CVE-2026-0001"]), item("org.example:web", "1.0", ["CVE-2026-0002"]),
             item("org.example:jdbc", "1.0"), item("org.other:lib", "1.0")]
    families = []
    net = Net(cache_dir=tmp_path, offline=True, transport=ScriptedTransport({}))
    upgrades.attach(net, Store(FAMILY_RECORDS, versions), items, table_for(items), families=families)
    return {i["name"]: i for i in items}, families


def test_nothing_is_said_of_a_search_when_no_component_has_findings(tmp_path):
    said, items = [], [item("org.example:core", "1.0"), item("org.example:web", "1.0", ["CVE-2026-0002"])]
    for given in (items[:1], items):
        upgrades.attach(Net(cache_dir=tmp_path, transport=ScriptedTransport({"": (404, b"")})), Store(FAMILY_RECORDS, {
            "org.example:core": ["1.0"], "org.example:web": ["1.0", "1.3"]}), given, table_for(given), log=said.append)
    assert [line for line in said if "looking for" in line] == ["upgrade advice: looking for versions to move 1 component(s) with findings to"]


def test_artifacts_of_one_release_get_one_target_that_suits_them_all(tmp_path):
    named, families = family_scan(tmp_path, ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"])
    # Each alone: core 1.1, web 1.3; 1.3 puts jdbc inside an advisory of its own, so together it is 1.4.
    assert (named["org.example:core"]["upgrade"]["target"], named["org.example:web"]["upgrade"]["target"]) == \
        ("1.1", "1.3")
    [family] = families
    assert (family["family"], family["verdict"], family["target"]) == ("org.example@1.0", "upgrade", "1.4")
    assert family["clears"] == ["CVE-2026-0001", "CVE-2026-0002"] and family["introduced"] == []
    assert family["members"] == ["pkg:maven/org.example/core@1.0", "pkg:maven/org.example/jdbc@1.0",
                                 "pkg:maven/org.example/web@1.0"]
    assert {m["component"]: m["own_target"] for m in family["per_member"]}["pkg:maven/org.example/jdbc@1.0"] is None
    assert all(named[n]["upgrade_family"] == "org.example@1.0" for n in ("org.example:core", "org.example:jdbc"))
    assert "upgrade_family" not in named["org.other:lib"] and "upgrade" not in named["org.example:jdbc"]


def without_pom(tmp_path, answers, names=("core",), offline=False, index=None, more=()):
    """The advice where maven-metadata.xml lists 1.0 to 1.4 and ``more``, 1.1 fixes, and a POM's address answers as told (default: found)."""
    records = [record(f"CVE-2026-000{n}", f"org.example:{name}", [{"introduced": "0"}, {"fixed": "1.1"}]) for n, name in enumerate(names)]
    items = [item(f"org.example:{name}", "1.0", [f"CVE-2026-000{n}"]) for n, name in enumerate(names)]
    transport = ScriptedTransport({"maven-metadata.xml": metadata("1.0", "1.1", "1.2", "1.3", "1.4", *more),
                                   **{f"-{version}.pom": answer for version, answer in answers.items()}, ".pom": pom()})
    families = []
    net = Net(cache_dir=tmp_path / str(len(list(tmp_path.iterdir()))), offline=offline, transport=transport, sleep=lambda seconds: None)
    upgrades.attach(net, Store(records, index or {}), items, table_for(items), families=families)
    return items, families, [url.rsplit("-", 1)[1] for _, url, _ in transport.calls if url.endswith(".pom")]


def test_a_version_that_is_listed_and_was_never_put_there_is_no_target(tmp_path):
    [found], _, asked = without_pom(tmp_path, {"1.1": None, "1.2": None})
    assert (found["upgrade"]["verdict"], found["upgrade"]["target"]) == ("upgrade", "1.3")
    assert asked == ["1.1.pom", "1.4.pom", "1.2.pom", "1.3.pom"]
    # One that could not be asked for is not one that is not there.
    [found], _, _ = without_pom(tmp_path, {"1.1": (503, b"")})
    assert found["upgrade"]["target"] == "1.1"
    # Nor is the last one there: a repository that gives out no POMs says nothing of the versions.
    [found], _, asked = without_pom(tmp_path, {"1.1": None, "1.4": None})
    assert found["upgrade"]["target"] == "1.1" and asked == ["1.1.pom", "1.4.pom"]
    # The index holds what has a jar; or a jar of something else in its directory, 1.1/core-1.1.jre11-preview.jar.
    [found], _, asked = without_pom(tmp_path, {"1.1": None}, index={"org.example:core": ["1.0", "1.1"]})
    assert found["upgrade"]["target"] == "1.1" and asked == []
    for more in ("1.1.jre11-preview", "1.1-dev-2"):
        index = ["1.0", "1.1", more, "1.2"]
        [found], _, asked = without_pom(tmp_path, {"1.1": None}, index={"org.example:core": index}, more=[more])
        assert found["upgrade"]["target"] == "1.2" and asked[0] == "1.1.pom"


@pytest.mark.parametrize("listed, target", [
    # mssql-jdbc 12.7.0, as an index of its jars has it: there is nothing but the previews of its builds.
    (["1.0.jre17", "1.0.jre11", "1.1", "1.1.jre11-preview", "1.1.jre8-preview", "1.2.jre11", "1.2.jre8"], "1.2.jre11"),
    # GlassFish 8.0.0, which was put there after its milestones for a later Java; and a driver whose own build says none.
    (["1.0.jre17", "1.0", "1.1", "1.1.jre11-preview", "1.2.jre11"], "1.1"), (["1.0.jre17", "1.1", "1.1-preview", "1.2.jre11"], "1.1")])
@pytest.mark.parametrize("offline", [True, False])
def test_a_version_of_which_there_are_only_previews_is_no_target_where_no_pom_can_be_asked_for(tmp_path, listed, target, offline):
    lib = "org.example:driver"
    items = [item(lib, "1.0.jre17", ["CVE-2026-0001"])]
    index = Store([record("CVE-2026-0001", lib, [{"introduced": "0"}, {"fixed": "1.1"}])], {lib: listed})
    net = Net(cache_dir=tmp_path, offline=offline, transport=ScriptedTransport({"maven-metadata.xml": metadata(*listed), ".pom": (503, b"")}),
              sleep=lambda seconds: None)
    upgrades.attach(net, index, items, table_for(items))
    assert items[0]["upgrade"]["target"] == target


def test_a_family_does_not_go_to_a_version_that_one_member_was_never_put_there_at(tmp_path):
    items, [family], _ = without_pom(tmp_path, {}, ("core", "web"))
    assert family["target"] == "1.1"
    items, [family], _ = without_pom(tmp_path, {"1.1": lambda method, url, body: None if "/web/" in url else pom()}, ("core", "web"))
    assert family["target"] == "1.2" and [i["upgrade"]["target"] for i in items] == ["1.1", "1.2"]


def test_a_member_that_stops_being_published_bounds_the_family(tmp_path):
    _, [family] = family_scan(tmp_path, ["1.0", "1.1", "1.2", "1.3"])
    assert (family["verdict"], family["target"], family["remaining"]) == ("partial", "1.1", ["CVE-2026-0002"])
    ends = next(c for c in family["caveats"] if c["code"] == "family-ends")
    assert ends["members"] == "pkg:maven/org.example/jdbc@1.0" and ends["latest"] == "1.5"


def test_family_mutation_without_the_quiet_member_lands_inside_its_advisory(tmp_path, monkeypatch):
    real = upgrades._families
    monkeypatch.setattr(upgrades, "_families", lambda items, table: {
        k: [m for m in v if m["vulnerabilities"]] for k, v in real(items, table).items()})
    _, [family] = family_scan(tmp_path, ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"])
    assert family["target"] == "1.3"


def pom(relocated_to=None):
    inner = f"<relocation><groupId>{relocated_to}</groupId></relocation>" if relocated_to else ""
    return f"<project><distributionManagement>{inner}</distributionManagement></project>".encode()


def relocation_scan(tmp_path, relocated_to, offline=False, pom_answer=None, extra=()):
    records = [record("CVE-2026-0010", "org.example:connector", [{"introduced": "0"}, {"fixed": "1.1"}]),
               # Never fixed under the old name: the fix came out after the move.
               record("CVE-2026-0011", "org.example:connector", [{"introduced": "0"}]),
               record("GHSA-new1-0011", "org.moved:connector", [{"introduced": "0"}, {"fixed": "1.3"}]), *extra]
    records[2]["aliases"] = ["CVE-2026-0011"]
    # The hash index has jars only: not 1.2, a POM that relocates the artifact. The repository lists it.
    versions = {"org.example:connector": ["1.0", "1.1"], "org.moved:connector": ["1.2", "1.3", "2.0"]}
    transport = ScriptedTransport({"org/example/connector/maven-metadata.xml": metadata("1.0", "1.1", "1.2"),
                                   "org/example/connector/1.2/connector-1.2.pom": pom_answer or pom(relocated_to)})
    items = [item("org.example:connector", "1.0", ["CVE-2026-0010", "CVE-2026-0011"])]
    net = Net(cache_dir=tmp_path, offline=offline, transport=transport, sleep=lambda seconds: None)
    upgrades.attach(net, Store(records, versions), items, table_for(items))
    return items[0]["upgrade"]


def test_a_relocated_artifact_is_followed_to_its_new_coordinates(tmp_path):
    from binwitness.output import finding_advice, upgrade_text
    block = relocation_scan(tmp_path, "org.moved")
    assert (block["verdict"], block["target_package"], block["target"]) == ("relocated", "org.moved:connector", "1.3")
    assert block["clears"] == ["CVE-2026-0010", "CVE-2026-0011"] and block["remaining"] == []
    assert block["same_coordinates"]["verdict"] == "partial" and block["same_coordinates"]["target"] == "1.1"
    assert "relocated" in codes(block) and "org.example:connector 1.2" in block["caveats"][-1]["text"]
    assert upgrade_text(block) == "relocated org.moved:connector 1.3"
    assert finding_advice({"upgrade": block, "ecosystem": "maven", "version": "1.0"}, "CVE-2026-0011",
                          {"fixed": []}) == ", move to org.moved:connector 1.3"


def test_every_text_names_the_variants_that_do_equally_well(tmp_path):
    from binwitness.output import finding_advice
    from binwitness.plan import advice_text, family_text, upgrade_text
    block = {"verdict": "relocated", "target_package": "org.moved:lib", "target": "2.0-android", "alternatives": ["2.0-jre"],
             "clears": ["CVE-2026-0011"], "remaining": [], "caveats": []}
    component = {"upgrade": block, "ecosystem": "maven", "version": "2.0-M1"}
    assert upgrade_text(block) == "relocated org.moved:lib 2.0-android or 2.0-jre"
    assert finding_advice(component, "CVE-2026-0011", {"fixed": []}) == ", move to org.moved:lib 2.0-android or 2.0-jre"
    family = {"family": "org.example@1.0", "group": "org.example", "members": ["a", "b"], "verdict": "upgrade", "target": "2.0-android",
              "alternatives": ["2.0-jre"], "clears": ["CVE-2026-0011"], "remaining": []}
    assert family_text(family) == "org.example@1.0 (2 artifacts): upgrade 2.0-android or 2.0-jre"
    assert advice_text(component | {"upgrade": None}, family) == "upgrade 2.0-android or 2.0-jre with its family"
    assert finding_advice(component, "CVE-2026-0011", {"fixed": []}, family) == ", upgrade to 2.0-android or 2.0-jre with the other 1 org.example artifact"


def test_the_packaging_a_pom_declares(tmp_path):
    def project(inner):
        return f"<project><modelVersion>4.0.0</modelVersion>{inner}</project>".encode()
    transport = ScriptedTransport({
        f"{CENTRAL}/org/acme/srv/srv/1.0/srv-1.0.pom": project(
            "<parent><groupId>org.acme</groupId><packaging>jar</packaging></parent><packaging>pom</packaging>"),
        # The project's own: not one a plugin is configured with, nor one commented out.
        f"{CENTRAL}/org/acme/srv/srv-core/1.0/srv-core-1.0.pom": project(
            "<!-- <packaging>pom</packaging> --><build><plugins><plugin><configuration><packaging>war</packaging>"
            "</configuration></plugin></plugins></build>"),
        "https://repo.example.org/maven/org/acme/srv/srv-osgi/1.0/srv-osgi-1.0.pom": project(
            "<packaging> bundle </packaging>")})
    net = Net(cache_dir=tmp_path / "cache", transport=transport)
    assert upgrades.packaging(net, "org.acme.srv:srv", "1.0") == "pom"
    assert upgrades.packaging(net, "org.acme.srv:srv-core", "1.0") == "jar"
    assert upgrades.packaging(net, "org.acme.srv:srv-osgi", "1.0") is None
    assert upgrades.packaging(net, "org.acme.srv:srv-osgi", "1.0", ("https://repo.example.org/maven",)) == "bundle"
    # Offline, from the cache; what it does not hold is not read.
    offline = Net(cache_dir=tmp_path / "cache", offline=True, transport=ScriptedTransport({"": never}))
    assert upgrades.packaging(offline, "org.acme.srv:srv", "1.0") == "pom"
    with pytest.raises(NetError):
        upgrades.packaging(offline, "org.acme.srv:srv-web", "1.0")


def test_without_a_relocation_the_advice_stays_on_the_coordinates(tmp_path):
    block = relocation_scan(tmp_path, None)
    assert (block["verdict"], block["target"], block["remaining"]) == ("partial", "1.1", ["CVE-2026-0011"])
    assert "relocation-unchecked" not in codes(block)


def test_a_list_of_advisories_that_is_none_is_asked_for_again(tmp_path):
    answers = [{"vulns": "garbled"}, {"vulns": [{"id": "CVE-1"}]}]
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"/v1/query": lambda method, url, body: answers.pop(0)}), sleep=lambda seconds: None)
    assert upgrades.package_records(net, None, "npm", "lib") == [None]
    assert upgrades.package_records(net, None, "npm", "lib") == [{"id": "CVE-1"}] == upgrades.package_records(net, None, "npm", "lib")


def test_offline_the_move_is_read_from_the_cache_like_any_other_answer(tmp_path):
    online = relocation_scan(tmp_path, "org.moved")
    assert relocation_scan(tmp_path, "org.moved", offline=True) == online


def test_a_move_that_could_not_be_checked_is_said_not_passed_over(tmp_path):
    # Offline with nothing cached, and online with a POM no repository would serve: "partial" alone would
    # read as if the new coordinates had been looked at.
    for block, reason in ((relocation_scan(tmp_path / "empty", "org.moved", offline=True), "not in the cache"),
                          (relocation_scan(tmp_path / "down", "org.moved", pom_answer=(503, b"")), "HTTP 503")):
        assert (block["verdict"], block["target"]) == ("partial", "1.1")
        unchecked = next(c for c in block["caveats"] if c["code"] == "relocation-unchecked")
        assert reason in unchecked["text"]


def test_a_move_whose_new_advisories_cannot_be_read_is_said_not_passed_over(tmp_path):
    odd_there = {"id": "GHSA-odd", "affected": [{"package": {"ecosystem": "Maven", "name": "org.moved:connector"},
                                                 "versions": "1.3"}]}
    block = relocation_scan(tmp_path, "org.moved", extra=[odd_there])
    assert (block["verdict"], block["target"]) == ("partial", "1.1")
    unchecked = next(c for c in block["caveats"] if c["code"] == "relocation-unchecked")
    assert "org.moved:connector, where it moved: OSV advisories of the package" in unchecked["text"]
    assert "cannot be read" in unchecked["text"]


def declared(family, *names):
    return {"names": list(names), "family": family}


MIT, LGPL = declared("permissive", "MIT"), declared("weak-copyleft", "LGPL-2.1")


def test_a_target_under_a_more_restrictive_license_is_called_out():
    licensed = {("maven", "org.example:connector", "1.0"): LGPL,
                ("maven", "org.moved:connector", "2.0"): declared("strong-copyleft", "AGPL-3.0"),
                ("maven", "org.example:same", "1.0"): MIT, ("maven", "org.example:same", "1.1"): MIT,
                ("maven", "org.example:freer", "1.0"): LGPL, ("maven", "org.example:freer", "1.1"): MIT,
                ("maven", "org.example:odd", "1.0"): MIT,
                ("maven", "org.example:odd", "1.1"): {"expressions": ["LicenseRef-Proprietary"], "family": "unknown"},
                # The target's license cannot be read, or the one in use is not classified: nothing to compare.
                ("maven", "org.example:unread", "1.0"): MIT,
                ("maven", "org.example:untold", "1.0"): declared("unknown", "Custom")}
    moved = {"target": "2.0", "target_package": "org.moved:connector"}
    # A license read from inside the jar is not compared: it may be a bundled library's.
    items = [item("org.example:connector", "1.0", ["X"], license=declared("strong-copyleft", "GPL-3.0"),
                  upgrade={**moved, "caveats": []}),
             item("org.example:same", "1.0", ["X"], license=LGPL, upgrade={"target": "1.1", "caveats": []}),
             item("org.example:freer", "1.0", ["X"], upgrade={"target": "1.1", "caveats": []}),
             item("org.example:odd", "1.0", ["X"], upgrade={"target": "1.1", "caveats": []}),
             item("org.example:unread", "1.0", ["X"], upgrade={"target": "1.1", "caveats": []}),
             item("org.example:untold", "1.0", ["X"], upgrade={**moved, "caveats": []})]
    upgrades.note_license_changes(items, [], lambda *key: licensed.get(key))
    assert {i["name"]: codes(i["upgrade"]) for i in items} == {
        "org.example:connector": ["license-changes"], "org.example:same": [], "org.example:freer": [],
        "org.example:odd": ["license-changes"], "org.example:unread": [], "org.example:untold": []}
    [change] = items[0]["upgrade"]["caveats"]
    assert change["text"] == ("the target is licensed differently: org.moved:connector 2.0 AGPL-3.0 (strong-copyleft) "
                              "against org.example:connector 1.0 LGPL-2.1 (weak-copyleft); read the new terms before "
                              "upgrading")


def test_a_release_family_names_the_members_whose_license_tightens():
    members = [item("org.example:core", "1.0", ["X"]), item("org.example:web", "1.0"), item("org.example:cli", "1.0")]
    family = {"family": "org.example@1.0", "members": [m["purl"] for m in members], "target": "2.0", "caveats": []}
    tighter = declared("source-available", "BUSL-1.1")
    licensed = {**{("maven", m["name"], "1.0"): MIT for m in members},
                ("maven", "org.example:core", "2.0"): MIT, ("maven", "org.example:web", "2.0"): tighter,
                ("maven", "org.example:cli", "2.0"): tighter}
    upgrades.note_license_changes(members, [family], lambda *key: licensed.get(key))
    [change] = family["caveats"]
    assert [c["package"] for c in change["changes"]] == ["org.example:web", "org.example:cli"]
    assert change["text"] == ("the target is licensed differently: org.example:web, org.example:cli 2.0 BUSL-1.1 "
                              "(source-available) against 1.0 MIT (permissive); read the new terms before upgrading")


class Mirror(Store):
    """A local copy of OSV as a mirror may hold it: every record it lists for the package, whatever its form."""

    def osv_records(self, ecosystem, name):
        return list(self.records)


def odd(**entry):
    return {"id": "GHSA-odd", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "Maven", "name": "org.example:core"}, **entry}]}


CORE_VERSIONS = {"org.example:core": ["1.0", "1.1", "1.2"]}


def advice_with(tmp_path, listed):
    items = [item("org.example:core", "1.0", ["CVE-2026-0001"])]
    net = Net(cache_dir=tmp_path, offline=True, transport=ScriptedTransport({}))
    upgrades.attach(net, Mirror([FAMILY_RECORDS[0], listed], CORE_VERSIONS), items, table_for(items))
    return items[0]["upgrade"]


@pytest.mark.parametrize("listed, said", [
    (None, "not a record"), ({"id": None}, "no id"), ({"id": 7}, "no id"),
    (odd(versions="1.1"), "cannot be read"), (odd(ranges=[{"type": "ECOSYSTEM", "events": None}]), "cannot be read"),
    (odd(ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": 0}, {"fixed": "1.2"}]}]), "cannot be read"),
    ({"id": "GHSA-odd", "affected": "org.example:core"}, "cannot be read")])
def test_advice_resting_on_a_record_that_cannot_be_read_is_unverified(tmp_path, listed, said):
    block = advice_with(tmp_path, listed)
    assert (block["verdict"], block["target"]) == ("unverified", None) and said in block["reason"]


COMMITS = [{"type": "GIT", "repo": "https://example.com/r", "events": [{"introduced": "08a4"}, {"fixed": "76f1"}]}]


@pytest.mark.parametrize("silent, alone", [
    # OSS-Fuzz names commits alone (OSV-2021-449 of tensorflow): OSV says of no version that it is affected.
    (odd(ranges=COMMITS), set()),
    # A record of PyPI's own is often there before anybody states the versions in it. GitHub's on the same thing does.
    (odd() | {"aliases": ["CVE-2026-0001"]}, {("maven", "org.example:core", "1.1")}),
    (odd() | {"aliases": ["GHSA-core-1"]}, {("maven", "org.example:core", "1.1")})])
def test_a_record_that_leaves_the_versions_to_another_is_no_reason_to_give_no_advice(tmp_path, silent, alone):
    told = {**FAMILY_RECORDS[0], "id": "GHSA-core-1", "aliases": ["CVE-2026-0001"]}
    items, clean = [item("org.example:core", "1.0", ["CVE-2026-0001"])], ("maven", "org.example:core", "1.1")
    both = Mirror([told, silent], CORE_VERSIONS)
    upgrades.attach(Net(cache_dir=tmp_path, offline=True, transport=ScriptedTransport({})), both, items, table_for(items))
    assert (items[0]["upgrade"]["verdict"], items[0]["upgrade"]["target"]) == ("upgrade", "1.1")
    assert vulns.query_local(both, [clean]) == ({clean: []}, set())
    # Where no other says them, that is known of none.
    assert vulns.query_local(Mirror([{**told, "aliases": [], "id": "GHSA-core-2"}, silent], CORE_VERSIONS), [clean])[1] == alone


def test_a_record_read_whole_moves_the_advice_past_the_versions_it_lists(tmp_path):
    # 1.1 fixes the finding, but the other advisory lists it.
    assert advice_with(tmp_path, odd(versions=["1.1"]))["target"] == "1.2"
    # One of another package, whatever its form, has no say.
    other = {"id": "GHSA-odd", "affected": [{"package": {"ecosystem": "Maven", "name": "org.other:x"}, "versions": "1.1"}]}
    assert advice_with(tmp_path, other)["target"] == "1.1"


MALICIOUS = {"id": "MAL-2026-0001",
             "affected": [{"package": {"ecosystem": "Maven", "name": "org.example:core"}, "versions": ["1.0"]}]}


def malicious_items():
    items = [item("org.example:core", "1.0", ["MAL-2026-0001"])]
    table = table_for(items)
    table["MAL-2026-0001"]["malicious"] = True
    return items, table


@pytest.mark.parametrize("listed", [odd(versions="1.1"), None])
def test_a_malicious_package_is_removed_though_another_of_its_records_cannot_be_read(tmp_path, listed):
    items, table = malicious_items()
    warnings = []
    net = Net(cache_dir=tmp_path, offline=True, transport=ScriptedTransport({}))
    assert upgrades.attach(net, Mirror([MALICIOUS, listed], CORE_VERSIONS), items, table, warnings=warnings) == 0
    block = items[0]["upgrade"]
    assert (block["verdict"], block["target"], block["remaining"]) == ("remove-malicious", None, ["MAL-2026-0001"])
    unread = next(c for c in block["caveats"] if c["code"] == "advisories-unread")
    assert unread["text"].startswith("OSV advisories of the package: ") and "own findings" in unread["text"]
    assert len(warnings) == 1 and "OSV advisories of the package" in warnings[0]
    # Online, the advisories asked of OSV.
    items, table = malicious_items()
    routes = {"maven-metadata.xml": metadata("1.0", "1.1"), "/v1/query": {"vulns": [MALICIOUS, listed]}}
    upgrades.attach(Net(cache_dir=tmp_path / "online", transport=ScriptedTransport(routes)), None, items, table)
    assert items[0]["upgrade"]["verdict"] == "remove-malicious"


def ending_with(osv_id, cve, last, introduced="0"):
    return {"id": osv_id, "aliases": [cve], "database_specific": {"severity": "HIGH"}, "affected": [{
        "package": {"ecosystem": "Maven", "name": "org.example:core"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"last_affected": last}]}]}]}


@pytest.mark.parametrize("records", [
    [ending_with("GHSA-last", "CVE-2026-0009", "1.1")],
    # The index has the version that fixes the one, and none that is clear of the other.
    [ending_with("GHSA-last", "CVE-2026-0009", "1.1"), FAMILY_RECORDS[0]]])
def test_an_index_whose_every_version_is_affected_is_not_the_last_word(tmp_path, records):
    """No advisory says which version is fixed, so none is missing from the index, which trails the registry."""
    def advised(versions, **net):
        items = [item("org.example:core", "1.0", [(r.get("aliases") or [r["id"]])[0] for r in records])]
        transport = ScriptedTransport({"maven-metadata.xml": metadata("1.0", "1.1", "1.2")})
        upgrades.attach(Net(cache_dir=tmp_path / str(len(versions)), transport=transport, **net),
                        Store(records, {"org.example:core": versions}), items, table_for(items))
        return items[0]["upgrade"], transport.calls

    block, calls = advised(["1.0", "1.1"])
    assert (block["verdict"], block["target"], block["remaining"]) == ("upgrade", "1.2", [])
    assert calls
    # One that has a version clear of them all answers by itself.
    block, calls = advised(["1.0", "1.1", "1.2"])
    assert block["target"] == "1.2" and not calls
    # A release candidate is none to move to.
    block, calls = advised(["1.0", "1.1", "1.2-rc1", "1.2-rc2"])
    assert block["target"] == "1.2" and calls
    block, calls = advised([], offline=True)
    assert block["target"] is None


@pytest.mark.parametrize("older", ["0.9", "1.0"])
def test_an_older_version_that_is_clear_does_not_keep_the_registry_from_being_asked(tmp_path, older):
    items, transport = [item("org.example:core", "1.1", ["CVE-2026-0009"])], ScriptedTransport({"maven-metadata.xml": metadata("1.1", "1.2")})
    upgrades.attach(Net(cache_dir=tmp_path, transport=transport),
                    Store([ending_with("GHSA-last", "CVE-2026-0009", "1.1", "1.1")], {"org.example:core": [older, "1.1"]}),
                    items, table_for(items))
    assert items[0]["upgrade"]["target"] == "1.2"


@pytest.mark.parametrize("in_use, last, introduced, index, published, target", [
    # Clear of the advisory in the index: the version of another project, one for another platform, another major version.
    (["1.0", "2.0"], "2.0", "2.0", ["1.0", "2.0"], ["1.0", "2.0", "2.1"], "2.1"),
    (["31.1-jre"], "31.1-jre", "0", ["31.1-jre", "31.2-android"], ["31.1-jre", "31.2-android", "31.2-jre"], "31.2-jre"),
    (["1.2"], "1.2", "0", ["1.2", "2.0"], ["1.2", "1.3", "2.0"], "1.3")])
def test_a_version_in_the_index_that_is_no_upgrade_for_the_one_in_use_is_not_the_last_word(
        tmp_path, in_use, last, introduced, index, published, target):
    record = ending_with("GHSA-last", "CVE-2026-0009", last, introduced)
    items = [item("org.example:core", version, ["CVE-2026-0009"] if version == in_use[-1] else []) for version in in_use]
    # What is clean is looked at for the family it is in.
    items += [item("org.example:other", "1.0", ["CVE-2026-0001"])] if len(in_use) > 1 else []
    transport = ScriptedTransport({"core/maven-metadata.xml": metadata(*published), "other/maven-metadata.xml": metadata("1.0", "1.1")})
    upgrades.attach(Net(cache_dir=tmp_path, transport=transport),
                    Store([record], {"org.example:core": index, "org.example:other": ["1.0", "1.1"]}), items, table_for(items))
    block = items[len(in_use) - 1]["upgrade"]
    assert (block["verdict"], block["target"]) == ("upgrade", target)


@pytest.mark.parametrize("answer", [{"vulns": [FAMILY_RECORDS[0], None]}, {"vulns": None}, {"vulns": FAMILY_RECORDS[0]},
                                    [FAMILY_RECORDS[0]], [], None, False, 0, "", {"vulns": [FAMILY_RECORDS[0]]}])
def test_an_online_listing_not_of_records_leaves_the_advice_unverified(tmp_path, answer):
    routes = {"maven-metadata.xml": metadata("1.0", "1.1", "1.2"), "/v1/query": answer}
    items = [item("org.example:core", "1.0", ["CVE-2026-0001"])]
    upgrades.attach(Net(cache_dir=tmp_path, transport=ScriptedTransport(routes)), None, items, table_for(items))
    block = items[0]["upgrade"]
    if answer == {"vulns": [FAMILY_RECORDS[0]]}:
        assert (block["verdict"], block["target"]) == ("upgrade", "1.1")
    else:
        assert block["verdict"] == "unverified" and "OSV advisories of the package" in block["reason"]


@pytest.mark.parametrize("second_page", [[], None, b"null", False, 0, "", {}])
def test_a_second_osv_query_page_that_is_not_an_object_leaves_the_advice_unverified(tmp_path, second_page):
    def paged(method, url, body):
        if json.loads(body).get("page_token") == "page-2":
            return second_page
        return {"vulns": [FAMILY_RECORDS[0]], "next_page_token": "page-2"}

    routes = {"maven-metadata.xml": metadata("1.0", "1.1", "1.2"), "/v1/query": paged}
    items = [item("org.example:core", "1.0", ["CVE-2026-0001"])]
    upgrades.attach(Net(cache_dir=tmp_path, transport=ScriptedTransport(routes)), None, items, table_for(items))
    block = items[0]["upgrade"]
    if second_page == {}:
        assert (block["verdict"], block["target"]) == ("upgrade", "1.1")
    else:
        assert block["verdict"] == "unverified" and "OSV advisories of the package" in block["reason"]


def test_a_malicious_flag_is_per_component_when_two_packages_share_a_cve_alias(tmp_path):
    from binwitness.scan import _attach_vulnerabilities
    bad_pkg = {"ecosystem": "Maven", "name": "org.example:bad"}
    good_pkg = {"ecosystem": "Maven", "name": "org.example:good"}
    mal = {"id": "MAL-2026-0001", "aliases": ["CVE-2026-7777"],
           "affected": [{"package": bad_pkg, "versions": ["1.0"]}]}
    ghsa = {"id": "GHSA-good-0001", "aliases": ["CVE-2026-7777"],
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": good_pkg,
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]}
    unreadable = {"id": "GHSA-good-odd", "affected": [{"package": good_pkg, "versions": "1.1"}]}

    class TwoPackages:
        def __init__(self, records_by_name):
            self.records_by_name = records_by_name

        def has(self, name):
            return name in ("osv-maven", "kev", "maven-hashes")

        def osv_records(self, ecosystem, name):
            return self.records_by_name[name]

        def maven_versions(self, group, artifact):
            return ["1.0", "1.1"]

        def kev(self):
            return {}

        def data_as_of(self, name):
            return "2026-10-29"

        def names_as_of(self):
            return self.data_as_of("maven-hashes")

    def attached(good_records):
        bad = item("org.example:bad", "1.0", [])
        good = item("org.example:good", "1.0", [])
        db = TwoPackages({"org.example:bad": [mal], "org.example:good": [ghsa]})
        table, _, _ = _attach_vulnerabilities(None, db, [bad, good], {}, 1, [], lambda m: None)
        advice_db = TwoPackages({"org.example:bad": [mal], "org.example:good": good_records})
        net = Net(cache_dir=tmp_path / "c", offline=True, transport=ScriptedTransport({}))
        upgrades.attach(net, advice_db, [bad, good], table)
        return table, bad, good

    table, bad, good = attached([ghsa])
    entry = table["CVE-2026-7777"]
    assert entry["malicious"] is True
    assert entry["affects"][bad["purl"]]["malicious"] is True
    assert entry["affects"][good["purl"]]["malicious"] is False
    assert bad["upgrade"]["verdict"] == "remove-malicious"
    assert (good["upgrade"]["verdict"], good["upgrade"]["target"]) == ("upgrade", "1.1")

    _, bad_unread, good_unread = attached([ghsa, unreadable])
    assert bad_unread["upgrade"]["verdict"] == "remove-malicious"
    assert good_unread["upgrade"]["verdict"] == "unverified"


def test_a_line_about_a_malicious_finding_names_the_malicious_package_not_one_sharing_its_cve():
    from binwitness import output
    good = item("org.example:good", "1.0", ["CVE-2026-7777"])
    bad = item("org.example:bad", "1.0", ["CVE-2026-7777"])
    entry = {"id": "CVE-2026-7777", "severity": "CRITICAL", "kev_date_added": None, "malicious": True,
             "summary": "", "affects": {good["purl"]: {"fixed": ["1.1"], "malicious": False},
                                        bad["purl"]: {"fixed": [], "malicious": True}}}
    result = {"components": [good, bad], "vulnerabilities": {entry["id"]: entry}, "summary": {}}
    line = output._worst(result)[0]
    assert "org.example:bad 1.0 and 1 more" in line and line.endswith("MALICIOUS")
    # A result from before 1.3.1 has no flag per component: the first one is named, as it was.
    entry["affects"] = {ref: {"fixed": affected["fixed"]} for ref, affected in entry["affects"].items()}
    assert "org.example:good 1.0 and 1 more" in output._worst(result)[0]


def test_a_malicious_record_merged_after_a_ghsa_still_marks_the_entry_and_component():
    from binwitness.scan import _attach_vulnerabilities
    pkg = {"ecosystem": "Maven", "name": "org.example:both"}
    ghsa = {"id": "GHSA-both-0001", "aliases": ["CVE-2026-8888"],
            "database_specific": {"severity": "MEDIUM"},
            "affected": [{"package": pkg,
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]}
    mal = {"id": "MAL-2026-0002", "aliases": ["CVE-2026-8888"],
           "affected": [{"package": pkg, "versions": ["1.0"]}]}

    class Local:
        def has(self, name):
            return name in ("osv-maven", "kev")

        def osv_records(self, ecosystem, name):
            return [ghsa, mal]

        def kev(self):
            return {}

    both = item("org.example:both", "1.0", [])
    table, _, _ = _attach_vulnerabilities(None, Local(), [both], {}, 1, [], lambda m: None)
    entry = table["CVE-2026-8888"]
    assert entry["malicious"] is True
    assert entry["affects"][both["purl"]]["malicious"] is True


@pytest.mark.parametrize("later", [{"high"}, {"high", "extra"}])
def test_cross_major_must_improve_on_current(later):
    hits = {"1.0": {"high"}, "1.1": {"critical"}, "2.0": later}
    severity = {"critical": "CRITICAL", "high": "HIGH", "extra": "HIGH"}
    assert upgrades.choose("maven", "1.0", ["1.1", "2.0"], hits.get, severity)[:2] == ("no-published-fix", None)


def test_relocation_counts_new_findings_at_the_old_target():
    records = [advisory("old", "0", "1.1", "CRITICAL"), advisory("introduced", "1.1", "1.2")]
    old = upgrades._Advisories("maven", "org.example:lib", "1.0", records)
    block = advise("maven", old.name, "1.0", records, Listing(["1.1"]))
    assert block["introduced"] == ["introduced"] and not block["remaining"]
    moved = upgrades.relocated("maven", "1.0", block, old, "new:lib", [], Listing(["1.2"]), "POM")
    assert moved and moved["target"] == "1.2"


@pytest.mark.parametrize("builds,target,dropped", [
    (["32.0-android", "32.0-jre"], "32.0-jre", False), (["32.0"], "32.0", True)])
def test_relocation_preserves_or_flags_the_build(builds, target, dropped):
    records = [advisory("old", "0", "32.0")]
    old = upgrades._Advisories("maven", "org.example:lib", "31.1-jre", records)
    block = advise("maven", old.name, "31.1-jre", records, Listing(["31.1-jre"]))
    moved = upgrades.relocated("maven", "31.1-jre", block, old, "new:lib", [], Listing(builds), "POM")
    assert moved["target"] == target and ("flavor-dropped" in codes(moved)) is dropped


def test_relocation_uses_the_higher_severity():
    records = [advisory("current", "0", "1.1"), advisory("shared", "1.2", "1.3", "LOW")]
    old = upgrades._Advisories("maven", "org.example:lib", "1.0", records)
    block = advise("maven", old.name, "1.0", records, Listing(["1.0"]))
    moved = [advisory("shared", "1.2", "1.3", "CRITICAL", "new:lib")]
    assert upgrades.relocated("maven", "1.0", block, old, "new:lib", moved, Listing(["1.2"]), "POM") is None


def test_relocation_reports_an_unavailable_version_list(tmp_path, monkeypatch):
    monkeypatch.setattr(Store, "maven_versions", lambda db, group, artifact: [] if group == "org.moved" else ["1.1"])
    block = relocation_scan(tmp_path, "org.moved")
    assert any(c["code"] == "relocation-unchecked" and "org.moved:connector" in c["reason"]
               and "maven-metadata.xml" in c["reason"] for c in block["caveats"])


@pytest.mark.parametrize("suffix", ["-RC1", "-alpha1", "-SNAPSHOT", "-preview"])
def test_preview_does_not_publish_a_final_fix(tmp_path, suffix):
    transport = ScriptedTransport({"maven-metadata.xml": metadata("2.0.0")})
    net = Net(cache_dir=tmp_path, transport=transport)
    index = IndexOnly(["2.0.0" + suffix])
    assert published_versions(net, index, "maven", "org.example:lib").versions == index.versions
    assert not transport.calls
    assert "2.0.0" in published_versions(net, index, "maven", "org.example:lib", expected=("2.0.0",)).versions


@pytest.mark.parametrize("versions", [None, [], ["1"], {"1": None}, {"1": "bad"}])
def test_malformed_npm_listing_is_unavailable(tmp_path, versions):
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"registry.npmjs.org": {"versions": versions}}))
    listing = published_versions(net, None, "npm", "lib")
    assert listing.versions is None and "npm registry" in listing.error


def test_empty_family_listing_is_unverified():
    member = upgrades._Advisories("maven", "org.example:lib", "1.0", [])
    block = upgrades.family_advice("maven", "org.example", "1.0", [("lib", member, Listing([]))], {})
    assert block["verdict"] == "unverified" and "lib" in block["reason"]


def test_a_family_s_versions_from_the_local_index_cannot_prove_a_fix_unpublished():
    records = [rated("GHSA-1", "CVE-2026-0001", "HIGH", "one", "0", "1.3")]

    def told(versions, **source):
        members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", records), Listing(versions, source=source))
                   for name in ("one", "two")]
        return upgrades.family_advice("maven", "org.example", "1.0", members, {})
    block = told(["1.0", "1.1"], as_of="2026-10-01")
    assert (block["verdict"], block["target"], block["remaining"]) == ("unverified", None, ["CVE-2026-0001"])
    assert "(1.3) is not in the local hash index (as of 2026-10-01)" in block["reason"]
    # The repository's own list can, and so can an index that has the fix, when the other member ends before it.
    assert told(["1.0", "1.1"])["verdict"] == "no-published-fix"
    assert told(["1.0", "1.1", "1.3"], as_of="2026-10-01")["target"] == "1.3"
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", records), Listing(versions, source={"as_of": "2026-10-01"}))
               for name, versions in (("one", ["1.0", "1.3"]), ("two", ["1.0"]))]
    ended = upgrades.family_advice("maven", "org.example", "1.0", members, {})
    assert ended["verdict"] == "no-published-fix" and {"family-ends", "local-version-list"} <= set(codes(ended))


def behind(tmp_path, answers, records=None, **net):
    """The family core and web at 1.0, of which the local index has versions up to 1.2; ``answers``: the registry's."""
    records = records or [record("CVE-2026-0001", "org.example:core", [{"introduced": "0"}, {"fixed": "1.3"}])]
    items, families = [item("org.example:core", "1.0", ["CVE-2026-0001"]), item("org.example:web", "1.0")], []
    transport = ScriptedTransport({f"{name}/maven-metadata.xml": body for name, body in answers.items()})
    upgrades.attach(Net(cache_dir=tmp_path / str(len(list(tmp_path.iterdir()))), transport=transport, sleep=lambda s: None, **net),
                    Store(records, dict.fromkeys(("org.example:core", "org.example:web"), ["1.0", "1.1", "1.2"])),
                    items, table_for(items), families=families)
    return families[0], [url for _, url, _ in transport.calls if "web/maven-metadata" in url]


def test_a_family_is_not_held_back_by_a_member_that_the_index_alone_ends(tmp_path):
    """Spring 6.0.8: the members with recent advisories were asked of the registry, the others of an index two months
    old; together they were said to go no further than 6.0.23, and spring-core to be published no more."""
    listed = metadata("1.0", "1.1", "1.2", "1.3")
    block, asked = behind(tmp_path, {"core": listed, "web": listed})
    assert (block["verdict"], block["target"], block["remaining"], codes(block)) == ("upgrade", "1.3", [], []) and asked
    # Of a member that the registry has no later version of either, it is true.
    block, _ = behind(tmp_path, {"core": listed, "web": metadata("1.0", "1.1", "1.2")})
    assert (block["verdict"], block["target"], codes(block)) == ("upgrade", "1.3", ["without-some-members"])
    assert block["left_behind"] == [{"component": "pkg:maven/org.example/web@1.0", "last_version": "1.2"}]
    # Not known, it is not said; how old the list is, is.
    block, _ = behind(tmp_path, {"core": listed, "web": (503, b"")})
    assert block["target"] is None and codes(block) == ["local-version-list"]


def test_a_family_that_the_index_has_a_version_for_asks_nothing_more(tmp_path):
    records = [record("CVE-2026-0001", "org.example:core", [{"introduced": "0"}, {"fixed": "1.2"}])]
    block, asked = behind(tmp_path, {}, records)
    assert (block["verdict"], block["target"]) == ("upgrade", "1.2") and not asked


def on_lines(osv_id, *ranges, name="org.example:one"):
    """An advisory that treats each line of releases apart."""
    return {"id": osv_id, "database_specific": {"severity": "HIGH"}, "affected": [
        {"package": {"ecosystem": "Maven", "name": name},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": start}, {"fixed": end}]}]} for start, end in ranges]}


TOMCAT = on_lines("CVE-2025-24813", ("9.0.0.M1", "9.0.99"), ("10.1.0-M1", "10.1.35"), ("11.0.0-M1", "11.0.3"))


@pytest.mark.parametrize("records, versions, verdict, target, remaining", [
    # 10.0 had ended when the advisory was written: it is named nowhere, and it has no fix.
    ([TOMCAT], ["9.0.73", "10.0.27", "10.1.34", "10.1.35", "11.0.3"], "upgrade-across-major", "10.1.35", []),
    ([TOMCAT], ["9.0.73", "9.0.99", "10.0.27"], "upgrade", "9.0.99", []),
    ([TOMCAT], ["9.0.73", "10.0.27"], "no-published-fix", None, ["CVE-2025-24813"]),
    # What it is better for is said, and what it may still have.
    ([TOMCAT, on_lines("CVE-2026-0002", ("0", "10.0.0"))], ["9.0.73", "10.0.27"], "upgrade-across-major", "10.0.27", ["CVE-2025-24813"]),
    # A line that the fix came before, or that has one of its own.
    ([on_lines("CVE-2026-0003", ("0", "9.0.80"), ("11.0.0-M1", "11.0.0-M9")), on_lines("CVE-2026-0004", ("0", "9.1.0"))],
     ["9.0.73", "9.0.80", "9.1.0", "11.0.0"], "upgrade", "9.1.0", []),
    ([on_lines("CVE-2026-0005", ("0", "10.0.5"), ("11.0.0-M1", "11.0.3"))], ["9.0.73", "10.0.5", "11.0.3"], "upgrade-across-major", "10.0.5", []),
    # Nothing later is affected: whatever is later has it.
    ([on_lines("CVE-2026-0006", ("0", "9.0.99"))], ["9.0.73", "10.0.27"], "upgrade-across-major", "10.0.27", [])])
def test_a_line_that_an_advisory_passes_over_is_not_taken_for_fixed(records, versions, verdict, target, remaining):
    block = advise("maven", "org.example:one", "9.0.73", records, Listing(versions))
    assert (block["verdict"], block["target"], block["remaining"]) == (verdict, target, remaining)
    assert ("line-not-named" in codes(block)) == bool(target and remaining)
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "9.0.73", records), Listing(versions)) for name in ("one", "two")]
    family = upgrades.family_advice("maven", "org.example", "9.0.73", members, {})
    assert (family["verdict"], family["target"], family["remaining"]) == (verdict, target, remaining)
    assert ("line-not-named" in codes(family)) == bool(target and remaining)


def rated(osv_id, cve, severity, name, introduced, fixed=None):
    return {"id": osv_id, "aliases": [cve], "database_specific": {"severity": severity}, "affected": [{
        "package": {"ecosystem": "Maven", "name": f"org.example:{name}"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, *([{"fixed": fixed}] if fixed else [])]}]}]}


def family_of(records, reported=(), versions=("1.0", "1.1", "1.2")):
    """The advice for the members one and two at 1.0; ``reported``: what OSV itself names for one."""
    named = {key: {"severity": "HIGH"} for key in reported}
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", records, named if name == "one" else None),
                Listing(list(versions))) for name in ("one", "two")]
    return upgrades.family_advice("maven", "org.example", "1.0", members, {})


def test_a_family_is_weighed_by_the_highest_rating_a_member_s_advisory_has():
    records = [rated("GHSA-1", "CVE-2026-0001", "CRITICAL", "one", "0", "1.2"), rated("GHSA-2", "CVE-2026-0001", "LOW", "two", "0", "1.2"),
               rated("GHSA-3", "CVE-2026-0002", "MEDIUM", "one", "0", "1.1"), rated("GHSA-4", "CVE-2026-0003", "MEDIUM", "one", "1.2")]
    # Each member rates it by its own record.
    records[1]["affected"][0]["package"]["name"] = "org.example:two"
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", [r for r in records if r["affected"][0]["package"]["name"].endswith(name)]),
                Listing(["1.0", "1.1", "1.2"])) for name in ("one", "two")]
    for order in (members, members[::-1]):
        block = upgrades.family_advice("maven", "org.example", "1.0", order, {})
        assert (block["target"], block["remaining"], block["introduced"]) == ("1.2", [], ["CVE-2026-0003"])


def test_a_family_s_target_that_is_not_the_build_in_use_is_said_to_be_none():
    records = [rated("GHSA-1", "CVE-2026-0001", "HIGH", "one", "0", "2.0"), rated("GHSA-2", "CVE-2026-0001", "HIGH", "two", "0", "2.0")]

    def told(*versions):
        members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0.jre8", records), Listing(list(versions))) for name in ("one", "two")]
        block = upgrades.family_advice("maven", "org.example", "1.0.jre8", members, {})
        return block["target"], "flavor-dropped" in codes(block)
    assert told("1.0.jre8", "2.0") == ("2.0", True)
    assert told("1.0.jre8", "2.0.jre8") == ("2.0.jre8", False)


def test_a_family_of_one_build_goes_to_a_version_that_comes_in_several():
    records = [rated("GHSA-1", "CVE-2026-0001", "HIGH", "one", "0", "2.0")]
    versions = Listing(["1.0", "2.0-android", "2.0-jre"])
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", records), versions) for name in ("one", "two")]
    block = upgrades.family_advice("maven", "org.example", "1.0", members, {})
    alone = upgrades.advise("maven", "org.example:one", "1.0", records, versions)
    assert (block["verdict"], block["target"]) == (alone["verdict"], alone["target"]) and block["target"] in versions.versions
    assert "flavor-choice" in codes(block)


def test_a_family_is_not_said_to_have_no_fix_for_an_advisory_that_cannot_be_read():
    unread = {**rated("GHSA-9", "CVE-2026-0009", "HIGH", "one", "0"), "affected": [
        {"package": {"ecosystem": "Maven", "name": "org.example:one"}, "ranges": []}]}
    block = family_of([unread], ["CVE-2026-0009"])
    assert (block["verdict"], block["target"]) == ("unverified", None) and "CVE-2026-0009" in block["reason"]
    # What the others can be cleared of is said, and that this one stays open.
    block = family_of([unread, rated("GHSA-1", "CVE-2026-0001", "HIGH", "two", "0", "1.1")], ["CVE-2026-0009"])
    assert (block["target"], block["clears"], block["remaining"]) == ("1.1", ["CVE-2026-0001"], ["CVE-2026-0009"])
    assert [c["ids"] for c in block["caveats"] if c["code"] == "range-unreadable"] == ["CVE-2026-0009"]


def test_repeated_advisory_page_leaves_advice_unverified(tmp_path):
    pages = iter([{"vulns": [FAMILY_RECORDS[0]], "next_page_token": "again"}, {"next_page_token": "again"}])
    net = Net(cache_dir=tmp_path)
    net.post_json = lambda *args, **kind: next(pages)
    items = [item("org.example:core", "1.0", ["CVE-2026-0001"])]
    upgrades.attach(net, None, items, table_for(items))
    block = items[0]["upgrade"]
    assert block["verdict"] == "unverified" and "page token" in block["reason"]


def test_numbered_jre_build_stays_on_its_runtime():
    block = advise("maven", "org.example:lib", "12.4.1.jre11", [advisory("old", "0", "12.6.1")],
                   Listing(["12.6.1.jre8", "12.6.1.jre11"]))
    assert block["target"] == "12.6.1.jre11"


def test_unchecked_move_distinguishes_known_destination(tmp_path):
    broken = {"id": "GHSA-bad", "affected": [{"package": {"ecosystem": "Maven", "name": "org.moved:connector"},
                                             "versions": "bad"}]}
    unknown = relocation_scan(tmp_path / "unknown", "org.moved", offline=True)
    known = relocation_scan(tmp_path / "known", "org.moved", extra=[broken])
    for block in (unknown, known):
        note = next(c for c in block["caveats"] if c["code"] == "relocation-unchecked")
        assert "upgrade" in note["text"] and note["reason"] in note["text"]
        assert ("org.moved:connector, where it moved" in note["text"]) == (block is known)


# ---- why the target is a later version than the one that an advisory names as fixed ----

def lower(block):
    """By lower version that an advisory names as fixed: for which findings, and why it is not the target."""
    return {one["version"]: (one["named_for"], {why["code"]: why.get("ids") or why.get("components") for why in one["why"]})
            for one in block["lower_fixed_versions"]}


def one_of(records, versions, version="1.0", name="org.example:lib", ecosystem="maven", deprecated=(), **source):
    return advise(ecosystem, name, version, records, Listing(versions, frozenset(deprecated), source))


def test_each_finding_that_a_lower_fixed_version_still_has_or_brings_in_is_named():
    records = [advisory("CVE-1", "0", "1.1"), advisory("CVE-2", "0", "1.2"), advisory("CVE-3", "0", "1.2", "LOW"), advisory("CVE-4", "1.2", "1.3")]
    block = one_of(records, ["1.0", "1.1", "1.2", "1.3"])
    assert block["target"] == "1.3" and lower(block) == {
        "1.1": (["CVE-1"], {"still-has": ["CVE-2", "CVE-3"]}), "1.2": (["CVE-2", "CVE-3"], {"brings-in": ["CVE-4"]})}
    # The one that is the target is no lower one, nor is any where nothing is lower.
    assert lower(one_of(records[:1], ["1.0", "1.1"])) == {}
    # What the target has itself is no reason against another version.
    everywhere = [advisory("CVE-1", "0", "1.1"), advisory("CVE-2", "0", "1.2"), advisory("CVE-9", "0", "9.0", "LOW")]
    assert lower(one_of(everywhere, ["1.0", "1.1", "1.2"])) == {"1.1": (["CVE-1"], {"still-has": ["CVE-2"]})}


def test_several_reasons_at_once_are_all_told():
    records = [advisory("CVE-1", "0", "1.1"), advisory("CVE-2", "0", "1.2"), advisory("CVE-3", "1.1", "1.2")]
    assert lower(one_of(records, ["1.0", "1.1", "1.2"], deprecated=["1.1"])) == {
        "1.1": (["CVE-1"], {"deprecated": None, "still-has": ["CVE-2"], "brings-in": ["CVE-3"]})}
    # What was never published has nothing that it could still have.
    assert lower(one_of(records, ["1.0", "1.2"])) == {"1.1": (["CVE-1"], {"not-published": None})}


@pytest.mark.parametrize("fixed, listed, more, code", [
    ("1.1", ["1.0", "1.2"], {}, "not-published"),
    ("1.1", ["1.0", "1.2"], {"as_of": "2026-10-01"}, "not-in-the-local-index"),
    ("1.1", ["1.0", "1.1", "1.2"], {"deprecated": ["1.1"]}, "deprecated"),
    ("1.1", ["1.0", "1.1-rc.1", "1.2"], {}, "not-published"),
    ("1.1-rc.1", ["1.0", "1.1-rc.1", "1.2"], {}, "pre-release"),
])
def test_what_became_of_a_lower_fixed_version(fixed, listed, more, code):
    for ecosystem, name in (("npm", "lib"), ("maven", "org.example:lib")):
        told = {"npm": "npm", "maven": "Maven"}[ecosystem]
        block = one_of([advisory("CVE-1", "0", fixed, name=name, ecosystem=told)], listed, name=name, ecosystem=ecosystem, **more)
        assert (block["target"], lower(block)) == ("1.2", {fixed: (["CVE-1"], {code: None})}), ecosystem


def test_a_release_that_pypi_has_withdrawn_is_told_so():
    block = one_of([advisory("CVE-1", "0", "1.1", name="lib", ecosystem="PyPI")], ["1.0", "1.1", "1.2"], name="lib", ecosystem="pypi", deprecated=["1.1"])
    assert (block["target"], lower(block)) == ("1.2", {"1.1": (["CVE-1"], {"withdrawn": None})})


def test_a_lower_fixed_version_in_another_build_alone():
    block = one_of([advisory("CVE-1", "0", "1.1")], ["1.0-jre", "1.1-android", "1.2-jre", "1.2-android"], version="1.0-jre")
    assert (block["target"], lower(block)) == ("1.2-jre", {"1.1": (["CVE-1"], {"other-build": None})})
    # Where there is one like that in use, it is what is told of.
    other = {**advisory("CVE-2", "0", "9"), "affected": [{"package": {"ecosystem": "Maven", "name": "org.example:lib"}, "versions": ["1.0-jre", "1.1-android"]}]}
    block = one_of([advisory("CVE-1", "0", "1.1"), other, advisory("CVE-3", "0", "1.2")], ["1.0-jre", "1.1-android", "1.1-jre", "1.2-jre"], version="1.0-jre")
    assert (block["target"], lower(block)) == ("1.2-jre", {"1.1": (["CVE-1"], {"still-has": ["CVE-3"]})})


def test_a_line_that_the_advisory_does_not_name():
    """CVE-2 is told of 1.x and 3.x; whether 2.x has it nobody said."""
    records = [advisory("CVE-1", "0", "2.1"), record("CVE-2", "org.example:lib", [
        {"introduced": "0"}, {"fixed": "1.9"}, {"introduced": "3.0"}, {"fixed": "3.1"}])]
    block = one_of(records, ["1.0", "2.1", "3.1"])
    assert block["target"] == "3.1" and lower(block)["2.1"] == (["CVE-1"], {"line-not-named": ["CVE-2"]})
    # Of the target's own line nothing is said either, which is no reason against a lower version of it.
    block = one_of([*records, advisory("CVE-3", "0", "2.2")], ["1.0", "2.1", "2.2"])
    assert block["target"] == "2.2" and lower(block)["2.1"] == (["CVE-1"], {"still-has": ["CVE-3"]})
    # What one artifact still has at that version is not said to be unknown, though it is of another.
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", found, {}, False), Listing(["1.0", "2.1", "3.1"], frozenset(), {}))
               for name, found in (("lib", records), ("web", [advisory("CVE-2", "0", "3.1", name="org.example:web")]))]
    told = upgrades.lower_fixed_versions("maven", "1.0", "3.1", members, ["2.1", "3.1"], frozenset(), sorted)
    assert [one["why"] for one in told if one["version"] == "2.1"] == [[{"code": "still-has", "ids": ["CVE-2"]}]]


@pytest.mark.parametrize("numbers", [("2.1", "2.1.RELEASE", "2.1-ga"), ("2.1-ga", "2.1.RELEASE", "2.1")])
def test_one_version_that_is_written_in_several_ways_has_its_place_in_the_list(numbers):
    """Each advisory calls it otherwise, and which of them is read first differs from run to run."""
    records = [advisory(f"CVE-{index}", "0", number) for index, number in enumerate(numbers)]
    package = upgrades._Advisories("maven", "org.example:lib", "1.0", records, {}, False)
    package.fixed = lambda keys, version: {f"CVE-{index}": [number] for index, number in enumerate(numbers)}
    told = upgrades.lower_fixed_versions("maven", "1.0", "3.0", [("lib", package, Listing(["1.0", "3.0"], frozenset(), {}))], ["3.0"], frozenset(), sorted)
    assert [one["version"] for one in told] == ["2.1", "2.1-ga", "2.1.RELEASE"]


def test_versions_whose_order_goes_round_in_a_circle_are_always_told_in_the_same_one():
    circle = ["1.1", "1.1-sp1", "1.1-0-rc"]
    assert len({upgrades.compare("maven", one, other) for one, other in zip(circle, [*circle[1:], circle[0]])}) == 1
    told = set()
    for order in itertools.permutations(circle):
        package = upgrades._Advisories("maven", "org.example:lib", "1.0", [advisory("CVE-0", "0", "1.1")], {}, False)
        package.fixed = lambda keys, version, order=order: {"CVE-0": list(order)}
        found = upgrades.lower_fixed_versions("maven", "1.0", "3.0", [("lib", package, Listing(["1.0", "3.0"], frozenset(), {}))], ["3.0"], frozenset(), sorted)
        told.add(tuple(one["version"] for one in found))
        told.add(tuple(upgrades._in_order("maven", order)))
    assert len(told) == 1


def test_a_family_names_the_members_that_a_lower_version_was_not_published_of(tmp_path):
    _, [family] = family_scan(tmp_path, ["1.0", "1.1", "1.2", "1.4", "1.5"])
    assert family["target"] == "1.4" and lower(family) == {
        "1.1": (["CVE-2026-0001"], {"still-has": ["CVE-2026-0002"]}),
        # Offline the versions are those of the index, which proves nothing of the others. What jdbc 1.3 would have brought in is no reason, as
        # there is none.
        "1.3": (["CVE-2026-0002"], {"not-in-the-local-index": ["pkg:maven/org.example/jdbc@1.0"]})}


def test_a_number_that_the_members_have_in_different_builds_is_no_version_in_common():
    records = [advisory("CVE-1", "0", "1.1", name="org.example:one"), advisory("CVE-1", "0", "1.1", name="org.example:two")]
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", [record], {}, False), Listing(["1.0", f"1.1.{name}", "1.2"], frozenset(), {}))
               for name, record in zip(("one", "two"), records)]
    [told] = upgrades.lower_fixed_versions("maven", "1.0", "1.2", members, ["1.2"], frozenset(), sorted)
    assert (told["version"], [why["code"] for why in told["why"]]) == ("1.1", ["no-version-in-common"])


def test_a_number_is_read_at_the_build_of_it_that_all_members_have():
    """One of them has a build of 1.1 for another platform too, which has a flaw that the build in common has not."""
    other = {**advisory("CVE-2", "0", "9"), "affected": [{"package": {"ecosystem": "Maven", "name": "org.example:one"}, "versions": ["1.0", "1.1-android"]}]}
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", records, {}, False), Listing(versions, frozenset(), {}))
               for name, records, versions in (("one", [advisory("CVE-1", "0", "1.1", name="org.example:one"), other], ["1.0", "1.1-android", "1.1-jre", "1.2"]),
                                               ("two", [], ["1.0", "1.1-jre", "1.2"]))]
    [told] = upgrades.lower_fixed_versions("maven", "1.0", "1.2", members, ["1.2"], frozenset(), sorted)
    assert told["why"] == [{"code": "other-build"}]


def test_a_finding_is_told_of_the_versions_that_there_are():
    """Two builds of 1.1, and no 1.1: that number alone is in a range that neither build is in. Of three artifacts one has no release of it."""
    exact = {**advisory("CVE-2", "0", "9"), "affected": [{"package": {"ecosystem": "Maven", "name": "org.example:one"}, "versions": ["1.0", "1.1"]}]}
    third = {**advisory("CVE-3", "0", "9"), "affected": [{"package": {"ecosystem": "Maven", "name": "org.example:three"}, "versions": ["1.0", "1.1-jre"]}]}
    members = [(name, upgrades._Advisories("maven", f"org.example:{name}", "1.0", records, {}, False), Listing(versions, frozenset(), {}))
               for name, records, versions in (("one", [advisory("CVE-1", "0", "1.1", name="org.example:one"), exact], ["1.0", "1.1-android", "1.2"]),
                                               ("two", [], ["1.0", "1.1-jre", "1.2"]), ("three", [third], ["1.0", "1.2"]))]
    [told] = upgrades.lower_fixed_versions("maven", "1.0", "1.2", members, ["1.2"], frozenset(), sorted)
    assert told["why"] == [{"code": "not-published", "components": ["three"]}, {"code": "no-version-in-common"}]


def test_a_later_release_of_the_same_number_is_not_that_release():
    """PyPI's 1.1.post1 came after 1.1, which was passed over for a reason of its own."""
    records = [{**advisory("CVE-1", "0", "1.1", name="lib"), "affected": [
                    {"package": {"ecosystem": "PyPI", "name": "lib"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]},
               {**advisory("CVE-2", "0", "1.1", name="lib"), "affected": [
                    {"package": {"ecosystem": "PyPI", "name": "lib"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.post1"}]}]}]}]

    def told(versions):
        return upgrades.advise("pypi", "lib", "1.0", records, Listing(versions, frozenset(), {}))

    block = told(["1.0", "1.1", "1.1.post1"])
    assert block["target"] == "1.1.post1" and [(one["version"], one["why"]) for one in block["lower_fixed_versions"]] == [
        ("1.1", [{"code": "still-has", "ids": ["CVE-2"]}])]
    # Where nothing was released under the number itself, that is the one meant.
    assert told(["1.0", "1.1.post1"])["lower_fixed_versions"] == []
    # Of Maven the builds of a number are that release, beside the one that has the number alone.
    assert upgrades._meant_by("1.1", "maven", ["1.0", "1.1", "1.1-jre"]) == {"1.1", "1.1-jre"}


def test_what_kept_a_version_from_being_the_target_is_not_made_up():
    """No reason is found, and none is invented."""
    package = upgrades._Advisories("maven", "org.example:lib", "1.0", [advisory("CVE-1", "0", "1.1")], {}, False)
    listing = Listing(["1.0", "1.1", "1.2"], frozenset(), {})
    [told] = upgrades.lower_fixed_versions("maven", "1.0", "1.2", [("lib", package, listing)], ["1.1", "1.2"], frozenset(), sorted)
    assert told["why"] == [{"code": "not-known"}] and upgrades.lower_reason(told["why"][0], str) == "why it is not the target is not known"


def test_new_coordinates_are_beside_what_the_old_ones_have(tmp_path):
    block = relocation_scan(tmp_path, "org.moved")
    assert block["target_package"] == "org.moved:connector" and lower(block) == {"1.1": (["CVE-2026-0010"], {"still-has": ["CVE-2026-0011"]})}


def test_the_old_coordinates_are_read_as_the_advice_for_them_was(tmp_path):
    """1.1 is in the repository's list and was never put there, which was found out before the way to the new coordinates."""
    records = [record("CVE-1", "org.example:connector", [{"introduced": "0"}, {"fixed": "1.1"}]), record("CVE-2", "org.example:connector", [{"introduced": "0"}]),
               record("CVE-2", "org.moved:connector", [{"introduced": "0"}, {"fixed": "1.3"}])]
    transport = ScriptedTransport({"org/example/connector/maven-metadata.xml": metadata("1.0", "1.1", "1.2"), "org/example/connector/1.2/connector-1.2.pom": pom("org.moved")})
    items = [item("org.example:connector", "1.0", ["CVE-1", "CVE-2"])]
    upgrades.attach(Net(cache_dir=tmp_path, transport=transport, sleep=lambda seconds: None),
                    Store(records, {"org.example:connector": ["1.0"], "org.moved:connector": ["1.2", "1.3"]}), items, table_for(items))
    block = items[0]["upgrade"]
    assert (block["verdict"], block["target"]) == ("relocated", "1.3") and block["fix_versions_not_published"] == [{"id": "CVE-1", "fixed": "1.1"}]
    # Of the new coordinates' version, not of the one of the old that would have been the best.
    assert (block["remaining"], block["worst_severity_left"], block["unrated_left"]) == ([], None, 0)
    assert lower(block) == {"1.1": (["CVE-1"], {"not-published": None})}


def test_a_version_before_its_release_is_no_other_build_of_the_next():
    records = [advisory("CVE-1", "0", "2.0-RC2"), advisory("CVE-2", "0", "9.0")]
    listing, moved = Listing(["2.0-RC1", "2.0-RC2"], frozenset(), {}), Listing(["2.0-RC1", "3.0"], frozenset(), {})
    old = upgrades._Advisories("maven", "org.example:lib", "2.0-RC1", records, {}, False)
    block = upgrades.relocated("maven", "2.0-RC1", upgrades.advise("maven", "org.example:lib", "2.0-RC1", records, listing), old, "org.moved:lib",
                               [advisory("CVE-2", "0", "3.0", name="org.moved:lib"), advisory("CVE-1", "0", "3.0", name="org.moved:lib")], moved, "its POM", listing)
    assert block["target"] == "3.0" and lower(block) == {"2.0-RC2": (["CVE-1"], {"still-has": ["CVE-2"]})}


def test_what_only_the_index_does_not_have_is_not_said_to_be_unpublished():
    records = [advisory("CVE-1", "0", "1.1"), advisory("CVE-2", "0", "1.5")]
    of_the_index = one_of(records, ["1.0", "1.1"], source="local Maven Central hash index", as_of="2026-10-01")
    assert upgrades.by_the_index(of_the_index) and not upgrades.by_the_index(one_of(records, ["1.0", "1.1"]))
    # The advice that is not given for want of the fixed version names the index too.
    assert upgrades.by_the_index(one_of(records[1:], ["1.0"], source="local Maven Central hash index", as_of="2026-10-01"))
    # The list that relocated advice names is that of the new coordinates, and what was not published is of the old.
    assert not upgrades.by_the_index({"verdict": "relocated", "caveats": [], "versions_source": {"as_of": "2026-10-01"}})


def test_the_lower_versions_in_words():
    found = [{"version": f"1.{n}", "named_for": ["CVE-1"], "why": [{"code": "not-published"}, {"code": "still-has", "ids": ["CVE-2", "CVE-3"]}]} for n in range(8)]
    said = upgrades.lower_texts(found, " and ".join)
    assert said[-1] == "and 3 more, lower than these (lower_fixed_versions in binwitness.json)" and len(said) == 1 + upgrades.LOWER_SHOWN
    assert said[0].startswith("1.3: ") and said[-2] == "1.7: not published; still has CVE-2 and CVE-3"
    assert upgrades.lower_texts(found[:1], " and ".join) == ["1.0: not published; still has CVE-2 and CVE-3"]
    assert upgrades.lower_texts(found[:6], str)[-1].startswith("and 1 more, lower than these (") and len(upgrades.lower_texts(found[:5], str)) == 5
    some = {"code": "not-in-the-local-index", "components": ["a"]}
    assert upgrades.lower_reason(some, ", ".join) == "not in the local hash index, which does not tell whether it was published (of a)"


def test_the_worst_that_is_left_is_told_of_every_choice():
    records = [advisory("CVE-1", "0", "2.0", "CRITICAL"), advisory("CVE-2", "0", "1.1"), advisory("CVE-3", "0", "9.0", "LOW")]
    block = one_of(records, ["1.0", "1.1", "2.0"])
    assert (block["target"], block["remaining"], block["worst_severity_left"]) == ("2.0", ["CVE-3"], "LOW")
    assert (block["same_line"]["target"], block["same_line"]["worst_severity_left"]) == ("1.1", "CRITICAL")
    assert one_of(records[1:2], ["1.0", "1.1"])["worst_severity_left"] is None


def test_the_worst_is_the_most_severe_and_not_the_first_by_name():
    assert upgrades.severity_left(["LOW", "MEDIUM", "UNKNOWN"]) == {"worst_severity_left": "MEDIUM", "unrated_left": 1}


def test_what_has_no_rating_is_not_said_to_be_mild():
    unrated = advisory("CVE-4", "0", "9.0")
    unrated.pop("severity", None), unrated.pop("database_specific", None)
    block = one_of([advisory("CVE-1", "0", "2.0", "CRITICAL"), advisory("CVE-3", "0", "9.0", "LOW"), unrated], ["1.0", "2.0"])
    assert (block["remaining"], block["worst_severity_left"], block["unrated_left"]) == (["CVE-3", "CVE-4"], "LOW", 1)
