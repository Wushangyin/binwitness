"""Advisories that OSV gives another coordinate of a delivered library's project: which reach the library as candidates, and
which are listed with what nothing places, or only counted. The cases are those of real projects, each named where it stands."""
import csv
import json
from types import SimpleNamespace

import pytest

from binwitness import nvd, report, unplaced
from binwitness.localdb import LocalDb
from binwitness.mcp_server import Config, Refused, Service
from binwitness.net import Net, NetError
from binwitness.output import _reached_text, render_summary, write_all
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, make_jar
from test_cna import affected, cve5, delta, releases, snapshot, v
from test_localdb import fetcher, osv_zip
from test_nvd import SPRING_ROUTE, YEAR, Listings, changed, cites, cpe, feed_routes, item, osv, record, rows_of, spring_page

GROUP = "org.acme.net"
REPOSITORY = "https://github.com/acme/net"


MAVEN_CENTRAL = {"collectionURL": "https://repo.maven.apache.org/maven2"}


def ranged(osv_id, cve, name, *ranges, versions=(), severity=None):
    """An advisory for (introduced, fixed) ranges, with the versions listed."""
    entry = osv(osv_id, cve, name)
    entry["affected"][0]["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": start}, {"fixed": end}]} for start, end in ranges]
    if versions:
        entry["affected"][0]["versions"] = list(versions)
    if severity:
        entry["database_specific"] = {"severity": severity}
    return entry


@pytest.fixture
def attach(tmp_path, monkeypatch):
    """Runs nvd.attach on a database of its own: (candidates, summary, listed rows, {CVE: why it is only counted})."""
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)

    def run(advisories, items, listings, records=(), cna=(), diffs=None, packaging=None, entries=None, jars=None, parents=None, kev=None,
            vulnerabilities=None, vendor=None):
        at = tmp_path / f"db-{len(list(tmp_path.iterdir()))}"
        db = LocalDb(at)
        transport = ScriptedTransport({
            "/Maven/all.zip": osv_zip(*advisories),
            **feed_routes(f"nvdcve-2.0-{YEAR}", *(records or [record("CVE-2020-0001", cpe("some", "thing"))])),
            "/releases.atom": releases("cve_2026-10-29_2200Z", "cve_2026-10-28_2300Z"),
            "/2026-10-29_all_CVEs_at_midnight.zip.zip": snapshot(*cna), "/2026-10-29_delta_CVEs_at_2200Z.zip": delta(),
            **({SPRING_ROUTE: vendor} if vendor else {}),
            **{f"/acme/net/commit/{sha}.diff": diff for sha, diff in (diffs or {}).items()}})
        names = ["osv-maven", "nvd", *(["cvelist"] if cna else []), *(["spring"] if vendor else []), *(["fixes"] if diffs else [])]
        outcomes = db.sync(names, fetcher=fetcher(transport), log=lambda m: None)
        assert not [said for said in outcomes.values() if said.startswith("failed")], outcomes
        db = LocalDb.open(at)
        if jars is not None:
            has = db.has
            monkeypatch.setattr(db, "has", lambda name: name == "maven-hashes" or has(name))
            monkeypatch.setattr(db, "maven_versions", lambda group, artifact: jars.get(f"{group}:{artifact}", []))

        def packaged(name, version):
            if packaging is None or name not in packaging:
                raise NetError("not in the cache")
            return packaging[name]

        def published(name, version):
            if entries is None or name not in entries:
                raise NetError("not in the cache")
            return entries[name]
        found: dict = {}
        table, _, summary = nvd.attach(db, items, vulnerabilities or {}, kev or {}, {"maven": "osv-maven"}, None, Listings(listings),
                                       jar_entries=published, packaging=packaged, unplaced_advisories=found,
                                       parent_of=(lambda name, version: parents.get(name, False)) if parents is not None else None)
        listed, counted = rows_of(found)
        return SimpleNamespace(table=table, summary=summary, listed=listed, counted=counted, rows=found["listed"], only_counted=found["not_listed"])
    return run


# The fix commits of a module's CVEs are read where the project has more modules with advisories.
ANOTHER_MODULE = ranged("GHSA-0", "CVE-2020-1000", f"{GROUP}:net-other", ("0", "0.1"))


def how(found, ident):
    return {ref.split("/")[-1]: (a["sibling"], a["sibling_evidence"]) for ref, a in found.table[ident]["affects"].items()}


# ---- candidates --------------------------------------------------------------------------------------------------

def test_an_advisory_of_another_build_of_the_module_is_judged_by_its_range(attach):
    """bcprov-jdk15on 1.68: OSV gives the CVEs since to bcprov-jdk18on, that begins with 1.71."""
    found = attach([ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:prov-jdk18on", ("0", "1.79")),
                    ranged("GHSA-2", "CVE-2025-1002", f"{GROUP}:prov-jdk18on", ("1.74", "1.79")),
                    ranged("GHSA-3", "CVE-2025-1003", f"{GROUP}:prov-fips", ("0", "2.0"))],
                   [item(f"{GROUP}:prov-jdk15on", "1.68")], {f"{GROUP}:prov-jdk15on": {"org/acme/net/Cipher.class"}})
    assert {ident: how(found, ident) for ident in found.table} == {"CVE-2025-1001": {"prov-jdk15on@1.68": ("unknown", "another_build")}}
    [pair] = found.table["CVE-2025-1001"]["affects"].values()
    assert pair["cpe"] == "" and pair["attributed_to"] == [f"{GROUP}:prov-jdk18on"] and pair["versions"] == "< 1.79"
    assert nvd.flags_of(pair) == [] and not pair["corroborated"]
    # OSV judges the module by the other build: what does not cover this version is not even counted. A FIPS edition is
    # numbered on its own.
    assert found.listed == {} and found.counted == {}


def test_a_class_of_a_commit_that_fixes_several_cves_tells_nothing_without_the_jar_of_the_module_named(attach):
    """Netty's 5b68c61f37aa: CVE-2026-56816 is of netty-codec-http3, and the commit changes the Bzip2 decompressor of netty-codec
    for another."""
    base = "codec/src/main/java/org/acme/net/codec"
    shared = changed(f"{base}/bzip/BlockDecompressor.java", "codec-http3/src/main/java/org/acme/net/http3/FrameReader.java")
    alone = changed(f"{base}/bzip/BlockInput.java")
    cited = f"{REPOSITORY}/commit/"
    commit, own = "a" * 40, "b" * 40
    advisories = [ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http3", ("4.2.0", "4.2.9")),
                  ranged("GHSA-2", "CVE-2025-1002", f"{GROUP}:net-codec", ("4.2.0", "4.2.4")),
                  ranged("GHSA-3", "CVE-2025-1003", f"{GROUP}:net-http3", ("4.2.0", "4.2.9")),
                  ranged("GHSA-4", "CVE-2025-1004", f"{GROUP}:net-all", ("4.2.0", "4.2.9"))]
    records = [cites(record(ident, cpe("acme", "net", versionEndExcluding="4.2.9"), description="A flaw of Acme Net."), (cited + sha, ["Patch"]))
               for ident, sha in (("CVE-2025-1001", commit), ("CVE-2025-1002", commit), ("CVE-2025-1003", own), ("CVE-2025-1004", commit))]
    codec = {"org/acme/net/codec/bzip/BlockDecompressor.class", "org/acme/net/codec/bzip/BlockInput.class"}
    arguments = dict(advisories=advisories, items=[item(f"{GROUP}:net-codec", "4.2.6")], records=records,
                     listings={f"{GROUP}:net-codec": codec}, diffs={commit: shared, own: alone})

    # The other module's jar cannot be read: only a commit cited for this CVE alone makes a candidate, flagged as such.
    unread = attach(**arguments, packaging={f"{GROUP}:net-http3": "jar", f"{GROUP}:net-all": "pom"})
    assert {ident: how(unread, ident) for ident in unread.table} == {"CVE-2025-1003": {"net-codec@4.2.6": ("aggregate", "fixed_classes_only")}}
    [pair] = unread.table["CVE-2025-1003"]["affects"].values()
    assert nvd.flags_of(pair) == ["sibling_not_compared"] and not pair["corroborated"]
    assert unread.summary["pairs_flagged"]["sibling_not_compared"] == 1
    # The coordinate that has no jar at all is told of apart.
    assert unread.listed == {("net-all",): ["CVE-2025-1004"]} and unread.counted == {"CVE-2025-1001": "jar_not_delivered"}

    # Its jar read: the commit of 1001 changed a class of it. That of 1003 changed none, and all it did is here.
    read = attach(**arguments, packaging={f"{GROUP}:net-http3": "jar", f"{GROUP}:net-all": "pom"},
                  entries={f"{GROUP}:net-http3": frozenset({"org/acme/net/http3/FrameReader.class", "org/acme/net/http3/Frame.class"})})
    assert {ident: how(read, ident) for ident in read.table} == {"CVE-2025-1003": {"net-codec@4.2.6": ("aggregate", "fixed_classes_not_in_sibling")}}
    assert read.counted == {"CVE-2025-1001": "jar_not_delivered"}

    # A jar that bundles the module holds the class of the fix that is the module's own.
    bundled = attach(**{**arguments, "listings": {f"{GROUP}:net-codec": codec | {"org/acme/net/http3/FrameReader.class"}}},
                     packaging={f"{GROUP}:net-http3": "jar", f"{GROUP}:net-all": "pom"},
                     entries={f"{GROUP}:net-http3": frozenset({"org/acme/net/http3/FrameReader.class", "org/acme/net/http3/Frame.class"})})
    assert how(bundled, "CVE-2025-1001") == {"net-codec@4.2.6": ("aggregate", "fixed_classes")}


def test_a_jar_without_the_package_of_a_class_the_fix_changed_is_no_candidate_by_the_rest(attach):
    """shiro-core 1.2 has the pattern matcher of the fix of CVE-2026-23903, and nothing of the servlet filter, shiro-web's."""
    commit = "c" * 40
    advisories = [ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-web", ("0", "3.0"))]
    records = [cites(record("CVE-2025-1001", cpe("acme", "net", versionEndExcluding="3.0")), (f"{REPOSITORY}/commit/{commit}", ["Patch"]))]
    diff = changed("core/src/main/java/org/acme/net/util/PathMatcher.java", "web/src/main/java/org/acme/net/web/Filter.java")

    def of(*classes):
        return attach(advisories, [item(f"{GROUP}:net-core", "1.2")], {f"{GROUP}:net-core": set(classes)}, records, diffs={commit: diff},
                      packaging={f"{GROUP}:net-web": "jar"})
    assert of("org/acme/net/util/PathMatcher.class").table == {}
    assert how(of("org/acme/net/util/PathMatcher.class", "org/acme/net/web/Other.class"), "CVE-2025-1001") == {
        "net-core@1.2": ("aggregate", "fixed_classes_only")}


def test_a_module_not_published_at_the_version_leaves_the_flaw_to_the_jar_that_held_its_code(attach):
    """reactor-netty 0.9.25: OSV gives CVE-2025-22227 to reactor-netty-http, which begins with 1.0."""
    commit = "d" * 40
    advisories = [ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http", ("0", "1.2")), ranged("GHSA-2", "CVE-2025-1002", f"{GROUP}:net-http", ("0", "1.2"))]
    records = [cites(record("CVE-2025-1001", cpe("acme", "net", versionEndExcluding="1.2")), (f"{REPOSITORY}/commit/{commit}", ["Patch"]))]
    arguments = dict(advisories=advisories, items=[item(f"{GROUP}:net", "0.9")], listings={f"{GROUP}:net": {"org/acme/net/http/Redirect.class"}},
                     records=records, diffs={commit: changed("http/src/main/java/org/acme/net/http/Redirect.java")})
    by_the_index = attach(**arguments, jars={f"{GROUP}:net-http": ["1.0", "1.1"], f"{GROUP}:net": ["0.9"]})
    assert how(by_the_index, "CVE-2025-1001") == {"net@0.9": ("umbrella", "fixed_classes")}
    assert how(attach(**arguments, packaging={f"{GROUP}:net-http": None}), "CVE-2025-1001") == {"net@0.9": ("umbrella", "fixed_classes")}
    # The other CVE's range begins with the first version there is and holds versions that the module has: no word of this one.
    assert by_the_index.counted == {"CVE-2025-1002": "range_from_the_first_version"}


def test_an_index_from_before_a_version_came_out_does_not_say_that_it_was_not_published(attach):
    told, diffs = fixed_by("CVE-2025-1001", "http/src/main/java/org/acme/net/http/Redirect.java")

    def of(http, own):
        return how(attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http", ("1.0", "3.0"))], [item(f"{GROUP}:net", "1.5")],
                          {f"{GROUP}:net": {"org/acme/net/http/Redirect.class"}}, [told], diffs=diffs,
                          jars={f"{GROUP}:net-http": http, f"{GROUP}:net": own}), "CVE-2025-1001")
    assert of(["1.0", "1.4"], ["1.0", "1.4"]) == {"net@1.5": ("unknown", "fixed_classes_only")}
    # It has a later version, or this one of the module delivered.
    assert of(["1.0", "1.6"], ["1.0", "1.4"]) == of(["1.0", "1.4"], ["1.0", "1.5"]) == {"net@1.5": ("umbrella", "fixed_classes")}


@pytest.mark.parametrize("ranges", [[("0.5", "3.0"), ("1.0", "3.0")], [("1.0", "3.0"), ("0.5", "3.0")]])
def test_of_the_ranges_that_cover_a_version_the_one_of_its_own_line_tells_where_it_begins(attach, ranges):
    told, diffs = fixed_by("CVE-2025-1001", "http/src/main/java/org/acme/net/http/Frame.java")
    found = attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net", *ranges)], [item(f"{GROUP}:net-http", "1.5")],
                   {f"{GROUP}:net-http": {"org/acme/net/http/Frame.class"}}, [told], diffs=diffs, packaging={f"{GROUP}:net": "pom"})
    [pair] = found.table["CVE-2025-1001"]["affects"].values()
    assert pair["sibling_evidence"] == pair["corroborated_by"] == "fixed_classes"


OF_THE_LINE = {"versionStartIncluding": "9.0.0"}
OWN_LINE, FROM_THE_FIRST = [v("9.0.0", lessThan="9.0.99", versionType="maven")], [v("0", lessThan="9.0.99", versionType="maven")]


@pytest.mark.parametrize("nvds, said, is_candidate", [
    (OF_THE_LINE, OWN_LINE, True), (OF_THE_LINE, [], True), (OF_THE_LINE, FROM_THE_FIRST, True),
    # NVD's range names no line: the vendor's record has to.
    ({}, OWN_LINE, True), ({}, [v("9.0.41")], True), ({}, FROM_THE_FIRST, False), ({}, [], False),
    (OF_THE_LINE, [v("9.0.41", "unaffected"), v("9.0.50", lessThan="9.0.99", versionType="maven")], False),
    # With another product only, which NVD's range has to be read as.
    ({**OF_THE_LINE, "platform": cpe("acme", "os", part="o", vulnerable=False)}, [], False),
    ({**OF_THE_LINE, "unreadable": True}, OWN_LINE, False)])
def test_a_cve_osv_gives_the_package_for_other_versions_is_a_candidate_unless_the_vendor_clears_this_one(attach, nvds, said, is_candidate):
    """tomcat-embed-core 9.0.41 and CVE-2021-25329: OSV's range begins later than NVD's."""
    learned = [ranged(f"GHSA-l{n}", f"CVE-2020-100{n}", f"{GROUP}:embed", ("0", "0.5")) for n in range(3)]
    advisories, bounds = [*learned, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:embed", ("9.0.50", "9.0.99"))], dict(nvds)
    if bounds.pop("unreadable", False):
        advisories.append(ranged("GHSA-2", "CVE-2025-1001", f"{GROUP}:embed", ("9.0.60", "9.0.99"), versions=[9]))
    platform = bounds.pop("platform", None)
    found = attach(advisories, [item(f"{GROUP}:embed", "9.0.41")], {f"{GROUP}:embed": {"org/acme/net/Server.class"}},
                   [*(record(f"CVE-2020-100{n}", cpe("acme", "embed", versionEndExcluding="0.5")) for n in range(3)),
                    record("CVE-2025-1001", cpe("acme", "embed", versionEndExcluding="9.0.99", **bounds), platform=platform)],
                   cna=[cve5("CVE-2025-1001", affected("Acme", "Embed", *said, default="unaffected", packageName=f"{GROUP}:embed",
                                                    **MAVEN_CENTRAL))] if said else ())
    assert list(found.table) == (["CVE-2025-1001"] if is_candidate else [])
    if is_candidate:
        [pair] = found.table["CVE-2025-1001"]["affects"].values()
        assert (pair["basis"], pair["osv_versions"], pair["corroborated"]) == ("ranges_differ", ">= 9.0.50, < 9.0.99", False)
        assert bool(pair["cna_versions"]) is bool(said)
        assert "osv_range_differs" not in found.summary["pairs_left_out"]
    else:
        assert found.summary["pairs_left_out"]["osv_range_differs"] == 1


def test_where_osv_differs_nvds_range_has_to_be_of_the_components_own_line(attach):
    """glob-parent 3.1.0, log4j-core 2.12.4: a range from the first version on, or a fix on an older line that NVD has not taken in."""
    learned = [ranged(f"GHSA-l{n}", f"CVE-2020-100{n}", f"{GROUP}:log", ("0", "0.5")) for n in range(3)]
    found = attach([*learned, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:log", ("3.0", "3.4"))], [item(f"{GROUP}:log", "2.12.4")],
                   {f"{GROUP}:log": {"org/acme/net/Log.class"}},
                   [*(record(f"CVE-2020-100{n}", cpe("acme", "log", versionEndExcluding="0.5")) for n in range(3)),
                    record("CVE-2025-1001", cpe("acme", "log", versionEndExcluding="3.4"))])
    assert found.table == {} and found.summary["pairs_left_out"] == {"osv_range_differs": 1}


FIX = "e" * 40


def fixed_by(ident, *paths, name="net", description="", sha=FIX):
    """(the record of a CVE that cites a commit, the diffs of that commit)."""
    return (cites(record(ident, cpe("acme", name, versionEndExcluding="3.0"), **({"description": description} if description else {})),
                  (f"{REPOSITORY}/commit/{sha}", ["Patch"])), {sha: changed(*paths)})


def test_the_vendors_word_that_a_version_is_not_affected_outweighs_the_classes_of_the_fix(attach):
    told, diffs = fixed_by("CVE-2025-1001", "http/src/main/java/org/acme/net/http/Frame.java")
    frame = "org/acme/net/http/Frame.class"

    def of(*said):
        return attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http", ("1.0", "3.0"))], [item(f"{GROUP}:net-all", "1.5")],
                      {f"{GROUP}:net-all": {frame, "org/acme/net/Server.class"}}, [told], diffs=diffs, packaging={f"{GROUP}:net-http": "jar"},
                      entries={f"{GROUP}:net-http": frozenset({frame})},
                      cna=[cve5("CVE-2025-1001", affected("Acme", "Net", *said, default="unaffected", packageName=f"{GROUP}:net-all", **MAVEN_CENTRAL))])
    assert how(of(v("1.0", lessThan="3.0", versionType="maven")), "CVE-2025-1001") == {"net-all@1.5": ("aggregate", "fixed_classes")}
    cleared = of(v("1.5", "unaffected"), v("2.0", lessThan="3.0", versionType="maven"))
    assert cleared.table == {} and cleared.counted == {"CVE-2025-1001": "version_not_affected"}


@pytest.mark.parametrize("module, is_candidate", [("net-all", False), ("net-dns", True)])
def test_a_vendors_advisory_clears_only_the_modules_it_names(attach, module, is_candidate):
    """It gives the versions of the module a feature is used through, which is numbered on its own at times."""
    told, diffs = fixed_by("CVE-2025-1001", "http/src/main/java/org/acme/net/http/Frame.java")
    page = spring_page(("CVE-2025-1001", "October 20, 2026", []))
    page["result"]["data"]["cves"]["nodes"][0]["fields"]["affected"] = json.dumps(
        {"artifacts": [f"{GROUP}:{module}"], "versions": [{"introduced": "2.0", "last-affected": "2.9"}]})
    found = attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http", ("1.0", "3.0"))], [item(f"{GROUP}:net-all", "1.5")],
                   {f"{GROUP}:net-all": {"org/acme/net/http/Frame.class"}}, [told], diffs=diffs, packaging={f"{GROUP}:net-http": "jar"},
                   entries={f"{GROUP}:net-http": frozenset({"org/acme/net/http/Frame.class"})}, vendor=page)
    assert list(found.table) == (["CVE-2025-1001"] if is_candidate else [])
    assert found.counted == ({} if is_candidate else {"CVE-2025-1001": "version_not_affected"})


def test_a_module_the_record_names_is_a_candidate_unless_the_other_modules_jar_was_read_and_shares_nothing(attach):
    records = [record("CVE-2025-1001", cpe("acme", "net", versionEndExcluding="3.0"), description=f"{GROUP}:net-core before 3.0 loops.")]
    arguments = dict(items=[item(f"{GROUP}:net-core", "1.5")], listings={f"{GROUP}:net-core": {"org/acme/net/core/Loop.class"}}, records=records)
    parent = [ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-parent", ("1.0", "3.0"))]
    assert how(attach(parent, **arguments, packaging={f"{GROUP}:net-parent": "pom"}), "CVE-2025-1001") == {
        "net-core@1.5": ("umbrella", "modules_named")}
    module = [ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http", ("1.0", "3.0"))]
    assert how(attach(module, **arguments, packaging={f"{GROUP}:net-http": "jar"}), "CVE-2025-1001") == {
        "net-core@1.5": ("aggregate", "modules_named")}
    read = attach(module, **arguments, packaging={f"{GROUP}:net-http": "jar"},
                  entries={f"{GROUP}:net-http": frozenset({"org/acme/net/http/Frame.class", "org/acme/net/http/Reader.class"})})
    assert read.table == {} and read.counted == {"CVE-2025-1001": "jar_not_delivered"}


def test_a_jar_without_a_class_has_no_flaw_of_its_own(attach):
    """reactor-netty is one from 1.0 on, and brings in reactor-netty-http, which has the code."""
    told, diffs = fixed_by("CVE-2025-1001", "http/src/main/java/org/acme/net/http/Frame.java")
    found = attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net", ("1.0", "3.0"))], [item(f"{GROUP}:net-http", "1.5")],
                   {f"{GROUP}:net-http": {"org/acme/net/http/Frame.class"}}, [told], diffs=diffs, packaging={f"{GROUP}:net": "jar"},
                   entries={f"{GROUP}:net": frozenset({"META-INF/MANIFEST.MF"})})
    assert how(found, "CVE-2025-1001") == {"net-http@1.5": ("umbrella", "fixed_classes")}


def test_another_build_without_the_class_the_record_names_is_no_candidate(attach):
    def of(*classes):
        return attach([ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:prov-jdk18on", ("0", "1.79"))], [item(f"{GROUP}:prov-jdk15on", "1.68")],
                      {f"{GROUP}:prov-jdk15on": set(classes)},
                      [record("CVE-2025-1001", cpe("acme", "prov", versionEndExcluding="1.79"), description="KyberEngineSpi.init() in Acme before 1.79 loops.")])
    assert how(of("org/acme/net/Cipher.class", "org/acme/net/KyberEngineSpi.class"), "CVE-2025-1001") == {
        "prov-jdk15on@1.68": ("unknown", "another_build")}
    without = of("org/acme/net/Cipher.class")
    assert without.table == {} and without.counted == {"CVE-2025-1001": "fixed_classes_not_delivered"}


@pytest.mark.parametrize("description, paths, is_candidate", [
    # CVE-2016-8739 of CXF: the plural of a class of another library.
    ("A number of MessageBodyReaders in Acme Net before 3.0 expand entities.", ["Atom.java"], True),
    ("Acme Net before 3.0 allows deserialization of org.other.pool.JndiConverter.", ["Atom.java"], True),
    # One class of the fix is not there: the name may be of what is missing.
    ("A number of MessageBodyReaders in Acme Net before 3.0 expand entities.", ["Atom.java", "Feed.java"], False),
    # Known to be a class: a member of it is named.
    ("MessageBodyReader.read() in Acme Net before 3.0 expands entities.", ["Atom.java"], False)])
def test_a_name_that_may_be_no_class_of_the_project_does_not_outweigh_all_of_the_fix(attach, description, paths, is_candidate):
    told, diffs = fixed_by("CVE-2025-1001", *(f"all/src/main/java/org/acme/net/{path}" for path in paths), description=description)
    found = attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-core", ("1.0", "3.0"))], [item(f"{GROUP}:net-bundle", "1.5")],
                   {f"{GROUP}:net-bundle": {"org/acme/net/Atom.class"}}, [told], diffs=diffs, packaging={f"{GROUP}:net-core": None})
    assert found.table.keys() == ({"CVE-2025-1001"} if is_candidate else set())
    if is_candidate:
        assert how(found, "CVE-2025-1001") == {"net-bundle@1.5": ("umbrella", "fixed_classes")} and found.counted == {}
    else:
        assert found.counted == {"CVE-2025-1001": "fixed_classes_not_delivered"}
    # What the fix changed is not known: the names of the record are all there is to go by.
    unread = attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-core", ("1.0", "3.0"))], [item(f"{GROUP}:net-bundle", "1.5")],
                    {f"{GROUP}:net-bundle": {"org/acme/net/Atom.class"}}, [told], packaging={f"{GROUP}:net-core": None})
    assert unread.table == {} and unread.counted == {"CVE-2025-1001": "fixed_classes_not_delivered"}


def test_a_jar_that_merges_the_modules_has_the_flaws_of_each(attach):
    """activemq-all holds the classes of activemq-client and activemq-broker, and no advisory is on it."""
    client, broker = "client/src/main/java/org/acme/net/client/Reader.java", "broker/src/main/java/org/acme/net/broker/Queue.java"
    (one, one_diffs), (other, other_diffs) = fixed_by("CVE-2025-1001", client), fixed_by("CVE-2025-1002", broker, sha="b" * 40)
    merged = {"org/acme/net/client/Reader.class", "org/acme/net/broker/Queue.class"}

    def of(entries):
        return attach([ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-client", ("1.0", "3.0")),
                       ranged("GHSA-2", "CVE-2025-1002", f"{GROUP}:net-broker", ("1.0", "3.0"))],
                      [item(f"{GROUP}:net-all", "1.5")], {f"{GROUP}:net-all": merged}, [one, other], diffs=one_diffs | other_diffs,
                      jars={f"{GROUP}:{name}": ["1.5"] for name in ("net-all", "net-client", "net-broker")}, entries=entries)
    read = of({f"{GROUP}:net-client": frozenset({"org/acme/net/client/Reader.class"}), f"{GROUP}:net-broker": frozenset({"org/acme/net/broker/Queue.class"})})
    for found, evidence in ((read, "fixed_classes"), (of(None), "fixed_classes_only")):   # offline, their lists cannot be read
        assert {ident: how(found, ident) for ident in found.table} == {
            "CVE-2025-1001": {"net-all@1.5": ("aggregate", evidence)}, "CVE-2025-1002": {"net-all@1.5": ("aggregate", evidence)}}
        assert found.listed == {} and found.counted == {}


def test_a_modules_classes_are_those_of_the_version_that_is_concerned(attach):
    """The delivery has another version of net-client, from before the class was in it, or without a class at all."""
    told, diffs = fixed_by("CVE-2025-1001", "client/src/main/java/org/acme/net/client/Reader.java")
    client = f"{GROUP}:net-client"

    def of(other, published):
        return attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", client, ("1.0", "3.0"))], [item(f"{GROUP}:net-all", "1.5"), item(client, "0.9")],
                      {f"{GROUP}:net-all": {"org/acme/net/client/Reader.class"}, client: other}, [told], diffs=diffs,
                      jars={f"{GROUP}:net-all": ["1.5"], client: ["0.9", "1.5"]}, entries=published and {client: frozenset(published)})
    here = "org/acme/net/client/Reader.class"
    for other in ({"org/acme/net/client/Socket.class"}, set()):
        assert how(of(other, {here}), "CVE-2025-1001") == {"net-all@1.5": ("aggregate", "fixed_classes")}
    # Where that cannot be read, a class in the other version is one of the module's; that it is not there says nothing of this one.
    assert how(of({here}, None), "CVE-2025-1001") == {"net-all@1.5": ("aggregate", "fixed_classes")}
    for other in ({"org/acme/net/client/Socket.class"}, set()):
        assert how(of(other, None), "CVE-2025-1001") == {"net-all@1.5": ("aggregate", "fixed_classes_only")}


def test_the_classes_of_the_fix_alone_make_no_candidate_against_anything_that_was_read(attach):
    """Where the jar of the module named could not be read, and the delivered one holds what the fix changed."""
    paths = "codec/src/main/java/org/acme/net/codec/Input.java", "codec/src/main/java/org/acme/net/codec/Quic.java"
    codec = {"org/acme/net/codec/Input.class", "org/acme/net/codec/Output.class"}

    def of(*names, description="", vulnerabilities=None, others=(), packaging=None, entries=None):
        told, diffs = fixed_by("CVE-2025-1001", *paths, description=description)
        return attach([ANOTHER_MODULE, *(ranged(f"GHSA-{n}", "CVE-2025-1001", f"{GROUP}:{name}", ("1.0", "3.0")) for n, name in enumerate(names, 1))],
                      [item(f"{GROUP}:net-codec", "1.5"), *others], {f"{GROUP}:net-codec": codec}, [told], diffs=diffs,
                      packaging=packaging or {f"{GROUP}:{name}": "jar" for name in names}, entries=entries, vulnerabilities=vulnerabilities)
    assert how(of("net-http3"), "CVE-2025-1001") == {"net-codec@1.5": ("aggregate", "fixed_classes_only")}
    # The record names a third module.
    assert of("net-http3", description=f"A flaw of {GROUP}:net-quic in Acme Net.").counted == {"CVE-2025-1001": "names_another_module"}
    # The jar of another module with the advisory was read: it has a class of the fix that this one lacks.
    assert how(of("net-http3", "net-quic", entries={f"{GROUP}:net-quic": frozenset({"org/acme/net/quic/Frame.class"})}), "CVE-2025-1001")
    assert of("net-http3", "net-quic", entries={f"{GROUP}:net-quic": frozenset({"org/acme/net/codec/Quic.class"})}).table == {}
    # There is no such jar to read, which is no failure to read it.
    absent = of("net-http3", entries={f"{GROUP}:net-http3": None})
    assert absent.table == {} and absent.counted == {"CVE-2025-1001": "jar_not_delivered"}
    # A finding has placed the flaw on another module of the release.
    placed = of("net-http3", others=[item(f"{GROUP}:net-dns", "1.5", ["GHSA-x"])],
                vulnerabilities={"GHSA-x": {"id": "GHSA-x", "aliases": ["CVE-2025-1001"]}})
    assert placed.table == {} and placed.counted == {"CVE-2025-1001": "told_already"}


@pytest.mark.parametrize("is_online", [True, False])
def test_a_jar_that_has_all_that_was_fixed_is_a_candidate_where_the_module_named_has_none_of_it(attach, is_online):
    """spring-web 5.2.5 and CVE-2026-41839: OSV and Spring name spring-webflux, and both classes changed are in spring-web."""
    web = {"org/acme/net/web/Cookie.class", "org/acme/net/web/Session.class"}

    def of(theirs, *paths, classes=web, description="", others=(), vulnerabilities=None, cna=()):
        told, diffs = fixed_by("CVE-2025-1001", *(f"web/src/main/java/org/acme/net/{path}.java" for path in paths or ("web/Cookie", "web/Session")),
                               description=description)
        return attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-flux", ("1.0", "3.0"))], [item(f"{GROUP}:net-web", "1.5"), *others],
                      {f"{GROUP}:net-web": classes}, [told], diffs=diffs, packaging={f"{GROUP}:net-flux": "jar"}, vulnerabilities=vulnerabilities,
                      entries={f"{GROUP}:net-flux": frozenset(theirs)} if is_online else None, cna=cna,
                      vendor=spring_page(("CVE-2025-1001", "October 20, 2026", [f"{GROUP}:net-flux"])))
    flux = {"org/acme/net/flux/Flux.class"}
    found = of(flux)
    assert how(found, "CVE-2025-1001") == {"net-web@1.5": ("aggregate", "fixed_classes_not_in_sibling" if is_online else "fixed_classes_only")}
    [pair] = found.table["CVE-2025-1001"]["affects"].values()
    assert nvd.flags_of(pair) == ["advisory_names_another_module"] + ([] if is_online else ["sibling_not_compared"]) and not pair["corroborated"]

    def only_counted(found):
        assert found.table == {}
        return found.counted["CVE-2025-1001"]
    # It lacks a package of the fix; the record names a third module; the vendor says that the version is not affected; a finding
    # has placed the flaw.
    assert only_counted(of(flux, "web/Cookie", "flux/Exchange")) == "jar_not_delivered"
    assert only_counted(of(flux, description=f"A flaw of {GROUP}:net-quic in Acme Net.")) == "names_another_module"
    assert only_counted(of(flux, cna=[cve5("CVE-2025-1001", affected(
        "Acme", "Net", v("1.5", "unaffected"), v("2.0", lessThan="3.0", versionType="maven"), packageName=f"{GROUP}:net-web",
        **MAVEN_CENTRAL))])) == "version_not_affected"
    assert only_counted(of(flux, others=[item(f"{GROUP}:net-dns", "1.5", ["GHSA-x"])],
                           vulnerabilities={"GHSA-x": {"id": "GHSA-x", "aliases": ["CVE-2025-1001"]}})) == "told_already"
    if is_online:
        # The other jar has the class of the fix that this one lacks.
        assert only_counted(of(flux | {"org/acme/net/web/Session.class"}, classes={"org/acme/net/web/Cookie.class"})) == "jar_not_delivered"


@pytest.mark.parametrize("is_online", [True, False])
def test_a_coordinate_with_versions_in_the_vendors_record_names_the_module(attach, is_online):
    """shiro-web 1.4.2 and CVE-2026-23903, activemq-broker 5.16.2 and CVE-2026-46605: OSV gives them to shiro-spring and apache-activemq."""
    def of(*said, name="net-web", description="", path=None, repository=MAVEN_CENTRAL, vendor=None):
        told, diffs = fixed_by("CVE-2025-1001", path) if path else (record("CVE-2025-1001", cpe("acme", "net", versionEndExcluding="3.0"),
                                                                            **({"description": description} if description else {})), None)
        return attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-spring", ("1.0", "3.0"))], [item(f"{GROUP}:net-web", "1.5")],
                      {f"{GROUP}:net-web": {"org/acme/net/web/Filter.class"}}, [told], diffs=diffs, packaging={f"{GROUP}:net-spring": "jar"},
                      entries={f"{GROUP}:net-spring": frozenset({"org/acme/net/spring/FilterFactory.class"})} if is_online else None,
                      cna=[cve5("CVE-2025-1001", affected("Acme", "Net", *said, default="unaffected", packageName=f"{GROUP}:{name}", **repository))],
                      vendor=vendor)
    held = v("0", lessThan="3.0", versionType="maven")
    named = {"net-web@1.5": ("aggregate", "modules_named")}
    # The class the record names is in the other module's jar alone, and says nothing against the vendor's word.
    for description in ("", "The class org.acme.net.spring.FilterFactory of Acme Net skips a filter."):
        assert how(of(held, description=description), "CVE-2025-1001") == named
    assert how(of(held, name="net-web-jdk18on"), "CVE-2025-1001") == named
    assert how(of(held, path="web/src/main/java/org/acme/net/web/Filter.java"), "CVE-2025-1001") == named
    # The vendor's advisory has the versions of another module, which clear that one alone.
    page = spring_page(("CVE-2025-1001", "October 20, 2026", []))
    page["result"]["data"]["cves"]["nodes"][0]["fields"]["affected"] = json.dumps(
        {"artifacts": [f"{GROUP}:net-dns"], "versions": [{"introduced": "2.0", "last-affected": "2.9"}]})
    assert how(of(held, vendor=page), "CVE-2025-1001") == named
    # avro 1.7 and CVE-2025-33042: the vendor names the project's first module, and what was fixed is in avro-compiler.
    assert of(held, path="spring/src/main/java/org/acme/net/spring/FilterFactory.java").table == {}
    # Another module, another registry, another version.
    for other in (of(held, name="net-core"), of(held, repository={"collectionURL": "https://registry.npmjs.org"}),
                  of(v("2.0", lessThan="3.0", versionType="maven"))):
        assert other.table == {} and list(other.counted) == ["CVE-2025-1001"]


def test_a_coordinate_that_was_given_up_says_nothing_of_a_line_fixed_since(attach):
    """netty-all 4.1.59 and CVE-2021-21290: io.netty:netty, last published in 2012, has it from the first version on without an end,
    and netty-codec-http up to 4.1.59."""
    told, diffs = fixed_by("CVE-2025-1001", "codec/src/main/java/org/acme/net/codec/Disk.java")

    def of(version, module="net-all", listed=(), ranges=(("2.0", "2.4"),), given_up="net", since="0", fixed_too=()):
        advisory = ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-codec", *ranges)
        advisory["affected"].append({"package": {"ecosystem": "Maven", "name": f"{GROUP}:{given_up}"}, "versions": list(listed),
                                     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": since}]}]})
        return attach([ANOTHER_MODULE, advisory, *(ranged("GHSA-2", "CVE-2025-1001", f"{GROUP}:net", one) for one in fixed_too)],
                      [item(f"{GROUP}:{module}", version)],
                      {f"{GROUP}:net-all": {"org/acme/net/codec/Disk.class"}, f"{GROUP}:net-dns": {"org/acme/net/dns/Name.class"}}, [told],
                      diffs=diffs, packaging={f"{GROUP}:net": None, f"{GROUP}:net-codec": "jar"},
                      entries={f"{GROUP}:net-codec": frozenset({"org/acme/net/codec/Disk.class"})})
    for module in ("net-all", "net-dns"):
        for version in ("2.4", "2.5"):
            fixed = of(version, module)
            assert fixed.table == {} and fixed.listed == {} and fixed.counted == {"CVE-2025-1001": "version_not_affected"}
    assert how(of("2.3"), "CVE-2025-1001") == {"net-all@2.3": ("aggregate", "fixed_classes")}
    # Nobody tells of a fix on version 3's line, and a version that is listed is meant.
    assert how(of("3.1"), "CVE-2025-1001") == how(of("3.1", listed=["2.0"]), "CVE-2025-1001") == {"net-all@3.1": ("umbrella", "fixed_classes")}
    assert how(of("2.5", listed=["2.5"]), "CVE-2025-1001") == {"net-all@2.5": ("umbrella", "fixed_classes")}
    # So is one within a range that begins somewhere, and the line is not fixed by a range that comes later on it.
    assert how(of("2.5", since="2.1"), "CVE-2025-1001") == how(of("2.5", ranges=[("2.6", "2.7")]), "CVE-2025-1001") == {
        "net-all@2.5": ("umbrella", "fixed_classes")}
    # Of what is broken again at 2.5, the module that tells so. A build of the component's own that was given up is no judgement on it.
    for given_up in ("net", "net-all-jdk14"):
        [again] = of("2.6", ranges=[("2.0", "2.4"), ("2.5", "2.7")], given_up=given_up).table["CVE-2025-1001"]["affects"].values()
        assert again["attributed_to"] == [f"{GROUP}:net-codec"]
    # Two advisories that differ on one coordinate are no word of another.
    assert how(of("2.5", ranges=[("3.0", "3.1")], fixed_too=[("2.0", "2.4")]), "CVE-2025-1001") == {"net-all@2.5": ("umbrella", "fixed_classes")}


def test_a_flaw_of_a_module_that_did_not_exist_yet_is_not_given_to_a_jar_its_fix_touched(attach):
    """netty-codec-http 4.0.56 and CVE-2021-21295: the flaw is in HTTP/2, netty-codec-http2 begins with 4.1, and its fix changed the
    decoder of HTTP/1 as well."""
    told, diffs = fixed_by("CVE-2025-1001", "http/src/main/java/org/acme/net/http/Decoder.java", "http2/src/main/java/org/acme/net/http2/Connection.java")

    def of(*classes):
        return attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http2", ("1.0", "3.0"))], [item(f"{GROUP}:net-http", "1.5")],
                      {f"{GROUP}:net-http": set(classes)}, [told], diffs=diffs, packaging={f"{GROUP}:net-http2": None})
    without = of("org/acme/net/http/Decoder.class", "org/acme/net/http/Encoder.class")
    assert without.table == {} and without.listed == {("net-http2",): ["CVE-2025-1001"]}
    assert how(of("org/acme/net/http/Decoder.class", "org/acme/net/http2/Frame.class"), "CVE-2025-1001") == {"net-http@1.5": ("umbrella", "fixed_classes")}


def test_the_commits_of_a_fix_for_another_line_say_nothing_against_a_jar(attach):
    """tomcat-catalina 8.5.51 and CVE-2021-24122, offline: one of the four commits is of Tomcat 7, whose package 8.5 does not have."""
    here, there = "java/org/acme/net/webresources/ResourceSet.java", "java/org/acme/net/naming/DirContext.java"

    def of(first, second, *classes):
        cited = [(f"{REPOSITORY}/commit/{sha}", ["Patch"]) for sha in ("a" * 40, "b" * 40)]
        # The name of a function of Windows, which is no class.
        told = cites(record("CVE-2025-1001", cpe("acme", "net", versionEndExcluding="3.0"), description="Caused by the Windows API (FindFirstFileW)."), *cited)
        return attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-embed", ("1.0", "3.0"))], [item(f"{GROUP}:net-core", "1.5")],
                      {f"{GROUP}:net-core": {f"org/acme/net/{name}.class" for name in classes}}, [told], packaging={f"{GROUP}:net-embed": "jar"},
                      diffs={"a" * 40: changed(*first), "b" * 40: changed(*second)})
    found = of([here], [there], "webresources/ResourceSet", "webresources/Root")
    assert how(found, "CVE-2025-1001") == {"net-core@1.5": ("aggregate", "fixed_classes_only")}
    # Each of the commits that reach the jar has to be there with its packages.
    for first, second in (([here, there], []), ([here], [here, there])):
        other = of(first, second, "webresources/ResourceSet", "webresources/Root")
        assert other.table == {} and other.counted == {"CVE-2025-1001": "fixed_classes_not_delivered"}
    # None reaches it.
    assert of([here], [there], "webresources/Root").table == {}


def test_a_commit_that_other_cves_cite_too_places_none_of_them(attach):
    """Offline: one commit of a release can fix a dozen flaws, in the classes of any module."""
    path = "codec/src/main/java/org/acme/net/codec/Input.java"
    told = [fixed_by(ident, path)[0] for ident in ("CVE-2025-1001", "CVE-2025-1002")]

    def of(*records):
        return attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http3", ("1.0", "3.0"))], [item(f"{GROUP}:net-codec", "1.5")],
                      {f"{GROUP}:net-codec": {"org/acme/net/codec/Input.class"}}, records, diffs=fixed_by("CVE-2025-1001", path)[1],
                      packaging={f"{GROUP}:net-http3": "jar"})
    assert how(of(told[0]), "CVE-2025-1001") == {"net-codec@1.5": ("aggregate", "fixed_classes_only")}
    both = of(*told)
    assert both.table == {} and both.counted == {"CVE-2025-1001": "jar_not_delivered"}


def test_a_class_the_record_names_that_the_jar_lacks_outweighs_the_others_of_the_fix(attach):
    """Offline, where a CPE leads to the CVE: the class with the flaw had not been written."""
    paths = [f"codec/src/main/java/org/acme/net/codec/{name}.java" for name in ("Input", "Parser")]

    def of(named):
        told, diffs = fixed_by("CVE-2025-1001", *paths, description=f"The method read of org.acme.net.codec.{named} in Acme Net loops.")
        return attach([*(ranged(f"GHSA-l{n}", f"CVE-2020-100{n}", f"{GROUP}:net-codec", ("0", "0.5")) for n in range(3)),
                       ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http3", ("1.0", "3.0"), versions=["1.5"])],
                      [item(f"{GROUP}:net-codec", "1.5")], {f"{GROUP}:net-codec": {"org/acme/net/codec/Input.class"}},
                      [*(record(f"CVE-2020-100{n}", cpe("acme", "net", versionEndExcluding="0.5")) for n in range(3)), told], diffs=diffs,
                      packaging={f"{GROUP}:net-http3": "jar"})
    assert how(of("Input"), "CVE-2025-1001") == {"net-codec@1.5": ("aggregate", "fixed_classes_only")}
    without = of("Parser")
    assert without.table == {} and without.summary["pairs_left_out"] == {"sibling_not_read": 1}


@pytest.mark.parametrize("named, is_candidate", [(["net-crypto"], True), (["net-crypto", "net-core"], True), (["net-web"], False), (["net-crypto", "net-web"], False)])
def test_a_vendor_who_names_the_module_of_the_advisory_names_no_other(attach, named, is_candidate):
    """spring-security-core 5.4.6, which holds BCrypt, and CVE-2025-22228, offline: OSV and Spring name spring-security-crypto."""
    told, diffs = fixed_by("CVE-2025-1001", "crypto/src/main/java/org/acme/net/crypto/Crypt.java")
    found = attach([ANOTHER_MODULE, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-crypto", ("1.0", "3.0"))], [item(f"{GROUP}:net-core", "1.5")],
                   {f"{GROUP}:net-core": {"org/acme/net/crypto/Crypt.class"}}, [told], diffs=diffs, packaging={f"{GROUP}:net-crypto": "jar"},
                   vendor=spring_page(("CVE-2025-1001", "October 20, 2026", [f"{GROUP}:{name}" for name in named])))
    if is_candidate:
        assert how(found, "CVE-2025-1001") == {"net-core@1.5": ("aggregate", "modules_named" if "net-core" in named else "fixed_classes_only")}
    else:
        assert found.table == {} and found.counted == {"CVE-2025-1001": "names_another_module"}


@pytest.mark.parametrize("publisher, nvds, osvs, is_candidate", [
    ("GitHub_M", ["1.0.0"], ("1.13.0", "1.13.2"), False),       # axios 1.4.0 and CVE-2026-39865: HTTP/2 came with 1.13.0
    ("GitHub_M", ["1.0.0", "0.9"], ("1.13.0", "1.13.2"), False),    # a range from an earlier line says nothing of this one
    ("acme", ["1.0.0"], ("1.13.0", "1.13.2"), True),            # the publisher's record is a second opinion
    (None, ["1.0.0"], ("1.13.0", "1.13.2"), True),              # not known whose record it is
    ("GitHub_M", ["1.2"], ("1.13.0", "1.13.2"), True),          # jquery 1.7 and CVE-2020-11022: a version, not where the line begins
    ("GitHub_M", ["1.0.0", "1.2"], ("1.13.0", "1.13.2"), True),
    ("GitHub_M", [None], ("1.13.0", "1.13.2"), True),           # NVD names no line, and the record says that the version is affected
    ("GitHub_M", ["1.0.0"], ("2.0.0", "2.1.0"), True),          # OSV leaves the line out
    ("GitHub_M", ["1.0.0"], ("1.0.0", "1.4.0"), False),         # ws 5.2.3 and CVE-2021-32640: the line was fixed in this version
    ("GitHub_M", ["1.2"], ("1.1.0", "1.3.0"), False),
    ("GitHub_M", [None], ("0", "1.3.0"), False),
    ("acme", ["1.0.0"], ("1.0.0", "1.3.0"), True),              # tomcat-embed-core 9.0.41 and CVE-2021-25329
    ("GitHub_M", ["1.3.0"], ("1.0.0", "1.3.0"), True),          # postgresql 42.4 beside 42.2.27: NVD tells of a branch of its own
    ("GitHub_M", ["1.0.0", "1.4.0"], ("1.0.0", "1.4.0"), False),    # xwiki-platform 14.7-rc-1, which NVD lists beside a range up to it
    ("GitHub_M", [None], ("0", "0.9"), True)])                  # OSV has the end of an earlier line only
def test_a_range_of_nvd_yields_to_githubs_own_review_of_the_same_line(attach, publisher, nvds, osvs, is_candidate):
    learned = [ranged(f"GHSA-l{n}", f"CVE-2020-100{n}", f"{GROUP}:client", ("0", "0.5")) for n in range(3)]
    found = attach([*learned, ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:client", osvs)], [item(f"{GROUP}:client", "1.4.0")],
                   {f"{GROUP}:client": {"org/acme/net/Client.class"}},
                   [*(record(f"CVE-2020-100{n}", cpe("acme", "client", versionEndExcluding="0.5")) for n in range(3)),
                    record("CVE-2025-1001", *(cpe("acme", "client", **({"versionStartIncluding": start} if start else {}), versionEndExcluding="2.1.0")
                                              for start in nvds))],
                   cna=[cve5("CVE-2025-1001", affected("acme", "client", v(">= 1.0.0, < 2.1.0")), assigner=publisher)] if publisher else ())
    assert list(found.table) == (["CVE-2025-1001"] if is_candidate else [])
    assert found.summary["pairs_left_out"] == ({} if is_candidate else {"osv_range_differs": 1})


# ---- listed, and only counted ------------------------------------------------------------------------------------

GATEWAY = {f"{GROUP}:gate-server": (f"{GROUP}:gate-parent", "2.2.9"), f"{GROUP}:gate-parent": ("org.acme:build", "2.3"), "org.acme:build": None}


def test_a_cve_of_the_projects_parent_is_listed_with_what_was_delivered_of_the_project(attach):
    """spring-cloud-gateway-server 2.2.9 and CVE-2022-22947, which OSV gives to spring-cloud-gateway, a POM."""
    advisories = [ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:gate-parent", ("2.2.0", "2.2.10"), severity="CRITICAL"),
                  ranged("GHSA-2", "CVE-2025-1002", f"{GROUP}:gate-parent", ("0", "2.2.10")),
                  ranged("GHSA-3", "CVE-2025-1003", f"{GROUP}:gate-parent", ("0", "3.0"), versions=["2.2.9"], severity="LOW"),
                  ranged("GHSA-4", "CVE-2025-1004", f"{GROUP}:functions", ("2.0.0", "2.2.10"))]
    server, commons = item(f"{GROUP}:gate-server", "2.2.9"), item(f"{GROUP}:commons", "2.2.9")
    listings = {f"{GROUP}:gate-server": {"org/acme/net/gate/Route.class"}, f"{GROUP}:commons": {"org/acme/net/commons/Client.class"}}
    parents = {**GATEWAY, f"{GROUP}:commons": (f"{GROUP}:commons-parent", "2.2.9"), f"{GROUP}:commons-parent": ("org.acme:build", "2.3"),
               f"{GROUP}:functions": ("org.acme:build", "2.3")}
    packaging = {f"{GROUP}:gate-parent": "pom", f"{GROUP}:functions": "pom"}
    found = attach(advisories, [server, commons], listings, packaging=packaging, parents=parents, kev={"CVE-2025-1003": "2026-01-02"})
    assert found.table == {} and found.summary["pairs_left_out"] == {}
    [row] = found.rows
    assert row["packages"] == [{"name": f"{GROUP}:gate-parent", "jar": "pom", "why": unplaced.JAR_STATES["pom"]}]
    assert row["components"] == [{"purl": server["purl"], "name": server["name"], "version": "2.2.9", "same_project": True,
                                  "parents": [f"{GROUP}:gate-parent:2.2.9", "org.acme:build:2.3"]}]
    # The one known to be exploited first, whatever its severity.
    assert [(a["id"], a["severity"], a["kev_date_added"], a["versions"], a["delivered_versions"]) for a in row["advisories"]] == [
        ("CVE-2025-1003", "LOW", "2026-01-02", "< 3.0", ["2.2.9"]), ("CVE-2025-1001", "CRITICAL", None, ">= 2.2.0, < 2.2.10", ["2.2.9"])]
    # A range from the first version on covers every project of the group; spring-cloud-build is above all of its projects.
    assert found.counted == {"CVE-2025-1002": "range_from_the_first_version", "CVE-2025-1004": "another_project"}
    assert unplaced.counts(found.rows, found.only_counted) == {
        "rows": 1, "listed": 2, "known_exploited": 1, "not_listed": 2,
        "not_listed_because": {"another_project": 1, "range_from_the_first_version": 1}}

    # Without the POMs nothing tells which of the two it is of: both stay, after those that are certain.
    unsure = attach(advisories, [server, commons], listings, packaging=packaging, parents={})
    assert unsure.listed == {("gate-parent",): ["CVE-2025-1001", "CVE-2025-1003"], ("functions",): ["CVE-2025-1004"]}
    assert all(c["same_project"] is None for row in unsure.rows for c in row["components"]) and len(unsure.rows[0]["components"]) == 2
    half = attach(advisories, [server, commons], listings, packaging=packaging, parents={**GATEWAY, f"{GROUP}:functions": ("org.acme:build", "2.3")})
    assert [[p["name"] for p in row["packages"]] for row in half.rows] == [[f"{GROUP}:gate-parent"], [f"{GROUP}:functions"]]
    assert [c["name"] for c in half.rows[1]["components"]] == [commons["name"]]   # the server's parents were read, and lead elsewhere


def test_a_module_with_a_jar_is_only_counted_and_one_split_off_later_is_listed(attach):
    """reactor-netty 0.8.2 and CVE-2020-5404: given to reactor-netty-http, for versions before it had a jar."""
    advisories = [ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-http", ("0", "0.8.16")),
                  ranged("GHSA-2", "CVE-2025-1002", f"{GROUP}:net-quic", ("0.8.0", "1.2")),
                  ranged("GHSA-3", "CVE-2025-1003", f"{GROUP}:net-dns", ("0.8.0", "0.8.9")),
                  ranged("GHSA-4", "CVE-2025-1004", f"{GROUP}:net-http", ("0", "1.2")),
                  # Of the coordinate without a jar as well: it is where the jar is.
                  ranged("GHSA-5", "CVE-2025-1005", f"{GROUP}:net-dns", ("0.8.0", "0.8.9")),
                  ranged("GHSA-6", "CVE-2025-1005", f"{GROUP}:net-parent", ("0.8.0", "0.8.9"))]
    arguments = dict(advisories=advisories, items=[item(f"{GROUP}:net", "0.8.2")], listings={f"{GROUP}:net": {"org/acme/net/Server.class"}})
    jars = {f"{GROUP}:net-http": ["1.0", "1.1"], f"{GROUP}:net-quic": ["1.0"], f"{GROUP}:net-dns": ["0.8.2"],
            f"{GROUP}:net": ["0.8.2", "0.9", "1.0", "1.1"]}
    found = attach(**arguments, jars=jars, kev={"CVE-2025-1003": "2026-01-02"})
    assert found.listed == {("net-http",): ["CVE-2025-1001"]} and found.rows[0]["packages"][0]["jar"] == "split_off_later"
    assert found.counted == {"CVE-2025-1002": "no_jar_of_this_version", "CVE-2025-1003": "jar_not_delivered", "CVE-2025-1005": "jar_not_delivered",
                             "CVE-2025-1004": "range_from_the_first_version"}
    # Without the index nothing tells that it was split off, nor which have a jar.
    without = attach(**arguments)
    assert without.listed == {("net-dns", "net-parent"): ["CVE-2025-1003", "CVE-2025-1005"], ("net-quic",): ["CVE-2025-1002"]}
    assert {p["jar"] for row in without.rows for p in row["packages"]} == {"not_told"}
    assert without.counted == {"CVE-2025-1001": "range_from_the_first_version", "CVE-2025-1004": "range_from_the_first_version"}


def test_what_is_told_elsewhere_or_is_of_a_module_delivered_is_only_counted(attach):
    advisories = [ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:net-parent", ("1.0", "1.5")),
                  ranged("GHSA-2", "CVE-2025-1002", f"{GROUP}:net-parent", ("1.0", "1.5")),
                  ranged("GHSA-3", "CVE-2025-1003", f"{GROUP}:net-dns", ("1.0", "1.2")),
                  ranged("GHSA-4", "CVE-2025-1004", f"{GROUP}:net-parent", ("1.0", "1.5")),
                  ranged("GHSA-5", "CVE-2025-1005", f"{GROUP}:net-dns", ("1.0", "1.2"))]
    core, dns = item(f"{GROUP}:net", "1.1", ["GHSA-1"]), item(f"{GROUP}:net-dns", "1.4")
    found = attach(advisories, [core, dns], {f"{GROUP}:net": {"org/acme/net/Server.class"}, f"{GROUP}:net-dns": {"org/acme/net/Dns.class"}},
                   records=[record("CVE-2025-1004", cpe("acme", "net", versionEndExcluding="1.5"),
                                   description="The resolver of org.acme.net:net-quic before 1.5 loops."),
                            record("CVE-2025-1005", cpe("acme", "net", versionEndExcluding="1.2"),
                                   description="The resolver of org.acme.net:net-quic before 1.2 loops.")],
                   vulnerabilities={"GHSA-1": {"id": "GHSA-1", "aliases": ["CVE-2025-1001"]}}, packaging={f"{GROUP}:net-parent": "pom"})
    assert found.listed == {("net-parent",): ["CVE-2025-1002"]}
    assert found.rows[0]["advisories"][0]["delivered_versions"] == ["1.1", "1.4"]
    assert found.counted == {"CVE-2025-1001": "told_already", "CVE-2025-1003": "module_delivered", "CVE-2025-1004": "names_another_module",
                             "CVE-2025-1005": "module_delivered"}


def test_of_the_reasons_of_several_modules_the_first_is_told_whatever_their_order(attach):
    found = attach([ranged(f"GHSA-{one}", "CVE-2025-1001", f"{GROUP}:{one}-jdk18on", ("0", "1.79")) for one in ("aprov", "bprov")],
                   [item(f"{GROUP}:{one}-jdk15on", "1.68") for one in ("aprov", "bprov")],
                   {f"{GROUP}:{one}-jdk15on": {"org/acme/net/Cipher.class"} for one in ("aprov", "bprov")},
                   [record("CVE-2025-1001", cpe("acme", "prov", versionEndExcluding="1.79"), description="KyberEngineSpi.init() in Acme before 1.79 loops.")],
                   cna=[cve5("CVE-2025-1001", affected("Acme", "Mail", v("1.0", lessThan="1.79", versionType="maven")), affected(
                       "Acme", "Provider", v("1.68", "unaffected"), packageName=f"{GROUP}:bprov-jdk15on", **MAVEN_CENTRAL))])
    assert found.table == {} and found.counted == {"CVE-2025-1001": "version_not_affected"}


@pytest.mark.parametrize("reason, name, jar, more", [
    ("module_delivered", "net-parent", "pom", {"of_the_module_delivered": True}),
    ("jar_not_delivered", "net", "jar", {"jars": {f"{GROUP}:net": ["1.5"], f"{GROUP}:net-core": ["1.5"]},
                                                "entries": {f"{GROUP}:net": frozenset({"META-INF/MANIFEST.MF"})}}),
    ("no_jar_of_this_version", "net-http", "other_versions_only", {"jars": {f"{GROUP}:net-http": ["2.0"], f"{GROUP}:net-core": ["1.5"]}}),
    ("another_project", "net-parent", "pom", {"parents": {f"{GROUP}:net-core": None, f"{GROUP}:net-parent": None}}),
    ("another_project", "net-parent", "pom", {"parents": {
        f"{GROUP}:net-core": (f"{GROUP}:core-parent", "1.5"), f"{GROUP}:core-parent": None, f"{GROUP}:net-parent": None}}),
    ("version_not_affected", "net-parent", "pom", {"cna": [cve5("CVE-2025-1001", affected(
        "Acme", "Net", v("1.5", "unaffected"), v("2.0", lessThan="3.0", versionType="maven"), default="unaffected",
        packageName=f"{GROUP}:net-core", **MAVEN_CENTRAL))]})])
def test_what_a_cpe_of_the_component_leads_to_is_listed_where_the_rest_is_only_counted(attach, reason, name, jar, more):
    """A CPE learned for a component vouches for the project. Up to 1.18.1 such a CVE was a candidate for its main module."""
    advisories = [*(ranged(f"GHSA-l{n}", f"CVE-2020-100{n}", f"{GROUP}:net-core", ("0", "0.5")) for n in range(3)),
                  ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:{name}", ("1.0", "3.0"), versions=["1.5"])]
    items, more = [item(f"{GROUP}:net-core", "1.5")], dict(more)
    if more.pop("of_the_module_delivered", False):
        advisories.append(ranged("GHSA-2", "CVE-2025-1001", f"{GROUP}:net-dns", ("1.0", "1.2")))
        items.append(item(f"{GROUP}:net-dns", "1.4"))
    learned = [record(f"CVE-2020-100{n}", cpe("acme", "net", versionEndExcluding="0.5")) for n in range(3)]

    def of(product):
        return attach(advisories, items, {f"{GROUP}:net-core": {"org/acme/net/Server.class"}},
                      [*learned, record("CVE-2025-1001", cpe("acme", product, versionEndExcluding="3.0"))],
                      packaging={f"{GROUP}:{name}": {"other_versions_only": None}.get(jar, jar)}, **more)
    linked = of("net")
    assert linked.table == {} and linked.listed == {(name,): ["CVE-2025-1001"]} and linked.counted == {}
    [row] = linked.rows
    assert row["packages"][0]["jar"] == jar and [c["name"] for c in row["components"]] == [f"{GROUP}:net-core"]
    if reason == "another_project" and "core-parent" not in str(more):   # neither POM states a parent: nothing is told
        assert of("other").listed == {(name,): ["CVE-2025-1001"]}
    else:
        assert of("other").listed == {} and of("other").counted == {"CVE-2025-1001": reason}


def test_a_group_that_only_collects_packages_has_nothing_split_off(attach):
    """org.webjars.npm has jquery and ieee754: that a range of the one covers a version of the other says nothing."""
    advisories = [ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:query", ("0", "1.6.3"))]
    jars = {f"{GROUP}:query": ["1.7.2", "1.8.2", "2.0"], f"{GROUP}:float": ["1.1.8", "1.2.1", "2.0"], f"{GROUP}:query-ui": ["1.2.1", "1.7.2", "1.8.2", "2.0"],
            f"{GROUP}:query_2.13": ["1.2.1"]}
    for name, listed in (("float", {}), ("query-ui", {("query",): ["CVE-2025-1001"]}), ("query_2.13", {("query",): ["CVE-2025-1001"]})):
        found = attach(advisories, [item(f"{GROUP}:{name}", "1.2.1")], {f"{GROUP}:{name}": {"org/acme/Float.class"}}, jars=jars)
        assert found.table == {} and found.listed == listed, name
        assert found.counted == ({} if listed else {"CVE-2025-1001": "another_project"}), name
    # The parent POMs outweigh the versions: tika had a jar of its own in two versions only.
    parents = {f"{GROUP}:float": (f"{GROUP}:query", "1.2.1"), f"{GROUP}:query": None}
    found = attach(advisories, [item(f"{GROUP}:float", "1.2.1")], {f"{GROUP}:float": {"org/acme/Float.class"}}, jars=jars, parents=parents)
    assert found.listed == {("query",): ["CVE-2025-1001"]} and found.counted == {}


@pytest.mark.parametrize("theirs, own, together", [
    (["1.0", "1.1"], ["0.8", "1.0", "1.1", "1.2"], True), (["1.0", "1.1"], ["0.8", "1.0"], False),
    # Only the first five count, by their order: the module may have been renamed since.
    (["1.0", "1.10", "1.2", "1.3", "1.4", "1.5"], ["1.0", "1.2", "1.3", "1.4", "1.5"], True),
    (["1.0", "1.10", "1.2", "1.3", "1.4"], ["1.0", "1.2", "1.3", "1.4"], False),
    # Those before the version delivered tell nothing (flink-runtime was flink-runtime_2.11 for a while), nor does it itself.
    (["0.1", "0.8", "1.0"], ["0.8", "1.0"], True), (["0.1", "0.8"], ["0.1", "0.8"], False), ([], ["0.8"], False)])
def test_what_was_split_off_is_released_with_the_module(theirs, own, together):
    assert unplaced.is_released_with(theirs, own, "0.8") is together


def told(*intervals, listed=()):
    return SimpleNamespace(intervals=list(intervals), listed=frozenset(listed))


@pytest.mark.parametrize("record_, version, about", [
    (told(("2.0", "2.5", False)), "2.1", True), (told(("0", "2.5", False)), "2.1", False),
    (told(("0", "2.5", False), listed=["2.1"]), "2.1", True), (told(("1.0", "2.5", False)), "2.1", False),
    # The range of the version's line does not cover it, and the one that does names no line.
    (told(("0", "2.5", False), ("2.6", "2.9", False)), "2.1", False)])
def test_an_advisory_is_about_a_line_when_it_lists_the_version_or_begins_there(record_, version, about):
    assert unplaced.is_about_line(record_, version, nvd._same_line) is about


@pytest.mark.parametrize("record_, versions, split", [
    (told(("0", "0.9", False)), ["1.0", "1.1"], True), (told(("0", "1.1", False)), ["1.0", "1.1"], False),
    (told(("0", "0.9", False), ("1.0", "1.2", False)), ["1.0"], True), (told(listed=["0.8"]), ["1.0"], False)])
def test_a_coordinate_was_split_off_when_the_range_holds_none_of_its_versions(record_, versions, split):
    assert unplaced.is_split_off(record_, "0.8", versions) is split


@pytest.mark.parametrize("poms, is_read, same", [
    ({"a:server": ("a:parent", "1"), "a:parent": None}, True, True),
    # The coordinate itself, of a line of its own.
    ({"a:server": ("a:parent", "6"), "a:parent": None}, True, False), ({"a:server": ("a:parent", "6"), "a:parent": None}, False, None),
    ({"a:server": ("a:parent", "1.0.3"), "a:parent": None}, True, True),
    # The same parent directly above both, or further up only.
    ({"a:server": ("a:both", "1"), "a:parent": ("a:both", "1"), "a:both": None}, True, True),
    # A parent with a version of its own is that of a groupId's unrelated projects.
    ({"a:server": ("a:both", "6"), "a:parent": ("a:both", "6"), "a:both": None}, True, False),
    ({"a:server": ("a:both", "6"), "a:parent": ("a:both", "6")}, True, None),
    ({"a:server": ("a:mine", "1"), "a:mine": ("a:build", "1"), "a:parent": ("a:build", "1"), "a:build": None}, True, False),
    ({"a:server": ("a:mine", "1"), "a:mine": None}, True, None), ({"a:server": ("a:mine", "1"), "a:mine": None, "a:parent": None}, True, False), ({"a:server": ("a:mine", "1"), "a:mine": None, "a:parent": None}, False, None),
    ({"a:server": ("a:mine", "1")}, True, None), ({"a:server": None, "a:parent": None}, True, None), ({}, True, None)])
def test_the_parent_poms_tell_whether_a_module_is_of_the_project(poms, is_read, same):
    assert unplaced.compared(("a:server", "1"), "a:parent", lambda name, version: poms.get(name, False), is_read, nvd._same_line).is_same is same


def test_the_parents_are_unknown_without_a_pom_and_none_where_it_states_none():
    assert unplaced.compared(("a:server", "1"), "a:parent", lambda name, version: False, True, nvd._same_line).parents is None
    assert unplaced.compared(("a:server", "1"), "a:parent", lambda name, version: None, True, nvd._same_line).parents == []


def test_a_loop_of_parents_ends():
    poms = {"a:server": ("a:one", "1"), "a:one": ("a:two", "1"), "a:two": ("a:one", "1")}
    assert unplaced.compared(("a:server", "1"), "a:parent", lambda name, version: poms.get(name, False), True, nvd._same_line).parents == ["a:one:1", "a:two:1"]


def test_every_reason_and_state_is_put_into_words():
    assert set(unplaced.JAR_SHORT) == set(unplaced.JAR_STATES)
    assert json.dumps(unplaced.NOT_LISTED)


# ---- a scan ------------------------------------------------------------------------------------------------------

def gate_scan(tmp_path, monkeypatch, *more):
    """A local scan of a delivery with gate-server 2.2.9 and ``more`` advisories: (its directory, the result)."""
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    db = LocalDb(tmp_path / "db")
    db.sync(["osv-maven", "nvd", "kev"], log=lambda m: None, fetcher=fetcher(ScriptedTransport({
        "/Maven/all.zip": osv_zip(ranged("GHSA-1", "CVE-2025-1001", f"{GROUP}:gate-parent", ("2.2.0", "2.2.10"), severity="CRITICAL"),
                                  ranged("GHSA-2", "CVE-2025-1002", f"{GROUP}:gate-parent", ("0", "2.2.10")), *more),
        **feed_routes(f"nvdcve-2.0-{YEAR}", record("CVE-2020-0001", cpe("some", "thing"))),
        "known_exploited": {"dateReleased": "2026-10-28T17:00:00.000Z",
                            "vulnerabilities": [{"cveID": "CVE-2025-1001", "dateAdded": "2026-02-03"}]}})))
    delivered = tmp_path / "gate-server-2.2.9.jar"
    delivered.write_bytes(make_jar(GROUP, "gate-server", "2.2.9", {"org/acme/net/gate/Route.class": b"\xca\xfe\xba\xbe"}))
    result = scan([delivered], Net(cache_dir=tmp_path / "cache", offline=True), Options(lookup="local", scan_js=False), log=lambda m: None,
                  db=LocalDb.open(tmp_path / "db"))
    write_all(result, tmp_path / "out")
    return tmp_path / "out", result


def test_what_nothing_places_is_told_of_in_every_output_and_counts_nowhere(tmp_path, monkeypatch):
    out, result = gate_scan(tmp_path, monkeypatch, ranged("GHSA-3", "CVE-2025-1003", f"{GROUP}:gate-parent", ("2.2.0", "2.2.10"), severity="LOW"))
    assert result["vulnerabilities"] == result["candidates"] == {} and result["summary"]["vulnerabilities"]["total"] == 0
    assert result["summary"]["candidates"]["unplaced_advisories"] == {
        "rows": 1, "listed": 2, "known_exploited": 1, "not_listed": 1, "not_listed_because": {"range_from_the_first_version": 1}}
    # Known to be exploited by the catalog, which a scan without a finding has no other use for.
    [row] = json.loads((out / "binwitness.json").read_text("utf-8"))["unplaced_advisories"]
    assert [(a["id"], a["kev_date_added"]) for a in row["advisories"]] == [("CVE-2025-1001", "2026-02-03"), ("CVE-2025-1003", None)]
    assert result["unplaced_advisories_not_listed"] == [{
        "id": "CVE-2025-1002", "packages": [f"{GROUP}:gate-parent"], "version": "2.2.9", "reason": "range_from_the_first_version",
        "components": [f"pkg:maven/{GROUP}/gate-server@2.2.9"]}]
    [line] = [line for line in render_summary(result).splitlines() if line.startswith("not placed")]
    assert line == ("not placed   2 advisories on projects that the delivery holds modules of, where nothing tells which module has the flaw; "
                    f"neither findings nor candidates: {GROUP}:gate-parent: CVE-2025-1001 (known to be exploited), CVE-2025-1003 "
                    "(unplaced_advisories in binwitness.json); 1 other only counted, each with the reason (unplaced_advisories_not_listed there)")

    written = report.write(result, out, out).read_text("utf-8")
    assert "2 CVEs are attributed to a project that, going by the groupId, the delivery may hold modules of" in written
    assert "CVE-2025-1001 (critical, known to be exploited); CVE-2025-1003 (low)" in written
    assert f"{GROUP}:gate-server 2.2.9</code> (not known whether it is of that project)" in written

    service = Service(Config(results=tmp_path / "results", lookup="local"), net=Net(cache_dir=tmp_path / "c", offline=True))
    scan_id = service.open_result(str(out))["scan_id"]
    assert service.overview(scan_id)["candidates"]["unplaced_advisories"]["listed"] == 2

    def told_of(**asked):
        return [a["id"] for row in service.list_candidates(scan_id, **asked).get("unplaced_advisories", ()) for a in row["advisories"]]
    assert told_of() == told_of(text="gate-server") == told_of(text="GATE-parent") == ["CVE-2025-1001", "CVE-2025-1003"]
    assert told_of(min_severity="high") == ["CVE-2025-1001"] and told_of(text="cve-2025-1003") == ["CVE-2025-1003"]
    assert told_of(text="nothing") == told_of(offset=1) == []
    assert "neither findings nor candidates" in service.list_candidates(scan_id)["unplaced_advisories_mean"]
    with pytest.raises(Refused, match="nothing tells which part of the project has the flaw; list_candidates"):
        service.get_candidate(scan_id, "CVE-2025-1001")


def test_they_stand_beside_the_candidates_where_there_are_some(tmp_path, monkeypatch):
    out, result = gate_scan(tmp_path, monkeypatch, ranged("GHSA-4", "CVE-2025-1004", f"{GROUP}:gate-server-jdk18on", ("2.2.0", "2.2.10")))
    assert list(result["candidates"]) == ["CVE-2025-1004"]
    # Neither NVD nor a CNA's record is here, so that it is not told as one that its CNA published.
    found = result["summary"]["candidates"]
    assert (result["candidates"]["CVE-2025-1004"]["record_from"], found["records_from_cna"], found["records_from_osv"]) == ("osv", 0, 1)
    assert "CNAs published" not in render_summary(result)
    written = report.write(result, out, out).read_text("utf-8")
    assert "1 CVE record " in written and "1 CVE is attributed to a project that, going by the groupId, the delivery may hold modules of" in written
    assert f"{GROUP}:gate-parent</code> (not known whether it has a jar)" in written
    assert "nothing was told" not in render_summary(result)
    result["summary"]["candidates"]["pairs_not_told_because"] = {"failed": 1, "offline": 2}
    [line] = [line.strip() for line in render_summary(result).splitlines() if "nothing was told" in line]
    assert line == ("of 3 more pairs of an advisory and a component nothing was told, since the advisory is about another module of the project: "
                    "the service did not answer (1); not in the cache, and the scan was offline (2)")


def test_a_summary_says_so_when_all_of_them_are_only_counted(tmp_path, monkeypatch):
    out, result = gate_scan(tmp_path, monkeypatch)
    result["unplaced_advisories"] = []
    result["summary"]["candidates"]["unplaced_advisories"] = unplaced.counts([], result["unplaced_advisories_not_listed"])
    [line] = [line for line in render_summary(result).splitlines() if line.startswith("not placed")]
    assert line == ("not placed   no advisory to look at; 1 on other modules of what was delivered only counted, each with the reason "
                    "(unplaced_advisories_not_listed in binwitness.json)")
    assert "delivery holds modules of" not in report.write(result, out, out).read_text("utf-8")
    # A result from before 1.19 has none of it.
    del result["unplaced_advisories"], result["summary"]["candidates"]["unplaced_advisories"]
    assert "not placed" not in render_summary(result) and report.write(result, out, out)


def test_the_basis_of_a_candidate_whose_ranges_differ_is_in_the_csv_file(tmp_path, monkeypatch):
    out, result = gate_scan(tmp_path, monkeypatch)
    purl = f"pkg:maven/{GROUP}/gate-server@2.2.9"
    pair = {"cpe": "acme:gate", "versions": ">= 2.0", "conditional": False, "basis": "ranges_differ", "single_cve_link": False, "versions_from": "nvd",
            "below_listed_lines": False, "cna_product": "", "osv_versions": ">= 2.2.10", "cna_versions": ">= 2.1"}
    unread = {**pair, "cpe": "", "basis": "sibling", "sibling": "unknown", "attributed_to": [f"{GROUP}:gate-web"], "versions_from": "osv",
              "sibling_evidence": "fixed_classes_only", "osv_versions": "", "cna_versions": ""}
    entry = {"id": "", "status": "Analyzed", "published": "2025-01-01", "modified": None, "disputed": False, "description": "A flaw.",
             "severity": "HIGH", "cvss_score": 7.5, "cvss_vector": "", "cvss_source": "", "cwe": [], "kev_date_added": None, "references": [], "fix_refs": [], "url": "https://example.org/"}
    result["candidates"] = {ident: {**entry, "id": ident, "affects": {purl: one}} for ident, one in (("CVE-2025-1", pair), ("CVE-2025-2", unread))}
    write_all(result, out)
    first, second = csv.DictReader((out / "candidates.csv").open(encoding="utf-8-sig"))
    assert first["reached by"] == "learned link; NVD's versions hold this one, and those of OSV's advisory for the package do not"
    assert (first["versions in OSV's advisory for the package"], first["versions in the CNA's record"]) == (">= 2.2.10", ">= 2.1")
    assert second["reached by"] == (f"OSV attributes the CVE to {GROUP}:gate-web, and this jar holds classes the fix changed; that module's own were "
                                    "not read, to compare them")
    assert _reached_text(unread | {"sibling_evidence": "fixed_classes_not_in_sibling"}) == (
        f"OSV attributes the CVE to {GROUP}:gate-web, and this jar holds classes the fix changed, while that module's own jar holds none of them")
    assert (first["other module's own classes not read"], second["other module's own classes not read"]) == ("", "yes")
    # Columns are added at the end only.
    assert list(first)[-4:] == ["corroborated", "other module's own classes not read", "versions in OSV's advisory for the package",
                                "versions in the CNA's record"]
