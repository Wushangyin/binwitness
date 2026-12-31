"""NVD candidates: the feed reader, CPE matching, syncing the nvd dataset, learning which CPE names a package,
and how candidates reach a scan, its files and the MCP tools. All records are made up here."""
import csv
import gzip
import hashlib
import io
import json
import re
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from binwitness import cna, fixes, localdb, nvd, output
from binwitness.cli import main
from binwitness.crosscheck import crosscheck, load_other
from binwitness.localdb import LocalDb
from binwitness.mcp_server import Config, Refused, Service, candidate_judging
from binwitness.net import Net, NetError
from binwitness.nvd import Match, matches, split_cpe
from binwitness.output import render_summary, write_all
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, Served
from test_localdb import fetcher, never, opener, osv_zip
from test_scan import delivery, routes  # noqa: F401 (delivery is a fixture)

NOW = datetime.now(timezone.utc)
YEAR = NOW.year
# Within the days the modified feed covers, so that the next sync reads that feed rather than every year's.
RECENT = (NOW - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000")
LATER = NOW.strftime("%Y-%m-%dT%H:%M:%S.000")


def cpe(vendor, product, version="*", target="*", vulnerable=True, part="a", **bounds):
    return {"vulnerable": vulnerable, "criteria": f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:{target}:*:*",
            **bounds}


def record(ident, *entries, status="Analyzed", platform=None, disputed=False, severity="HIGH",
           modified=RECENT, description=None):
    nodes = [{"operator": "OR", "negate": False, "cpeMatch": list(entries)}]
    if platform:
        nodes.append({"operator": "OR", "negate": False, "cpeMatch": [platform]})
    return {"id": ident, "vulnStatus": status, "published": "2025-06-01T00:00:00.000", "lastModified": modified,
            "cveTags": [{"sourceIdentifier": "cve@example.org", "tags": ["disputed"]}] if disputed else [],
            "descriptions": [{"lang": "en", "value": description or f"A flaw in {ident}."}],
            "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                                           "cvssData": {"version": "3.1", "baseScore": 7.5, "baseSeverity": severity,
                                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]},
            "weaknesses": [{"source": "nvd@nist.gov", "description": [{"lang": "en", "value": "CWE-502"}]}],
            "references": [{"url": f"https://example.org/{ident}"}, {"url": f"https://example.org/{ident}"}],
            "configurations": [{"operator": "AND" if platform else None, "nodes": nodes}] if entries else []}


def feed_text(*records):
    """As NVD publishes them: pretty-printed, with the array after a header."""
    return json.dumps({"resultsPerPage": len(records), "format": "NVD_CVE", "version": "2.0",
                       "timestamp": "2026-10-01T00:00:00.000",
                       "vulnerabilities": [{"cve": r} for r in records]}, indent=2)


def feed_routes(name, *records, digest=None):
    text = feed_text(*records).encode()
    meta = (f"lastModifiedDate:2026-10-01T03:00:01-04:00\r\nsize:{len(text)}\r\n"
            f"sha256:{digest or hashlib.sha256(text).hexdigest().upper()}\r\n")
    return {f"/{name}.meta": meta.encode(), f"/{name}.json.gz": Served(gzip.compress(text))}


def osv(osv_id, cve, name, ecosystem="Maven", withdrawn=None):
    entry = {"id": osv_id, "modified": "2026-01-01T00:00:00Z", "aliases": [cve],
             "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.5"}]}]}]}
    return {**entry, "withdrawn": withdrawn} if withdrawn else entry


# org.example:lib's own advisories carry example:lib in NVD; a product that bundles it (example:appliance)
# carries two of them as well, but mostly the CVEs of other projects.
OSV_RECORDS = [osv("GHSA-l1", "CVE-2024-0011", "org.example:lib"), osv("GHSA-l2", "CVE-2024-0012", "org.example:lib"),
               osv("GHSA-l3", "CVE-2024-0013", "org.example:lib"),
               osv("GHSA-o1", "CVE-2024-0101", "org.other:thing"), osv("GHSA-o2", "CVE-2024-0102", "org.other:thing"),
               osv("GHSA-o3", "CVE-2024-0103", "org.third:gadget"),
               osv("GHSA-s1", "CVE-2024-0301", "org.lonely:solo"),
               osv("GHSA-gone", "CVE-2024-0401", "org.lonely:solo", withdrawn="2026-01-02T00:00:00Z")]
NVD_RECORDS = [
    record("CVE-2024-0011", cpe("example", "lib", versionEndExcluding="0.5"), cpe("example", "appliance")),
    record("CVE-2024-0012", cpe("example", "lib", versionEndExcluding="0.5"), cpe("example", "appliance")),
    record("CVE-2024-0013", cpe("example", "lib", versionEndExcluding="0.5")),
    record("CVE-2024-0101", cpe("example", "appliance")), record("CVE-2024-0102", cpe("example", "appliance")),
    record("CVE-2024-0103", cpe("example", "appliance")),
    record("CVE-2024-0301", cpe("lonely", "solo")),
    # Unattributed: the candidates, and the records that must not become one.
    record("CVE-2023-0001", cpe("example", "lib", versionEndExcluding="1.1")),  # an online finding of the scan
    record("CVE-2025-0004", cpe("example", "lib", versionEndExcluding="2.0"), severity="CRITICAL"),
    record("CVE-2025-0005", cpe("example", "lib", "0.9")),
    record("CVE-2025-0006", cpe("example", "lib", target="node.js")),
    record("CVE-2025-0007", cpe("example", "lib"), platform=cpe("example", "os", part="o", vulnerable=False)),
    record("CVE-2025-0008", cpe("example", "lib", versionStartIncluding="1.0", versionEndIncluding="1.0"),
           disputed=True, severity="LOW"),
    record("CVE-2025-0009", cpe("example", "lib"), status="Rejected"),
    record("CVE-2025-0010", status="Awaiting Analysis"),
    record("CVE-2025-0011", status="Received"),
    record("CVE-2025-0201", cpe("example", "appliance", versionEndExcluding="5.0")),
    record("CVE-2025-0302", cpe("lonely", "solo", versionEndExcluding="3.0")),
    record("CVE-2025-0402", cpe("lonely", "solo", versionEndExcluding="3.0"),
           description="Solo before 3.0 lets a request through."),
]


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)  # one yearly feed
    db = LocalDb(tmp_path / "db")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*OSV_RECORDS),
                                   **feed_routes(f"nvdcve-2.0-{YEAR}", *NVD_RECORDS)})
    outcomes = db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    assert outcomes == {"osv-maven": f"downloaded {len(OSV_RECORDS)} records",
                        "nvd": f"downloaded {len(NVD_RECORDS) - 3} records with a CPE"}
    return LocalDb.open(tmp_path / "db")


def item(name, version="1.0", vulnerabilities=()):
    return {"ecosystem": "maven", "name": name, "version": version, "purl": f"pkg:maven/{name.replace(':', '/')}@{version}",
            "vulnerabilities": list(vulnerabilities)}


# A project (org.acme.web) with a subproject (org.acme.web.embed), an all-in-one jar (web-all), a module without
# CVEs of its own (web-socks), and a product that bundles it under its own release numbers (bundler:suite).
FAMILY_OSV = [osv("GHSA-w1", "CVE-2024-1001", "org.acme.web:web-core"), osv("GHSA-w2", "CVE-2024-1002", "org.acme.web:web-core"),
              osv("GHSA-w3", "CVE-2024-1003", "org.acme.web:web-core"),
              osv("GHSA-a1", "CVE-2024-1001", "org.acme.web:web-all"), osv("GHSA-a2", "CVE-2024-1002", "org.acme.web:web-all"),
              osv("GHSA-e3", "CVE-2024-1003", "org.acme.web.embed:web-embed")]
SUITE = cpe("bundler", "suite", versionStartIncluding="10.0", versionEndExcluding="10.5")
FAMILY_NVD = [
    *[record(f"CVE-2024-100{n}", cpe("acme", "web", versionEndExcluding="0.5"), SUITE) for n in (1, 2, 3)],
    record("CVE-2023-1201", cpe("acme", "proxy"), description="Acme Proxy mishandles headers, a variant of CVE-2025-1305."),
    record("CVE-2025-1301", cpe("acme", "web", versionEndExcluding="2.0"),
           description="In org.acme.web:web-socks before 2.0, SocksHandshakeDecoder reads past the buffer."),
    record("CVE-2025-1302", cpe("acme", "web", versionEndExcluding="2.0"), description="A copy of CVE-2023-1201 in Acme Web."),
    record("CVE-2025-1303", cpe("acme", "web", versionEndExcluding="2.0"), description="The Go client of Acme Web leaks tokens."),
    record("CVE-2025-1304", cpe("acme", "web", versionEndExcluding="2.0"),
           description="UrlFileNameViewController and CertPinner in Acme Web resolve any path."),
    record("CVE-2025-1305", cpe("acme", "web", versionEndExcluding="2.0"), description="Acme Web before 2.0 drops a header."),
]
FAMILY_ITEMS = [item("org.acme.web:web-core", vulnerabilities=["GHSA-f"]), item("org.acme.web:web-all"),
                item("org.acme.web.embed:web-embed"), item("org.acme.web:web-socks")]
FAMILY_FINDINGS = {"GHSA-f": {"aliases": ["CVE-2023-1201"]}}


class Listings:
    """The class entries of each package's jar; a package without any stands for a jar whose entries are unknown."""

    def __init__(self, entries):
        self.entries = entries

    def of(self, found):
        return self.entries.get(found["name"])

    def has_class(self, name):
        return any(e.rsplit("/", 1)[-1] == f"{name}.class" for entries in self.entries.values() for e in entries)


FAMILY_LISTINGS = Listings({
    "org.acme.web:web-core": {"org/acme/web/core/Server.class"},
    "org.acme.web:web-all": {"org/acme/web/core/Server.class", "org/acme/web/socks/SocksHandshakeDecoder.class",
                             "org/acme/web/servlet/UrlFilenameViewController.class", "org/acme/web/tls/CertPinner.class"},
    "org.acme.web:web-socks": {"org/acme/web/socks/SocksHandshakeDecoder.class"},
})


@pytest.fixture
def family_world(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    db = LocalDb(tmp_path / "family")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*FAMILY_OSV),
                                   **feed_routes(f"nvdcve-2.0-{YEAR}", *FAMILY_NVD)})
    db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    return LocalDb.open(tmp_path / "family")


# ---- feed and CPE ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("chunk", [1, 7, 64, 1 << 20])
def test_feed_items_decodes_a_pretty_printed_feed_entry_by_entry(chunk):
    text = feed_text(*NVD_RECORDS).encode()
    stream = io.BytesIO(text)
    assert [r["id"] for r in nvd.feed_items(stream, chunk)] == [r["id"] for r in NVD_RECORDS]
    assert stream.tell() == len(text)  # read to the end, for the digest
    assert not stream.closed  # the caller's stream, which takes the digest, stays usable


def test_feed_items_refuses_what_is_not_a_whole_feed():
    text = feed_text(*NVD_RECORDS)
    with pytest.raises(ValueError, match="ends inside an entry"):
        list(nvd.feed_items(io.BytesIO(text[:len(text) // 2].encode()), 64))
    with pytest.raises(ValueError, match="no vulnerabilities array"):
        list(nvd.feed_items(io.BytesIO(b'{"format": "NVD_CVE", "items": []}'), 8))


def test_split_cpe_unescapes_the_fields():
    fields = split_cpe(r"cpe:2.3:a:oracle:mysql_connector\/j:8.0.0:*:*:*:*:*:*:*")
    assert fields[3:6] == ["oracle", "mysql_connector/j", "8.0.0"] and len(fields) == 13


@pytest.mark.parametrize("match, version, covered, described", [
    (Match("v", "p", "*", "*", "*", end_excluding="2.0"), "1.9", True, "< 2.0"),
    (Match("v", "p", "*", "*", "*", end_excluding="2.0"), "2.0", False, "< 2.0"),
    (Match("v", "p", "*", "*", "*", start_including="1.0", end_including="1.4"), "1.4", True, ">= 1.0, <= 1.4"),
    (Match("v", "p", "*", "*", "*", start_excluding="1.0"), "1.0", False, "> 1.0"),
    (Match("v", "p", "1.2", "*", "*"), "1.2", True, "1.2"),
    (Match("v", "p", "1.2", "beta1", "*"), "1.2-beta1", True, "1.2 beta1"),
    (Match("v", "p", "-", "*", "*"), "1.2", False, "-"),
    (Match("v", "p", "*", "*", "node.js"), "1.2", False, "all versions (node.js)"),
    (Match("v", "p", "*", "*", "java"), "1.2", True, "all versions (java)"),
])
def test_cpe_match_covers_versions(match, version, covered, described):
    assert match.covers("maven", version) is covered
    assert match.describe() == described


def test_matches_keeps_vulnerable_applications_and_marks_platform_configurations():
    found = matches(record("CVE-1", cpe("v", "app"), cpe("v", "firmware", part="o"),
                           platform=cpe("v", "os", part="o", vulnerable=False)))
    assert [(m.cpe, m.conditional) for m in found] == [("v:app", True)]
    assert [m.cpe for m in matches(record("CVE-2", cpe("v", "app"), cpe("v", "app"), cpe("v", "lib")))] == ["v:app", "v:lib"]


def test_project_of_a_package():
    assert nvd.project("maven", "org.example:lib") == "org.example:"
    assert nvd.project("npm", "@scope/name") == "@scope/"
    assert nvd.project("npm", "left-pad") == "left-pad"
    assert nvd.family("maven", "org.acme.web.embed:web-embed") == nvd.family("maven", "org.acme.web:web-core") == \
        "org.acme.web:"
    assert nvd.family("maven", "org.example:lib") == "org.example:" and nvd.family("npm", "@scope/name") == "@scope/"


def interval(end, start="0"):
    return [(start, end, False)]


@pytest.mark.parametrize("intervals, listed, found, meet", [
    # The same fix, however each side spells it.
    (interval("4.1.125.Final"), set(), [Match("v", "p", "*", "*", "*", end_excluding="4.1.125")], True),
    (interval("2.0"), set(), [Match("v", "p", "*", "*", "*", start_including="1.5", end_excluding="2.5")], True),
    ([], {"1.2", "1.3"}, [Match("v", "p", "1.3", "*", "*")], True),
    (interval("1.4", start="1.0"), set(), [Match("v", "p", "*", "*", "*")], True),  # NVD gives every version
    # A product that bundles the package numbers its own releases.
    (interval("2.0"), set(), [Match("v", "p", "*", "*", "*", start_including="10.0", end_excluding="10.5")], False),
    (interval("2.0"), set(), [Match("v", "p", "*", "*", "*", end_excluding="12.2.0.1.22")], False),
    # Two ranges open at the bottom with different fixes share only the early versions every range covers.
    (interval("2.0"), set(), [Match("v", "p", "*", "*", "*", end_excluding="3.1")], False),
    (interval("2.0"), set(), [Match("v", "p", "-", "*", "*")], None),
    ([], set(), [Match("v", "p", "*", "*", "*", end_excluding="2.0")], None),
])
def test_ranges_meet(intervals, listed, found, meet):
    assert nvd.ranges_meet("maven", intervals, listed, found) is meet


def test_naming_reads_the_modules_classes_languages_and_cves_a_record_names():
    text = ("In org.acme.web:web-socks before 2.0, SocksHandshakeDecoder and org.acme.web.socks.Frame let a peer read "
            "memory; CertPinner and WebFlux are not affected. The C client is affected as well, as in CVE-2024-9999.")
    facts = nvd.Naming.of({"id": "CVE-2025-0001", "description": text}, is_class={"CertPinner"}.__contains__)
    assert facts.modules == ("org.acme.web:web-socks",)
    # A two-word name is a class only when some jar at hand has one by that name: WebFlux could be a product.
    assert facts.classes == ("org.acme.web.socks.Frame", "SocksHandshakeDecoder", "CertPinner")
    assert "CertPinner" not in nvd.Naming.of({"description": text}).classes
    assert facts.languages == ("C",) and facts.cves == {"CVE-2024-9999"}
    assert facts.modules_of("maven", "org.acme.web:") == {"org.acme.web:web-socks"}
    assert facts.modules_of("maven", "org.example:") == set()


def test_a_build_named_without_its_group_is_read_as_its_module():
    assert [nvd.module_of(a) for a in ("acpkix-jdk18on", "acpkix-fips", "acprov-jdk15to18", "acprov-lts8on",
                                       "acprov-ext-jdk15on", "acmail-jdk14", "web-core")] == \
        ["acpkix", "acpkix", "acprov", "acprov", "acprov-ext", "acmail", "web-core"]
    facts = nvd.Naming.of({"description": "Acme Crypto FIPS before acpkix-fips 1.0.12 (1.0.X series), like the "
                                          "x-forwarded-for header and org.acme.crypto:acmail-jdk14, is affected."})
    # A word without a build (x-forwarded-for) is not a module; a coordinate is one already.
    assert facts.builds == ("acpkix-fips",) and facts.modules == ("org.acme.crypto:acmail-jdk14",)
    # The folder a source file is in is most often named like the module.
    folder = nvd.Naming.of({"description": "This affects XpathUtils of the file sdk/acme-android-core/src/main/java/org/acme/XpathUtils.java."})
    assert folder.builds == ("acme-android-core",) and folder.classes == ("XpathUtils",)
    groups = {"acpkix-fips": "org.acme.crypto"}.get
    assert facts.modules_of("maven", "org.acme.crypto:", groups) == {"org.acme.crypto:acmail-jdk14",
                                                                     "org.acme.crypto:acpkix-fips"}
    assert facts.modules_of("maven", "org.acme.crypto:") == {"org.acme.crypto:acmail-jdk14"}
    # A build of the package's module speaks for it, and so does a module its name begins with: the
    # provider of a FIPS edition (ac-fips) is acprov's counterpart.
    prov = "org.acme.crypto:acprov-jdk18on"
    assert nvd.speaks_for({"org.acme.crypto:acprov-fips"}, prov) and nvd.speaks_for({"org.acme.crypto:ac-fips"}, prov)
    assert not nvd.speaks_for({"org.acme.crypto:acpkix-fips"}, prov)


@pytest.mark.parametrize("text, ecosystem, other", [
    ("The Go client leaks tokens.", "maven", True),
    ("The Go and Java clients leak tokens.", "maven", False),
    ("Cross-site scripting: injected JavaScript runs in the console.", "maven", False),
    ("The Java client leaks tokens.", "npm", True),
    ("A flaw.", "maven", False),
    # Bindings are named in any case, and JavaScript named as bindings is no longer neutral.
    ("A flaw in Acme RPC go bindings.", "maven", True),
    ("A flaw in Acme RPC nodejs and D lang bindings.", "maven", True),
    ("A flaw in Acme RPC D language bindings.", "maven", True),
    ("A flaw in Acme RPC all JS bindings.", "maven", True),
    ("A flaw in Acme RPC java bindings.", "maven", False),
    ("A flaw in Acme RPC C++, Java, Python, Go, D, C/GLib bindings.", "maven", False),
    # Java ME is not Java, unless Java is named as well.
    ("A flaw in Acme RPC Dart and Java ME bindings.", "maven", True),
    ("A flaw in Acme RPC JavaME bindings.", "maven", True),
    ("A flaw in Acme RPC Go, JavaME, Rust and Java bindings.", "maven", False),
    # Only a list of bindings is read in any case: not the words before it, nor a "binding" of another kind.
    ("Users go to the settings page; a flaw in Acme RPC bindings.", "maven", False),
    ("Malicious JavaScript URIs register as POST Binding URLs.", "maven", False),
])
def test_a_record_that_names_only_another_language(text, ecosystem, other):
    assert nvd.Naming.of({"description": text}).other_language_only(ecosystem) is other


def test_the_languages_a_list_of_bindings_names():
    facts = nvd.Naming.of({"description": "A flaw in Acme RPC \nnodejs and D lang bindings. JavaScript runs."})
    assert facts.languages == ("JavaScript", "D", "Node.js") and facts.bound == ("Node.js", "D")


def test_named_classes_are_found_in_a_jar_whatever_their_case_or_relocation():
    facts = nvd.Naming.of({"description": "UrlFileNameViewController, org.acme.web.socks.Frame, CertPinner and "
                                          "PathPatternParserHelper resolve any path."}, is_class=lambda word: True)
    entries = {"org/acme/web/servlet/UrlFilenameViewController.class", "shaded/org/acme/web/socks/Frame.class",
               "org/acme/web/Server$Inner.class"}
    # A jar that holds one of them is the one the record is of: the others it lacks may be the JDK's.
    assert facts.placed(entries) == (["org.acme.web.socks.Frame", "UrlFileNameViewController"], [])
    # A two-word name missing from the jar says little (BigInteger is the JDK's), so it is not listed missing.
    other = {"org/acme/web/Server$Inner.class"}
    assert facts.placed(other) == ([], ["org.acme.web.socks.Frame", "UrlFileNameViewController",
                                        "PathPatternParserHelper"])
    # Nor is any when the jar may hold one (a class of the jar a library is shaded into, not known to be its).
    assert facts.placed(other, {"org/acme/web/tls/CertPinner.class"}) == ([], [])
    assert facts.placed(None) == (None, None)


def test_a_short_name_is_a_class_when_a_member_of_it_or_a_fix_says_so():
    text = ("Http2Flusher.terminated is never reset, MqttDecoder.decode() loops, Socket.IO and ReadMe.md are not "
            "classes, and FrameCodec, WebFlux and javax.net.ssl.X509TrustManager are named too.")
    facts = nvd.Naming.of({"description": text}, fixed=["org.acme.web.mqtt.FrameCodec"])
    assert facts.classes == ("javax.net.ssl.X509TrustManager", "Http2Flusher", "MqttDecoder", "FrameCodec")
    assert facts.confirmed == ("Http2Flusher", "MqttDecoder", "FrameCodec")
    # Missing from a jar, they count; a class of the JDK's never does.
    jdk = nvd.Naming.of({"description": "java.security.KeyStore and Http2Flusher.terminated let a peer in."})
    assert jdk.placed({"org/acme/web/Server.class"}) == ([], ["Http2Flusher"])
    assert facts.placed({"org/acme/web/Server.class"}) == ([], ["Http2Flusher", "MqttDecoder", "FrameCodec"])


@pytest.mark.parametrize("named, fixed, missing", [
    ("a denial of service via an OutOfMemoryError", (), []),
    ("an OutOfMemoryException could occur", (), []),        # as Tomcat's record of CVE-2020-13934 has it
    ("javax.net.ssl.X509TrustManager and ProcessBuilder.start() are reached", (), []),
    ("javax.imageio.stream.FileCacheImageInputStream and javax.swing.text.html.HTMLEditorKit are created", (), []),
    ("org.ietf.jgss.GSSContext and javax.smartcardio.CardTerminal are left open", (), []),
    ("javax.servlet.http.PushBuilder is used", (), ["javax.servlet.http.PushBuilder"]),      # a library's, as published for each version
    # By the whole name it is somebody's own, and so is what the fix changed, and a package that only begins like the JDK's.
    ("a com.acme.OutOfMemoryError is thrown", (), ["com.acme.OutOfMemoryError"]),
    ("the ThreadLocalRandom is seeded with the time", ("io.acme.internal.ThreadLocalRandom",), ["ThreadLocalRandom"]),
    ("javax.acme.TrustManagerHolder keeps it", (), ["javax.acme.TrustManagerHolder"]),
    ("an InvalidDestinationException is swallowed", (), ["InvalidDestinationException"]),
])
def test_a_class_of_the_java_platform_is_missing_from_no_jar(named, fixed, missing):
    facts = nvd.Naming.of({"description": f"In Acme Web {named}."}, fixed=fixed)
    assert facts.classes and facts.placed({"org/acme/web/Server.class"}) == ([], missing)


# ---- syncing ------------------------------------------------------------------------------------------

def test_nvd_sync_leaves_out_rejected_records_and_counts_those_without_a_cpe(world):
    assert world.nvd_record("CVE-2025-0009") is None
    assert world.nvd_without_cpe() == {"Awaiting Analysis": 1, "Received": 1}
    stored = world.nvd_record("CVE-2025-0004")
    assert stored["references"] == ["https://example.org/CVE-2025-0004"]  # deduplicated
    assert stored["cvss"]["severity"] == "CRITICAL" and stored["cwe"] == ["CWE-502"]
    assert world.nvd_ids("example:lib")[:2] == ["CVE-2023-0001", "CVE-2024-0011"]
    assert world.state["nvd"]["records"] == len(NVD_RECORDS) - 3


def test_a_full_download_fetches_the_yearly_feeds_a_few_at_a_time_and_each_once(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR - 1)
    routes = {**feed_routes(f"nvdcve-2.0-{YEAR - 1}", *NVD_RECORDS[:4]), **feed_routes(f"nvdcve-2.0-{YEAR}", *NVD_RECORDS[4:])}
    both = threading.Barrier(2, timeout=5)

    def together(served):
        def answer(method, url, body):
            both.wait()  # a feed fetched alone does not get past this
            return bytes(served)
        return answer
    transport = ScriptedTransport({name: together(answer) if name.endswith(".json.gz") else answer
                                   for name, answer in routes.items()})
    assert LocalDb(tmp_path / "db").sync(["nvd"], fetcher=fetcher(transport), log=lambda m: None) == {
        "nvd": f"downloaded {len(NVD_RECORDS) - 3} records with a CPE"}
    assert sorted(url.rsplit("/", 1)[1] for _, url, _ in transport.calls if url.endswith(".json.gz")) == [
        f"nvdcve-2.0-{YEAR - 1}.json.gz", f"nvdcve-2.0-{YEAR}.json.gz"]


def test_nvd_sync_updates_from_the_modified_feed_then_is_up_to_date(world):
    changed = [record("CVE-2025-0004", cpe("example", "lib", versionEndExcluding="0.8")),
               record("CVE-2025-0008", cpe("example", "lib"), status="Rejected"),
               record("CVE-2026-0001", cpe("example", "lib"), modified=LATER)]
    modified = feed_routes("nvdcve-2.0-modified", *changed)
    db = LocalDb(world.directory)
    outcome = db.sync(["nvd"], fetcher=fetcher(ScriptedTransport({**modified, f"nvdcve-2.0-{YEAR}": never})),
                      log=lambda m: None)
    assert outcome == {"nvd": "updated: 2 records with a CPE written, 2 replaced or removed"}
    db = LocalDb.open(world.directory)
    assert db.nvd_record("CVE-2025-0008") is None
    assert [m["end_excluding"] for m in db.nvd_record("CVE-2025-0004")["matches"]] == ["0.8"]
    assert "CVE-2026-0001" in db.nvd_ids("example:lib")
    assert db.state["nvd"]["data_as_of"].startswith(LATER[:19])
    again = ScriptedTransport({"/nvdcve-2.0-modified.meta": modified["/nvdcve-2.0-modified.meta"], "": never})
    assert LocalDb(world.directory).sync(["nvd"], fetcher=fetcher(again), log=lambda m: None) == {"nvd": "up to date"}


def test_nvd_feed_that_does_not_match_its_digest_is_fetched_again_then_refused(world):
    good = feed_routes("nvdcve-2.0-modified", record("CVE-2026-0002", cpe("example", "lib")))
    stale = feed_routes("nvdcve-2.0-modified", record("CVE-2026-0003", cpe("example", "lib")))
    served = iter([stale["/nvdcve-2.0-modified.json.gz"], good["/nvdcve-2.0-modified.json.gz"]])
    transport = ScriptedTransport({"/nvdcve-2.0-modified.meta": good["/nvdcve-2.0-modified.meta"],
                                   "/nvdcve-2.0-modified.json.gz": lambda m, u, b: bytes(next(served))})
    outcome = LocalDb(world.directory).sync(["nvd"], fetcher=fetcher(transport), log=lambda m: None)
    assert outcome == {"nvd": "updated: 1 record with a CPE written, 0 replaced or removed"}
    assert LocalDb.open(world.directory).nvd_record("CVE-2026-0003") is None

    before = dict(LocalDb(world.directory).state["nvd"])
    wrong = feed_routes("nvdcve-2.0-modified", record("CVE-2026-0004", cpe("example", "lib")), digest="00" * 32)
    outcome = LocalDb(world.directory).sync(["nvd"], fetcher=fetcher(ScriptedTransport(wrong)), log=lambda m: None)
    assert outcome["nvd"].startswith("failed") and "does not match the digest" in outcome["nvd"]
    db = LocalDb.open(world.directory)
    assert db.state["nvd"] == before and db.nvd_record("CVE-2026-0004") is None


def test_osv_copy_from_before_the_cve_index_gets_it_at_the_next_sync(world):
    path = world.path("osv-maven")
    world.close()
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("DROP TABLE cves")
        connection.commit()
    old = LocalDb.open(world.directory)
    assert "predates the CVE index" in old.cve_index_missing("osv-maven")
    table, _, summary = nvd.attach(old, [item("org.example:lib")], {}, {}, {"maven": "osv-maven"}, None)
    assert table == {} and summary["checked"] is False and "predates the CVE index" in summary["not_checked"]
    old.close()
    transport = ScriptedTransport({"/Maven/modified_id.csv": Served(b""), "": never})
    LocalDb(world.directory).sync(["osv-maven"], fetcher=fetcher(transport), log=lambda m: None)
    migrated = LocalDb.open(world.directory)
    assert migrated.cve_index_missing("osv-maven") is None
    assert migrated.osv_cves("maven", "org.example:lib") == {"CVE-2024-0011", "CVE-2024-0012", "CVE-2024-0013"}


# ---- learning and candidates -------------------------------------------------------------------------

def test_a_cpe_is_linked_from_attributed_cves_and_bundling_products_are_not(world):
    linker = nvd.Linker(world)
    links = linker.links("maven", "org.example:lib")
    # example:appliance is on two of lib's three CVEs, but most of its attributed CVEs are of other projects.
    assert list(links) == ["example:lib"]
    link = links["example:lib"]
    assert (link.shared, link.package_cves, link.product_same_project, link.product_attributed,
            link.project_shared, link.project_cves) == (3, 3, 3, 3, 3, 3)
    assert link.learned_from == ["CVE-2024-0013", "CVE-2024-0012", "CVE-2024-0011"] and not link.single
    # The withdrawn advisory does not teach a link, so solo's rests on one CVE.
    assert linker.links("maven", "org.lonely:solo")["lonely:solo"].single
    assert linker.links("maven", "org.example:plain") == {}


def test_candidates_are_the_unattributed_records_of_a_linked_cpe_that_cover_the_version(world):
    items = [item("org.example:lib", vulnerabilities=["GHSA-online"]), item("org.lonely:solo"),
             item("org.example:plain"), item("org.example:lib", version="")]
    vulnerabilities = {"GHSA-online": {"aliases": ["CVE-2023-0001"]}}
    table, links, summary = nvd.attach(world, items, vulnerabilities, {"CVE-2025-0004": "2025-07-01"},
                                       {"maven": "osv-maven"}, None)
    # Not: the scan's own finding (0001), the attributed ones (0011-0013), another version (0005), a Node.js
    # package (0006), the rejected one (0009), the bundling product's (0201); and the withdrawn GHSA-gone still
    # attributes CVE-2024-0401, which is no candidate either.
    assert list(table) == ["CVE-2025-0004", "CVE-2025-0007", "CVE-2025-0008", "CVE-2025-0302", "CVE-2025-0402"]
    lib = "pkg:maven/org.example/lib@1.0"
    assert table["CVE-2025-0004"]["affects"] == {lib: {
        "cpe": "example:lib", "versions": "< 2.0", "conditional": False, "basis": "learned", "single_cve_link": False,
        "related_findings": [], "other_language_only": False, "classes_in_jar": [], "classes_not_in_jar": [],
        "advisory_names_another_module": False, "fixed_classes_in_jar": [], "fixed_classes_not_in_jar": False,
        "versions_from": "nvd", "below_listed_lines": False, "cna_product": "", "corroborated": False,
            "corroborated_by": None, "advisory_names_module": False}}
    assert table["CVE-2025-0004"]["kev_date_added"] == "2025-07-01"
    assert table["CVE-2025-0007"]["affects"][lib]["conditional"] is True
    assert table["CVE-2025-0008"]["disputed"] is True and table["CVE-2025-0008"]["severity"] == "LOW"
    assert table["CVE-2025-0302"]["affects"]["pkg:maven/org.lonely/solo@1.0"]["single_cve_link"] is True
    assert links[lib]["example:lib"]["packages"] == 1
    assert summary["components"] == {"with_link": 2, "without_link": 2, "not_checked": 0}
    assert summary["by_severity"] == {"CRITICAL": 1, "HIGH": 3, "MEDIUM": 0, "LOW": 1, "UNKNOWN": 0}
    assert (summary["disputed"], summary["known_exploited"], summary["only_from_single_cve_links"]) == (1, 1, 2)
    assert summary["nvd_records_without_cpe"] == {"Awaiting Analysis": 1, "Received": 1}
    assert set(summary["data_as_of"]) == {"nvd", "osv-maven"}


# org.example:lib moved to org.newhome:lib, which OSV has nothing on; org.older:solo, which OSV has nothing on
# either, moved to org.lonely:solo. org.stranger:lib shares an artifactId and nothing else; org.unread:lib's POM
# cannot be read.
MOVES = {"org.example:lib": ("org.newhome:lib", "the POM of org.example:lib 1.2"),
         "org.older:solo": ("org.lonely:solo", "the POM of org.older:solo 2.0")}
MOVED_ITEMS = [item("org.newhome:lib"), item("org.older:solo"), item("org.stranger:lib"), item("org.unread:lib"),
               item("org.example:lib")]


def moves_asked(asked):
    def moved_to(name):
        asked.append(name)
        if name == "org.unread:lib":
            raise NetError("no answer")
        return MOVES.get(name)
    return moved_to


def test_a_cpe_learned_for_an_artifact_stands_for_the_coordinates_it_is_relocated_to_or_from(world):
    asked = []
    table, links, summary = nvd.attach(world, MOVED_ITEMS, {}, {}, {"maven": "osv-maven"}, None,
                                       moved_to=moves_asked(asked))
    newhome, older = "pkg:maven/org.newhome/lib@1.0", "pkg:maven/org.older/solo@1.0"
    assert sorted(c for c, record in table.items() if newhome in record["affects"]) == [
        "CVE-2023-0001", "CVE-2025-0004", "CVE-2025-0007", "CVE-2025-0008"]
    assert {k: table["CVE-2025-0004"]["affects"][newhome][k] for k in ("cpe", "basis", "learned_for", "relocated_by")} == {
        "cpe": "example:lib", "basis": "relocated", "learned_for": "org.example:lib",
        "relocated_by": "the POM of org.example:lib 1.2"}
    assert table["CVE-2025-0004"]["affects"]["pkg:maven/org.example/lib@1.0"]["basis"] == "learned"
    assert sorted(c for c, record in table.items() if older in record["affects"]) == ["CVE-2025-0302", "CVE-2025-0402"]
    assert table["CVE-2025-0302"]["affects"][older]["relocated_by"] == "the POM of org.older:solo 2.0"
    assert links[newhome]["example:lib"]["learned_for"] == "org.example:lib"
    assert not any("pkg:maven/org.stranger/lib@1.0" in r["affects"] or "pkg:maven/org.unread/lib@1.0" in r["affects"]
                   for r in table.values())
    # Each POM is read once, whichever item asks, the others' before the items' own.
    assert sorted(asked[:2]) == ["org.example:lib", "org.lonely:solo"]
    assert sorted(asked[2:]) == ["org.older:solo", "org.stranger:lib", "org.unread:lib"]
    assert summary["links_shared_by_relocation"] == [
        {"component": newhome, "learned_for": "org.example:lib", "relocated_by": "the POM of org.example:lib 1.2"},
        {"component": older, "learned_for": "org.lonely:solo", "relocated_by": "the POM of org.older:solo 2.0"}]
    assert summary["relocations_not_read"] == 1
    assert summary["components"] == {"with_link": 3, "without_link": 2, "not_checked": 0}
    assert summary["pairs_by_basis"]["relocated"] == 6


def test_the_poms_that_tell_a_relocation_are_read_at_once(world):
    # Read one at a time, the first would wait out the barrier.
    together = threading.Barrier(2, timeout=10)

    def moved_to(name):
        if name in ("org.example:lib", "org.lonely:solo"):
            together.wait()
        return MOVES.get(name)

    summary = nvd.attach(world, [item("org.newhome:lib"), item("org.older:solo")], {}, {}, {"maven": "osv-maven"},
                         None, moved_to=moved_to)[2]
    assert len(summary["links_shared_by_relocation"]) == 2


def test_an_artifact_is_relocated_from_one_whose_last_word_it_shortens(tmp_path, monkeypatch):
    # acme-connector-j took over from acme-connector-java; acme-connector-net is another library, and so is acme,
    # whose one word is no stem of acme-a's. acme-driver-j took over from acme-driver-java too, but an advisory
    # names both, so each has the CPE already and no POM is read.
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    db = LocalDb(tmp_path / "db")
    transport = ScriptedTransport({
        "/Maven/all.zip": osv_zip(osv("GHSA-j1", "CVE-2024-0501", "org.acme:acme-connector-java"),
                                  osv("GHSA-n1", "CVE-2024-0601", "org.acme:acme-connector-net"),
                                  osv("GHSA-x1", "CVE-2024-0701", "org.acme:acme"),
                                  osv("GHSA-d1", "CVE-2024-0801", "org.acme:acme-driver-java"),
                                  osv("GHSA-d2", "CVE-2024-0801", "com.acme:acme-driver-j")),
        **feed_routes(f"nvdcve-2.0-{YEAR}", record("CVE-2024-0501", cpe("acme", "connector", versionEndExcluding="0.5")),
                      record("CVE-2024-0601", cpe("acme", "connector_net", versionEndExcluding="0.5")),
                      record("CVE-2024-0701", cpe("acme", "acme", versionEndExcluding="0.5")),
                      record("CVE-2024-0801", cpe("acme", "driver", versionEndExcluding="0.5")),
                      record("CVE-2025-0502", cpe("acme", "connector", versionEndExcluding="9.0")),
                      record("CVE-2025-0602", cpe("acme", "connector_net", versionEndExcluding="9.0")))})
    db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    asked = []

    def moved_to(name):
        asked.append(name)
        return {"org.acme:acme-connector-java": ("com.acme:acme-connector-j", "the POM of 8.0")}.get(name)

    items = [item("com.acme:acme-connector-j", "8.1"), item("com.acme:acme-a", "8.1"), item("com.acme:acme-driver-j")]
    table, _, summary = nvd.attach(LocalDb.open(tmp_path / "db"), items, {}, {}, {"maven": "osv-maven"}, None,
                                   moved_to=moved_to)
    assert list(table) == ["CVE-2025-0502"]
    assert asked == ["org.acme:acme-connector-java"]
    assert summary["components"]["with_link"] == 2  # acme-connector-j by the relocation, acme-driver-j by its own
    assert summary["relocations_not_read"] == 0


def listing_osv(osv_id, cve, name, *versions):
    """An advisory that lists the versions it affects, as OSV's GitHub advisories do."""
    entry = osv(osv_id, cve, name)
    entry["affected"][0]["versions"] = list(versions)
    entry["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}, {"fixed": "2.0"}]
    return entry


# A server (org.acme.srv) published as modules, a release as a whole without a jar (srv, the umbrella), and a
# module (srv-catalina) whose classes the embedded server's jar bundles. OSV attributes some CVEs to srv or
# srv-catalina only; NVD gives them the CPE the delivered modules learned.
SRV_OSV = [*[osv(f"GHSA-c{n}", f"CVE-2024-300{n}", "org.acme.srv:srv-core") for n in (1, 2, 3)],
           *[osv(f"GHSA-j{n}", f"CVE-2024-301{n}", "org.acme.srv:srv-jasper") for n in (1, 2)],
           *[osv(f"GHSA-e{n}", f"CVE-2024-302{n}", "org.acme.srv:srv-embed") for n in (1, 2)],
           listing_osv("GHSA-u1", "CVE-2025-3101", "org.acme.srv:srv", "1.0", "1.1"),
           listing_osv("GHSA-u2", "CVE-2025-3102", "org.acme.srv:srv-catalina", "1.0"),
           listing_osv("GHSA-u3", "CVE-2025-3103", "org.acme.srv:srv-unread", "1.0"),
           listing_osv("GHSA-u4", "CVE-2025-3104", "org.acme.srv:srv", "1.0"),
           listing_osv("GHSA-u5", "CVE-2025-3105", "org.acme.srv:srv", "2.0"),
           listing_osv("GHSA-u6", "CVE-2025-3106", "org.acme.srv:srv-core-jdk18on", "1.0"),
           listing_osv("GHSA-u7", "CVE-2025-3107", "org.acme.srv:srv-gone", "1.0"),
           listing_osv("GHSA-u8", "CVE-2025-3108", "org.acme.srv:srv-catalina", "1.0"),
           # The release as a whole and a module with a jar no delivered jar holds: the latter places the flaw.
           listing_osv("GHSA-u9", "CVE-2025-3109", "org.acme.srv:srv", "1.0"),
           listing_osv("GHSA-u10", "CVE-2025-3109", "org.acme.srv:srv-coyote", "1.0")]
SRV_NVD = [*[record(f"CVE-2024-30{n}", cpe("acme", "srv", versionEndExcluding="0.5"))
             for n in ("01", "02", "03", "11", "12", "21", "22")],
           *[record(f"CVE-2025-310{n}", cpe("acme", "srv", versionEndExcluding="2.0")) for n in (2, 3, 5, 6, 7, 9)],
           # The umbrella's own name begins every module's and names none of them.
           record("CVE-2025-3101", cpe("acme", "srv", versionEndExcluding="2.0"),
                  description="org.acme.srv:srv before 2.0 accepts a malformed request line."),
           record("CVE-2025-3104", cpe("acme", "srv", versionEndExcluding="2.0"),
                  description="The JSP compiler of org.acme.srv:srv-jasper before 2.0 runs any page."),
           record("CVE-2025-3108", cpe("acme", "srv", versionEndExcluding="2.0"),
                  description="StandardValve.invoke() of Acme Srv before 2.0 skips the next ValveBase.")]
SRV_ITEMS = [item("org.acme.srv:srv-core"), item("org.acme.srv:srv-jasper"), item("org.acme.srv:srv-embed")]
SRV_LISTINGS = Listings({
    "org.acme.srv:srv-core": {"org/acme/srv/core/Server.class", "org/acme/srv/core/ValveBase.class"},
    "org.acme.srv:srv-jasper": {"org/acme/srv/jasper/JspCompiler.class"},
    "org.acme.srv:srv-embed": {"org/acme/srv/core/Server.class", "org/acme/srv/catalina/StandardValve.class",
                               "org/acme/srv/catalina/Realm.class"},
})
CATALINA = frozenset({"META-INF/MANIFEST.MF", "org/acme/srv/catalina/StandardValve.class",
                      "org/acme/srv/catalina/Realm.class", "org/acme/srv/catalina/Engine.class"})
PACKAGING = {"org.acme.srv:srv": "pom", "org.acme.srv:srv-catalina": "jar", "org.acme.srv:srv-core-jdk18on": "jar",
             "org.acme.srv:srv-coyote": "jar",
             "org.acme.srv:srv-gone": None}
PUBLISHED = {"org.acme.srv:srv-catalina": CATALINA,
             "org.acme.srv:srv-core-jdk18on": frozenset({"org/acme/srv/core/jdk18/Provider.class"}),
             "org.acme.srv:srv-coyote": frozenset({"org/acme/srv/coyote/Http11Processor.class"})}


@pytest.fixture
def srv_world(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    db = LocalDb(tmp_path / "srv")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*SRV_OSV), **feed_routes(f"nvdcve-2.0-{YEAR}", *SRV_NVD)})
    db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    return LocalDb.open(tmp_path / "srv")


def poms_asked(asked, offline=False):
    def packaging(name, version):
        asked.append(("packaging", name, version))
        if offline or name == "org.acme.srv:srv-unread":
            raise NetError("not in the cache" if offline else "no answer")
        return PACKAGING[name]

    def published(name, version):
        asked.append(("entries", name, version))
        if offline:
            raise NetError("not in the cache")
        return PUBLISHED.get(name)
    return packaging, published


def rows_of(unplaced):
    """{coordinates: CVEs} of the advisories listed, and {CVE: reason} of those only counted."""
    return ({tuple(p["name"].split(":")[1] for p in row["packages"]): [a["id"] for a in row["advisories"]] for row in unplaced["listed"]},
            {one["id"]: one["reason"] for one in unplaced["not_listed"]})


def test_a_cve_osv_attributes_to_another_module_reaches_the_jar_that_holds_it_or_is_told_of_with_that_module(srv_world):
    asked, unplaced = [], {}
    packaging, published = poms_asked(asked)
    table, _, summary = nvd.attach(srv_world, SRV_ITEMS, {}, {}, {"maven": "osv-maven"}, None, SRV_LISTINGS,
                                   jar_entries=published, packaging=packaging, unplaced_advisories=unplaced)
    core, jasper, embed = (i["purl"] for i in SRV_ITEMS)

    def pairs(ident):
        return {ref: (a["sibling"], a["sibling_evidence"]) for ref, a in table[ident]["affects"].items()}
    # srv publishes no jar: its CVE goes to the module the record names, and to none where nothing says which.
    assert pairs("CVE-2025-3104") == {jasper: ("umbrella", "modules_named")}
    # srv-catalina does: its CVEs go to the jar that holds its classes, as the record names them or by listing;
    # not to srv-core, which holds a class the record names that is not srv-catalina's (ValveBase).
    assert pairs("CVE-2025-3102") == {embed: ("aggregate", "listing")}
    assert pairs("CVE-2025-3108") == {embed: ("aggregate", "named_classes")}
    # OSV has the advisory of another build of srv-core only: the module is the same.
    assert pairs("CVE-2025-3106") == {core: ("aggregate", "another_build")}
    # Not: a version srv's advisory does not list; a module whose POM could not be read (srv-unread) or is not
    # published (srv-gone); srv's CVE that OSV attributes to srv-coyote too, whose classes no jar holds.
    assert table.keys() == {"CVE-2025-3102", "CVE-2025-3104", "CVE-2025-3106", "CVE-2025-3108"}
    pair = table["CVE-2025-3104"]["affects"][jasper]
    assert {k: pair[k] for k in ("cpe", "versions", "basis", "versions_from", "attributed_to")} == {
        "cpe": "acme:srv", "versions": "< 2.0", "basis": "sibling", "versions_from": "osv",
        "attributed_to": ["org.acme.srv:srv"]}
    assert summary["pairs_by_basis"] == {"sibling": 4}
    assert summary["pairs_flagged"]["sibling_module_undetermined"] == 0
    assert summary["pairs_left_out"] == {"names_another_module": 2, "sibling_classes_not_in_jar": 6, "sibling_module_undetermined": 6,
                                         "sibling_not_read": 3, "sibling_on_another_module": 3}
    assert summary["siblings_not_read"] == 1 and summary["pairs_not_told_because"] == {"failed": 3}
    # None of them goes without a word.
    assert rows_of(unplaced) == (
        {("srv",): ["CVE-2025-3101"], ("srv-gone",): ["CVE-2025-3107"], ("srv-unread",): ["CVE-2025-3103"]},
        {"CVE-2025-3105": "range_from_the_first_version", "CVE-2025-3109": "jar_not_delivered",
         **dict.fromkeys(("CVE-2025-3102", "CVE-2025-3104", "CVE-2025-3106", "CVE-2025-3108"), "told_already")})
    row = unplaced["listed"][0]
    assert row["packages"] == [{"name": "org.acme.srv:srv", "jar": "pom", "why": "it publishes a POM and no jar"}]
    assert [c["purl"] for c in row["components"]] == sorted([core, jasper, embed])
    assert {k: row["advisories"][0][k] for k in ("advisories", "versions", "delivered_versions")} == {
        "advisories": ["GHSA-u1"], "versions": "< 2.0", "delivered_versions": ["1.0"]}
    # Each POM and jar directory is read once, and only where the index does not tell (it is not installed here).
    assert sorted(asked) == [
        ("entries", "org.acme.srv:srv-catalina", "1.0"), ("entries", "org.acme.srv:srv-core-jdk18on", "1.0"),
        ("entries", "org.acme.srv:srv-coyote", "1.0"),
        ("packaging", "org.acme.srv:srv", "1.0"), ("packaging", "org.acme.srv:srv-catalina", "1.0"),
        ("packaging", "org.acme.srv:srv-core-jdk18on", "1.0"), ("packaging", "org.acme.srv:srv-coyote", "1.0"),
        ("packaging", "org.acme.srv:srv-gone", "1.0"), ("packaging", "org.acme.srv:srv-unread", "1.0")]


def test_a_cve_whose_fix_or_named_classes_are_in_no_jar_delivered_is_only_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    extra_osv = [listing_osv("GHSA-u11", "CVE-2025-3110", "org.acme.srv:srv", "1.0"),
                 listing_osv("GHSA-u12", "CVE-2025-3111", "org.acme.srv:srv", "1.0")]
    # A Java source file names its class, however short the name.
    leak = "Acme Srv before 2.0 discloses passwords via admin/controller/UserController.java."
    extra_nvd = [record("CVE-2025-3110", cpe("acme", "srv", versionEndExcluding="2.0"), description=leak),
                 record("CVE-2025-3111", cpe("acme", "srv", versionEndExcluding="2.0"),
                        description="Acme Srv before 2.0 lists its services to anyone.")]
    db = LocalDb(tmp_path / "srv")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*SRV_OSV, *extra_osv),
                                   **feed_routes(f"nvdcve-2.0-{YEAR}", *SRV_NVD, *extra_nvd)})
    db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    world = LocalDb.open(tmp_path / "srv")
    facts = nvd.Naming.of({"description": leak})
    assert ("UserController" in facts.classes, "UserController" in facts.confirmed) == (True, True)
    fixed = {"CVE-2025-3111": {"classes": ["org.acme.srv.transport.ServiceListWriter"]}}
    monkeypatch.setattr(world, "fix_of", lambda ident: fixed.get(ident))
    packaging, published = poms_asked([])
    unplaced = {}
    table, _, summary = nvd.attach(world, SRV_ITEMS, {}, {}, {"maven": "osv-maven"}, None, SRV_LISTINGS,
                                   jar_entries=published, packaging=packaging, unplaced_advisories=unplaced)
    # The flaw is in a module the delivery does not hold; of srv's others nothing tells that.
    assert not {"CVE-2025-3110", "CVE-2025-3111"} & set(table)
    listed, counted = rows_of(unplaced)
    assert listed[("srv",)] == ["CVE-2025-3101"]
    assert counted["CVE-2025-3110"] == counted["CVE-2025-3111"] == "fixed_classes_not_delivered"
    assert summary["pairs_left_out"]["sibling_classes_not_in_jar"] == 6 + 2 * len(SRV_ITEMS)


def test_a_fix_of_another_line_or_of_one_class_of_several_does_not_count_as_missing_and_a_finding_places_the_cve(
        tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    extra_osv = [listing_osv(f"GHSA-u{n}", f"CVE-2025-31{n}", "org.acme.srv:srv", "1.0") for n in (12, 13, 14)]
    extra_nvd = [record("CVE-2025-3112", cpe("acme", "srv", versionEndExcluding="2.0"),
                        description="Acme Srv before 2.0 lets cookies bypass the httpOnly flag."),
                 record("CVE-2025-3113", cpe("acme", "srv", versionEndExcluding="2.0"),
                        description="Acme Srv before 2.0 lets ValveBase or JspCompiler loop on a crafted request."),
                 record("CVE-2025-3114", cpe("acme", "srv", versionEndExcluding="2.0"),
                        description="Acme Srv before 2.0 smuggles requests.")]
    db = LocalDb(tmp_path / "srv")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*SRV_OSV, *extra_osv),
                                   **feed_routes(f"nvdcve-2.0-{YEAR}", *SRV_NVD, *extra_nvd)})
    db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    world = LocalDb.open(tmp_path / "srv")
    # 3112's commits are of the project's older line under another package; 3113's fix one class it names, not
    # in the delivery, while ValveBase is in srv-core's jar and JspCompiler in srv-jasper's.
    fixed = {"CVE-2025-3112": {"classes": ["org.ancient.srv.http.CookieDecoder"]},
             "CVE-2025-3113": {"classes": ["org.acme.srv.transport.Loop"]}}
    monkeypatch.setattr(world, "fix_of", lambda ident: fixed.get(ident))

    def run(items, vulnerabilities):
        packaging, published = poms_asked([])
        unplaced = {}
        table = nvd.attach(world, items, vulnerabilities, {}, {"maven": "osv-maven"}, None, SRV_LISTINGS,
                           jar_entries=published, packaging=packaging, unplaced_advisories=unplaced)[0]
        return table, *rows_of(unplaced)

    def evidence(table, ident):
        return {ref.split("/")[-1]: a["sibling_evidence"] for ref, a in table.get(ident, {}).get("affects", {}).items()}
    table, listed, _ = run(SRV_ITEMS, {})
    assert evidence(table, "CVE-2025-3113") == {"srv-core@1.0": "named_classes", "srv-jasper@1.0": "named_classes"}
    assert listed[("srv",)] == ["CVE-2025-3101", "CVE-2025-3112", "CVE-2025-3114"]
    # A finding of srv-embed (an online lookup knows the attribution) places 3114 there.
    found = [item("org.acme.srv:srv-core"), item("org.acme.srv:srv-jasper"),
             item("org.acme.srv:srv-embed", vulnerabilities=["GHSA-x14"])]
    table, listed, counted = run(found, {"GHSA-x14": {"aliases": ["CVE-2025-3114"]}})
    assert "CVE-2025-3114" not in table and listed[("srv",)] == ["CVE-2025-3101", "CVE-2025-3112"]
    assert counted["CVE-2025-3114"] == "told_already"
    # A finding of another line (srv-embed 0.9) places nothing in 1.0, where the CVE is told of already all the same.
    other_line = [item("org.acme.srv:srv-core"), item("org.acme.srv:srv-jasper"),
                  item("org.acme.srv:srv-embed", version="0.9", vulnerabilities=["GHSA-x14"])]
    table, listed, counted = run(other_line, {"GHSA-x14": {"aliases": ["CVE-2025-3114"]}})
    assert "CVE-2025-3114" not in table and counted["CVE-2025-3114"] == "told_already"
    assert listed[("srv",)] == ["CVE-2025-3101", "CVE-2025-3112"]


def test_classes_of_a_fix_the_jar_shares_with_the_module_say_nothing_when_the_classes_named_are_not_there(
        tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    monkeypatch.setitem(PUBLISHED, "org.acme.srv:srv-catalina",
                        CATALINA | {"org/acme/srv/catalina/StandardEngine.class"})
    extra_osv = [listing_osv(f"GHSA-u{n}", f"CVE-2025-31{n}", "org.acme.srv:srv-catalina", "1.0") for n in (15, 16)]
    extra_nvd = [record("CVE-2025-3115", cpe("acme", "srv", versionEndExcluding="2.0"),
                        description="StandardEngine of Acme Srv before 2.0 loops on a crafted request."),
                 record("CVE-2025-3116", cpe("acme", "srv", versionEndExcluding="2.0"),
                        description="Acme Srv before 2.0 accepts any password.")]
    db = LocalDb(tmp_path / "srv")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*SRV_OSV, *extra_osv),
                                   **feed_routes(f"nvdcve-2.0-{YEAR}", *SRV_NVD, *extra_nvd)})
    db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    world = LocalDb.open(tmp_path / "srv")
    # 3115's commit is a release's, fixing StandardEngine and a flaw of the Realm srv-embed holds as well.
    fixed = {"CVE-2025-3115": {"classes": ["org.acme.srv.catalina.Realm", "org.acme.srv.catalina.StandardEngine"]},
             "CVE-2025-3116": {"classes": ["org.acme.srv.catalina.Realm"]}}
    monkeypatch.setattr(world, "fix_of", lambda ident: fixed.get(ident))
    monkeypatch.setattr(world, "fixed_alone", lambda ident: [set(fixed[ident]["classes"])] if ident in fixed else [])
    packaging, published = poms_asked([])
    table = nvd.attach(world, SRV_ITEMS, {}, {}, {"maven": "osv-maven"}, None, SRV_LISTINGS,
                       jar_entries=published, packaging=packaging)[0]
    assert "CVE-2025-3115" not in table
    assert {ref.split("/")[-1]: a["sibling_evidence"] for ref, a in table["CVE-2025-3116"]["affects"].items()} \
        == {"srv-embed@1.0": "fixed_classes"}


def test_the_hash_index_tells_a_module_has_a_jar_and_offline_the_rest_is_counted(srv_world, monkeypatch):
    has = srv_world.has
    monkeypatch.setattr(srv_world, "has", lambda name: name == "maven-hashes" or has(name))
    monkeypatch.setattr(srv_world, "maven_versions",
                        lambda group, artifact: ["1.0"] if artifact == "srv-catalina" else [])
    asked, unplaced = [], {}
    packaging, published = poms_asked(asked, offline=True)
    table, _, summary = nvd.attach(srv_world, SRV_ITEMS, {}, {}, {"maven": "osv-maven"}, None, SRV_LISTINGS,
                                   jar_entries=published, packaging=packaging, unplaced_advisories=unplaced)
    # srv-catalina's jar is in the index, so its POM is not read; but its classes cannot be had offline, so not even
    # the CVE whose record names one of them is placed. srv's packaging cannot be read either. What needs neither: a
    # record that names the module itself, and an advisory of another build of it.
    assert {ident: [a["sibling_evidence"] for a in c["affects"].values()] for ident, c in table.items()} == {
        "CVE-2025-3104": ["modules_named"], "CVE-2025-3106": ["another_build"]}
    assert ("packaging", "org.acme.srv:srv-catalina", "1.0") not in asked
    assert ("entries", "org.acme.srv:srv-catalina", "1.0") in asked
    assert summary["pairs_left_out"] == {"sibling_not_read": 22} and summary["pairs_not_told_because"] == {"failed": 22}
    # The index has no jar of srv: its advisories are listed. It has one of srv-catalina, which was not delivered.
    listed, counted = rows_of(unplaced)
    assert listed == {("srv", "srv-coyote"): ["CVE-2025-3101", "CVE-2025-3109"], ("srv-gone",): ["CVE-2025-3107"],
                      ("srv-unread",): ["CVE-2025-3103"]}
    assert counted["CVE-2025-3102"] == counted["CVE-2025-3108"] == "jar_not_delivered"
    assert summary["siblings_not_read"] == 6
    assert nvd.siblings_left_out(summary, True) == ("candidates: 22 pairs for CVEs OSV attributes to another module of "
                                                    "the project left out (22 because the module OSV names could not "
                                                    "be read); an online scan can tell 22 of them")
    assert nvd.siblings_left_out(summary, False).endswith("left out (22 because the module OSV names could not be read)")
    assert nvd.siblings_left_out({"pairs_left_out": {"names_another_module": 2}}, True) is None


def test_no_candidates_without_the_datasets(world, tmp_path):
    table, links, summary = nvd.attach(world, [item("org.example:lib")], {}, {}, {}, None)
    assert table == {} and summary["checked"] is False
    assert summary["not_checked"] == "the local OSV dataset is not installed (binwitness db sync vulns)"
    # Not for want of a dataset: none would change it.
    summary = nvd.attach(world, [{**item("demo"), "ecosystem": "pypi", "purl": "pkg:pypi/demo@1.0"}], {}, {}, {}, None)[2]
    assert summary["not_checked"] == nvd.NOT_LOOKED_FOR
    assert nvd.attach(world, [], {}, {}, {}, "turned off")[2] == {"checked": False, "not_checked": "turned off"}


def test_a_subproject_learns_its_projects_cpe_and_a_product_numbered_otherwise_is_refused(family_world):
    linker = nvd.Linker(family_world)
    # None of acme:web's attributed CVEs is of web-embed's own groupId; all of them are of its family.
    embed = linker.links("maven", "org.acme.web.embed:web-embed")
    assert list(embed) == ["acme:web"] and embed["acme:web"].single
    core = linker.links("maven", "org.acme.web:web-core")
    assert list(core) == ["acme:web"] and (core["acme:web"].ranges_meet, core["acme:web"].ranges_apart) == (3, 0)
    # bundler:suite is on every CVE of the project, but no version of the package is in its 10.x releases.
    assert linker.apart("maven", "org.acme.web:web-core") == ["bundler:suite"]


def test_candidates_carry_what_their_records_name(family_world):
    table, links, summary = nvd.attach(family_world, FAMILY_ITEMS, FAMILY_FINDINGS, {}, {"maven": "osv-maven"}, None,
                                       FAMILY_LISTINGS)
    core, everything, embed, socks = (i["purl"] for i in FAMILY_ITEMS)
    assert list(table) == ["CVE-2025-1301", "CVE-2025-1302", "CVE-2025-1303", "CVE-2025-1304", "CVE-2025-1305"]
    # Named for web-socks, which has no CVEs to learn a CPE from: it reaches web-socks by name, and of the others
    # only the all-in-one jar that holds the named class.
    named = table["CVE-2025-1301"]
    assert named["modules_named"] == ["org.acme.web:web-socks"] and named["classes_named"] == ["SocksHandshakeDecoder"]
    assert {ref: (a["basis"], a["classes_in_jar"]) for ref, a in named["affects"].items()} == {
        everything: ("learned", ["SocksHandshakeDecoder"]), socks: ("named", ["SocksHandshakeDecoder"])}
    assert table["CVE-2025-1302"]["affects"][core]["related_findings"] == ["GHSA-f"]  # its text names the finding
    assert table["CVE-2025-1305"]["affects"][core]["related_findings"] == ["GHSA-f"]  # the finding's names it
    assert table["CVE-2025-1302"]["affects"][everything]["related_findings"] == []
    assert table["CVE-2025-1303"]["languages_named"] == ["Go"]
    assert all(a["other_language_only"] for a in table["CVE-2025-1303"]["affects"].values())
    classes = {ref: (a["classes_in_jar"], a["classes_not_in_jar"]) for ref, a in table["CVE-2025-1304"]["affects"].items()}
    assert classes == {core: ([], ["UrlFileNameViewController"]),
                       everything: (["UrlFileNameViewController", "CertPinner"], []), embed: (None, None)}
    assert summary["pairs"] == 14 and summary["components"]["with_link"] == 3
    assert summary["pairs_flagged"] == {"same_flaw_as_a_finding": 2, "other_language_only": 3,
                                        "named_classes_not_in_jar": 1, "advisory_names_another_module": 0,
                                        "fixed_classes_not_in_jar": 0, "below_listed_lines": 0,
                                        "sibling_module_undetermined": 0, "sibling_not_compared": 0}
    assert summary["pairs_by_basis"] == {"learned": 13, "named": 1} and summary["pairs_versions_from"] == {"nvd": 14}
    assert summary["pairs_reached_by_name"] == 1 and summary["pairs_left_out"] == {"names_another_module": 2}
    assert summary["links_refused"] == {"version_ranges_apart": 3}
    assert "bundler:suite" not in links[core]


# A library published in builds (acprov-jdk18on, acpkix-jdk15on) and in a FIPS edition whose modules OSV knows
# (acpkix-fips, ac-fips), all under one CPE. Its records name the FIPS module the flaw is in.
CRYPTO_OSV = [*[osv(f"GHSA-c{n}", f"CVE-2024-200{n}", "org.acme.crypto:acprov-jdk18on") for n in (1, 2, 3)],
              osv("GHSA-c4", "CVE-2024-2004", "org.acme.crypto:acpkix-fips"),
              osv("GHSA-c5", "CVE-2024-2005", "org.acme.crypto:ac-fips")]
CRYPTO_NVD = [
    *[record(f"CVE-2024-200{n}", cpe("acme", "crypto", versionEndExcluding="0.5")) for n in (1, 2, 3)],
    *[record(ident, cpe("acme", "crypto", versionEndExcluding="2.0"),
             description=f"{what} in Acme Crypto before 2.0. This also affects Acme Crypto FIPS before {module} 1.0.12.")
      for ident, what, module in [("CVE-2025-2101", "CMS SignedData without signers verifies", "acpkix-fips"),
                                  ("CVE-2025-2102", "A weak key is accepted", "ac-fips"),
                                  ("CVE-2025-2103", "An S/MIME part is not bound", "acmail-fips"),
                                  ("CVE-2025-2104", "OER decoding overflows", "acutil-fips"),
                                  ("CVE-2025-2105", "AuthEnvelopedData skips the tag length", "acpkix-fips")]],
]
CRYPTO_ITEMS = [item("org.acme.crypto:acprov-jdk18on"), item("org.acme.crypto:acpkix-jdk15on"),
                item("org.acme.crypto:acmail-jdk14")]
CRYPTO_LISTINGS = Listings({
    "org.acme.crypto:acprov-jdk18on": {"org/acme/crypto/asn1/cms/AuthEnvelopedData.class"},
    "org.acme.crypto:acpkix-jdk15on": {"org/acme/crypto/cms/CMSSignedData.class"},
})


@pytest.fixture
def crypto_world(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    db = LocalDb(tmp_path / "crypto")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*CRYPTO_OSV),
                                   **feed_routes(f"nvdcve-2.0-{YEAR}", *CRYPTO_NVD)})
    db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    return LocalDb.open(tmp_path / "crypto")


def test_a_record_naming_another_build_of_a_module_goes_to_that_module(crypto_world, monkeypatch):
    assert nvd.Linker(crypto_world).modules("org.acme.crypto:") == {
        "ac-fips": "org.acme.crypto", "acpkix-fips": "org.acme.crypto", "acprov-jdk18on": "org.acme.crypto"}
    prov, pkix, mail = (i["purl"] for i in CRYPTO_ITEMS)

    def attached():
        table, _, summary = nvd.attach(crypto_world, CRYPTO_ITEMS, {}, {}, {"maven": "osv-maven"}, None,
                                       CRYPTO_LISTINGS)
        return {ident: {ref: a["basis"] for ref, a in c["affects"].items()} for ident, c in table.items()}, \
            {ident: c["modules_named"] for ident, c in table.items()}, summary

    affects, named, summary = attached()
    # acpkix-fips is OSV's, acmail-fips is known as a build of the acmail jar at hand; their records leave the
    # provider for the module's builds at hand, which no CPE was learned for. One whose named class the
    # provider's jar holds stays on it. ac-fips is the provider's counterpart; acutil-fips is no module known.
    assert affects == {"CVE-2025-2101": {pkix: "named"}, "CVE-2025-2102": {prov: "learned"},
                       "CVE-2025-2103": {mail: "named"}, "CVE-2025-2104": {prov: "learned"},
                       "CVE-2025-2105": {prov: "learned", pkix: "named"}}
    assert named == {"CVE-2025-2101": ["org.acme.crypto:acpkix-fips"], "CVE-2025-2102": ["org.acme.crypto:ac-fips"],
                     "CVE-2025-2103": ["org.acme.crypto:acmail-fips"], "CVE-2025-2104": [],
                     "CVE-2025-2105": ["org.acme.crypto:acpkix-fips"]}
    assert summary["pairs_left_out"] == {"names_another_module": 2} and summary["pairs_reached_by_name"] == 3

    # The hash index of Maven Central knows the rest, of this family or of another.
    index = {"acutil-fips": ["org.acme.crypto"]}
    monkeypatch.setattr(crypto_world, "maven_groups", lambda artifact: index.get(artifact, []))
    affects, named, summary = attached()
    assert "CVE-2025-2104" not in affects and summary["pairs_left_out"] == {"names_another_module": 3}
    index["acutil-fips"] = ["org.other.crypto"]
    assert attached()[0]["CVE-2025-2104"] == {prov: "learned"}


def spring_page(*advisories):
    """As spring.io serves its security page's data: each advisory's affected modules are a JSON string."""
    return {"componentChunkName": "component---security", "path": "/security", "result": {"data": {"cves": {"nodes": [
        {"fields": {"slug": ident.lower(), "severity": "HIGH", "publishedAt": published, "project": "Acme Web",
                    "projectSlug": "acme-web",
                    "affected": None if modules is None else json.dumps({"artifacts": modules, "versions": []})}}
        for ident, published, modules in advisories]}}}}


SPRING_ROUTE = "/page-data/security/page-data.json"


def test_vendor_advisories_sync_and_a_layout_not_known_is_refused(tmp_path):
    db = LocalDb(tmp_path / "db")
    page = spring_page(("CVE-2026-0001", "August 20, 2026", ["org.acme:a", "not a module"]),
                       ("CVE-2026-0002", "July 1, 2026", None))
    page["result"]["data"]["cves"]["nodes"].append({"fields": {"slug": "end-of-support-notice"}})
    assert db.sync(["spring"], fetcher=fetcher(ScriptedTransport({SPRING_ROUTE: page})), log=lambda m: None) == {
        "spring": "downloaded 2 advisories, 1 of them naming modules"}
    assert [db.advisory_modules(c) for c in ("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")] == \
        [["org.acme:a"], [], None]
    assert db.state["spring"]["data_as_of"] == "2026-08-20"
    assert db.sync(["spring"], fetcher=fetcher(ScriptedTransport({SPRING_ROUTE: page})), log=lambda m: None) == {
        "spring": "up to date"}
    # An advisory amended without a new date is taken up, also by a database already reading the old copy.
    page["result"]["data"]["cves"]["nodes"][1]["fields"]["affected"] = json.dumps({"artifacts": ["org.acme:b"]})
    assert db.sync(["spring"], fetcher=fetcher(ScriptedTransport({SPRING_ROUTE: page})), log=lambda m: None) == {
        "spring": "downloaded 2 advisories, 2 of them naming modules"}
    assert db.advisory_modules("CVE-2026-0002") == ["org.acme:b"]
    # The page's data serves the site: laid out otherwise, it is refused, and the copy at hand stays.
    moved = ScriptedTransport({SPRING_ROUTE: {"result": {"pageContext": {}}}})
    assert db.sync(["spring"], fetcher=fetcher(moved), log=lambda m: None) == {
        "spring": "failed: spring.io: the security page's data is not laid out as expected"}
    empty = ScriptedTransport({SPRING_ROUTE: spring_page()})
    assert db.sync(["spring"], fetcher=fetcher(empty), log=lambda m: None) == {
        "spring": "failed: spring.io: the security page's data lists no advisories"}
    assert LocalDb(tmp_path / "db").advisory_modules("CVE-2026-0001") == ["org.acme:a"]
    assert LocalDb(tmp_path / "none").advisory_modules("CVE-2026-0001") is None


def test_a_vendor_advisory_reaches_the_modules_it_names_and_flags_the_others(family_world):
    page = spring_page(("CVE-2025-1305", "June 3, 2025", ["org.acme.web:web-socks"]),
                       ("CVE-2025-1304", "May 1, 2025", ["org.acme.web:web-core"]),
                       ("CVE-2025-1302", "May 1, 2025", ["org.other:thing"]), ("CVE-2025-1303", "April 30, 2025", []))
    family_world.sync(["spring"], fetcher=fetcher(ScriptedTransport({SPRING_ROUTE: page})), log=lambda m: None)
    table, _, summary = nvd.attach(family_world, FAMILY_ITEMS, FAMILY_FINDINGS, {}, {"maven": "osv-maven"}, None,
                                   FAMILY_LISTINGS)
    core, everything, embed, socks = (i["purl"] for i in FAMILY_ITEMS)

    def pairs(ident):
        return {ref: (a["basis"], a["advisory_names_another_module"]) for ref, a in table[ident]["affects"].items()}

    # A vendor can name the module a feature is used through while the flaw is in a shared one, so nothing is
    # left out for it: the modules it names are reached, the others flagged.
    assert pairs("CVE-2025-1305") == {core: ("learned", True), everything: ("learned", True),
                                      embed: ("learned", True), socks: ("advisory", False)}
    assert pairs("CVE-2025-1304") == {core: ("learned", False), everything: ("learned", True),
                                      embed: ("learned", True)}
    # A module of another project, or none, says nothing of this one.
    assert not any(a["advisory_names_another_module"] for ident in ("CVE-2025-1302", "CVE-2025-1303")
                   for a in table[ident]["affects"].values())
    assert table["CVE-2025-1305"]["advisory_modules"] == ["org.acme.web:web-socks"]
    assert table["CVE-2025-1301"]["advisory_modules"] == []
    assert summary["pairs"] == 15 and summary["pairs_reached_by_advisory"] == 1
    assert summary["pairs_flagged"]["advisory_names_another_module"] == 5 and summary["pairs_left_out"] == {
        "names_another_module": 2}
    assert summary["data_as_of"]["spring"] == "2025-06-03"


# ---- fix commits ------------------------------------------------------------------------------------------

WEB = "https://github.com/acme/web"
A, B, C, D, E = (letter * 7 for letter in "abcde")


def diff_of(*files):
    """A commit's diff as GitHub serves it, from (change, path before, path after) per file."""
    lines = []
    for change, old, new in files:
        lines.append(f"diff --git a/{old} b/{new}")
        if change == "added":
            lines.append("new file mode 100644")
        elif change == "deleted":
            lines.append("deleted file mode 100644")
        elif change == "renamed":
            lines += ["similarity index 90%", f"rename from {old}", f"rename to {new}"]
        # A changed line can begin like a file's header; only a header begins a line with it.
        lines += [f"--- a/{old}", f"+++ b/{new}", "@@ -1,2 +1,2 @@", "-diff --git a/x/src/main/java/X.java b/y", "+ok"]
    return ("\n".join(lines) + "\n").encode()


def changed(*paths):
    return diff_of(*(("modified", path, path) for path in paths))


SOURCES = "web/src/main/java/org/acme/web"
DIFFS = {A: diff_of(("modified", f"{SOURCES}/socks/SocksHandshakeDecoder.java", f"{SOURCES}/socks/SocksHandshakeDecoder.java"),
                    ("added", f"{SOURCES}/socks/SocksLimits.java", f"{SOURCES}/socks/SocksLimits.java")),
         B: changed(f"{SOURCES}/servlet/UrlFilenameViewController.java"),
         C: changed(f"{SOURCES}/core/Server.java"),
         E: changed("docs/index.html")}
DIFF_ROUTES = {f"/acme/web/commit/{sha}.diff": DIFFS.get(sha) for sha in (A, B, C, D, E)}


def cites(record_, *references):
    """The record with these references: (url, NVD's tags)."""
    return {**record_, "references": [{"url": url, "tags": list(tags)} for url, tags in references]}


# The family's records, citing commits: the attributed ones pages and a commit of acme/web, which tell that it is the
# project's repository (an attributed CVE's own commits are read too, since the project has several modules: another
# module's jar may reach it as a candidate); the candidates its commits, tagged or not as the patch, and one of
# another project.
FIX_CITED = {
    "CVE-2024-1001": [(f"{WEB}/releases/tag/v0.5", []), (f"{WEB}/commit/{E}", ["Patch"])],
    "CVE-2025-1302": [(f"{WEB}/commit/{D}", ["Patch"])],
    "CVE-2025-1303": [(f"{WEB}/commit/{E}", ["Patch"])],
    "CVE-2025-1304": [(f"{WEB}/commit/{B}", []), ("https://github.com/bundler/suite/commit/2222222", ["Patch"])],
    "CVE-2025-1305": [(f"{WEB}/commit/{A}", ["Patch"]), (f"{WEB}/commit/{C}#diff-1", ["Issue Tracking"])],
}
FIX_NVD = [cites(r, *FIX_CITED[r["id"]]) if r["id"] in FIX_CITED else r for r in FAMILY_NVD]


@pytest.fixture
def fix_world(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    db = LocalDb(tmp_path / "fixes")
    transport = ScriptedTransport({"/Maven/all.zip": osv_zip(*FAMILY_OSV),
                                   **feed_routes(f"nvdcve-2.0-{YEAR}", *FIX_NVD)})
    db.sync(["osv-maven", "nvd"], fetcher=fetcher(transport), log=lambda m: None)
    return LocalDb.open(tmp_path / "fixes")


def test_a_fix_commit_is_read_for_the_main_classes_it_changes():
    renamed = ("renamed", f"{SOURCES}/socks/Decoder.java", f"{SOURCES}/socks/FrameDecoder.java")
    diff = diff_of(("modified", f"{SOURCES}/core/Server.java", f"{SOURCES}/core/Server.java"),
                   ("added", f"{SOURCES}/core/Limits.java", f"{SOURCES}/core/Limits.java"),
                   ("deleted", f"{SOURCES}/core/Gone.java", f"{SOURCES}/core/Gone.java"), renamed,
                   ("modified", "web/src/main/jdk1.4/org/acme/web/core/Server.java",
                    "web/src/main/jdk1.4/org/acme/web/core/Server.java"),
                   ("modified", "web/src/test/java/org/acme/web/core/ServerTest.java",
                    "web/src/test/java/org/acme/web/core/ServerTest.java"),
                   ("modified", "docs/releasenotes.html", "docs/releasenotes.html"))
    # A renamed class by its name before: the name an affected version has.
    assert fixes.read_diff(io.BytesIO(diff)) == {
        "main": [["added", "java", "org.acme.web.core.Limits"], ["deleted", "java", "org.acme.web.core.Gone"],
                 ["modified", "java", "org.acme.web.core.Server"], ["modified", "jdk1.4", "org.acme.web.core.Server"],
                 ["renamed", "java", "org.acme.web.socks.Decoder"]],
        "java_elsewhere": 1, "other": 1, "reader": fixes.READER}
    assert fixes.read_diff(io.BytesIO(diff), limit=len(diff) - 1) == {"unread": "too large"}
    assert fixes.read_diff(io.BytesIO(b"")) == {"main": [], "java_elsewhere": 0, "other": 0, "reader": fixes.READER}


def test_the_commits_a_record_cites_and_what_its_fix_changed():
    references = [f"https://github.com/Acme/Web/commit/{A.upper()}#diff-1", f"{WEB}/commits/{A}",
                  f"{WEB}/pull/7/commits/{B}", "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
                  f"{WEB}/commit/notasha", "https://github.com/bundler/suite/commit/2222222", f"{WEB}.git",
                  f"https://gitlab.com/acme/web/-/commit/{C}"]
    assert fixes.commits_cited(references) == [("acme/web", A), ("bundler/suite", "2222222")]
    assert fixes.repositories_cited(references) == {"acme/web", "bundler/suite"}
    read = {f"acme/web@{A}": {"main": [["modified", "java", "org.acme.web.socks.Decoder"],
                                       ["added", "java", "org.acme.web.socks.Limits"]], "java_elsewhere": 0, "other": 1},
            f"acme/web@{B}": {"main": [["modified", "jdk1.4", "org.acme.web.core.Server"]], "java_elsewhere": 0,
                              "other": 0}}
    entry = {"commits": [f"acme/web@{A}", f"acme/web@{B}", f"acme/web@{C}"],
             "elsewhere": ["https://github.com/bundler/suite/commit/2222222"], "patch": [f"acme/web@{A}"]}
    fix = fixes.fix_of(entry, read)
    # The commits NVD tagged as the patch when it tagged any: another may be the one that brought the flaw in.
    assert (fix["classes"], fix["classes_added"], fix["classes_from"]) == (
        ["org.acme.web.socks.Decoder"], ["org.acme.web.socks.Limits"], "patch-tagged commits")
    assert [(c["url"], c["patch_tag"], c["read"]) for c in fix["commits"]] == [
        (f"{WEB}/commit/{A}", True, "main classes"), (f"{WEB}/commit/{B}", False, "main classes"),
        (f"{WEB}/commit/{C}", False, "not read")]
    assert fix["elsewhere"] == ["https://github.com/bundler/suite/commit/2222222"]
    untagged = fixes.fix_of({**entry, "patch": []}, read)
    assert (untagged["classes"], untagged["classes_from"], untagged["source_directories"]) == (
        ["org.acme.web.core.Server", "org.acme.web.socks.Decoder"], "commits not tagged as the patch",
        ["java", "jdk1.4"])
    unknown = fixes.fix_of({**entry, "patch": None}, read)
    assert (unknown["classes_from"], [c["patch_tag"] for c in unknown["commits"]]) == (
        "commits, tags not known", [None, None, None])
    assert fixes.fix_of({"commits": [], "elsewhere": [], "patch": None}, read) is None
    # A multi-release jar's version folders and a relocated copy hold a class too; a name that only ends alike
    # does not.
    entries = {"META-INF/versions/11/org/acme/web/socks/Decoder.class", "shaded/org/acme/web/core/Server.class",
               "org/acme/web/core/MyServer.class"}
    assert fixes.held(["org.acme.web.socks.Decoder", "org.acme.web.core.Server"], entries) == [
        "org.acme.web.socks.Decoder", "org.acme.web.core.Server"]
    assert fixes.held(["org.acme.web.core.Server"], {"org/acme/web/core/MyServer.class"}) == []
    assert fixes.held(["org.acme.web.core.Server"], None) is None


def test_commit_references_are_kept_with_their_tags_and_a_copy_stored_without_is_downloaded_again(world, capsys):
    many = {**record("CVE-2025-0099", cpe("example", "lib")),
            "references": [{"url": f"https://example.org/{n}"} for n in range(30)]
            + [{"url": f"{WEB}/commit/{A}", "tags": ["Patch"]}, {"url": f"{WEB}/commit/{A}"}, {"url": f"{WEB}/commit/{B}"}]}
    stored = nvd.compact(many)
    assert len(stored["references"]) == nvd.REFERENCES_KEPT
    assert stored["fix_refs"] == [[f"{WEB}/commit/{A}", True], [f"{WEB}/commit/{B}", False]]
    assert world.state["nvd"]["layout"] == nvd.LAYOUT
    del world.state["nvd"]["layout"]
    world._write_state()
    assert main(["db", "status", "--db-dir", str(world.directory)]) == 0
    assert "the next sync downloads it again (about 235 MB)" in capsys.readouterr().out
    logged = []
    transport = ScriptedTransport(feed_routes(f"nvdcve-2.0-{YEAR}", *NVD_RECORDS))
    assert world.sync(["nvd"], fetcher=fetcher(transport), log=logged.append) == {
        "nvd": f"downloaded {len(NVD_RECORDS) - 3} records with a CPE"}
    assert any("earlier version" in line for line in logged) and world.state["nvd"]["layout"] == nvd.LAYOUT


def asked(transport) -> list[str]:
    return [url for _, url, _ in transport.calls]


def commits_asked(transport) -> list[str]:
    return [url for url in asked(transport) if url not in fixes.VENDOR_PAGES]


# Without the CNAs' records, fixes says what it leaves out.
ALONE = "; without cvelist, the commits the CNAs' records cite are not read"


def test_fix_commits_sync_from_github_and_go_on_where_they_stopped(fix_world, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(localdb, "FIX_WORKERS", 1)
    limited = [2]

    def limited_twice(method, url, body):
        if limited[0]:
            limited[0] -= 1
            return 429, b""
        return DIFFS[A]
    slept = []
    first = ScriptedTransport({**DIFF_ROUTES, f"/acme/web/commit/{A}.diff": limited_twice,
                               f"/acme/web/commit/{C}.diff": (503, b"")})
    assert fix_world.sync(["fixes"], fetcher=localdb.Fetcher(opener=opener(first), sleep=slept.append),
                          log=lambda m: None) == {
        "fixes": "fetched 4 commits; 4 of the 5 cited by 5 records and 2 OSV advisories held; 1 not fetched (downloads failed): "
                 f"sync fixes again later{ALONE}"}
    # GitHub's 429 passes: it is waited out, as a server error is, rather than ending the sync.
    assert slept == [2, 4, 2, 4, 8, 16]
    # Besides the commits, only the vendor's security pages are asked for: here none can be fetched.
    assert {url for url in asked(first) if not url.startswith("https://github.com/acme/web/commit/")} == \
        set(fixes.VENDOR_PAGES)
    assert fix_world.state["fixes"]["commits_not_read"] == 1
    assert main(["db", "status", "--db-dir", str(fix_world.directory)]) == 0
    assert "4 commits read; 1 not fetched yet: sync fixes again" in capsys.readouterr().out
    assert [c["read"] for c in fix_world.fix_of("CVE-2025-1305")["commits"]] == ["main classes", "not read"]
    assert [c["read"] for c in fix_world.fix_of("CVE-2025-1302")["commits"]] == ["not found"]
    # An attributed CVE's fix, as NVD tags it: its commit changed no main-code class.
    attributed = fix_world.fix_of("CVE-2024-1001")
    assert ([(c["patch_tag"], c["read"]) for c in attributed["commits"]], attributed["classes"]) == (
        [(True, "no main-code class")], [])
    # What was fetched stays, also when the sync was cut short before it was recorded: only the rest is asked.
    del fix_world.state["fixes"]
    fix_world._write_state()
    rest = ScriptedTransport(DIFF_ROUTES)
    assert fix_world.sync(["fixes"], fetcher=fetcher(rest), log=lambda m: None) == {
        "fixes": f"fetched 1 commit; 5 of the 5 cited by 5 records and 2 OSV advisories held{ALONE}"}
    assert [url.rsplit("/", 1)[1] for url in commits_asked(rest)] == [f"{C}.diff"]
    again = ScriptedTransport(DIFF_ROUTES)
    assert fix_world.sync(["fixes"], fetcher=fetcher(again), log=lambda m: None) == {
        "fixes": f"up to date: 5 commits cited by 5 records and 2 OSV advisories{ALONE}"}
    assert commits_asked(again) == []
    # Before reader 3 a quoted path could have been read short, even in an otherwise valid digest.
    stored = json.loads(fix_world.path("fixes").read_text("utf-8"))
    for key, read in stored["commits"].items():
        stored["commits"][key] = read | {"reader": 2}
    fix_world.path("fixes").write_text(json.dumps(stored), "utf-8")
    fix_world._fixes = None
    older = ScriptedTransport({**DIFF_ROUTES, f"/acme/web/commit/{A}.diff": b"<html>Too many requests</html>"})
    assert fix_world.sync(["fixes"], fetcher=fetcher(older), log=lambda m: None) == {
        "fixes": "fetched 3 commits; 4 of the 5 cited by 5 records and 2 OSV advisories held; 1 not fetched (downloads failed): "
                 f"sync fixes again later{ALONE}"}
    assert sorted(url.rsplit("/", 1)[1] for url in commits_asked(older)) == sorted(
        f"{sha}.diff" for sha in (A, B, C, D, E) if DIFFS.get(sha) is not None)
    held = json.loads(fix_world.path("fixes").read_text("utf-8"))["commits"]
    assert sorted(held) == sorted(f"acme/web@{sha}" for sha in (B, C, D, E))
    assert all(read["reader"] == (2 if read.get("unread") else fixes.READER) for read in held.values())
    # When GitHub keeps refusing, the sync stops asking, and is not a failure: the next one goes on.
    fix_world.remove(["fixes"])
    monkeypatch.setattr(localdb, "FIX_FAILURES_TO_STOP", 2)
    refused = ScriptedTransport({"github.com": (429, b"")})
    assert fix_world.sync(["fixes"], fetcher=fetcher(refused), log=lambda m: None) == {
        "fixes": "fetched 0 commits; 0 of the 5 cited by 5 records and 2 OSV advisories held; 5 not fetched (GitHub stopped answering): "
                 f"sync fixes again later{ALONE}"}
    assert len(commits_asked(refused)) == 2 * localdb.Fetcher.retries
    assert LocalDb(tmp_path / "none").sync(["fixes"], fetcher=fetcher(refused), log=lambda m: None) == {
        "fixes": "failed: fixes are read from the NVD records of Maven packages: install nvd and osv-maven first "
                 "(binwitness db sync nvd osv-maven fixes)"}


def test_the_commits_of_attributed_cves_are_read_too_and_are_in_no_record(tmp_path, monkeypatch):
    # One module alone in its project: no other module's jar can reach its CVEs as candidates, so no record has them.
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    lone = osv("GHSA-lone", "CVE-2025-0777", "org.lone:only")
    lone["references"] = [{"type": "FIX", "url": f"{WEB}/commit/{A}"}, {"type": "WEB", "url": f"{WEB}/pull/9"},
                          {"type": "WEB", "url": f"https://github.com/github/advisory-database/commit/{'9' * 40}"}]
    page = f'''<p><strong>Important: x</strong> <a href="https://www.cve.org/CVERecord?id=CVE-2025-0778">CVE-2025-0778</a></p>
        <p>Fixed with <a href="{WEB}/commit/{C}">{C}</a>.</p>'''.encode()
    routes = {"/Maven/all.zip": osv_zip(lone, osv("GHSA-page", "CVE-2025-0778", "org.other:one")), **DIFF_ROUTES, "/security-9.html": page,
              **feed_routes(f"nvdcve-2.0-{YEAR}", cites(record("CVE-2025-0777", cpe("lone", "only")), (f"{WEB}/commit/{B}", ["Patch"])))}
    db = LocalDb(tmp_path / "db")
    outcomes = db.sync(["osv-maven", "nvd", "fixes"], fetcher=fetcher(ScriptedTransport(routes)), log=lambda m: None)
    assert outcomes["fixes"] == f"fetched 3 commits; 3 of the 3 cited by 0 records and 1 OSV advisory held{ALONE}"
    db = LocalDb.open(tmp_path / "db")
    assert json.loads(db.path("fixes").read_text("utf-8"))["records"] == {}
    assert db.fix_of("CVE-2025-0777") is None and db.fix_of("CVE-2025-0778") is None
    assert db.fix_commit(f"acme/web@{B}")["main"] == [["modified", "java", "org.acme.web.servlet.UrlFilenameViewController"]]
    # What a scan then looks up is there, with no network.
    from binwitness.net import Net
    from binwitness.reachability import FixReader
    reader = FixReader(Net(cache_dir=tmp_path / "cache", offline=True, transport=None), db)
    fix = reader.fix({"cves": ["CVE-2025-0777"], "references": [f"{WEB}/commit/{A}"], "fix_references": [f"{WEB}/commit/{A}"]})
    assert not fix.not_read and len(fix.classes) == 2
    fix = reader.fix({"cves": ["CVE-2025-0778"], "references": [], "fix_references": []})
    assert fix.classes == ["org.acme.web.core.Server"] and "the vendor's security page" in fix.source
    # A copy from before these were read lacks them, and the next sync tells so.
    stored = json.loads(db.path("fixes").read_text("utf-8"))
    stored["commits"] = {}
    db.path("fixes").write_text(json.dumps(stored), "utf-8")
    assert db._fixes_unread() == 3


FIX_LISTINGS = Listings({**FAMILY_LISTINGS.entries, "org.acme.web.embed:web-embed": {
    "META-INF/versions/11/org/acme/web/socks/SocksHandshakeDecoder.class"}})


def test_a_commit_outside_the_repositories_the_package_s_records_cite_is_taken_on_the_advisory_s_typing_not_nvd_s_tag(
        tmp_path, monkeypatch):
    # The fixes dataset is built while CVE-2023-0001 is not yet attributed; OSV attributes it later, typing the
    # commit NVD tags as the fix, and citing another.
    from binwitness.reachability import FixReader
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    lib = cpe("example", "lib", versionEndExcluding="2.0")
    fix, other = (f"https://github.com/example/lib/commit/{n * 40}" for n in "15")
    advisory = {"cves": ["CVE-2023-0001"], "references": [fix, other], "fix_references": [fix]}

    def built(directory, *attributed_cites):
        records = [cites(record("CVE-2023-0002", lib), *attributed_cites),
                   cites(record("CVE-2023-0001", lib), (fix, ["Patch"]))]
        transport = ScriptedTransport({"/Maven/all.zip": osv_zip(osv("GHSA-old", "CVE-2023-0002", "org.example:lib")),
                                       **feed_routes(f"nvdcve-2.0-{YEAR}", *records)})
        LocalDb(tmp_path / directory).sync(["osv-maven", "nvd", "fixes"], fetcher=fetcher(transport),
                                           log=lambda m: None)
        db = LocalDb.open(tmp_path / directory)
        return db, db._fix_records()["CVE-2023-0001"]

    # Whether the package's records cite no repository or another of the vendor's, the commit is taken to be another
    # project's: NVD's tag does not take it, and the tag left out is named; the advisory's typing it as the fix does.
    for directory, attributed_cites in (("alone", ()),
                                        ("apart", (("https://github.com/example/lib-docs/releases/tag/v1", []),))):
        db, entry = built(directory, *attributed_cites)
        assert (entry["elsewhere"], entry["elsewhere_reason"]) == ([fix], fixes.OTHER_REPOSITORY)
        assert FixReader(None, db)._chosen(advisory) == ([f"example/lib@{'1' * 40}"], "typed as the fix by the advisory")
        assert FixReader(None, db)._chosen({**advisory, "fix_references": []}) == (
            [f"example/lib@{'5' * 40}"], "cited, none marked as the fix; left out as another repository's though "
                                         f"marked as the patch: example/lib@{'1' * 40}")


def test_a_fix_that_changed_classes_the_jar_lacks_flags_the_pair(fix_world):
    def attached():
        return nvd.attach(fix_world, FAMILY_ITEMS, FAMILY_FINDINGS, {}, {"maven": "osv-maven"}, None, FIX_LISTINGS)
    before, _, _ = attached()
    fix_world.sync(["fixes"], fetcher=fetcher(ScriptedTransport(DIFF_ROUTES)), log=lambda m: None)
    table, _, summary = attached()
    core, everything, embed, _ = (i["purl"] for i in FAMILY_ITEMS)
    # Nothing is left out for it.
    assert {(c, ref) for c, x in table.items() for ref in x["affects"]} == \
        {(c, ref) for c, x in before.items() for ref in x["affects"]}

    def pairs(ident):
        return {ref: (a["fixed_classes_in_jar"], a["fixed_classes_not_in_jar"]) for ref, a in table[ident]["affects"].items()}
    decoder = "org.acme.web.socks.SocksHandshakeDecoder"
    # The patch-tagged commit's classes, not those of the other commit cited (web-core holds Server).
    socks = table["CVE-2025-1305"]
    assert (socks["fixed_classes"], socks["classes_added_by_fix"], socks["fixed_classes_from"]) == (
        [decoder], ["org.acme.web.socks.SocksLimits"], "patch-tagged commits")
    assert pairs("CVE-2025-1305") == {core: ([], True), everything: ([decoder], False), embed: ([decoder], False)}
    servlet = table["CVE-2025-1304"]
    assert (servlet["fixed_classes_from"], servlet["fix_commits_elsewhere"]) == (
        "commits not tagged as the patch", ["https://github.com/bundler/suite/commit/2222222"])
    viewer = "org.acme.web.servlet.UrlFilenameViewController"
    assert pairs("CVE-2025-1304") == {core: ([], True), everything: ([viewer], False), embed: ([], True)}
    # A commit not found, or one that changes no main code, says nothing of the jar.
    for ident in ("CVE-2025-1302", "CVE-2025-1303"):
        assert table[ident]["fixed_classes"] == [] and not any(a["fixed_classes_not_in_jar"]
                                                               for a in table[ident]["affects"].values())
    assert [c["read"] for c in table["CVE-2025-1303"]["fix_commits"]] == ["no main-code class"]
    assert table["CVE-2025-1301"]["fix_commits"] == [] and table["CVE-2025-1301"]["fixed_classes_from"] is None
    assert summary["pairs_flagged"]["fixed_classes_not_in_jar"] == 3
    assert summary["fix_commits"] == {
        "candidates_citing_a_commit": 4, "candidates_with_fixed_classes": 2,
        "commits": {"main classes": 3, "no main-code class": 1, "not found": 1}, "commits_elsewhere": 1,
        "candidates_by_classes_from": {"commits not tagged as the patch": 1, "patch-tagged commits": 1},
        "pairs_flagged_by_classes_from": {"commits not tagged as the patch": 2, "patch-tagged commits": 1}}
    assert summary["data_as_of"]["fixes"] == fix_world.data_as_of("nvd")
    # Installed but not read, as no candidate cites a commit: not among the copies the candidates are as of.
    _, _, none_cited = nvd.attach(LocalDb(fix_world.directory), [], {}, {}, {"maven": "osv-maven"}, None,
                                  FIX_LISTINGS)
    assert "nvd" in none_cited["data_as_of"] and "fixes" not in none_cited["data_as_of"]

    class Shaded(Listings):
        """web-core as a library shaded into a host: of the host's classes, the decoder is no one library's."""

        def unsure(self, found):
            return {"org/acme/web/socks/SocksHandshakeDecoder.class"} if found["name"] == "org.acme.web:web-core" \
                else set()
    table, _, _ = nvd.attach(fix_world, FAMILY_ITEMS, FAMILY_FINDINGS, {}, {"maven": "osv-maven"}, None,
                             Shaded(FIX_LISTINGS.entries))
    assert pairs("CVE-2025-1305")[core] == ([], False)
    assert pairs("CVE-2025-1304")[core] == ([], True)


# ---- scans, files, MCP ------------------------------------------------------------------------------------

def online_scan(tmp_path, delivery, candidates_db, **options):  # noqa: F811
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport(routes()), sleep=lambda s: None)
    return scan([delivery], net, Options(first_party_groups=("com.acme",), scan_js=False, **options),
                log=lambda m: None, candidates_db=candidates_db)


def test_an_online_scan_has_candidates_apart_from_its_findings(tmp_path, delivery, world):  # noqa: F811
    result = online_scan(tmp_path, delivery, world)
    lib = next(c for c in result["components"] if c["name"] == "org.example:lib")
    assert lib["vulnerabilities"] == ["CVE-2023-0001"]  # from the online lookup; not a candidate as well
    assert list(result["candidates"]) == ["CVE-2025-0004", "CVE-2025-0007", "CVE-2025-0008"]
    assert result["summary"]["vulnerabilities"]["total"] == len(result["vulnerabilities"])
    assert "CVE-2025-0004" not in result["vulnerabilities"]
    assert set(result["candidate_links"]) == {lib["purl"]}
    assert result["options"]["lookup"] == "online"
    assert set(result["data_sources"]["local"]) == {"nvd", "osv-maven"}
    assert result["data_sources"]["local"]["nvd"]["data_as_of"] == world.data_as_of("nvd")
    out = tmp_path / "out"
    write_all(result, out)
    assert "CVE-2025-0004" not in (out / "sbom.cdx.json").read_text("utf-8")
    assert "CVE-2025-0004" not in (out / "vulnerabilities.csv").read_text("utf-8")
    rows = list(csv.DictReader((out / "candidates.csv").open(encoding="utf-8-sig")))
    assert [(r["id"], r["component"], r["affected versions"], r["versions from"]) for r in rows][0] == (
        "CVE-2025-0004", lib["purl"], "< 2.0", "NVD")
    assert rows[0]["link learned from"] == "CVE-2024-0013 CVE-2024-0012 CVE-2024-0011"
    assert rows[0]["data as of"].startswith("nvd ") and "osv-maven " in rows[0]["data as of"]
    text = render_summary(result)
    assert "candidates   3 CVE records not attributed to a package in the local OSV data, not counted above" in text
    assert "NVD has given no CPE yet to 2 records (local nvd of " in text


CANDIDATES_NEXT = "candidates: looking for NVD records not attributed to a package, for 5 component(s)"
UPGRADES_NEXT = "upgrade advice: looking for versions to move 2 component(s) with findings to"


@pytest.mark.parametrize("options, has_nvd, expected", [
    ({}, True, [CANDIDATES_NEXT, UPGRADES_NEXT]),
    ({}, False, [UPGRADES_NEXT]),
    ({"upgrades": False}, True, [CANDIDATES_NEXT]),
    ({"vulnerabilities": False}, True, [])],
    ids=["both", "no-nvd-dataset", "no-upgrades", "no-vulns"])
def test_a_step_that_can_take_minutes_says_so_before_it_asks_anybody(tmp_path, delivery, world, options, has_nvd, expected):  # noqa: F811
    """Two steps read the versions and POMs of the packages from their registry. On a slow network nothing else tells them from a hang."""
    happened, answer = [], ScriptedTransport(routes())

    def transport(request, *rest, **more):
        happened.append("asked")
        return answer(request, *rest, **more)
    given = {"first_party_groups": ("com.acme",), "scan_js": False, "licenses": False, **options}
    # Candidates are not looked for in Python packages, which the number leaves out.
    (tmp_path / "python").mkdir()
    (tmp_path / "python/requirements.txt").write_text("six==1.16.0\n", "utf-8")

    def lines(offline: bool) -> list[str]:
        happened.clear()
        result = scan([delivery, tmp_path / "python"], Net(cache_dir=tmp_path / "cache", offline=offline, transport=transport, sleep=lambda s: None),
                      Options(**given), log=happened.append, candidates_db=world if has_nvd else None)
        assert [item["ecosystem"] for item in result["components"]].count("maven") == 5 and len(result["components"]) == 6
        assert offline or not expected or sum(1 for item in result["components"] if item["vulnerabilities"]) == 2
        return [line for line in happened if ": looking for" in line]
    assert lines(offline=False) == expected
    for line, before, after in ((CANDIDATES_NEXT, "vulnerabilities: ", "candidates: 3 "), (UPGRADES_NEXT, "vulnerabilities: ", "upgrade advice: upgrade")):
        if line in expected:
            [earlier], [later] = ([at for at, said in enumerate(happened) if said.startswith(start)] for start in (before, after))
            assert earlier < happened.index(line) < later
    if UPGRADES_NEXT in expected:
        # The first question of the step comes after its line.
        assert "asked" in happened[happened.index(UPGRADES_NEXT):]
    assert lines(offline=True) == []


@pytest.mark.parametrize("why, options, expected", [
    ("no nvd dataset", {}, "the nvd dataset is not installed (binwitness db sync nvd vulns)"),
    ("no vulnerability lookup", {"vulnerabilities": False}, "the vulnerability lookup was turned off (--no-vulns)"),
])
def test_a_scan_says_when_candidates_were_not_looked_for(tmp_path, delivery, why, options, expected):  # noqa: F811
    result = online_scan(tmp_path, delivery, None, **options)
    assert result["candidates"] == {} and result["summary"]["candidates"]["checked"] is False
    assert expected in result["summary"]["candidates"]["not_checked"]
    out = tmp_path / "out"
    write_all(result, out)
    rows = list(csv.reader((out / "candidates.csv").open(encoding="utf-8-sig")))
    # Never an empty table, which reads as none.
    assert rows[1][0] == "not checked" and expected in rows[1][rows[0].index("description")]
    if options.get("vulnerabilities", True):
        assert "candidates   not checked: " in render_summary(result)


def test_crosscheck_marks_the_other_tools_findings_that_are_candidates(tmp_path, delivery, world):  # noqa: F811
    result = online_scan(tmp_path, delivery, world)
    other = tmp_path / "other.csv"
    other.write_text("component,version,vulnerability\norg.example:lib,1.0,CVE-2025-0004\n"
                     "org.example:lib,1.0,CVE-2099-0001\n", "utf-8")
    github = Net(cache_dir=tmp_path / "gh", transport=ScriptedTransport({"api.github.com": [], "api.osv.dev": {}}),
                 sleep=lambda s: None)
    report = crosscheck(result, load_other(str(other)), github)
    marked = {x["id"]: x["candidate_cpe"] for x in report["only_theirs"]}
    assert marked == {"CVE-2025-0004": "example:lib", "CVE-2099-0001": None}
    assert sum(report["summary"]["only_theirs_among_candidates"].values()) == 1
    assert report["summary"]["candidates_checked"] is True


PLAIN = {"candidate": {"id": "CVE-2025-0004", "disputed": False, "fix_commits_elsewhere": []},
         "affects": [{"basis": "learned", "versions_from": "nvd", "conditional": False, "flags": []}],
         "links": [{"cpe": "example:lib", "packages": 1, "single_cve": False}]}


def test_what_to_check_of_a_candidate_explains_what_its_record_holds():
    plain = candidate_judging(PLAIN)
    assert "does it name this library" in plain[0] and "first pass" in plain[-1]
    assert not re.search(r"sibling|below_listed_lines|conditional|corroborated|fixed_classes|flags are", " ".join(plain))
    assert len(json.dumps(plain)) < 1700


@pytest.mark.parametrize("field, value, flag", [
    ("related_findings", ["CVE-2024-1"], "same_flaw_as_a_finding"), ("other_language_only", True, "other_language_only"),
    ("classes_not_in_jar", ["a.B"], "named_classes_not_in_jar"),
    ("advisory_names_another_module", True, "advisory_names_another_module"),
    ("fixed_classes_not_in_jar", True, "fixed_classes_not_in_jar"), ("below_listed_lines", True, "below_listed_lines"),
    ("sibling_evidence", "main_module", "sibling_module_undetermined"),
    ("sibling_evidence", "fixed_classes_only", "sibling_not_compared")])
def test_every_flag_of_a_candidate_is_explained(field, value, flag):
    assert nvd.flags_of({field: value}) == [flag]
    said = " ".join(candidate_judging({**PLAIN, "affects": [{**PLAIN["affects"][0], "flags": [flag]}]}))
    assert "not verdicts" in said and flag in said


@pytest.mark.parametrize("where, field, value", [
    ("affects", "conditional", True), ("affects", "corroborated", True), ("links", "single_cve", True),
    ("affects", "single_cve_link", True), ("candidate", "disputed", True), ("candidate", "fixed_classes", ["a.B"]),
    ("candidate", "classes_added_by_fix", ["a.C"]), ("candidate", "fix_source_directories", ["java"]),
    ("candidate", "fix_commits_elsewhere", ["https://example.org/c"]), ("affects", "classes_in_jar", ["a.B"]),
    *(("affects", "basis", basis) for basis in ("named", "advisory", "cna_package", "cna_cpe", "cna_learned",
                                                "advisory_direct", "sibling", "ranges_differ")),
    *(("affects", "sibling", kind) for kind in ("aggregate", "umbrella", "unknown")),
    *(("affects", "versions_from", whose) for whose in ("cna", "advisory", "osv"))])
def test_every_term_of_a_candidate_is_explained(where, field, value):
    held = PLAIN[where] if where == "candidate" else PLAIN[where][0]
    changed = {**held, field: value}
    said = " ".join(candidate_judging({**PLAIN, where: changed if where == "candidate" else [changed]}))
    assert field in said and (not isinstance(value, str) or value in said.lower())


def test_mcp_lists_candidates_and_gives_what_to_check(tmp_path, delivery, world):  # noqa: F811
    result = online_scan(tmp_path, delivery, world)
    write_all(result, tmp_path / "out")
    service = Service(Config(results=tmp_path / "results", lookup="local"),
                      net=Net(cache_dir=tmp_path / "c", offline=True, transport=ScriptedTransport({"": never})))
    scan_id = service.open_result(str(tmp_path / "out"))["scan_id"]
    assert service.overview(scan_id)["candidates"]["total"] == 3
    assert "3 candidates (leads, not findings" in service.overview(scan_id)["coverage"]["candidates"]
    listed = service.list_candidates(scan_id, min_severity="high")
    assert [c["id"] for c in listed["candidates"]] == ["CVE-2025-0004", "CVE-2025-0007"]
    assert "not findings" in listed["note"]
    assert [c["id"] for c in service.list_candidates(scan_id, include_disputed=False)["candidates"]] == [
        "CVE-2025-0004", "CVE-2025-0007"]
    assert service.list_candidates(scan_id, text="nothing-like-it")["total"] == 0
    assert [c["id"] for c in service.list_candidates(scan_id, text="cve-2025-0004")["candidates"]] == ["CVE-2025-0004"]
    detail = service.get_candidate(scan_id, "cve-2025-0004")
    affected = detail["affects"][0]
    assert affected["versions"] == "< 2.0" and affected["findings_of_the_component"] == 1
    assert affected["link"] == "org.example:lib -> example:lib" and affected["flags"] == []
    [link] = detail["links"]
    assert link["learned_from"] == ["CVE-2024-0013", "CVE-2024-0012", "CVE-2024-0011"]
    assert "3 of the 3 CVEs OSV attributes to org.example:lib" in link["meaning"]
    assert "NVD's versions overlap OSV's on 3 of the 3 CVEs" in link["meaning"]
    assert detail["candidate"]["references"] == ["https://example.org/CVE-2025-0004"]
    assert any("first pass" in line for line in detail["judging"])
    component = service.get_component(scan_id, "org.example:lib")["component"]
    assert [c["id"] for c in component["candidates"]] == ["CVE-2025-0004", "CVE-2025-0007", "CVE-2025-0008"]
    with pytest.raises(Refused, match="a finding of this scan, not a candidate; get_vulnerability"):
        service.get_candidate(scan_id, "CVE-2023-0001")
    with pytest.raises(Refused, match="not a finding but a candidate of this scan; get_candidate"):
        service.get_vulnerability(scan_id, "CVE-2025-0004")


def test_mcp_on_a_result_from_before_candidates(tmp_path, delivery, world):  # noqa: F811
    result = online_scan(tmp_path, delivery, world)
    for key in ("candidates", "candidate_links"):
        del result[key]
    del result["summary"]["candidates"]
    result["tool"]["version"] = "0.3.2"
    out = tmp_path / "old"
    out.mkdir()
    (out / "binwitness.json").write_text(json.dumps(result), "utf-8")
    service = Service(Config(results=tmp_path / "results", lookup="local"),
                      net=Net(cache_dir=tmp_path / "c", offline=True, transport=ScriptedTransport({"": never})))
    scan_id = service.open_result(str(out))["scan_id"]
    state = service.list_candidates(scan_id)["candidates"]
    assert state["checked"] is False and "binwitness 0.3.2, before candidates existed" in state["not_checked"]
    with pytest.raises(Refused, match="candidates were not looked for"):
        service.get_candidate(scan_id, "CVE-2025-0004")
    assert "candidates" not in service.get_component(scan_id, "org.example:lib")["component"]
    assert render_summary(result).count("candidates") == 0


def test_links_shared_by_relocation_reach_the_files_and_the_mcp_tools(tmp_path, delivery, world):  # noqa: F811
    result = online_scan(tmp_path, delivery, world)
    table, links, summary = nvd.attach(world, MOVED_ITEMS, {}, {}, {"maven": "osv-maven"}, None,
                                       moved_to=moves_asked([]))
    result["candidates"], result["candidate_links"], result["summary"]["candidates"] = table, links, summary
    out = tmp_path / "out"
    write_all(result, out)
    rows = {(r["id"], r["component"]): r for r in csv.DictReader((out / "candidates.csv").open(encoding="utf-8-sig"))}
    assert rows[("CVE-2025-0004", "pkg:maven/org.example/lib@1.0")]["reached by"] == "learned link"
    assert rows[("CVE-2025-0004", "pkg:maven/org.newhome/lib@1.0")]["reached by"] == \
        "link learned for org.example:lib, relocated by the POM of org.example:lib 1.2"
    assert [r["reached by"] for (_, ref), r in rows.items() if ref == "pkg:maven/org.older/solo@1.0"] == [
        "link learned for org.lonely:solo, relocated by the POM of org.older:solo 2.0"] * 2
    assert "(reached by learned link 4, link learned for relocated coordinates 6)" in render_summary(result)
    assert "; 1 POMs not read to tell whether an artifact was relocated" in render_summary(result)
    service = Service(Config(results=tmp_path / "results", lookup="local"),
                      net=Net(cache_dir=tmp_path / "c", offline=True, transport=ScriptedTransport({"": never})))
    scan_id = service.open_result(str(out))["scan_id"]
    state = service.overview(scan_id)["candidates"]
    assert state["relocations_not_read"] == 1 and len(state["links_shared_by_relocation"]) == 2
    detail = service.get_candidate(scan_id, "CVE-2025-0302")
    assert [(a["basis"], a["relocated_by"]) for a in detail["affects"]] == [("relocated", "the POM of org.older:solo 2.0")]
    # (The items attached are not among the scan's components, so the component goes unnamed.)
    assert detail["links"][0]["meaning"].startswith(
        "learned for org.lonely:solo, which the POM of org.older:solo 2.0 relocates to or from the package: "
        "1 of the 1 CVEs OSV attributes to org.lonely:solo")


def test_siblings_reach_the_files_and_the_mcp_tools(tmp_path, delivery, world, srv_world):  # noqa: F811
    result = online_scan(tmp_path, delivery, world)
    packaging, published = poms_asked([])
    table, links, summary = nvd.attach(srv_world, SRV_ITEMS, {}, {}, {"maven": "osv-maven"}, None, SRV_LISTINGS,
                                       jar_entries=published, packaging=packaging)
    result["candidates"], result["candidate_links"], result["summary"]["candidates"] = table, links, summary
    out = tmp_path / "out"
    write_all(result, out)
    rows = {(r["id"], r["component"]): r for r in csv.DictReader((out / "candidates.csv").open(encoding="utf-8-sig"))}
    core, jasper, embed = (i["purl"] for i in SRV_ITEMS)
    assert ("CVE-2025-3101", core) not in rows      # nothing tells which module has the flaw
    # Until 1.18 it was put on the main module; such a result is still read.
    before = {**result, "candidates": {"CVE-2025-3101": {**table["CVE-2025-3104"], "id": "CVE-2025-3101", "affects": {
        core: {**table["CVE-2025-3104"]["affects"][jasper], "sibling_evidence": "main_module"}}}}}
    write_all(before, tmp_path / "before")
    [old] = csv.DictReader((tmp_path / "before" / "candidates.csv").open(encoding="utf-8-sig"))
    assert (old["reached by"], old["versions from"], old["module not determined by the record"]) == (
        "learned link; OSV attributes the CVE to org.acme.srv:srv, which publishes no jar at this version: the record "
        "does not say which module; this is the project's main one", "OSV's advisory for the other module", "yes")
    assert rows[("CVE-2025-3104", jasper)]["reached by"] == (
        "learned link; OSV attributes the CVE to org.acme.srv:srv, and the record names this module")
    assert rows[("CVE-2025-3106", core)]["reached by"] == (
        "OSV attributes the CVE to org.acme.srv:srv-core-jdk18on, another build of this very module")
    assert rows[("CVE-2025-3102", embed)]["reached by"] == (
        "learned link; OSV attributes the CVE to org.acme.srv:srv-catalina, whose code this jar bundles: it holds at "
        "least half of its classes")
    assert rows[("CVE-2025-3102", embed)]["module not determined by the record"] == ""
    text = render_summary(result)
    assert "(reached by a CVE OSV attributes to another module of the project 4), flagged for review: none" in text
    assert ("the record names another module 2, the jar lacks the classes concerned, or most of those of the module OSV names 6, nothing tells which "
            "module of the project the CVE is in 6, the module OSV names could not be read 3, the CVE is placed on another "
            "module of the project 3") in text
    assert ("of 3 more pairs of an advisory and a component nothing was told, since the advisory is about another module of the "
            "project: the service did not answer (3)") in text
    assert "; 1 POMs or jar listings of other modules not read" in text
    service = Service(Config(results=tmp_path / "results", lookup="local"),
                      net=Net(cache_dir=tmp_path / "c", offline=True, transport=ScriptedTransport({"": never})))
    scan_id = service.open_result(str(out))["scan_id"]
    state = service.overview(scan_id)["candidates"]
    assert state["siblings_not_read"] == 1 and state["pairs_not_told_because"] == {"failed": 3}
    [affected] = service.get_candidate(scan_id, "CVE-2025-3104")["affects"]
    assert (affected["sibling"], affected["attributed_to"], affected["sibling_evidence"], affected["flags"]) == (
        "umbrella", ["org.acme.srv:srv"], "modules_named", [])
    old = service.open_result(str(tmp_path / "before"))["scan_id"]
    assert service.get_candidate(old, "CVE-2025-3101")["affects"][0]["flags"] == ["sibling_module_undetermined"]


def test_flags_reach_the_files_and_the_mcp_tools(tmp_path, delivery, world, family_world):  # noqa: F811
    result = online_scan(tmp_path, delivery, world)
    table, links, summary = nvd.attach(family_world, FAMILY_ITEMS, FAMILY_FINDINGS, {}, {"maven": "osv-maven"}, None,
                                       FAMILY_LISTINGS)
    result["candidates"], result["candidate_links"], result["summary"]["candidates"] = table, links, summary
    out = tmp_path / "out"
    write_all(result, out)
    rows = {(r["id"], r["component"].split("/")[-1]): r
            for r in csv.DictReader((out / "candidates.csv").open(encoding="utf-8-sig"))}
    assert rows[("CVE-2025-1301", "web-socks@1.0")]["reached by"] == "named in the record"
    assert rows[("CVE-2025-1301", "web-all@1.0")]["reached by"] == "learned link"
    assert rows[("CVE-2025-1302", "web-core@1.0")]["same flaw as finding"] == "GHSA-f"
    assert rows[("CVE-2025-1303", "web-core@1.0")]["names only another language"] == "yes"
    assert rows[("CVE-2025-1304", "web-core@1.0")]["named classes not in this jar"] == "UrlFileNameViewController"
    assert rows[("CVE-2025-1304", "web-embed@1.0")]["named classes in this jar"] == "jar contents unknown"
    assert rows[("CVE-2025-1305", "web-core@1.0")]["learned link (package / product / project)"] == \
        "3/3 / 3/3 / 3/3; versions meet on 3 of 3"
    assert ("14 component pairs (reached by learned link 13, named in the record 1), flagged for review: same flaw as a "
            "finding 2, record names only another language 3, named classes not in the jar 1; pairs left out: the record names another module 2; 3 CPE links refused: "
            "NVD's versions never meet OSV's") in render_summary(result)
    service = Service(Config(results=tmp_path / "results", lookup="local"),
                      net=Net(cache_dir=tmp_path / "c", offline=True, transport=ScriptedTransport({"": never})))
    scan_id = service.open_result(str(out))["scan_id"]
    listed = service.list_candidates(scan_id)["candidates"]
    # A candidate whose every pair is flagged comes last.
    assert [c["id"] for c in listed] == ["CVE-2025-1301", "CVE-2025-1302", "CVE-2025-1304", "CVE-2025-1305",
                                         "CVE-2025-1303"]
    assert listed[-1]["flags"] == ["other_language_only"] and listed[-1]["flagged_components"] == 3
    # The records of this world give ranges open at the bottom: no pair is corroborated.
    assert [c["corroborated_components"] for c in listed] == [0] * 5
    detail = service.get_candidate(scan_id, "CVE-2025-1302")
    assert [(a["component"].split("/")[-1], a["flags"]) for a in detail["affects"]] == [
        ("web-embed@1.0", []), ("web-all@1.0", []), ("web-core@1.0", ["same_flaw_as_a_finding"])]
    assert detail["affects"][-1]["same_flaw_as"] == ["GHSA-f"] and len(detail["links"]) == 3


def test_a_vendor_advisory_reaches_the_files_and_the_mcp_tools(tmp_path, delivery, world, family_world):  # noqa: F811
    page = spring_page(("CVE-2025-1305", "June 3, 2025", ["org.acme.web:web-socks"]))
    family_world.sync(["spring"], fetcher=fetcher(ScriptedTransport({SPRING_ROUTE: page})), log=lambda m: None)
    result = online_scan(tmp_path, delivery, world)
    table, links, summary = nvd.attach(family_world, FAMILY_ITEMS, FAMILY_FINDINGS, {}, {"maven": "osv-maven"}, None,
                                       FAMILY_LISTINGS)
    result["candidates"], result["candidate_links"], result["summary"]["candidates"] = table, links, summary
    out = tmp_path / "out"
    write_all(result, out)
    rows = {(r["id"], r["component"].split("/")[-1]): r
            for r in csv.DictReader((out / "candidates.csv").open(encoding="utf-8-sig"))}
    socks, core = rows[("CVE-2025-1305", "web-socks@1.0")], rows[("CVE-2025-1305", "web-core@1.0")]
    assert (socks["reached by"], socks["advisory names another module"]) == ("named in the vendor's advisory", "")
    assert (core["reached by"], core["advisory names another module"]) == ("learned link", "yes")
    assert core["modules the vendor's advisory names"] == "org.acme.web:web-socks"
    assert ("15 component pairs (reached by learned link 13, named in the record 1, named in the vendor's advisory 1), "
            "flagged for review: same flaw as a finding 2, record names only another language 3, named classes not in "
            "the jar 1, the vendor's advisory names another module 3; pairs left out: the record names another module "
            "2") in render_summary(result)
    # Results of 0.4.3 and 0.4.4 count the pairs by basis nowhere but those the advisory reached.
    earlier = {**result, "summary": {**result["summary"], "candidates": {
        k: v for k, v in summary.items() if k != "pairs_by_basis"}}}
    assert "15 component pairs, flagged for review: " in render_summary(earlier)
    assert "the vendor's advisory names another module 3; 1 pairs reached through the vendor's advisory; pairs left " \
           "out: the record names another module 2" in render_summary(earlier)
    service = Service(Config(results=tmp_path / "results", lookup="local"),
                      net=Net(cache_dir=tmp_path / "c", offline=True, transport=ScriptedTransport({"": never})))
    detail = service.get_candidate(service.open_result(str(out))["scan_id"], "CVE-2025-1305")
    assert [(a["component"].split("/")[-1], a["basis"], a["flags"]) for a in detail["affects"]] == [
        ("web-socks@1.0", "advisory", []), ("web-embed@1.0", "learned", ["advisory_names_another_module"]),
        ("web-all@1.0", "learned", ["advisory_names_another_module"]),
        ("web-core@1.0", "learned", ["same_flaw_as_a_finding", "advisory_names_another_module"])]
    assert detail["candidate"]["advisory_modules"] == ["org.acme.web:web-socks"]


def test_fix_classes_reach_the_files_and_the_mcp_tools(tmp_path, delivery, world, fix_world):  # noqa: F811
    fix_world.sync(["fixes"], fetcher=fetcher(ScriptedTransport(DIFF_ROUTES)), log=lambda m: None)
    result = online_scan(tmp_path, delivery, world)
    table, links, summary = nvd.attach(fix_world, FAMILY_ITEMS, FAMILY_FINDINGS, {}, {"maven": "osv-maven"}, None,
                                       FAMILY_LISTINGS)
    result["candidates"], result["candidate_links"], result["summary"]["candidates"] = table, links, summary
    out = tmp_path / "out"
    write_all(result, out)
    rows = {(r["id"], r["component"].split("/")[-1]): r
            for r in csv.DictReader((out / "candidates.csv").open(encoding="utf-8-sig"))}
    decoder = "org.acme.web.socks.SocksHandshakeDecoder"
    core = rows[("CVE-2025-1305", "web-core@1.0")]
    assert (core["classes the fix changed"], core["of them in this jar"], core["none of the fix's classes in this jar"],
            core["fix commits"]) == (decoder, "", "yes", f"{WEB}/commit/{A} {WEB}/commit/{C}")
    assert (rows[("CVE-2025-1305", "web-all@1.0")]["of them in this jar"],
            rows[("CVE-2025-1305", "web-all@1.0")]["none of the fix's classes in this jar"]) == (decoder, "")
    assert rows[("CVE-2025-1305", "web-embed@1.0")]["of them in this jar"] == "jar contents unknown"
    assert rows[("CVE-2025-1301", "web-socks@1.0")]["of them in this jar"] == ""
    text = render_summary(result)
    assert "none of the classes its fix changed in the jar 2;" in text
    assert ("fixes: 2 of the 4 candidates citing a GitHub commit have the classes it changed; commits read 3, without "
            "main-code classes 1, not found 1, 1 of other projects not used") in text
    service = Service(Config(results=tmp_path / "results", lookup="local"),
                      net=Net(cache_dir=tmp_path / "c", offline=True, transport=ScriptedTransport({"": never})))
    detail = service.get_candidate(service.open_result(str(out))["scan_id"], "CVE-2025-1305")
    flags = {a["component"].split("/")[-1]: a["flags"] for a in detail["affects"]}
    assert flags["web-core@1.0"] == ["same_flaw_as_a_finding", "fixed_classes_not_in_jar"]
    assert flags["web-all@1.0"] == [] and flags["web-embed@1.0"] == []
    assert detail["candidate"]["fixed_classes"] == [decoder]
    assert any("fixed_classes_not_in_jar" in line for line in detail["judging"])
    # A result written before fixes were read opens as before.
    for entry in table.values():
        for key in ("fix_commits", "fix_commits_elsewhere", "fixed_classes", "classes_added_by_fix",
                    "fix_source_directories", "fixed_classes_from"):
            del entry[key]
        for affected in entry["affects"].values():
            del affected["fixed_classes_in_jar"], affected["fixed_classes_not_in_jar"]
    del summary["pairs_flagged"]["fixed_classes_not_in_jar"], summary["fix_commits"]
    write_all(result, tmp_path / "old")
    old = list(csv.DictReader((tmp_path / "old" / "candidates.csv").open(encoding="utf-8-sig")))
    assert {r["classes the fix changed"] for r in old} == {""} and "fixes:" not in render_summary(result)


# ---- corroborated pairs ------------------------------------------------------------------------------------

def _pair(**changed):
    return {"conditional": False, "single_cve_link": False, "below_listed_lines": False, "basis": "learned",
            "advisory_names_another_module": False, "other_language_only": False, "related_findings": [],
            "classes_in_jar": [], "classes_not_in_jar": [], "fixed_classes_in_jar": ["org.acme.web.core.Server"],
            "fixed_classes_not_in_jar": False, "advisory_names_module": False, **changed}


def _cited(**changed):
    return {"disputed": False, "fixed_classes_from": "patch-tagged commits", **changed}


def test_a_pair_is_corroborated_by_a_stated_start_on_its_line_and_the_classes_of_the_fix():
    def told(version="9.0.43", starts=("9.0.0.M1",), candidate=None, **pair):
        return nvd._corroborated(candidate or _cited(), _pair(**pair), version, list(starts))
    assert told() == "fixed_classes"
    # The CNA's record, not yet analysed by NVD, cites its commits without tags.
    assert told(candidate=_cited(fixed_classes_from="commits, tags not known"))
    # Any of the records may state it: NVD's range begins a line earlier, the CNA's on the component's.
    assert told(starts=("8.5.0", "9.0.0.M1")) and told(starts=("", "9.0.0"))
    # A range open at the bottom, or one that begins on another major line, says nothing of the version.
    assert not told(starts=("",)) and not told(starts=()) and not told(starts=("8.5.46",))
    assert not told(version="8.5.29", starts=("9.0.0.M1",))
    # Classes of the fix, from commits cited as the fix.
    assert not told(fixed_classes_in_jar=[])
    assert not told(candidate=_cited(fixed_classes_from="commits not tagged as the patch"))
    assert not told(candidate=_cited(fixed_classes_from=None))
    # Whatever points elsewhere takes it away.
    assert not told(candidate=_cited(disputed=True))
    for flag in ("conditional", "single_cve_link", "below_listed_lines", "advisory_names_another_module",
                 "other_language_only"):
        assert not told(**{flag: True}), flag
        assert not told(advisory_names_module=True, **{flag: True}) or flag == "single_cve_link", flag
    assert not told(related_findings=["GHSA-f"])
    assert not told(classes_not_in_jar=["CertPinner"])
    assert told(classes_not_in_jar=["CertPinner"], classes_in_jar=["Server"])
    # For a CVE OSV attributes to another module, the classes are that module's own.
    assert told(basis="sibling", sibling_evidence="fixed_classes")
    # There the advisory OSV holds places the CVE in the project, and a commit not tagged as the patch does too.
    untagged = _cited(fixed_classes_from="commits not tagged as the patch")
    assert told(basis="sibling", sibling_evidence="fixed_classes", candidate=untagged) == "fixed_classes"
    assert not told(basis="sibling", sibling_evidence="fixed_classes", candidate=untagged, starts=("",))
    assert not told(basis="sibling", sibling_evidence="fixed_classes", candidate=untagged, single_cve_link=True)
    for how in ("named_classes", "listing", "modules_named", "main_module"):
        assert not told(basis="sibling", sibling_evidence=how), how
        assert not told(basis="sibling", sibling_evidence=how, advisory_names_module=True), how
    # The vendor's own advisory naming the module does for the classes of a fix no record cites, and for a link
    # learned from one CVE alone; not for a version no record speaks of, nor for a jar without the fix's classes.
    named = {"advisory_names_module": True, "fixed_classes_in_jar": []}
    assert told(**named) == told(**named, single_cve_link=True) == "vendor_advisory"
    assert told(**named, candidate=_cited(fixed_classes_from=None)) == "vendor_advisory"
    assert told(advisory_names_module=True) == "fixed_classes"
    assert not told(**named, starts=("",)) and not told(**named, version="8.5.29")
    assert not told(**named, fixed_classes_not_in_jar=True) and not told(**named, candidate=_cited(disputed=True))
    assert not told(**named, related_findings=["GHSA-f"]) and not told(**named, classes_not_in_jar=["CertPinner"])


def test_ranges_of_a_cna_record_about_one_product_tell_where_a_line_begins():
    def entry(product, *versions):
        return {"vendor": "Acme", "product": product, "package": "", "repository": "", "cpes": [], "files": [],
                "default": "", "source": "cna", "versions": list(versions)}
    lines = [{"status": "affected", "version": "9.0.0.M1", "lessThanOrEqual": "9.0.118"},
             {"status": "affected", "version": "8.5.0", "lessThanOrEqual": "8.5.100"},
             {"status": "unaffected", "version": "9.0.119"}]
    ranges = cna.one_product_ranges({"affected": [entry("Web", *lines)]})
    assert cna.starts_of(ranges, "9.0.43") == ["9.0.0.M1"] and cna.starts_of(ranges, "8.5.29") == ["8.5.0"]
    assert cna.starts_of(ranges, "9.0.119") == [] and cna.start_of(ranges, "9.0.119") == ""
    # From the first version; an exact version; and a stated start goes before an open one.
    opened = [cna.Range("", "2.0", False), "1.4", cna.Range("1.0", "2.0", False)]
    assert cna.starts_of(opened, "1.4") == ["", "1.4", "1.0"] and cna.start_of(opened, "1.4") == "1.4"
    assert cna.start_of(opened[:1], "1.4") == ""
    # Several products in one record: its versions are no one's.
    assert cna.one_product_ranges({"affected": [entry("Web", *lines), entry("Proxy", lines[1])]}) == []
    assert cna.one_product_ranges({"affected": [entry("Web", lines[0]), entry("web", lines[1])]}) != []
    assert cna.one_product_ranges(None) == [] and cna.one_product_ranges({"affected": []}) == []


@pytest.mark.parametrize("bounds, corroborated", [
    ({"versionStartIncluding": "1.0", "versionEndExcluding": "2.0"}, True),
    ({"versionEndExcluding": "2.0"}, False),
    ({"versionStartIncluding": "0.9", "versionEndExcluding": "2.0"}, False)])
def test_corroborated_pairs_are_marked_and_counted_in_the_files(tmp_path, monkeypatch, bounds, corroborated):
    monkeypatch.setattr(nvd, "FIRST_YEAR", YEAR)
    records = [cites(record("CVE-2025-1305", cpe("acme", "web", **bounds)), *FIX_CITED["CVE-2025-1305"])
               if r["id"] == "CVE-2025-1305" else r for r in FIX_NVD]
    db = LocalDb(tmp_path / "db")
    db.sync(["osv-maven", "nvd"], log=lambda m: None, fetcher=fetcher(ScriptedTransport(
        {"/Maven/all.zip": osv_zip(*FAMILY_OSV), **feed_routes(f"nvdcve-2.0-{YEAR}", *records)})))
    db.sync(["fixes"], fetcher=fetcher(ScriptedTransport(DIFF_ROUTES)), log=lambda m: None)
    table, links, summary = nvd.attach(LocalDb.open(tmp_path / "db"), FAMILY_ITEMS, FAMILY_FINDINGS, {},
                                       {"maven": "osv-maven"}, None, FIX_LISTINGS)
    core, everything, embed, _ = (i["purl"] for i in FAMILY_ITEMS)
    # web-core holds none of the fix's classes; web-embed holds them, on a link learned from one CVE alone.
    assert {ref: a["corroborated"] for ref, a in table["CVE-2025-1305"]["affects"].items()} == {
        core: False, everything: corroborated, embed: False}
    assert not any("_start" in a for c in table.values() for a in c["affects"].values())
    # CVE-2025-1304's classes are of a commit not tagged as the patch.
    assert not any(a["corroborated"] for a in table["CVE-2025-1304"]["affects"].values())
    assert (summary["corroborated"], summary["pairs_corroborated"]) == ((1, 1) if corroborated else (0, 0))
    result = {"summary": {"candidates": summary}, "candidates": table, "candidate_links": links}
    output.candidates_csv(result, tmp_path / "candidates.csv")
    with (tmp_path / "candidates.csv").open(encoding="utf-8-sig", newline="") as handle:
        rows = {(r["id"], r["component"]): r["corroborated"] for r in csv.DictReader(handle)}
    assert rows[("CVE-2025-1305", everything)] == ("fixed classes" if corroborated else "")
    assert summary["pairs_corroborated_by"] == ({"fixed_classes": 1} if corroborated else {})
    assert rows[("CVE-2025-1305", core)] == ""
    text = "\n".join(output._candidate_lines(summary))
    assert ("1 of them corroborated on 1 component pairs" in text) == corroborated


@pytest.mark.parametrize("events,version,expected", [
    ([{"last_affected": "1.2.3"}, {"introduced": "1.2.3"}], "1.2.4", False),
    ([{"introduced": "0"}, {"introduced": "2"}, {"fixed": "2"}, {"fixed": "3"}], "2", True)])
def test_osv_tied_events_are_order_independent(events, version, expected):
    from binwitness import vulns
    for sequence in (events, events[::-1]):
        assert vulns._within("maven", version, sequence) is expected


def test_osv_intervals_respect_ecosystem_and_events():
    ident = "CVE-2026-1234"
    advisory = osv("GHSA-test", ident, "yaml", "PyPI")
    advisory["affected"][0]["versions"] = ["5.3"]
    events = [[{"introduced": "1"}, {"introduced": "2"}, {"fixed": "2.1"}],
              [{"fixed": "3.1"}, {"introduced": "3"}], [{"introduced": "4"}, {"limit": "4.5"}],
              [{"last_affected": "6"}, {"introduced": "6"}],
              [{"introduced": "7"}, {"introduced": "8"}, {"fixed": "8"}, {"limit": "*"}]]
    advisory["affected"].append({"package": {"name": "yaml", "ecosystem": "npm"}, "versions": ["2.2"],
                                 "ranges": [{"type": "SEMVER", "events": group} for group in events]})
    intervals, listed = nvd.osv_affected([advisory], "npm", "yaml", ident)
    assert listed == {"2.2"}
    assert intervals == [("1", "2.1", False), ("2", "2.1", False), ("3", "3.1", False), ("4", "4.5", False),
                         ("6", "6", True), ("7", "8", False), ("8", None, False)]
    assert nvd.ranges_meet("npm", intervals, listed, [Match("v", "yaml", "1.5", "*", "*")])
    assert not nvd.ranges_meet("npm", intervals, listed, [Match("v", "yaml", "4.5", "*", "*")])


@pytest.mark.parametrize("broken", [
    {"ranges": None}, {"ranges": [None]}, {"ranges": [{"type": "ECOSYSTEM", "events": None}]}, {"ranges": [{"type": "ECOSYSTEM", "events": [None]}]}, None,
    {"package": None}, {"package": "org.acme:web"}])
def test_an_advisory_with_a_part_that_is_empty_is_read_for_the_rest(broken):
    ident = "CVE-2026-1234"
    advisory = osv("GHSA-test", ident, "org.acme:web")
    [whole] = advisory["affected"]
    whole |= {"versions": ["1.5"], "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1"}, {"fixed": "2"}]}]}
    advisory["affected"] = [broken and {"package": whole["package"], **broken}, whole]
    assert nvd.osv_affected([advisory], "maven", "org.acme:web", ident) == ([("1", "2", False)], {"1.5"})


def test_node_platform_condition_is_local():
    nodes = [{"operator": "AND", "cpeMatch": [cpe("v", "app"), cpe("v", "os", part="o", vulnerable=False)]},
             {"operator": "AND", "cpeMatch": [cpe("v", "lib")]}]
    found = matches({"configurations": [{"nodes": nodes}]})
    assert [(m.cpe, m.conditional) for m in found] == [("v:app", True), ("v:lib", False)]


@pytest.mark.parametrize("conditional,start", [(True, "0.5"), (False, None)])
def test_nvd_prefers_unconditional_explicit_start(world, monkeypatch, conditional, start):
    original = world.nvd_record

    def overlapping(ident):
        found = original(ident)
        if ident == "CVE-2025-0004":
            first = Match("example", "lib", "*", "*", "*", start_including=start, conditional=conditional)
            second = Match("example", "lib", "*", "*", "*", start_including="1", end_excluding="2")
            return found | {"matches": [first.as_dict(), second.as_dict()]}
        return found

    monkeypatch.setattr(world, "nvd_record", overlapping)
    component = item("org.example:lib")
    table, _, _ = nvd.attach(world, [component], {}, {}, {"maven": "osv-maven"}, None)
    pair = table["CVE-2025-0004"]["affects"][component["purl"]]
    assert not pair["conditional"] and pair["versions"] == ">= 1, < 2"


def test_diff_path_with_internal_separator():
    path = b"src/main/java/dir b/Foo.java"
    assert fixes._old_path(b"a/" + path + b" b/" + path) == path.decode()
    assert fixes._old_path(b"a/before b/after") == "before"


@pytest.mark.parametrize("header", [b"a/x b/", b"a/ b/x", b'"a/x" "b/"', b'"a/" b/x'])
def test_diff_rejects_empty_paths(header):
    assert fixes.read_diff([b"diff --git " + header]) == {"unread": fixes.UNPARSED_PATH}


@pytest.mark.parametrize("reader,directories,stale", [
    (2, ["java"], True), (3, ["resources"], True), (3, ["java", "webapp"], True),
    (3, ["java"], False), (3, [], False), (3, ["java17", "jdk1.4", "kotlin", "groovy", "scala"], False),
    (4, ["resources"], False), (5, ["resources"], False),
])
def test_digest_age_depends_on_reader_and_source_directories(reader, directories, stale):
    main = [["modified", directory, "org.example.Demo"] for directory in directories]
    assert fixes.stale({"reader": reader, "main": main}) is stale


def test_sync_only_refetches_reader_three_commits_with_excluded_directories(fix_world):
    fix_world.sync(["fixes"], fetcher=fetcher(ScriptedTransport(DIFF_ROUTES)), log=lambda message: None)
    path = fix_world.path("fixes")
    stored = json.loads(path.read_text("utf-8"))
    for digest in stored["commits"].values():
        digest["reader"] = 3
    stored["commits"][f"acme/web@{B}"]["main"].append(["modified", "resources", "template.Demo"])
    path.write_text(json.dumps(stored), encoding="utf-8")
    transport = ScriptedTransport(DIFF_ROUTES)
    fix_world.sync(["fixes"], fetcher=fetcher(transport), log=lambda message: None)
    assert commits_asked(transport) == [f"{WEB}/commit/{B}.diff"]
    held = json.loads(path.read_text("utf-8"))["commits"]
    assert held[f"acme/web@{B}"]["reader"] == 4
    assert held[f"acme/web@{A}"]["reader"] == 3


def test_status_counts_the_commits_the_next_sync_reads_again(fix_world, capsys):
    fix_world.sync(["fixes"], fetcher=fetcher(ScriptedTransport(DIFF_ROUTES)), log=lambda message: None)
    status = ["db", "status", "--db-dir", str(fix_world.directory)]
    assert main(status) == 0
    printed = capsys.readouterr().out
    assert "5 commits read" in printed and "no longer uses" not in printed
    path = fix_world.path("fixes")
    stored = json.loads(path.read_text("utf-8"))
    for key in (A, B):
        stored["commits"][f"acme/web@{key}"]["reader"] = 2
    path.write_text(json.dumps(stored), encoding="utf-8")
    assert main(status) == 0
    assert ("5 commits read, 2 of them in a form this version no longer uses: the next sync reads those again"
            in capsys.readouterr().out)
    path.write_text("{", encoding="utf-8")
    assert main(status) == 0    # a damaged file is for the sync to report


def test_main_source_excludes_templates():
    for directory in ("resources", "webapp", "templates"):
        assert fixes.main_source(f"src/main/{directory}/Demo.java") is None
    for directory in ("java", "java17", "groovy", "kotlin", "scala", "jdk1.4"):
        assert fixes.main_source(f"src/main/{directory}/Demo.java") == (directory, "Demo")


@pytest.mark.parametrize("malformed", [{"main": [None]}, {"main": [["modified", "java", 42]]}, {"main": None},
                                        {"java_elsewhere": "1"}, {"other": True}, {"unread": 0},
                                        {"unread": "too large", "reader": "3"}, {"unread": "missing", "main": {}}])
def test_malformed_digest_is_stale(malformed):
    assert fixes.stale({"reader": fixes.READER, "main": [], **malformed})
    assert not fixes.stale({"reader": fixes.READER, "main": []})
    assert not fixes.stale({"unread": "too large"})


def test_zero_precedes_numbered_osv_events():
    from binwitness import vulns
    assert vulns._within("maven", "0", [{"introduced": "0"}, {"fixed": "0.0"}])
    assert not vulns._within("maven", "0", [{"introduced": "0.0"}])


def test_ant_paths_yield_to_nested_source_roots():
    assert fixes.main_source("java/org/apache/catalina/X.java") == ("java", "org.apache.catalina.X")
    assert fixes.main_source("java/core/src/main/java/com/google/protobuf/MessageReflection.java") == (
        "java", "com.google.protobuf.MessageReflection")
    assert fixes.main_source("java/src/main/jdk1.4/org/example/X.java") == ("jdk1.4", "org.example.X")
    assert fixes.main_source("java/core/src/test/java/FooTest.java") is None
    assert fixes.main_source("java/core/src/main/resources/Foo.java") is None
    assert fixes.main_source("java/core/mysrc/Foo.java") == ("java", "core.mysrc.Foo")


def test_nested_sources_in_the_fixes_dataset_are_repaired_without_refetching(fix_world):
    fix_world.sync(["fixes"], fetcher=fetcher(ScriptedTransport(DIFF_ROUTES)), log=lambda message: None)
    path = fix_world.path("fixes")
    stored = json.loads(path.read_text("utf-8"))
    key = f"acme/web@{A}"
    digest = {"main": [["modified", "java", "core.src.main.java.org.acme.Parser"],
                       ["deleted", "java", "core.src.test.java.org.acme.ParserTest"],
                       ["added", "java", "src.main.jdk1.4.org.acme.New"]],
              "reader": 4, "java_elsewhere": 2, "other": 1}
    stored["commits"][key] = digest
    path.write_text(json.dumps(stored), encoding="utf-8")
    assert not fixes.stale(digest)
    database = LocalDb.open(fix_world.directory)
    assert database.fix_of("CVE-2025-1305")["classes"] == ["org.acme.Parser"]
    corrected = database.fix_commit(key)
    assert corrected["main"] == [["added", "jdk1.4", "org.acme.New"], ["modified", "java", "org.acme.Parser"]]
    assert (corrected["java_elsewhere"], corrected["other"]) == (3, 1)
    transport = ScriptedTransport(DIFF_ROUTES)
    database.sync(["fixes"], fetcher=fetcher(transport), log=lambda message: None)
    assert commits_asked(transport) == []
    assert json.loads(path.read_text("utf-8"))["commits"][key] == corrected
