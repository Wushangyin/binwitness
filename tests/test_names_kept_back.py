"""Which Maven names a scan sends to public services, by what the transport was given: only those that something shows to be
public. A name of the deliverer's own that no option names stays here, and the results say that it was not asked about."""
import base64
import csv
import hashlib
import http.server
import json
import threading
import time
import urllib.parse
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from binwitness import carried, comparison, coverage, gate, maven, maven_names, outgoing, report
from binwitness import net as net_module
from binwitness import scan as scanning
from binwitness.crosscheck import crosscheck
from binwitness.localdb import LocalDb
from binwitness.mcp_server import Config, Service
from binwitness.net import Net, NetError, NotPublic, map_parallel
from binwitness.output import render_summary, write_all
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, Served, make_zip
from test_localdb import advisory, installed

NEXUS = "https://nexus.corp.example/maven"
CENTRAL, OSV = "https://repo1.maven.org/maven2", "https://api.osv.dev/v1"
PUBLIC = ("org.example:core", "org.example:codec", "org.example:needed", "org.example:web")
# What only the deliverer knows, in each place that a jar can say it.
SECRETS = ("com.private", "internal-tool", "hidden-parent", "acme7", "clientx", "secret-api", "shop-web")


def properties(group, artifact, version):
    return f"groupId={group}\nartifactId={artifact}\nversion={version}\n"


def pom(group, artifact, version, *needs, parent=None, extra=""):
    above = f"<parent><groupId>{parent[0]}</groupId><artifactId>{parent[1]}</artifactId><version>{parent[2]}</version></parent>" if parent else ""
    listed = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>" for g, a, v in needs)
    return (f"<project>{above}<groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>{extra}"
            f"<dependencies>{listed}</dependencies></project>")


def built(group, artifact, version, *needs, parent=None, code=""):
    """As Maven builds a jar, with its pom.xml."""
    at = f"META-INF/maven/{group}/{artifact}"
    return make_zip({f"{group.replace('.', '/')}/{artifact.replace('-', '')}/Main{code}.class": f"\xca\xfe {artifact} {version} {code}",
                     f"{at}/pom.properties": properties(group, artifact, version), f"{at}/pom.xml": pom(group, artifact, version, *needs, parent=parent)})


CORE = built("org.example", "core", "1.0", ("org.example", "needed", "1.0"), parent=("org.example", "parent", "7"))
CODEC = built("org.example", "codec", "1.0")
MERGED = make_zip({"com/private/all/Main.class": b"\xca\xfe all", **{
    f"META-INF/maven/{group}/{artifact}/{file}": text for group, artifact, version in (
        ("com.private", "merged-one", "2.0"), ("org.example", "codec", "1.0"), ("org.example", "internal-tool", "4.0"))
    for file, text in (("pom.properties", properties(group, artifact, version)),
                       ("pom.xml", pom(group, artifact, version, ("com.private", "secret-api", "1.0"), parent=("com.private", "hidden-parent", "9"))))}})
OWN = {
    "WEB-INF/lib/billing-3.1.jar": built("com.private", "billing", "3.1", ("com.private", "secret-api", "1.0"), parent=("com.private", "hidden-parent", "9")),
    "WEB-INF/lib/internal-tool-4.0.jar": built("org.example", "internal-tool", "4.0"),
    "WEB-INF/lib/codec-1.0-acme7.jar": built("org.example", "codec", "1.0-acme7", code="A"),
    "WEB-INF/lib/core-1.0-clientx.jar": built("org.example", "core", "1.0", code="B", parent=("org.example", "hidden-parent", "1")),
    "WEB-INF/lib/shop-all.jar": MERGED,
    "WEB-INF/classes/com/private/web/Front.class": b"\xca\xfe front",
    "META-INF/maven/com.private/shop-web/pom.properties": properties("com.private", "shop-web", "3.1"),
    "META-INF/maven/com.private/shop-web/pom.xml": pom("com.private", "shop-web", "3.1", ("com.private", "secret-api", "1.0"), parent=("com.private", "hidden-parent", "9")),
}
LIBRARIES = {at: data for at, data in OWN.items() if at.startswith("WEB-INF/")}     # without what the war says of itself
THEIRS = {"WEB-INF/lib/core-1.0.jar": CORE, "WEB-INF/lib/codec-1.0.jar": CODEC}

FLAW = {**advisory("GHSA-codec", "org.example:codec"), "summary": "Flaw in codec", "database_specific": {"severity": "HIGH"}}


def by_hash(data, name, version):
    encoded = urllib.parse.quote(base64.b64encode(hashlib.sha1(data).digest()).decode(), safe="")
    return {f"hash.value={encoded}": {"results": [{"version": {"versionKey": {"system": "MAVEN", "name": name, "version": version}, "licenses": ["MIT"]}}]}}


def versions(*listed):
    return f"<metadata><versioning><versions>{''.join(f'<version>{one}</version>' for one in listed)}</versions></versioning></metadata>".encode()


def osv_batch(method, url, body):
    return {"results": [{"vulns": [{"id": "GHSA-codec", "modified": "2026-01-01T00:00:00Z"}]} if query["package"]["name"] == "org.example:codec" else {}
                        for query in json.loads(body)["queries"]]}


def osv_query(method, url, body):
    return {"vulns": [FLAW]} if json.loads(body)["package"]["name"] == "org.example:codec" else {}


def deps_dev(method, url, body):
    return {"licenses": ["MIT"]} if "/versions/" in url else None


SERVICES = {
    **by_hash(CORE, "org.example:core", "1.0"), **by_hash(CODEC, "org.example:codec", "1.0"), "hash.value=": {"results": []},
    "solrsearch": {"response": {"numFound": 0, "docs": []}}, "querybatch": osv_batch, "/v1/query": osv_query, "/vulns/GHSA-codec": FLAW,
    f"{CENTRAL}/org/example/core/maven-metadata.xml": versions("1.0", "1.1"), f"{CENTRAL}/org/example/codec/maven-metadata.xml": versions("1.0", "2.0"),
    f"{CENTRAL}/org/example/core/1.0/core-1.0.pom": pom("org.example", "core", "1.0", ("org.example", "needed", "1.0"), parent=("org.example", "parent", "7")).encode(),
    f"{CENTRAL}/org/example/parent/7/parent-7.pom": pom("org.example", "parent", "7", ("org.example", "web", "1.0")).encode(),
    f"{CENTRAL}/org/example/core/1.0/": b'<a href="core-1.0.jar">core-1.0.jar</a><a href="core-1.0-sources.jar">s</a>',
    "/systems/maven/packages/": deps_dev, "known_exploited": {"vulnerabilities": [{"cveID": "CVE-1", "dateAdded": "2020-01-01"}]}}


def wide(files):
    return {"shop.war": make_zip({"WEB-INF/web.xml": "<web-app/>", **files})}


def run(tmp_path, files, db=None, services=SERVICES, name="run", net=None, candidates_db=None, **options):
    """(result, transport)."""
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip(wide(files)))
    transport = services if callable(services) else ScriptedTransport(services)
    net = net or Net(cache_dir=tmp_path / name / "cache", transport=transport, sleep=lambda seconds: None)
    (tmp_path / name / "out").mkdir(parents=True, exist_ok=True)
    result = scan([path], net, Options(**{"scan_js": False, "upgrades": True, **options}), log=lambda message: None, db=db, candidates_db=candidates_db,
                  files_dir=tmp_path / name / "out")
    return result, transport


def recorded(tmp_path, name="run"):
    return [json.loads(line) for line in (tmp_path / name / "out" / outgoing.FILE_NAME).read_text("utf-8").splitlines()]


def told(transport, *but):
    """All that was sent, but to the hosts ``but``, as a reader of it would see it."""
    return [f"{method} {urllib.parse.unquote(url)} {(body or b'').decode()}" for method, url, body in transport.calls
            if not url.startswith(but or ("none",))]


def leaks(transport, *but, secrets=SECRETS):
    return [sent for sent in told(transport, *but) if any(secret in sent or secret.replace(".", "/") in sent for secret in secrets)]


def named(result, name, version=None):
    return next(c for c in result["components"] if c["name"] == name and version in (None, c["version"]))


# ---- a scan ----

@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize("lookup", ["auto", "online"])
@pytest.mark.parametrize("class_search", [False, True])
def test_a_scan_names_none_of_the_deliverers_own_modules(tmp_path, lookup, class_search):
    result, transport = run(tmp_path, {**THEIRS, **OWN}, lookup=lookup, class_search=class_search)
    assert leaks(transport) == []
    # What is public was asked about.
    sent = "\n".join(told(transport))
    for name in ("org/example/core/1.0/core-1.0.pom", "org/example/parent/7/parent-7.pom", '"org.example:codec"', "org/example/codec/maven-metadata.xml"):
        assert name in sent, name
    assert "GHSA-codec" in result["vulnerabilities"]


@pytest.mark.judged(*PUBLIC)
def test_the_second_scan_finds_the_answers_in_the_cache_and_sends_as_little(tmp_path):
    first, _ = run(tmp_path, {**THEIRS, **OWN})
    second, transport = run(tmp_path, {**THEIRS, **OWN})
    assert transport.calls == []
    for result in (first, second):
        for volatile in ("identity", "started", "finished", "data_sources"):
            result.pop(volatile, None)
        result["summary"].pop("requests")
    assert first == second


@pytest.mark.judged()
def test_without_a_list_only_what_a_service_named_first_is_asked_about(tmp_path):
    """core and codec were answered by their SHA-1, and the POM of core, as it was published, names its parent and what it needs."""
    bare = make_zip({"org/example/bare/Main.class": b"\xca\xfe bare"})
    result, transport = run(tmp_path, {**THEIRS, **OWN, "WEB-INF/lib/bare.jar": bare}, services={**by_hash(bare, "org.example:bare", "2.5"), **SERVICES})
    assert leaks(transport) == [] and "GHSA-codec" in result["vulnerabilities"]
    sent = "\n".join(told(transport))
    assert "org/example/parent/7/parent-7.pom" in sent and '"org.example:bare"' in sent


def test_the_same_scan_with_every_name_taken_for_public_shows_what_is_kept_back(tmp_path):
    """The control: these files do make a scan ask about all of that."""
    _, transport = run(tmp_path, {**THEIRS, **OWN})
    sent = "\n".join(leaks(transport))
    # Those are asked for only where a published POM has them.
    assert [secret for secret in SECRETS if secret not in sent and secret.replace(".", "/") not in sent] == ["hidden-parent", "secret-api"]


@pytest.mark.judged(*PUBLIC)
def test_what_an_option_names_as_ones_own_is_not_asked_about_though_it_is_public(tmp_path):
    _, transport = run(tmp_path, {**THEIRS, **OWN}, first_party_groups=("org.example",))
    assert leaks(transport, secrets=("org.example",)) == []


@pytest.mark.judged()
def test_what_is_sent_does_not_depend_on_the_order_of_the_jars_or_on_the_threads(tmp_path):
    """Only the published POM of core shows that ``needed`` and ``parent`` are public, and a changed copy of either may be read before it."""
    changed = {name: built("org.example", name, version, code="C") for name, version in (("needed", "1.0"), ("parent", "7"))}
    seen = []
    for number, (first, late, workers) in enumerate([("a", "nothing", 1), ("z", "nothing", 1), ("a", "hash.value", 8), ("z", "hash.value", 8), ("a", "core-1.0", 8), ("z", "querybatch", 3)]):
        answers = ScriptedTransport({f"{CENTRAL}/org/example/needed/maven-metadata.xml": versions("1.0"), **SERVICES})

        def transport(method, url, body, headers):
            if late in url:
                time.sleep(0.05)
            return answers(method, url, body, headers)
        transport.calls = answers.calls
        jars = {**THEIRS, **OWN, **{f"WEB-INF/lib/{first}{name}.jar": data for name, data in changed.items()}}
        result, _ = run(tmp_path, dict(sorted(jars.items(), reverse=first == "z")), services=transport, name=f"run{number}", workers=workers)
        record = [json.loads(line) for line in (tmp_path / f"run{number}" / "out" / outgoing.FILE_NAME).read_text("utf-8").splitlines()]
        assert leaks(answers) == []
        # A batch has its packages in the order of the jars, and the war is another file with them in another order.
        seen.append((sorted((entry["service"], entry["url"], *sorted(entry["names"])) for entry in record
                            if entry["attempts"] and entry["for"] != ["delivery.zip!/shop.war"]),
                     sorted((entry["service"], entry["not_sent"], *entry["names"]) for entry in record if "not_sent" in entry), result["names_not_asked"],
                     sorted((c["purl"], file["published"], file.get("not_asked")) for c in result["components"] for file in c["files"])))
    assert all(one == seen[0] for one in seen)
    for name in ("needed-1.0.jar.sha1", "parent-7.jar.sha1"):
        assert any(url.endswith(name) for _, url, *_ in seen[0][0]), name


@pytest.mark.judged()
def test_what_lookups_side_by_side_are_told_counts_once_all_of_them_have_ended(tmp_path):
    net, is_told = Net(cache_dir=tmp_path, transport=ScriptedTransport({})), threading.Event()

    def asked():
        return net.withholds(CENTRAL, "org.example:late", "1.0")

    def one(is_first):
        if is_first:
            net.is_told(CENTRAL, "org.example:late", "1.0")
            is_told.set()
        assert is_told.wait(10)
        return asked()
    with outgoing.recorded(outgoing.Record()):
        assert map_parallel(one, [True, False], 2) == [None, maven_names.NAME]
        assert asked() is None


@pytest.mark.judged()
def test_a_published_pom_tells_the_names_in_it_and_one_from_a_repository_of_ones_own_does_not(tmp_path):
    text = pom("org.example", "core", "1.0", ("org.example", "needed", "1.0"), parent=("org.example", "parent", "7"), extra=(
        "<dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>managed</artifactId><version>2</version></dependency>"
        "</dependencies></dependencyManagement>")).encode()
    for at, why in ((CENTRAL, None), (NEXUS, maven_names.NAME)):
        net = Net(cache_dir=tmp_path / str(why), transport=ScriptedTransport({f"{at}/org/example/core/1.0/core-1.0.pom": text}))
        record = outgoing.Record(repositories=(NEXUS,))
        if at == CENTRAL:
            record.public.tell([(maven_names.EVERYBODY, "org.example:core"), (maven_names.EVERYBODY, "org.example:core", "1.0")])
            record.public.settle()
        with outgoing.recorded(record):
            assert maven.published_pom(net, ("org.example", "core", "1.0"), (NEXUS,))[1] == at
            assert [net.withholds(CENTRAL, f"org.example:{name}") for name in ("needed", "managed", "parent")] == [why] * 3


@pytest.mark.judged("com.open:lib")
def test_which_groupids_are_public():
    public = maven_names.Public()
    public.tell({(maven_names.EVERYBODY, "org.example:core"), (maven_names.THE_MIRROR, "com.private:billing")})
    public.settle()
    assert [group for group in ("com.open", "com", "com.open.internal", "com.opened", "org.example", "org", "org.example.deep", "com.private")
            if public.has_group(group)] == ["com.open", "org.example"]


@pytest.mark.judged()
def test_the_day_of_what_is_public_is_that_of_the_newer_list():
    def as_of(day):
        return maven_names.Public(SimpleNamespace(has=lambda name: name == "maven-hashes", data_as_of=lambda name: f"{day}T01:02:03Z")).as_of()
    assert [as_of("2026-12-25"), as_of("2026-11-01"), maven_names.Public().as_of()] == ["2026-12-25", "2026-12-19", "2026-12-19"]


@pytest.mark.judged("org.example:core")
def test_what_nobody_sorted_out_before_is_kept_back_where_it_would_be_sent(tmp_path):
    transport = ScriptedTransport({"": b"<metadata/>"})
    net = Net(cache_dir=tmp_path, transport=transport, sleep=lambda seconds: None)
    for context in (nullcontext, lambda: outgoing.recorded(outgoing.Record())):
        with context():
            with pytest.raises(NotPublic):
                net.get(f"{CENTRAL}/com/private/billing/maven-metadata.xml")
            net.get(f"{CENTRAL}/org/example/core/maven-metadata.xml")
    assert {url for _, url, _ in transport.calls} == {f"{CENTRAL}/org/example/core/maven-metadata.xml"}


@pytest.mark.judged()
def test_what_was_kept_back_at_first_and_asked_about_later_is_not_listed(tmp_path):
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport({"": b"<metadata/>"}), sleep=lambda seconds: None)
    with outgoing.recorded(record := outgoing.Record()):
        for name in ("org.example:late", "com.private:billing"):
            assert net.withholds(CENTRAL, name) == maven_names.NAME
        net.is_told(CENTRAL, "org.example:late")
        net.get(f"{CENTRAL}/org/example/late/maven-metadata.xml")
    assert [entry["name"] for entry in record.not_asked()] == ["com.private:billing"] and record.summary()["not_sent"] == 2
    assert record.summary()["from_cache"] == 0


@pytest.mark.judged(*PUBLIC)
def test_the_record_of_the_requests_has_those_that_were_not_sent(tmp_path):
    run(tmp_path, {**THEIRS, **OWN})
    entry, = (entry for entry in recorded(tmp_path) if entry.get("not_sent") and entry["service"] == "api.osv.dev"
              and entry["names"] == ["com.private:billing@3.1"])
    assert (entry["not_sent"], entry["attempts"], entry["status"]) == ("name-not-public", 0, None)


def test_a_local_scan_has_nothing_to_keep_back_and_judges_only_the_name_of_what_was_delivered(tmp_path, monkeypatch):
    def never(*_, **__):
        raise AssertionError("not needed")
    judged = []
    db = installed(tmp_path, [("org.example", "core", "1.0", hashlib.sha1(CORE).hexdigest())], [FLAW])
    for name in ("listed", "Listed"):
        monkeypatch.setattr(maven_names, name, never)
    monkeypatch.setattr(maven_names.Public, "why_not", lambda self, name: judged.append(name))
    net = Net(cache_dir=tmp_path / "cache", offline=True, transport=never)
    result, _ = run(tmp_path, {**THEIRS, **OWN}, db=db, net=net, lookup="local")
    assert "names_not_asked" not in result and "names_not_asked" not in result["summary"] and "not_sent" not in result["summary"]["requests"]
    assert "GHSA-codec" in result["vulnerabilities"] and "not_asked" not in json.dumps(result)
    assert set(judged) == {"com.private:shop-web"}


# ---- what lies in a file that is published ----

def in_the_war(result):
    return {c["name"]: c.get("vulnerabilities_not_asked") for c in result["components"] if "com.private" in c["name"] or "internal" in c["name"]}


@pytest.mark.judged(*PUBLIC)
def test_a_war_that_is_published_is_known_by_its_sha1_and_so_are_the_names_in_it(tmp_path):
    war = wide({**THEIRS, **OWN})["shop.war"]
    services = {**by_hash(war, "com.private:shop-web", "3.1"), **SERVICES}
    result, transport = run(tmp_path, {**THEIRS, **OWN}, services=services)
    assert set(in_the_war(result).values()) == {None} and len(in_the_war(result)) == 4
    assert named(result, "com.private:shop-web")["license"]["expressions"] == ["MIT"]
    # Only what the file states: that it was asked for by a name of the deliverer's own shows nothing.
    result, transport = run(tmp_path, {**THEIRS, **OWN, "WEB-INF/lib/changed.txt": "x"}, services=services, name="changed")
    assert set(in_the_war(result).values()) == {maven_names.NAME} and leaks(transport) == []


@pytest.mark.judged(*PUBLIC)
def test_a_war_is_looked_up_only_where_nothing_else_tells_that_its_name_is_public(tmp_path):
    def asked_for(name, files, **options):
        _, transport = run(tmp_path, files, name=name, **options)
        war = urllib.parse.quote(base64.b64encode(hashlib.sha1(wide(files)["shop.war"]).digest()).decode(), safe="")
        return any(war in url for _, url, _ in transport.calls)
    web = "META-INF/maven/{0}/{1}/pom.properties".format
    assert asked_for("own", {**THEIRS, web("com.private", "shop"): properties("com.private", "shop", "1")})
    assert not asked_for("public", {**THEIRS, web("org.example", "web"): properties("org.example", "web", "1.0")})
    assert not asked_for("named", {**THEIRS, web("com.private", "shop"): properties("com.private", "shop", "1")}, first_party_groups=("com.private",))
    assert not asked_for("silent", THEIRS)
    # One in a folder of an archive is what somebody unpacked, and the archive another file.
    assert not asked_for("unpacked", {**THEIRS, "old/" + web("com.private", "shop"): properties("com.private", "shop", "1")})


@pytest.mark.judged(*PUBLIC)
def test_a_war_that_could_not_be_looked_up_is_told_of_and_its_name_stays_here(tmp_path):
    war = urllib.parse.quote(base64.b64encode(hashlib.sha1(wide({**THEIRS, **OWN})["shop.war"]).digest()).decode(), safe="")
    result, transport = run(tmp_path, {**THEIRS, **OWN}, services={f"hash.value={war}": (503, b""), **SERVICES})
    assert leaks(transport) == [] and result["summary"]["incomplete"] == {}
    warning, = (warning for warning in result["warnings"] if "by its SHA-1" in warning)
    assert warning.startswith("delivery.zip!/shop.war: ")


@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize("by", ["index", "checksum"])
def test_the_names_in_what_a_published_jar_holds_are_public(tmp_path, by):
    """An application that is published as a jar with a war in it, whose modules have no jar of their own there."""
    held = make_zip({"WEB-INF/web.xml": "<web-app/>", "WEB-INF/lib/inner-2.0.jar": built("com.modules", "inner", "2.0", ("com.modules", "deep", "1")),
                     "META-INF/maven/com.modules/war/pom.properties": properties("com.modules", "war", "2.0")})
    whole = make_zip({"org/example/web/Main.class": b"\xca\xfe web", "app.war": held, "META-INF/maven/org.example/web/pom.properties": properties("org.example", "web", "2.0")})
    services = {f"{CENTRAL}/org/example/web/maven-metadata.xml": versions("2.0"),
                f"{CENTRAL}/org/example/web/2.0/web-2.0.jar.sha1": hashlib.sha1(whole).hexdigest().encode()} if by == "checksum" else by_hash(whole, "org.example:web", "2.0")
    result, transport = run(tmp_path, {"WEB-INF/lib/web-2.0.jar": whole, "WEB-INF/lib/other-2.0.jar": built("com.modules", "other", "2.0")}, services={**services, **SERVICES})
    asked = {c["name"]: c.get("vulnerabilities_not_asked") for c in result["components"] if c["name"].startswith("com.modules")}
    assert asked == {"com.modules:inner": None, "com.modules:war": None, "com.modules:other": maven_names.NAME}
    assert leaks(transport, secrets=("other",)) == [] and any('"com.modules:war"' in sent for sent in told(transport))


# ---- offline, after a scan that kept names back ----

def results_of(result):
    kept = {key: value for key, value in result.items() if key not in ("identity", "started", "finished", "data_sources", "options", "warnings", "warnings_coded")}
    kept["summary"] = {key: value for key, value in result["summary"].items() if key not in ("requests", "offline")}
    return kept


@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize("lookup", ["auto", "online"])
@pytest.mark.parametrize("repositories", [(), (NEXUS,)])
def test_offline_the_cache_gives_what_the_scan_before_it_found(tmp_path, lookup, repositories):
    """A batch has the packages of a scan at once: with one more in it, it is another question, to which the cache has no answer."""
    options = {"lookup": lookup, "maven_repos": repositories, "class_search": True}
    files = {**THEIRS, **OWN, "WEB-INF/lib/popular-5.3.99.jar": FORK}
    online, transport = run(tmp_path, files, services=Redirecting(CENTRAL), **options)
    assert "fc:org.example.popular.Main" in searches(transport)
    again = Net(cache_dir=tmp_path / "run" / "cache", offline=True, transport=ScriptedTransport({}))
    offline, _ = run(tmp_path, files, net=again, **options)
    assert online["names_not_asked"] and results_of(offline) == results_of(online) and again.offline_misses == 0


@pytest.mark.judged(*PUBLIC)
def test_offline_the_cache_of_an_earlier_version_gives_what_it_gave(tmp_path, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(maven_names.Public, "why_not", lambda self, *_, **__: None)
        patch.setattr(maven_names.Public, "has_version", lambda self, *_: True)
        before, _ = run(tmp_path, {**THEIRS, **LIBRARIES}, class_search=True)

    def never():
        raise AssertionError("not needed")
    monkeypatch.setattr(maven_names, "listed", never)
    again = Net(cache_dir=tmp_path / "run" / "cache", offline=True, transport=ScriptedTransport({}))
    after, _ = run(tmp_path, {**THEIRS, **LIBRARIES}, net=again, class_search=True)
    assert "names_not_asked" not in after and results_of(after) == results_of(before)


# ---- the application itself ----

WEB = {"META-INF/maven/org.example/web/pom.properties": properties("org.example", "web", "1.0")}
OF_WEB = {**advisory("GHSA-web", "org.example:web"), "summary": "Flaw in web", "database_specific": {"severity": "HIGH"}}


def flawed_web(method, url, body):
    return {"results": [{"vulns": [{"id": "GHSA-web", "modified": "2026-01-01T00:00:00Z"}]} if query["package"]["name"] in ("org.example:web", "com.private:shop-web")
                        else {} for query in json.loads(body)["queries"]]}


def flawed_web_by_name(method, url, body):
    return {"vulns": [OF_WEB]} if json.loads(body)["package"]["name"] == "org.example:web" else {}


# The version is on no list, so that OSV is asked by the name alone.
WITH_A_FLAW = {**SERVICES, "querybatch": flawed_web, "/v1/query": flawed_web_by_name, "/vulns/GHSA-web": OF_WEB,
               f"{CENTRAL}/org/example/web/maven-metadata.xml": versions("1.0")}


def as_it_is_delivered(shape, statement, libraries):
    if shape == "war":
        return wide({**libraries, **statement})
    return {"shop.jar": make_zip({"org/springframework/boot/loader/Launcher.class": b"\xca\xfe", "BOOT-INF/classes/org/example/Web.class": b"\xca\xfe web",
                                  **statement, **{at.replace("WEB-INF", "BOOT-INF"): data for at, data in libraries.items()}})}


@pytest.mark.judged("org.example:core", "org.example:codec")
@pytest.mark.parametrize("shape", ["war", "jar"])
def test_an_application_whose_name_a_published_pom_turns_out_to_have_is_looked_up(tmp_path, monkeypatch, shape):
    """The parent of core names org.example:web, which is read after the jars were identified."""
    def scanned_with(libraries, name, services=WITH_A_FLAW):
        monkeypatch.setattr("test_names_kept_back.wide", lambda files: files)
        return run(tmp_path, as_it_is_delivered(shape, WEB, libraries), services=services, name=name)[0]
    monkeypatch.setattr("test_names_kept_back.wide", wide)
    result = scanned_with({"WEB-INF/lib/core-1.0.jar": CORE}, "with")
    assert named(result, "org.example:web")["vulnerabilities"] == ["GHSA-web"] and result["applications"] == []
    # Then that there is no advisory of it says something, and it stays a component, with its license.
    result = scanned_with({"WEB-INF/lib/core-1.0.jar": CORE}, "sound", {f"{CENTRAL}/org/example/web/maven-metadata.xml": versions("1.0"), **SERVICES})
    assert named(result, "org.example:web")["vulnerabilities"] == [] and result["applications"] == []
    assert named(result, "org.example:web")["license"]["expressions"] == ["MIT"] and "licenses_not_looked_up" not in result["summary"]["incomplete"]
    # With nothing that names it, it is on no public list.
    result = scanned_with({"WEB-INF/lib/codec-1.0.jar": CODEC}, "without")
    assert [item["name"] for item in result["components"]] == ["org.example:codec"] and result["vulnerabilities"] == {}
    assert [one["name"] for one in result["applications"]] == ["org.example:web"]


@pytest.mark.judged(*PUBLIC)
def test_offline_a_cached_advisory_of_the_application_and_those_of_the_others_stay(tmp_path, monkeypatch):
    services = {**WITH_A_FLAW, "querybatch": lambda method, url, body: {"results": [
        {"vulns": [{"id": found, "modified": "2026-01-01T00:00:00Z"}]} if (found := {"com.private:shop-web": "GHSA-web", "org.example:codec": "GHSA-codec"}.get(
            query["package"]["name"])) else {} for query in json.loads(body)["queries"]]}}
    with monkeypatch.context() as patch:
        patch.setattr(maven_names.Public, "why_not", lambda self, *_, **__: None)
        patch.setattr(maven_names.Public, "has_version", lambda self, *_: True)
        before, _ = run(tmp_path, {**THEIRS, **OWN}, services=services)
    after, _ = run(tmp_path, {**THEIRS, **OWN}, net=Net(cache_dir=tmp_path / "run" / "cache", offline=True, transport=ScriptedTransport({})))
    assert before["vulnerabilities"].keys() == {"GHSA-web", "GHSA-codec"} and after["vulnerabilities"] == before["vulnerabilities"]
    assert named(after, "com.private:shop-web")["vulnerabilities"] == ["GHSA-web"] and after["applications"] == []


@pytest.mark.judged(*PUBLIC)
def test_an_application_that_could_not_be_looked_up_is_told_as_one_and_no_gate_passes(tmp_path):
    result, _ = run(tmp_path, OWN | {}, net=Net(cache_dir=tmp_path / "empty", offline=True, transport=ScriptedTransport({})))
    assert named(result, "com.private:shop-web")["vulnerabilities_checked"] is False and result["applications"] == []
    # With the advisories here, nothing of it is left to look up.
    result, _ = run(tmp_path, OWN | {}, db=installed(tmp_path, [], [FLAW]), lookup="local",
                    net=Net(cache_dir=tmp_path / "empty", offline=True, transport=ScriptedTransport({})))
    assert [one["name"] for one in result["applications"]] == ["com.private:shop-web"] and coverage.unchecked(result) == 0
    assert "com.private:shop-web" not in [item["name"] for item in result["components"]]


@pytest.mark.judged("org.example:codec")
def test_an_application_that_is_a_library_of_another_one_stays_a_component(tmp_path, monkeypatch):
    delivered = as_it_is_delivered("war", WEB, {"WEB-INF/lib/codec-1.0.jar": CODEC})
    monkeypatch.setattr("test_names_kept_back.wide", lambda files: files)
    result, _ = run(tmp_path, {**delivered, "other.war": make_zip({"WEB-INF/web.xml": "<web-app/>", "WEB-INF/lib/web-1.0.jar": built("org.example", "web", "1.0")})})
    assert [at.partition("!/")[2] for at in sorted(named(result, "org.example:web")["locations"])] == [
        "other.war!/WEB-INF/lib/web-1.0.jar", "shop.war!/META-INF/maven/org.example/web/pom.properties"] and result["applications"] == []


@pytest.mark.judged("org.example:codec")
def test_a_jar_that_a_repository_has_is_a_component_though_no_public_list_has_its_name(tmp_path, monkeypatch):
    [(name, jar)] = as_it_is_delivered("jar", WEB, {"WEB-INF/lib/codec-1.0.jar": CODEC}).items()
    monkeypatch.setattr("test_names_kept_back.wide", lambda files: files)
    of_ones_own = {f"{NEXUS}/org/example/web/1.0/web-1.0.jar.sha1": hashlib.sha1(jar).hexdigest().encode(), **SERVICES}
    result, _ = run(tmp_path, {"web-1.0.jar": jar}, services=of_ones_own, maven_repos=(NEXUS,), name="there")
    assert named(result, "org.example:web")["confidence"] == "exact" and result["applications"] == []
    result, _ = run(tmp_path, {"web-1.0.jar": jar}, maven_repos=(NEXUS,), name="missing")
    assert [one["name"] for one in result["applications"]] == ["org.example:web"]


@pytest.mark.judged("org.example:codec")
def test_what_is_merged_into_the_application_is_in_its_file(tmp_path, monkeypatch):
    """The label of a component is of no use where there is no such component."""
    monkeypatch.setattr("test_names_kept_back.wide", lambda files: files)
    whole = make_zip({"BOOT-INF/classes/com/private/all/Main.class": b"\xca\xfe all", **{
        f"META-INF/maven/{group}/{artifact}/{file}": text for group, artifact, version in (("com.private", "all", "2.0"), ("org.example", "codec", "1.0"))
        for file, text in (("pom.properties", properties(group, artifact, version)), ("pom.xml", pom(group, artifact, version, ("org.example", "codec", "1.0"))))}})
    result, _ = run(tmp_path, {"all-2.0.jar": whole})
    assert [(item["name"], item["contained_in"]) for item in result["components"]] == [("org.example:codec", ["all-2.0.jar"])]
    [jar] = result["first_party"]
    assert (jar["coordinate"], jar["dependencies"]["declared"]) == ("com.private:all:2.0", ["org.example:codec"])
    assert jar["depends_on"] == ["pkg:maven/org.example/codec@1.0"]


# ---- a version that nobody published ----

@pytest.mark.judged(*PUBLIC)
def test_a_public_package_with_a_version_of_ones_own_is_looked_up_by_its_name(tmp_path):
    result, transport = run(tmp_path, {**THEIRS, **OWN})
    changed = named(result, "org.example:codec", "1.0-acme7")
    assert changed["vulnerabilities"] == ["GHSA-codec"] and "vulnerabilities_not_asked" not in changed and changed["vulnerabilities_checked"]
    assert changed["files"][0]["published"] == "not-on-central" and changed["files"][0]["not_asked"] == maven_names.VERSION
    assert changed["license"]["not_asked"] == maven_names.VERSION


@pytest.mark.judged(*PUBLIC)
def test_advisories_by_name_are_all_read_but_the_withdrawn_ones(tmp_path):
    gone = {**FLAW, "id": "GHSA-gone", "withdrawn": "2026-01-01T00:00:00Z"}
    pages = {None: {"vulns": [gone], "next_page_token": "2"}, "2": {"vulns": [FLAW]}}

    def query(method, url, body):
        asked = json.loads(body)
        return pages[asked.get("page_token")] if asked["package"]["name"] == "org.example:codec" else {}
    changed = {"WEB-INF/lib/codec-1.0-acme7.jar": OWN["WEB-INF/lib/codec-1.0-acme7.jar"]}
    result, _ = run(tmp_path, changed, services={"/v1/query": query, **{route: answer for route, answer in SERVICES.items() if route != "/v1/query"}})
    assert named(result, "org.example:codec")["vulnerabilities"] == ["GHSA-codec"]


@pytest.mark.judged(*PUBLIC)
def test_advisories_by_name_that_could_not_be_had_leave_the_lookup_incomplete(tmp_path):
    changed = {at: OWN[at] for at in ("WEB-INF/lib/codec-1.0-acme7.jar", "WEB-INF/lib/billing-3.1.jar")}
    result, _ = run(tmp_path, changed, upgrades=False, services={
        "/v1/query": (503, b""), "querybatch": osv_batch, **{route: answer for route, answer in SERVICES.items() if route not in ("/v1/query", "querybatch")}})
    one = named(result, "org.example:codec")
    assert one["vulnerabilities_checked"] is False and "vulnerabilities_not_asked" not in one
    assert result["summary"]["incomplete"]["vulnerabilities_not_checked"] == 1
    assert any("vulnerabilities of org.example:codec not checked" in warning for warning in result["warnings"])
    # The report lists the one, and says of the other in a line of its own that it was not asked about.
    text = report.write(result, tmp_path, tmp_path).read_text("utf-8")
    line, = (line for line in text.split("<li") if line.startswith(">Vulnerabilities not checked for 1 "))
    assert "org.example:codec" in line and "com.private:billing" not in line


@pytest.mark.judged()
def test_a_version_in_the_installed_index_is_public_without_asking(tmp_path):
    db = installed(tmp_path, [("org.example", "codec", "1.0-acme7", "1" * 40)])
    db.remove(["osv-maven"])
    db.close()
    changed = {"WEB-INF/lib/codec-1.0-acme7.jar": OWN["WEB-INF/lib/codec-1.0-acme7.jar"]}
    _, transport = run(tmp_path, changed, db=LocalDb.open(tmp_path / "db"), upgrades=False)
    sent = told(transport)
    assert any("querybatch" in one and '"1.0-acme7"' in one for one in sent) and not any("maven-metadata.xml" in one for one in sent)


@pytest.mark.judged(*PUBLIC)
def test_a_version_that_only_deps_dev_lists_is_public(tmp_path):
    services = {f"{CENTRAL}/org/example/codec/maven-metadata.xml": None,
                "packages/org.example%3Acodec/versions": {"licenses": ["MIT"]},
                "packages/org.example%3Acodec": {"versions": [{"versionKey": {"version": "1.0"}}, {"versionKey": {"version": "1.0-acme7"}}]}, **SERVICES}
    services = dict(sorted(services.items(), key=lambda route: "org.example%3Acodec" not in route[0] and "codec/maven-metadata" not in route[0]))
    services[f"{CENTRAL}/org/example/codec/maven-metadata.xml"] = None
    result, transport = run(tmp_path, {**THEIRS, **OWN}, services=services)
    assert any("codec-1.0-acme7.jar.sha1" in sent for sent in told(transport)) and "not_asked" not in named(result, "org.example:codec", "1.0-acme7")["files"][0]


@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize("page", [1, 2])
def test_of_advisories_by_name_those_that_were_had_are_shown(tmp_path, page):
    """The first page of them says that there is another, which cannot be had."""
    def query(method, url, body):
        asked = json.loads(body)
        if asked["package"]["name"] != "org.example:codec":
            return {}
        return (503, b"") if asked.get("page_token") or page == 1 else {"vulns": [FLAW], "next_page_token": "2"}
    changed = {"WEB-INF/lib/codec-1.0-acme7.jar": OWN["WEB-INF/lib/codec-1.0-acme7.jar"]}
    result, _ = run(tmp_path, changed, upgrades=False, services={"/v1/query": query, **{k: v for k, v in SERVICES.items() if k != "/v1/query"}})
    one = named(result, "org.example:codec")
    assert (one["vulnerabilities"], one["vulnerabilities_checked"]) == ([] if page == 1 else ["GHSA-codec"], False)
    assert any("org.example:codec" in warning and ("later pages" in warning) == (page == 2) for warning in result["warnings"])


@pytest.mark.judged(*PUBLIC)
def test_an_advisory_that_is_listed_for_a_name_and_does_not_have_it_leaves_the_lookup_incomplete(tmp_path):
    services = {"/v1/query": {"vulns": [advisory("GHSA-else", "org.example:core")]}, **{k: v for k, v in SERVICES.items() if k != "/v1/query"}}
    result, _ = run(tmp_path, {"WEB-INF/lib/codec-1.0-acme7.jar": OWN["WEB-INF/lib/codec-1.0-acme7.jar"]}, services=services, upgrades=False)
    one = named(result, "org.example:codec")
    assert (one["vulnerabilities"], one["vulnerabilities_checked"]) == ([], False)


@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize("cut", [b"<metadata><versioning><versions><version>0.9</version>", b"<metadata"])
def test_a_list_of_versions_that_ends_before_its_end_does_not_make_a_version_ones_own(tmp_path, cut):
    down = {f"{CENTRAL}/org/example/codec/maven-metadata.xml": cut, "packages/org.example%3Acodec": (503, b"")}
    changed = {"WEB-INF/lib/codec-1.0-acme7.jar": OWN["WEB-INF/lib/codec-1.0-acme7.jar"]}
    result, transport = run(tmp_path, changed, services={**down, **{k: v for k, v in SERVICES.items() if k not in down}})
    one = named(result, "org.example:codec")
    assert leaks(transport) == [] and one["files"][0]["published"] == "unchecked"
    # OSV was asked by the name alone, and that nobody published the version is not said.
    assert one["vulnerabilities"] == ["GHSA-codec"] and one["vulnerabilities_checked"] and "names_not_asked" not in result
    assert {entry["not_sent"] for entry in recorded(tmp_path) if "not_sent" in entry} == {maven_names.UNDECIDED}
    assert [warning for warning in result["warnings"] if "versions of 1 package(s) could not be read" in warning]


def test_which_answers_are_a_whole_list_of_versions():
    whole = (b"<metadata/>", b"<metadata></metadata>", b'<?xml version="1.0"?>\n<metadata modelVersion="1.1.0">\n<versioning/>\n</metadata >\n', b"<metadata\n/>")
    cut = (b"<metadata", b"<metadata>", b"<metadata><versioning/>", b"<html></html>", b"<metadatas/>", b"")
    assert [maven.VERSION_LIST.holds(body) for body in (*whole, *cut)] == [True] * len(whole) + [False] * len(cut)


@pytest.mark.judged(*PUBLIC)
def test_a_list_of_versions_that_cannot_be_had_leaves_the_lookup_incomplete(tmp_path):
    down = {f"{CENTRAL}/org/example/codec/maven-metadata.xml": (503, b""), "packages/org.example%3Acodec": (503, b"")}
    result, transport = run(tmp_path, {**THEIRS, **OWN}, services={**down, **{k: v for k, v in SERVICES.items() if k not in down}})
    changed = named(result, "org.example:codec", "1.0-acme7")
    assert leaks(transport) == [] and changed["files"][0]["published"] == "unchecked" and "not_asked" not in changed["files"][0]
    assert result["summary"]["incomplete"]


@pytest.mark.judged(*PUBLIC)
def test_a_classifier_is_sent_only_where_the_folder_of_the_version_has_it(tmp_path):
    listing = f"{CENTRAL}/org/example/core/1.0/"
    result, transport = run(tmp_path, {**THEIRS, **OWN}, name="without")
    assert leaks(transport) == []
    changed = next(file for file in named(result, "org.example:core")["files"] if "clientx" in file["filename"])
    assert (changed["published"], changed["not_asked"]) == ("not-on-central", maven_names.CLASSIFIER)
    order = [route for route in SERVICES if route.startswith(listing)]
    theirs = make_zip({"org/example/core/Main.class": b"\xca\xfe as published"})
    there = {**{route: SERVICES[route] for route in order if route != listing}, listing + "core-1.0-clientx.jar.sha1": hashlib.sha1(theirs).hexdigest().encode(),
             listing + "core-1.0-clientx.jar": Served(theirs), listing: b'<a href="core-1.0-clientx.jar">x</a>'}
    result, transport = run(tmp_path, {**THEIRS, **OWN}, services={**there, **{k: v for k, v in SERVICES.items() if k not in there}}, name="with")
    changed = next(file for file in named(result, "org.example:core")["files"] if "clientx" in file["filename"])
    assert changed["published"] == "differs" and any("core-1.0-clientx.jar.sha1" in sent for sent in told(transport))
    result, transport = run(tmp_path, {**THEIRS, **OWN}, services={listing + "core-1.0.pom": SERVICES[listing + "core-1.0.pom"], listing: (503, b""), **{
        k: v for k, v in SERVICES.items() if k != listing}}, name="down")
    changed = next(file for file in named(result, "org.example:core")["files"] if "clientx" in file["filename"])
    assert changed["published"] == "unchecked" and leaks(transport) == []
    result, transport = run(tmp_path, {**THEIRS, **OWN}, services={k: v for k, v in SERVICES.items() if k != listing}, name="none")
    changed = next(file for file in named(result, "org.example:core")["files"] if "clientx" in file["filename"])
    assert changed["published"] == "unchecked" and "not_asked" not in changed and leaks(transport) == []


@pytest.mark.judged(*PUBLIC)
def test_of_the_names_of_one_file_the_one_that_can_be_judged_is_asked_by_whichever_is_read_first(tmp_path):
    """A mirror without pages of its folders cannot tell whether a classifier was published, and does not need to for a name without one."""
    transport = ScriptedTransport({"core/maven-metadata.xml": versions("1.0", "1.1"), "/": (503, b"")})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda seconds: None, mirrors={maven.CENTRAL: NEXUS})
    plain, changed, other = "core-1.0.jar", "core-1.0-clientx.jar", "core-1.0-acme7.jar"
    coordinate = ("org.example", "core", "1.0")
    with outgoing.recorded(outgoing.Record()):
        assert maven.named_for_all(net, coordinate, changed, [other, plain]) == plain == maven.named_for_all(net, coordinate, plain, [changed, other])
        assert maven.named_for_all(net, coordinate, changed, [other]) == changed


@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize("from_mirror", [False, True])
def test_a_changed_jar_whose_file_name_may_be_nobodys_is_searched_for_entry_points(tmp_path, monkeypatch, from_mirror):
    """A mirror that lists no files says of no classifier that it is public. What starts in such a jar starts in the delivery all the same."""
    delivered = []
    monkeypatch.setattr(scanning, "_delivery", lambda *of, make=scanning._delivery: delivered.append(make(*of)) or delivered[-1])
    listing = f"{CENTRAL}/org/example/core/1.0/"
    services = {route.replace(CENTRAL, NEXUS if from_mirror else CENTRAL): answer for route, answer in SERVICES.items() if not (from_mirror and route == listing)}
    transport = ScriptedTransport(services)
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda seconds: None, mirrors={maven.CENTRAL: NEXUS} if from_mirror else {})
    result, _ = run(tmp_path, {**THEIRS, **OWN}, services=transport, net=net)
    changed = next(file for file in named(result, "org.example:core")["files"] if "clientx" in file["filename"])
    assert (changed["published"], result["summary"]["incomplete"].get("jar_files_not_compared", 0)) == (("unchecked", 1) if from_mirror else ("not-on-central", 0))
    own = delivered[0].programs[0].applications
    assert changed["sha1"] in own and not {hashlib.sha1(jar).hexdigest() for jar in (CORE, CODEC)} & set(own) and leaks(transport, NEXUS) == []


@pytest.mark.judged(*PUBLIC)
def test_a_library_that_could_not_be_compared_is_not_taken_for_the_deliverers_own(tmp_path, monkeypatch):
    """Its name says that it is a published file, and that a server is down says nothing against that."""
    delivered = []
    monkeypatch.setattr(scanning, "_delivery", lambda *of, make=scanning._delivery: delivered.append(make(*of)) or delivered[-1])
    down = {f"{CENTRAL}/org/example/core/1.0/core-1.0.jar": (503, b"")}
    files = {**OWN, "WEB-INF/lib/core-1.0.jar": built("org.example", "core", "1.0", code="C")}
    del files["WEB-INF/lib/core-1.0-clientx.jar"]
    result, _ = run(tmp_path, files, services={**down, **{route: answer for route, answer in SERVICES.items() if route not in down}})
    file, = named(result, "org.example:core")["files"]
    assert file["published"] == "unchecked" and file["sha1"] not in delivered[0].programs[0].applications


@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize("folders", [("a", "b", "c"), ("c", "b", "a")])
def test_a_jar_is_asked_for_by_the_name_of_its_copy_that_is_public(tmp_path, folders):
    """What a copy of it is called says nothing of the jar, and is nothing for others to read."""
    changed = OWN["WEB-INF/lib/core-1.0-clientx.jar"]
    names = dict(zip(folders, ("core-1.0-clientx.jar", "core-1.0-sources.jar", "core-1.0.jar")))
    jars = {f"WEB-INF/{folder}/{name}": changed for folder, name in sorted(names.items())}
    published = {f"{CENTRAL}/org/example/core/1.0/core-1.0.jar.sha1": hashlib.sha1(b"another").hexdigest().encode(), f"{CENTRAL}/org/example/core/1.0/core-1.0.jar": Served(CORE)}
    result, transport = run(tmp_path, jars, services={**published, **SERVICES})
    file, = named(result, "org.example:core")["files"]
    assert file["published"] == "differs" and leaks(transport) == []
    assert not any("sources.jar.sha1" in sent for sent in told(transport))


@pytest.mark.judged(*PUBLIC)
def test_the_license_that_came_with_one_file_is_kept_for_the_other(tmp_path):
    for name, first in (("before", "a"), ("after", "z")):
        result, transport = run(tmp_path, {f"WEB-INF/lib/{first}.jar": OWN["WEB-INF/lib/core-1.0-clientx.jar"], "WEB-INF/lib/core-1.0.jar": CORE}, name=name)
        assert len(named(result, "org.example:core")["files"]) == 2 and not any("org.example:core/versions/1.0" in sent for sent in told(transport))


@pytest.mark.judged(*PUBLIC)
def test_where_a_published_pom_says_that_an_artifact_moved_is_public(tmp_path):
    moved = "<distributionManagement><relocation><groupId>com.moved</groupId><version>3.0</version></relocation></distributionManagement>"
    _, transport = run(tmp_path, THEIRS, services={
        f"{CENTRAL}/org/example/codec/2.0/codec-2.0.pom": pom("org.example", "codec", "2.0", extra=moved).encode(),
        f"{CENTRAL}/com/moved/codec/maven-metadata.xml": versions("3.0"), **SERVICES})
    assert any("com/moved/codec/maven-metadata.xml" in sent for sent in told(transport))


# ---- what the installed datasets know ----

@pytest.mark.judged()
@pytest.mark.parametrize("lookup", ["auto", "online"])
@pytest.mark.parametrize("dataset", ["maven-hashes", "osv-maven"])
def test_an_installed_dataset_shows_a_name_to_be_public(tmp_path, dataset, lookup):
    db = installed(tmp_path, [("com.private", "billing", "3.1", "1" * 40)] if dataset == "maven-hashes" else [("org.example", "core", "1.0", "1" * 40)],
                   [advisory("GHSA-billing", "com.private:billing")] if dataset == "osv-maven" else [FLAW])
    other = "osv-maven" if dataset == "maven-hashes" else "maven-hashes"
    db.remove([other])
    db.close()
    services = {f"{CENTRAL}/com/private/billing/maven-metadata.xml": versions("3.1"), **SERVICES}
    # An online scan looks nothing up there, and yet takes its word for what is public.
    _, transport = run(tmp_path, {**THEIRS, **OWN}, services=services, lookup=lookup,
                       **{"db" if lookup == "auto" else "candidates_db": LocalDb.open(tmp_path / "db")})
    sent = leaks(transport)
    assert sent and all("billing" in one for one in sent)


# ---- repositories of one's own ----

@pytest.mark.judged(*PUBLIC)
def test_a_repository_that_the_user_named_is_asked_about_every_name_and_no_public_one_is(tmp_path):
    result, transport = run(tmp_path, {**THEIRS, **OWN}, maven_repos=(NEXUS,), services={
        f"{NEXUS}/com/private/billing/3.1/billing-3.1.jar.sha1": hashlib.sha1(OWN["WEB-INF/lib/billing-3.1.jar"]).hexdigest().encode(),
        f"{NEXUS}/com/private/billing/3.1/billing-3.1.pom": pom("com.private", "billing", "3.1", parent=("com.private", "hidden-parent", "9")).encode(), **SERVICES})
    assert leaks(transport, NEXUS) == []
    asked = "\n".join(leaks(transport))
    assert "com/private/billing/3.1/billing-3.1.jar.sha1" in asked and "com/private/hidden-parent/9/hidden-parent-9.pom" in asked
    billing = named(result, "com.private:billing")
    assert result["names_not_published"] == []
    # That its repository has the very file does not make it public.
    assert billing["files"][0]["published"] == "identical" and billing["vulnerabilities_not_asked"] == maven_names.NAME


@pytest.mark.judged(*PUBLIC)
def test_a_repository_of_ones_own_is_asked_though_it_cannot_be_told_what_the_public_one_may_be(tmp_path):
    changed = OWN["WEB-INF/lib/codec-1.0-acme7.jar"]
    down = {f"{CENTRAL}/org/example/codec/maven-metadata.xml": (503, b""), "packages/org.example%3Acodec": (503, b"")}
    result, _ = run(tmp_path, {"WEB-INF/lib/codec-1.0-acme7.jar": changed}, maven_repos=(NEXUS,), upgrades=False, services={
        f"{NEXUS}/org/example/codec/1.0-acme7/codec-1.0-acme7.jar.sha1": hashlib.sha1(changed).hexdigest().encode(),
        f"{NEXUS}/org/example/codec/1.0-acme7/codec-1.0-acme7.pom": pom("org.example", "codec", "1.0-acme7", extra="<licenses><license><name>MIT License</name></license></licenses>").encode(),
        **down, **{k: v for k, v in SERVICES.items() if k not in down}})
    one = named(result, "org.example:codec")
    assert (one["files"][0]["published"], one["files"][0]["repository"], one["license"]["family"]) == ("identical", NEXUS, "permissive")
    net = Net(cache_dir=tmp_path / "none", transport=ScriptedTransport({**down, NEXUS: None}), sleep=lambda seconds: None)
    with outgoing.recorded(outgoing.Record(repositories=(NEXUS,))):
        for ask in (lambda: maven.published_pom(net, ("org.example", "codec", "1.0-acme7"), (NEXUS,)),
                    lambda: maven.published_status(net, ("org.example", "codec", "1.0-acme7"), "codec-1.0-acme7.jar", "0" * 40, (NEXUS,)),
                    lambda: maven.published_entries(net, "org.example:codec", "1.0-acme7", (NEXUS,)),
                    lambda: maven.licenses_for(net, ("org.example", "codec", "1.0-acme7"), None, (NEXUS,))):
            with pytest.raises(NetError):
                ask()
    net = Net(cache_dir=tmp_path / "pom", transport=ScriptedTransport({
        **down, f"{NEXUS}/org/example/codec/1.0-acme7/codec-1.0-acme7.pom": pom("org.example", "codec", "1.0-acme7").encode()}), sleep=lambda seconds: None)
    with outgoing.recorded(outgoing.Record(repositories=(NEXUS,))):
        assert maven.published_pom(net, ("org.example", "codec", "1.0-acme7"), (NEXUS,))[1] == NEXUS


class Redirecting(ScriptedTransport):
    """``NEXUS`` sends what it is asked for on to ``to``, which is asked as :class:`binwitness.net._RedirectHandler` would."""

    def __init__(self, to):
        super().__init__(SERVICES)
        self.to = to

    def __call__(self, method, url, body, headers):
        if url.startswith(NEXUS):
            self.calls.append((method, url, body))
            url = self.to + url.removeprefix(NEXUS)
            net_module._request.led_to(url)
        return super().__call__(method, url, body, headers)


@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize("to", ["https://repo1.maven.org/maven2", "https://repo.maven.apache.org/maven2", "https://central.sonatype.com/repository",
                                "https://maven.google.com", "https://plugins.gradle.org/m2", "https://jitpack.io"])
def test_a_repository_that_sends_on_to_a_public_one_does_not_get_a_name_there(tmp_path, to):
    _, transport = run(tmp_path, {**THEIRS, **OWN}, maven_repos=(NEXUS,), services=Redirecting(to))
    assert leaks(transport, NEXUS) == [] and leaks(transport)
    assert any(url.startswith(to) and "org/example/" in url for _, url, _ in transport.calls)


@pytest.mark.judged(*PUBLIC)
def test_a_repository_that_sends_on_to_another_of_ones_own_is_followed(tmp_path):
    to = "https://files.corp.example/store"
    _, transport = run(tmp_path, {**THEIRS, **OWN}, maven_repos=(NEXUS,), services=Redirecting(to))
    assert leaks(transport, NEXUS, to) == [] and any(url.startswith(to) and "com/private" in url for _, url, _ in transport.calls)
    record = [json.loads(line) for line in (tmp_path / "run" / "out" / outgoing.FILE_NAME).read_text("utf-8").splitlines()]
    assert any(to in json.dumps(entry) and entry["attempts"] for entry in record)


@pytest.mark.judged(*PUBLIC)
def test_what_the_new_address_names_is_judged_as_well(tmp_path):
    """A repository may keep a public name for what is something else to everybody else."""
    with outgoing.recorded(record := outgoing.Record(repositories=(NEXUS,))):
        record.public.tell([(maven_names.EVERYBODY, "org.example:core", "1.0")])
        record.public.settle()
        question = record.question("GET", f"{NEXUS}/org/example/core/1.0/core-1.0.pom", f"{NEXUS}/org/example/core/1.0/core-1.0.pom", None, None)
        followed = [to for to in (
            "org/example/core/1.0/core-1.0.pom", "org/example/core/maven-metadata.xml", "com/private/core/1.0/core-1.0.pom", "com/private/maven-metadata.xml",
            "org/example/core/1.0-acme7/core-1.0-acme7.pom", "", "x", "a/b/c") if record.follows(question, f"https://repo.maven.apache.org/maven2/{to}")]
    assert followed == ["org/example/core/1.0/core-1.0.pom", "org/example/core/maven-metadata.xml", "", "x", "a/b/c"]


@pytest.mark.parametrize("host", ["repo1.maven.org", "REPO1.Maven.Org", "repo1.maven.org.", "%72epo1.maven.org", "repo1\u3002maven\uff0eorg", "\uff52epo1.maven.org",
                                  "user:word@repo1.maven.org:443", "github.com", "maven.pkg.github.com"])
def test_a_public_service_is_known_however_its_address_is_written(host):
    question = outgoing.Question("GET", f"{NEXUS}/com/private/billing/3.1/billing-3.1.pom", None, None, [outgoing.Named("maven", "com.private:billing", "3.1")], "")
    record = outgoing.Record(repositories=(NEXUS,))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(maven_names.Public, "why_not", lambda self, *_, **__: maven_names.NAME)
        assert not record.follows(question, f"https://{host}/maven2/com/private/billing/3.1/billing-3.1.pom")
        assert record.follows(question, "https://files.corp.example/com/private/billing/3.1/billing-3.1.pom")


@pytest.fixture
def two_hosts():
    """(address of one that sends everything on to the other, address of the other, what they were asked)."""
    asked = []

    class Host(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append((self.headers["Host"].partition(":")[0], self.path, self.headers.get("Authorization")))
            first = self.headers["Host"].startswith("127.0.0.1")
            self.send_response(302 if first else 200)
            if first:
                self.send_header("Location", f"http://localhost:{self.server.server_port}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Host)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", f"http://localhost:{server.server_port}", asked
    server.shutdown()
    server.server_close()


def test_what_opens_one_host_is_not_shown_to_the_next(tmp_path, two_hosts):
    one, _, asked = two_hosts
    Net(cache_dir=tmp_path, sleep=lambda seconds: None).request("GET", f"{one}/a", headers={"Authorization": "Bearer secret"})
    assert asked == [("127.0.0.1", "/a", "Bearer secret"), ("localhost", "/a", None)]


@pytest.mark.judged(*PUBLIC)
def test_a_real_redirect_to_a_public_service_ends_where_the_name_is_ones_own(tmp_path, two_hosts, monkeypatch):
    one, _, asked = two_hosts
    monkeypatch.setattr(outgoing, "_PUBLIC_REPOSITORIES", outgoing._PUBLIC_REPOSITORIES | {"localhost"})
    net = Net(cache_dir=tmp_path, sleep=lambda seconds: None)
    with outgoing.recorded(record := outgoing.Record(repositories=(one,))):
        with pytest.raises(NotPublic):
            net.get(f"{one}/com/private/billing/3.1/billing-3.1.pom")
        record.public.tell([(maven_names.EVERYBODY, "org.example:core", "1.0")])
        record.public.settle()
        net.get(f"{one}/org/example/core/1.0/core-1.0.pom")
    assert [(host, path.rpartition("/")[2]) for host, path, _ in asked] == [
        ("127.0.0.1", "billing-3.1.pom"), ("127.0.0.1", "core-1.0.pom"), ("localhost", "core-1.0.pom")]
    refused, sent_on = (question.written() for question in record.questions())
    assert "localhost" in str(refused["redirected_to"]) and refused["attempts"] == 1 and "not_followed" in str(refused) and "not_followed" not in str(sent_on)


@pytest.mark.judged(*PUBLIC)
def test_a_name_that_only_a_mirror_told_is_asked_of_the_mirror_alone(tmp_path):
    """A repository manager that stands in for Maven Central may hold the firm's modules beside everybody's."""
    path = "/org/example/core/1.0/core-1.0.pom"
    services = {f"{NEXUS}{path}": pom("org.example", "core", "1.0", parent=("com.private", "hidden-parent", "9")).encode(),
                f"{NEXUS}/com/private/hidden-parent/9/hidden-parent-9.pom": pom("com.private", "hidden-parent", "9").encode(),
                f"{NEXUS}/org/example/codec/maven-metadata.xml": versions("1.0", "1.0-acme7"), **SERVICES}
    transport = ScriptedTransport(services)
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda seconds: None, mirrors={maven.CENTRAL: NEXUS})
    run(tmp_path, {**THEIRS, **OWN}, services=transport, net=net)
    assert leaks(transport, NEXUS) == [] and any(url.endswith("codec-1.0-acme7.jar.sha1") for _, url, _ in transport.calls)
    assert [url for _, url, _ in transport.calls if "com/private" in url] == [f"{NEXUS}/com/private/hidden-parent/9/hidden-parent-9.pom"]
    assert not any(url.startswith(CENTRAL) for _, url, _ in transport.calls)


# ---- a search by class ----

FORK = make_zip({"org/example/popular/Main.class": b"\xca\xfe changed", "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Version: 5.3.99\r\n\r\n"})


def held_by(count, *docs, latest=None):
    """A search by class: ``docs`` hold it, of ``count`` that there are. Without a version it gives ``latest``, all of them if that is not said."""
    def search(method, url, body):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["q"][0]
        if not query.startswith("fc:org.example.popular.Main"):
            return {"response": {"numFound": 0, "docs": []}}
        found = [dict(zip("gav", doc)) for doc in (docs if " AND " in query or latest is None else latest) if " AND " not in query or f'"{doc[2]}"' in query]
        return {"response": {"numFound": len(found) if " AND " in query else count, "docs": found}}
    return search


def searches(transport):
    return [urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["q"][0] for _, url, _ in transport.calls if "solrsearch" in url and "fc%3A" in url]


@pytest.mark.judged("org.example:popular")
@pytest.mark.parametrize("count", [2, 900])
def test_a_search_by_class_does_not_tell_a_version_that_nobody_published(tmp_path, count):
    """Nothing says of 5.3.99 that it is one of the deliverer's own, and it is on no list."""
    services = {"solrsearch": held_by(count, ("org.example", "popular", "5.3.1"), ("org.shades", "all", "7")), f"{CENTRAL}/org/example/popular/maven-metadata.xml": versions("5.3.1"),
                **{k: v for k, v in SERVICES.items() if k != "solrsearch"}}
    result, transport = run(tmp_path, {"WEB-INF/lib/popular-5.3.99.jar": FORK}, services=services, class_search=True)
    assert searches(transport) == ["fc:org.example.popular.Main"] and not [sent for sent in told(transport) if "5.3.99" in sent]
    assert len(result["unidentified"]) == 1


@pytest.mark.judged("org.example:popular")
@pytest.mark.parametrize("count, jar, listed, asked", [
    # All that there is was given, and is looked through here.
    (2, "renamed-5.3.1.jar", (), ["fc:org.example.popular.Main"]),
    # An artifact of the name that the jar has was released in it.
    (900, "popular-5.3.1.jar", ("5.3.1",), ['fc:org.example.popular.Main AND v:("5.3.1")']),
    # One with the class whose groupId the class is in was.
    (900, "renamed-5.3.1.jar", ("5.3.1",), ["fc:org.example.popular.Main", 'fc:org.example.popular.Main AND v:("5.3.1")']),
    # The search itself gave it, though no list does.
    (900, "renamed-5.3.1.jar", (), ["fc:org.example.popular.Main", 'fc:org.example.popular.Main AND v:("5.3.1")'])])
def test_a_search_by_class_finds_a_jar_by_the_versions_that_are_public(tmp_path, count, jar, listed, asked):
    at = f"{CENTRAL}/org/example/popular"
    published = make_zip({"org/example/popular/Main.class": b"\xca\xfe changed", "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n"})
    services = {"solrsearch": held_by(count, ("org.example", "popular", "5.3.1"), ("org.shades", "all", "7")), f"{at}/maven-metadata.xml": versions(*listed),
                f"{at}/5.3.1/popular-5.3.1.jar.sha1": hashlib.sha1(published).hexdigest().encode(), f"{at}/5.3.1/popular-5.3.1.jar": Served(published),
                **{k: v for k, v in SERVICES.items() if k != "solrsearch"}}
    result, transport = run(tmp_path, {f"WEB-INF/lib/{jar}": FORK}, services=services, class_search=True)
    assert searches(transport) == asked and not [sent for sent in told(transport) if "5.3.99" in sent]
    assert named(result, "org.example:popular")["version"] == "5.3.1"


OTHERS = [(f"org.shades{number}", "all", "7") for number in range(maven.NAMESAKES)]


@pytest.mark.judged("org.example:popular", *(":".join(other[:2]) for other in OTHERS))
@pytest.mark.parametrize("latest, listed", [
    # The search gives the latest release alone, and the artifact's own list has the one before it. Those that bundle the class come first.
    ([*OTHERS, ("org.example", "popular", "6.0")], ("5.3.1", "6.0")),
    # One that bundles the class has that version, and the artifact itself is not among those given.
    ([("org.shades0", "all", "5.3.1")], ())])
def test_a_search_by_class_that_gave_only_some_is_repeated_with_the_versions_known_by_it(tmp_path, latest, listed):
    transport = ScriptedTransport({"solrsearch": held_by(900, ("org.example", "popular", "5.3.1"), latest=latest),
                                   f"{CENTRAL}/org/example/popular/maven-metadata.xml": versions(*listed), "maven-metadata.xml": versions("7")})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda seconds: None)
    with outgoing.recorded(outgoing.Record()):
        found = maven.find_by_class(net, "org.example.popular.Main", ["5.3.99", "5.3.1"], ["renamed"])
    assert found[0] == ("org.example", "popular", "5.3.1")
    assert searches(transport) == ["fc:org.example.popular.Main", 'fc:org.example.popular.Main AND v:("5.3.1")']


@pytest.mark.judged("org.example:popular")
def test_a_search_by_class_that_failed_is_not_taken_for_one_that_was_not_sent(tmp_path):
    transport = ScriptedTransport({"solrsearch": (503, b""), f"{CENTRAL}/org/example/popular/maven-metadata.xml": versions("5.3.1")})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda seconds: None)
    with outgoing.recorded(outgoing.Record()):
        maven.find_out_version(net, ("org.example", "popular", "5.3.1"), maven.CENTRAL_SEARCH)
        net.is_told(maven.CENTRAL_SEARCH, "org.example:popular", "5.3.1")
        with pytest.raises(NetError):
            maven.find_by_class(net, "org.example.popular.Main", ["5.3.1"], ["renamed"])
    assert set(searches(transport)) == {'fc:org.example.popular.Main AND v:("5.3.1")'}


@pytest.mark.judged()
def test_a_search_by_class_takes_the_word_of_an_installed_index(tmp_path):
    db = installed(tmp_path, [("org.example", "popular", "5.3.1", "1" * 40)], [FLAW])
    services = {"solrsearch": held_by(900, ("org.example", "popular", "5.3.1")), **{k: v for k, v in SERVICES.items() if k != "solrsearch"}}
    _, transport = run(tmp_path, {"WEB-INF/lib/popular-5.3.1.jar": FORK}, db=db, services=services, class_search=True)
    assert searches(transport) == ['fc:org.example.popular.Main AND v:("5.3.1")']


@pytest.mark.judged("org.example:core")
def test_a_search_is_sent_only_where_all_of_it_can_be_read(tmp_path):
    transport = ScriptedTransport({"": {"response": {"numFound": 0, "docs": []}}})
    net = Net(cache_dir=tmp_path, transport=transport, sleep=lambda seconds: None)
    sent = ["fc:a.B", 'fc:a.B AND v:("1.0")', 'fc:a.B AND v:("1.0" OR "1.0")', 'g:"org.example"', f'1:"{"a" * 40}"']
    kept = ['fc:a.B AND v:("1.0" OR "9-acme")', 'fc:a.B AND v:("3-mirror")', 'fc:a.B AND a:secret-api', 'g:"org.example" AND a:secret-api', 'g:"com.private"', '1:"x"', "secret-api"]
    with outgoing.recorded(record := outgoing.Record()):
        record.public.tell([(maven_names.EVERYBODY, "org.example:core", "1.0"), (maven_names.THE_MIRROR, "org.example:core", "3-mirror")])
        record.public.settle()
        for query in (*sent, *kept):
            with nullcontext() if query in sent else pytest.raises(NetError):
                net.get_json(f"{maven.CENTRAL_SEARCH}?q={urllib.parse.quote(query)}&rows=20&wt=json")
    assert [urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["q"][0] for _, url, _ in transport.calls] == sent
    assert record.summary()["not_sent"] == len(kept)


# ---- the other things that ask ----

@pytest.mark.judged(*PUBLIC)
def test_crosscheck_asks_about_the_projects_that_are_public(tmp_path, monkeypatch):
    monkeypatch.setenv("BINWITNESS_DB", str(tmp_path / "none"))
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    result, _ = run(tmp_path, {**THEIRS, **OWN})
    other = {("maven", "com.private:billing", "3.1"): {"CVE-2024-0001"}, ("maven", "org.example:core", "1.0"): {"CVE-2024-0001"},
             ("maven", "org.example:internal-tool", "4.0"): {"CVE-2024-0002"}}
    transport = ScriptedTransport({"api.github.com": [], "solrsearch": {"response": {"numFound": 1, "docs": [{"g": "org.example", "a": "codec"}]}}, **SERVICES})
    found = crosscheck(result, other, Net(cache_dir=tmp_path / "cc", transport=transport, sleep=lambda seconds: None))
    assert leaks(transport) == [] and any('g:"org.example"' in sent for sent in told(transport))
    assert found["groups_not_asked"] == ["com.private"]
    assert {one["component"]: one["class"] for one in found["only_theirs"]}["com.private:billing@3.1"] == "no-github-record"
    installed(tmp_path, [("com.private", "billing", "3.1", "1" * 40)]).close()
    known = crosscheck(result, other, Net(cache_dir=tmp_path / "known", transport=transport, sleep=lambda seconds: None), db_dir=tmp_path / "db")
    assert "groups_not_asked" not in known and any('g:"com.private"' in sent for sent in told(transport))


@pytest.mark.judged()
def test_a_list_that_somebody_looked_over_is_asked_for_as_it_is(tmp_path):
    services = {f"{CENTRAL}/com/private/billing/3.1/billing-3.1.pom": pom("com.private", "billing", "3.1", parent=("com.private", "above", "9")).encode(),
                f"{CENTRAL}/com/private/above/9/above-9.pom": pom("com.private", "above", "9", extra="<licenses><license><name>MIT License</name></license></licenses>").encode(),
                "/systems/maven/packages/": {"licenses": []}}
    transport = ScriptedTransport(services)
    net = Net(cache_dir=tmp_path, transport=transport, sleep=lambda seconds: None)
    found = carried.fetch(carried.read("com.private:billing:3.1\n"), net, 2)
    assert found.failed == [] and found.found == {carried.LICENSE: 1, carried.POM: 1}
    assert any("above-9.pom" in sent for sent in told(transport))


@pytest.mark.judged(*PUBLIC)
def test_a_request_of_a_kind_that_nobody_listed_is_not_sent_and_said_to_be_missing(tmp_path, monkeypatch):
    def asks_something_new(net, *_, **__):
        with pytest.raises(NetError):
            net.get("https://api.osv.dev/v9/com.private:billing")
        return {}
    monkeypatch.setattr("binwitness.vulns.kev", asks_something_new)
    result, transport = run(tmp_path, {**THEIRS, **OWN})
    assert leaks(transport) == [] and not any("/v9/" in url for _, url, _ in transport.calls)
    assert [warning for warning in result["warnings"] if "/v9/" in warning and "missing" in warning]


# ---- what the results say ----

@pytest.fixture
def scanned(tmp_path):
    return run(tmp_path, {**THEIRS, **OWN})[0]


@pytest.mark.judged(*PUBLIC)
def test_what_was_not_asked_about_is_told_apart_from_what_could_not_be_looked_up(tmp_path, scanned):
    billing = named(scanned, "com.private:billing")
    assert (billing["vulnerabilities_checked"], billing["vulnerabilities_not_asked"]) == (False, maven_names.NAME)
    assert billing["license"]["looked_up"] is False and billing["license"]["not_asked"] == maven_names.NAME
    assert scanned["summary"]["incomplete"] == {}
    entries = {entry["name"]: entry for entry in scanned["names_not_asked"]}
    assert {name: entry["why"] for name, entry in entries.items()} == {
        "com.private:billing": maven_names.NAME, "com.private:merged-one": maven_names.NAME, "org.example:internal-tool": maven_names.NAME,
        "org.example:codec": maven_names.VERSION, "org.example:core": maven_names.CLASSIFIER}
    # It is no library of the application's, so nobody would be asked about it.
    assert [(one["name"], one["why_no_component"]) for one in scanned["applications"]] == [("com.private:shop-web", maven_names.NAME)]
    assert entries["com.private:billing"]["versions"] == ["3.1"]
    # No option is needed for them to stay here.
    assert scanned["names_not_published"] == []
    counts = scanned["summary"]["names_not_asked"]
    assert (counts["names"], counts["public_as_of"]) == (3, "2026-12-19")
    assert coverage.unchecked(scanned) == 0 and coverage.without_a_license(scanned) == ""
    assert "not known for" not in coverage.without_a_target({**scanned, "components": [billing]})
    gap, = (gap for gap in coverage.gaps(scanned) if gap.field == "names_not_asked")
    by_name, = (gap for gap in coverage.others(scanned) if gap.field == "names_not_asked")
    assert (gap.count, gap.example, by_name.count) == (3, "com.private:billing", 2)


@pytest.mark.judged(*PUBLIC)
def test_a_public_package_with_two_versions_of_ones_own_is_one_package_with_both(tmp_path):
    changed = {f"WEB-INF/lib/codec-{version}.jar": built("org.example", "codec", version, code=version) for version in ("1.0-acme7", "1.0-acme8")}
    result, _ = run(tmp_path, changed)
    assert coverage.names_not_asked(result) == ([], ["org.example:codec 1.0-acme7, 1.0-acme8"])
    page = report.write(result, tmp_path, tmp_path).read_text("utf-8")
    assert "1 public Maven package asked about by name alone" in page and "org.example:codec 1.0-acme7, 1.0-acme8" in page
    assert page.count("asked about by name alone") == 1 and "1 public Maven package asked about by name alone" in render_summary(result)


@pytest.mark.judged(*PUBLIC)
@pytest.mark.parametrize(("entry", "rows"), [(("org.example", "codec", "1.0-acme7"), 0), (("com.private", "billing", "3.1"), 1)])
def test_a_table_ends_in_a_row_for_a_name_that_was_not_asked_about_and_in_none_for_a_version(tmp_path, entry, rows):
    """All advisories of the name were looked up, so the table lacks nothing."""
    group, artifact, version = entry
    result, _ = run(tmp_path, {f"WEB-INF/lib/{artifact}-{version}.jar": built(group, artifact, version)})
    write_all(result, tmp_path)
    assert [told["name"] for told in result["names_not_asked"]] == [f"{group}:{artifact}"]
    for table in ("vulnerabilities.csv", "upgrades.csv"):
        with (tmp_path / table).open(encoding="utf-8-sig", newline="") as handle:
            assert sum("INCOMPLETE" in row for row in csv.reader(handle)) == rows
    bom = json.loads((tmp_path / "sbom.cdx.json").read_text("utf-8"))
    assert sum(one["name"] == "binwitness:incomplete" for one in bom["metadata"].get("properties", ())) == rows


@pytest.mark.judged(*PUBLIC)
def test_a_coordinate_that_the_scan_made_up_is_marked_as_such(tmp_path):
    """The jar says nothing of itself, so the groupId is one that its package suggests."""
    result, transport = run(tmp_path, {"WEB-INF/lib/mystery-2.0.jar": make_zip({"com/private/mystery/Main.class": b"\xca\xfe m"})}, class_search=True)
    entries = [entry for entry in result["names_not_asked"] if entry["name"].endswith(":mystery")]
    assert entries and all(entry["guessed"] for entry in entries)
    assert not [gap for gap in coverage.gaps(result) if gap.name == "names_not_asked"]


@pytest.mark.judged(*PUBLIC)
def test_the_summary_and_the_report_say_it_in_a_line_of_its_own(tmp_path, scanned):
    summary = render_summary(scanned)
    line, = (line for line in summary.splitlines() if line.startswith("not asked") and "2026-12-19" in line)
    assert "com.private:billing" in line and "not sent" in line and "binwitness db sync" in line
    assert "not published on Maven Central" not in summary or ", 0 declare coordinates not published" in summary
    text = report.write(scanned, tmp_path, tmp_path).read_text("utf-8")
    assert "not on the public list of 2026-12-19" in text and "com.private:billing" in text and ">not asked<" in text
    assert "that were held back, with the reason" in text and " not sent (requests.jsonl has each of them)" in summary
    assert "of the jars, no one was asked" not in text and "gives itself coordinates that are on no public list" in text
    assert "could not be looked up" not in text
    write_all(scanned, tmp_path)
    rows = {row["name"]: row for row in csv.DictReader((tmp_path / "components.csv").open(encoding="utf-8-sig", newline=""))}
    billing = " ".join(map(str, rows["com.private:billing"].values()))
    assert "not looked up: the name is on no public list, so it was not sent" in billing and "not-on-central (not asked)" in billing
    assert "not asked: no public list has the name or the version" in billing
    for sbom in ("sbom.cdx.json", "sbom.spdx.json"):
        text = (tmp_path / sbom).read_text("utf-8")
        assert "the name is on no public list" in text and "the lookup failed" not in text
    assert all(not_asked["not_asked"] for not_asked in json.loads((tmp_path / "binwitness.json").read_text("utf-8"))["components"][0]["files"]
               if "not_asked" in not_asked)


@pytest.mark.judged(*PUBLIC)
def test_a_gate_says_what_was_not_asked_about_and_ends_as_before(scanned):
    outcome = gate.evaluate(gate.Switches(severity="CRITICAL"), scanned)
    assert outcome["exit_status"] == 0 and "not on the public list of 2026-12-19" in json.dumps(outcome)
    assert any("not on the public list of 2026-12-19" in part for part in outcome["not_looked_at"])


@pytest.mark.judged(*PUBLIC)
def test_an_assistant_is_told_what_was_not_asked_about(tmp_path, scanned, monkeypatch):
    monkeypatch.setenv("BINWITNESS_DB", str(tmp_path / "none"))
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    out = tmp_path / "result"
    out.mkdir()
    write_all(scanned, out)
    other = tmp_path / "other.csv"
    other.write_text("component,version,vulnerability\ncom.private:billing,3.1,CVE-2024-0001\n", "utf-8")
    transport = ScriptedTransport({"api.github.com": [], **SERVICES})
    service = Service(Config(results=tmp_path / "results", roots=(tmp_path,)), net=Net(cache_dir=tmp_path / "served", transport=transport, sleep=lambda seconds: None))
    opened = service.open_result(str(out))
    assert [entry["count"] for entry in opened["coverage"]["not_asked"]] == [3, 2]
    billing = service.get_component(opened["scan_id"], "pkg:maven/com.private/billing@3.1")
    assert "on no public list" in billing["component"]["findings_note"] and billing["coverage"]["not_asked"]
    row, = (row for row in service.list_components(opened["scan_id"])["components"] if "billing" in row["purl"])
    assert row["vulnerabilities_not_asked"] == maven_names.NAME
    answer = service.crosscheck(opened["scan_id"], str(other))
    assert answer["groups_not_asked"]["first"] == ["com.private"] and leaks(transport) == []
    # Where the names of the delivery are masked, it is told how many there are.
    masked = Service(Config(results=tmp_path / "masked", roots=(tmp_path,), code_access="masked"), net=service.net)
    answer = masked.crosscheck(masked.open_result(str(out))["scan_id"], str(other))
    assert answer["groups_not_asked"]["count"] == 1 and set(answer["groups_not_asked"]) == {"count", "meaning"}


@pytest.mark.judged(*PUBLIC)
def test_a_finding_of_a_module_that_was_not_asked_about_this_time_is_not_fixed(tmp_path):
    """The old scan was told by its version that sent every name; the new one keeps the name back."""
    old, new = run(tmp_path, OWN | THEIRS)[0], run(tmp_path, OWN | THEIRS, name="again")[0]
    billing = named(old, "com.private:billing")
    billing.update(vulnerabilities=["GHSA-billing"], vulnerabilities_checked=True)
    billing.pop("vulnerabilities_not_asked")
    old["vulnerabilities"]["GHSA-billing"] = {**old["vulnerabilities"]["GHSA-codec"], "id": "GHSA-billing", "osv_ids": ["GHSA-billing"], "aliases": [],
                                              "affects": {billing["purl"]: {"fixed": ["4.0"], "malicious": False}}}
    compared = comparison.compare_results(old, new)
    assert [(finding["status"], finding["reason"]) for finding in compared["findings"] if finding["id"] == "GHSA-billing"] == [("unconfirmed", "not-checked")]
    assert [note for note in compared["notes"] if note.startswith("in the new scan") and "not on the public list" in note]
    assert compared["new"]["components_not_asked"] == len([c for c in new["components"] if c.get("vulnerabilities_not_asked")]) > 0
    assert compared["new"]["components_not_checked"] == 0
