"""Licenses and dependencies of an offline scan, looked up on another machine and brought back; and those that merged
libraries bring with them."""
import functools
import hashlib
import json
import warnings
import zipfile
from io import BytesIO

import pytest

from binwitness import carried, cli, maven
from binwitness.licenses import detect
from binwitness.localdb import LocalDb
from binwitness.net import Net, NetError
from binwitness.pom import decoded, project
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, make_jar, make_zip
from test_localdb import fetcher, installed, never

LIBRARY = make_jar(extra={"org/example/Lib.class": b"\xca\xfe library"})        # as Gradle builds one: no pom.xml
OTHER = make_jar(extra={"org/example/Other.class": b"\xca\xfe other"})
PARENT = "<parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>7</version></parent>"
APACHE = "<licenses><license><name>Apache License, Version 2.0</name></license></licenses>"
MIT = "<licenses><license><name>MIT License</name></license></licenses>"
LIBRARY_POM = (f"<project>{PARENT}<artifactId>lib</artifactId><version>1.0</version><dependencies><dependency><groupId>org.example</groupId>"
               "<artifactId>other</artifactId></dependency></dependencies></project>")
KEV = {"dateReleased": "2026-10-28", "vulnerabilities": [{"cveID": "CVE-2023-0001", "dateAdded": "2024-02-02"}]}
REGISTRY = {"org.example%3Alib/versions/1.0": {"licenses": ["non-standard"]}, "org.example%3Aother/versions/2.0": {"licenses": ["MIT"]},
            "lib-1.0.pom": LIBRARY_POM.encode(), "parent-7.pom": f"<project>{APACHE}</project>".encode(),
            "other-2.0.pom": b"<project/>"}


def pom(group, artifact, version, licenses=APACHE, extra=""):
    return (f"<project><groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>"
            f"{licenses}{extra}</project>")


def merged(*libraries, **other):
    """A jar that ``libraries`` were merged into: (artifactId, version, pom.xml). There is always one more: a jar with
    a single pom.properties is taken to be what that says."""
    entries = {"com/host/Main.class": b"\xca\xfe host", **other}
    for artifact, version, text in (*libraries, ("bare", "1.0", None)):
        folder = f"META-INF/maven/org.merged/{artifact}"
        entries[f"{folder}/pom.properties"] = f"groupId=org.merged\nartifactId={artifact}\nversion={version}\n"
        if text:
            entries[f"{folder}/pom.xml"] = text
    return make_zip(entries)


@pytest.fixture
def delivery(tmp_path):
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"app/lib-1.0.jar": LIBRARY, "app/other-2.0.jar": OTHER,
                               "app/tool.jar": make_jar("com.private", "tool", "3.1", {"com/x/Tool.class": b"\xca\xfe tool"}),
                               "app/service.jar": make_jar("com.acme", "service", "1.0", {"com/acme/S.class": b"\xca\xfe s"})}))
    return path


@pytest.fixture
def db(tmp_path):
    return installed(tmp_path, [("org.example", "lib", "1.0", hashlib.sha1(LIBRARY).hexdigest()),
                                ("org.example", "other", "2.0", hashlib.sha1(OTHER).hexdigest())])


def offline_scan(path, db, cache):
    net = Net(cache_dir=cache, offline=True, transport=ScriptedTransport({"": never}))
    return scan([path], net, Options(first_party_groups=("com.acme",), scan_js=False, vulnerabilities=False),
                log=lambda m: None, db=db)


def answering(monkeypatch, routes):
    """The command line's network, scripted."""
    transport = ScriptedTransport(routes)
    monkeypatch.setattr(cli, "Net", functools.partial(Net, transport=transport, sleep=lambda s: None, retries=2))
    return transport


def save(tmp_path, result):
    path = tmp_path / "binwitness.json"
    path.write_text(json.dumps(result), "utf-8")
    return path


def test_what_an_offline_scan_lacked_is_there_after_the_round_trip(tmp_path, delivery, db, monkeypatch, capsys):
    before = offline_scan(delivery, db, tmp_path / "empty")
    listed, answers = tmp_path / "wanted.txt", tmp_path / "answers"
    arguments = ["cache", "wanted", str(save(tmp_path, before)), "-o", str(listed), "--db-dir", str(tmp_path / "db")]
    silent = answering(monkeypatch, {"": never})
    assert cli.main([*arguments, "--cache-dir", str(tmp_path / "empty")]) == 0
    assert silent.calls == []
    said = capsys.readouterr()
    # Not in the public index: named here, and not in the list. What is the deliverer's own is not even named.
    assert "com.private:tool:3.1" in said.err and "com.acme" not in said.err
    text = listed.read_text("utf-8")
    assert [line for line in text.splitlines() if line[0] != "#"] == ["org.example:lib:1.0 license pom", "org.example:other:2.0 license pom"]
    assert not any(word in text for word in ("private", "acme", "delivery", "jar", hashlib.sha1(LIBRARY).hexdigest()))

    asked = answering(monkeypatch, REGISTRY)
    assert cli.main(["cache", "fetch", str(listed), "-o", str(answers)]) == 0
    assert "licenses: 2 of 2 found\nPOMs: 2 of 2 found\n" in capsys.readouterr().out
    assert all("org.example" in url or "org/example" in url for _, url, _ in asked.calls)

    after = offline_scan(delivery, db, answers)
    assert {c["name"]: (c["license"]["family"], c["license"]["source"], c["depends_on"]) for c in after["components"]} == {
        "org.example:lib": ("permissive", "Maven Central POM", ["pkg:maven/org.example/other@2.0"]),
        "org.example:other": ("permissive", "deps.dev", []), "com.private:tool": ("unknown", None, None)}
    assert [c["purl"] for c in after["components"]] == [c["purl"] for c in before["components"]]
    # Nothing is left to ask for, so nobody goes round in circles: neither by the result from before with the answers
    # at hand, nor by the new one without them.
    for result, cache in ((before, answers), (after, tmp_path / "empty")):
        listed.write_text(text, "utf-8")
        save(tmp_path, result)
        assert cli.main([*arguments, "--cache-dir", str(cache)]) == 0
        assert "nothing to look up" in capsys.readouterr().out
        # The list from before would be fetched again, and what is in it sent.
        assert carried.read(listed.read_text("utf-8")) == {}


def test_the_parents_that_an_offline_scan_lacked_are_on_the_list_as_the_library_that_needs_them(tmp_path, monkeypatch, capsys):
    library = make_jar("org.example", "lib", "1.0", {"org/example/Lib.class": b"\xca\xfe with a pom", "META-INF/maven/org.example/lib/pom.xml": LIBRARY_POM})
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"app/lib-1.0.jar": library, "app/other-2.0.jar": OTHER}))
    db = installed(tmp_path, [("org.example", "lib", "1.0", hashlib.sha1(library).hexdigest()), ("org.example", "other", "2.0", hashlib.sha1(OTHER).hexdigest())])
    before = offline_scan(path, db, tmp_path / "empty")
    assert before["summary"]["dependencies"]["parents_not_read"] == 1
    listed, answers = tmp_path / "wanted.txt", tmp_path / "answers"
    assert cli.main(["cache", "wanted", str(save(tmp_path, before)), "-o", str(listed), "--db-dir", str(tmp_path / "db"), "--cache-dir", str(tmp_path / "empty")]) == 0
    text = listed.read_text("utf-8")
    assert "org.example:lib:1.0 license pom" in text and "parent" not in text
    parent = LIBRARY_POM.replace(PARENT, "").replace("<artifactId>lib<", "<artifactId>parent<").encode()
    asked = answering(monkeypatch, {**REGISTRY, "parent-7.pom": parent})
    assert cli.main(["cache", "fetch", str(listed), "-o", str(answers)]) == 0
    assert any(url.endswith("parent-7.pom") for _, url, _ in asked.calls)
    after = offline_scan(path, db, answers)
    assert after["summary"]["dependencies"]["parents_not_read"] == 0
    (file,) = next(c for c in after["components"] if c["name"] == "org.example:lib")["files"]
    assert file["dependencies"]["also_from"] == ["org.example:parent:7"]
    assert carried.wanted(after, db, Net(cache_dir=answers, offline=True)) == ({}, [])


def test_the_parents_of_a_merged_library_are_fetched_with_its_pom_alone(tmp_path, monkeypatch):
    path = tmp_path / "delivery.zip"
    text = pom("org.merged", "lib", "1.0", extra="<parent><groupId>org.merged</groupId><artifactId>parent</artifactId><version>7</version></parent>")
    path.write_bytes(make_zip({"app/all.jar": merged(("lib", "1.0", text), ("core", "1.0", pom("org.merged", "core", "1.0")))}))
    db = installed(tmp_path, [("org.merged", "lib", "1.0", "0" * 40)])
    before = offline_scan(path, db, tmp_path / "empty")
    asked, _ = carried.wanted(before, db, Net(cache_dir=tmp_path / "empty", offline=True))
    assert asked == {"org.merged:lib:1.0": ["pom"]}
    listed, answers = tmp_path / "wanted.txt", tmp_path / "answers"
    listed.write_text(carried.written(asked, "1"), "utf-8")
    parent = pom("org.merged", "parent", "7", extra="<dependencies><dependency><groupId>org.merged</groupId><artifactId>core</artifactId></dependency></dependencies>")
    answering(monkeypatch, {"lib-1.0.pom": text.encode(), "parent-7.pom": parent.encode()})
    assert cli.main(["cache", "fetch", str(listed), "-o", str(answers)]) == 0
    after = offline_scan(path, db, answers)
    assert next(c for c in after["components"] if c["name"] == "org.merged:lib")["depends_on"] == ["pkg:maven/org.merged/core@1.0"]


def test_only_what_is_missing_is_asked_for(tmp_path, delivery, db):
    cache = Net(cache_dir=tmp_path / "empty", offline=True)
    result = offline_scan(delivery, db, tmp_path / "empty")
    library, other = (next(c for c in result["components"] if c["name"] == f"org.example:{name}") for name in ("lib", "other"))
    library["license"] = {"names": ["MIT"], "family": "permissive", "source": "jar: LICENSE"}
    other["files"][0]["dependencies"] = {"source": "jar: pom.xml", "declared": []}
    assert carried.wanted(result, db, cache).artifacts == {"org.example:lib:1.0": ["pom"], "org.example:other:2.0": ["license"]}
    # --no-licenses: nobody wanted to know.
    library["license"] = other["license"] = None
    assert carried.wanted(result, db, cache).artifacts == {"org.example:lib:1.0": ["pom"]}


@pytest.mark.parametrize("datasets", [[], ["kev"]], ids=["none", "others"])
def test_without_the_index_no_list_is_written(tmp_path, delivery, db, capsys, datasets):
    path = save(tmp_path, offline_scan(delivery, db, tmp_path / "empty"))
    LocalDb(tmp_path / "some").sync(datasets, fetcher=fetcher(ScriptedTransport({"known_exploited": KEV})), log=lambda m: None)
    assert bool(LocalDb.open(tmp_path / "some")) == bool(datasets)
    assert cli.main(["cache", "wanted", str(path), "-o", str(tmp_path / "wanted.txt"), "--db-dir", str(tmp_path / "some")]) == 2
    assert "maven-hashes" in capsys.readouterr().err and not (tmp_path / "wanted.txt").exists()


def test_a_public_name_that_the_list_cannot_hold_is_left_out(tmp_path):
    odd = [("org.example", "lib", version, digit * 40) for version, digit in (("1.0 beta", "1"), ("1.0", "2"))]
    result = {"options": {}, "components": [{"ecosystem": "maven", "name": f"{group}:{artifact}", "version": version, "files": [],
                              "license": {"family": "unknown", "source": None}} for group, artifact, version, _ in odd]}
    listed = carried.wanted(result, installed(tmp_path, odd), Net(cache_dir=tmp_path / "empty", offline=True))
    assert listed == ({"org.example:lib:1.0": ["license"]}, ["org.example:lib:1.0 beta"])


@pytest.mark.parametrize("line", [
    "../../etc/passwd", "https://example.org/a:b:1", "org.example:lib", "org.example:lib:1.0:jar", "org.example:lib:../../x",
    "org.example:lib:1.0 everything", "org.example:lib:1.0?x=1 pom", "org.example/x:lib:1.0", "org.example:l\x01b:1.0", "org.example:lib:..",
    # Each shows as one harmless line somewhere, and is two or another one here.
    "# a note\x1corg.example:lib:1.0 license", "# a note\x85org.example:lib:1.0", "# a note\u2028org.example:lib:1.0",
    "org.example:lib:1.0 license\r# a note", "# \u202eorg.example:lib:1.0",
])
def test_a_list_with_anything_but_artifacts_sends_nothing(tmp_path, monkeypatch, capsys, line):
    transport = answering(monkeypatch, {"": never})
    path = tmp_path / "wanted.txt"
    path.write_bytes(f"org.example:other:2.0 pom\n{line}\n".encode())
    with pytest.raises(SystemExit) as stopped:
        cli.main(["cache", "fetch", str(path), "-o", str(tmp_path / "answers")])
    assert stopped.value.code == 2 and "line 2" in capsys.readouterr().err
    assert transport.calls == [] and not (tmp_path / "answers").exists()


def test_a_list_may_have_been_edited():
    assert carried.read("# a note\r\n\r\norg.example:lib:1.0\r\n  g:a:1.0+b~2 pom  # why\r\ng:a:1.0+b~2 license\r\n") == {
        "org.example:lib:1.0": ["license", "pom"], "g:a:1.0+b~2": ["license", "pom"]}


def test_a_failed_lookup_is_told_and_asked_for_again(tmp_path, monkeypatch, capsys):
    path, answers = tmp_path / "wanted.txt", tmp_path / "answers"
    path.write_text("org.example:lib:1.0\norg.example:other:2.0\norg.example:gone:1 pom\n", "utf-8")
    answering(monkeypatch, {**REGISTRY, "other-2.0.pom": (429, b"")})
    assert cli.main(["cache", "fetch", str(path), "-o", str(answers)]) == 1
    said = capsys.readouterr()
    # What is not published is an answer, not a failure.
    assert "licenses: 2 of 2 found\nPOMs: 1 of 3 found\n" in said.out and "1 lookup failed" in said.err and "429" in said.err
    again = answering(monkeypatch, REGISTRY)
    assert cli.main(["cache", "fetch", str(path), "-o", str(answers)]) == 0
    assert [url.rsplit("/", 1)[1] for _, url, _ in again.calls] == ["other-2.0.pom"]
    assert "POMs: 2 of 3 found" in capsys.readouterr().out


def test_answers_that_cannot_be_written_are_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(Net, "_store", lambda *_: None)
    net = Net(cache_dir=tmp_path / "answers", transport=ScriptedTransport(REGISTRY), sleep=lambda s: None)
    found, asked, failed = carried.fetch({"org.example:lib:1.0": ["license", "pom"], "org.example:gone:1": ["pom"]}, net, 2)
    assert found == {"license": 0, "pom": 0} and len(failed) == 3 and "could not be written" in failed[0]


def test_an_older_answer_does_not_hide_that_the_new_one_was_not_written(tmp_path, monkeypatch):
    def fetch(routes):
        # Not 0: the clock of Windows may still show the same time at the second fetch.
        net = Net(cache_dir=tmp_path, transport=ScriptedTransport(routes), sleep=lambda s: None, max_age_hours=-1)
        return carried.fetch({"org.example:lib:1.0": ["pom"]}, net, 1)

    assert fetch({"lib-1.0.pom": None}) == ({"license": 0, "pom": 0}, {"license": 0, "pom": 1}, [])
    monkeypatch.setattr(Net, "_store", lambda *_: None)
    found, _, failed = fetch(REGISTRY)
    assert found["pom"] == 0 and "could not be written" in failed[0]


def test_one_pom_is_asked_for_once(tmp_path):
    """Asked for twice at a time, the later answer would take the place of the one that was counted."""
    transport = ScriptedTransport(REGISTRY)
    carried.fetch({"org.example:lib:1.0": ["license", "pom"]}, Net(cache_dir=tmp_path, transport=transport), 4)
    assert sorted(url.rsplit("/", 1)[1] for _, url, _ in transport.calls) == ["1.0", "lib-1.0.pom", "parent-7.pom"]


@pytest.mark.parametrize("route, answer", [
    ("lib-1.0.pom", b"<project><dependencies><dependency>"), ("lib-1.0.pom", (206, b"<project/>")),
    ("org.example%3Alib/versions/1.0", {"licenses": [123]}),
    ("org.example%3Alib/versions/1.0", {"versionKey": {"name": "org.other:foo", "version": "5"}, "licenses": ["MIT"]}),
], ids=["cut short", "a part", "not a license", "another artifact"])
def test_a_damaged_answer_is_a_failure_and_is_not_kept(tmp_path, route, answer):
    def fetch(routes):
        return carried.fetch({"org.example:lib:1.0": ["license", "pom"]},
                             Net(cache_dir=tmp_path, transport=ScriptedTransport(routes), sleep=lambda s: None), 1)

    assert fetch({**REGISTRY, route: answer}).failed
    assert fetch(REGISTRY) == ({"license": 1, "pom": 1}, {"license": 1, "pom": 1}, [])


@pytest.mark.parametrize("text", [
    LIBRARY_POM.replace(PARENT, f"<build><plugins><plugin><configuration>{PARENT}</configuration></plugin></plugins></build>"),
    LIBRARY_POM.replace(PARENT, f"<!-- {PARENT} -->"), LIBRARY_POM.replace("<version>7<", "<version>${revision}<"),
    LIBRARY_POM.replace("<groupId>org.example</groupId><artifactId>parent", "<groupId>org.example/../..</groupId><artifactId>parent"),
], ids=["plugin", "comment", "property", "path"])
def test_only_the_parent_of_the_project_is_asked_for_beyond_the_list(tmp_path, text):
    transport = ScriptedTransport({**REGISTRY, "lib-1.0.pom": text.encode()})
    carried.fetch({"org.example:lib:1.0": ["license"]}, Net(cache_dir=tmp_path, transport=transport), 1)
    assert [url.rsplit("/", 1)[1] for _, url, _ in transport.calls] == ["1.0", "lib-1.0.pom"]


def test_what_is_the_deliverers_own_is_never_listed(tmp_path):
    """Not the modules of an all-in-one jar either, nor those that an earlier version left in its result."""
    modules = {"META-INF/io.netty.versions.properties": "netty-buffer.version=4.1.54.Final\nnetty-common.version=4.1.54.Final\n"}
    path = tmp_path / "all.jar"
    path.write_bytes(make_zip(modules))
    db = installed(tmp_path, [("io.netty", "netty-common", "4.1.54.Final", "1" * 40)])
    cache = Net(cache_dir=tmp_path / "cache", offline=True)
    results = {groups: scan([path], cache, Options(first_party_groups=groups, scan_js=False, vulnerabilities=False),
                            log=lambda m: None, db=db) for groups in ((), ("io.netty",))}
    assert [c["name"] for c in results[()]["components"]] == ["io.netty:netty-buffer", "io.netty:netty-common"]
    assert results["io.netty",]["components"] == []
    assert carried.wanted(results[()], db, cache).artifacts == {"io.netty:netty-common:4.1.54.Final": ["license"]}
    earlier = {**results[()], "options": {"first_party_groups": ["io.netty."]}}
    assert carried.wanted(earlier, db, cache) == ({}, [])


def test_all_that_is_left_out_is_named(tmp_path, monkeypatch, capsys):
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({f"tool{i}.jar": make_jar("com.private", f"tool{i}", "1", {f"com/x/T{i}.class": b"\xca\xfe" + bytes([i])})
                               for i in range(5)}))
    db = installed(tmp_path, [("org.example", "lib", "1.0", "1" * 40)])
    saved = save(tmp_path, offline_scan(path, db, tmp_path / "empty"))
    assert cli.main(["cache", "wanted", str(saved), "-o", str(tmp_path / "wanted.txt"), "--db-dir", str(tmp_path / "db"),
                     "--cache-dir", str(tmp_path / "empty")]) == 0
    assert capsys.readouterr().err.splitlines()[1:6] == [f"  com.private:tool{i}:1" for i in range(5)]


def test_a_mirror_is_asked_in_place_of_central(tmp_path, monkeypatch, capsys):
    path = tmp_path / "wanted.txt"
    path.write_text("org.example:lib:1.0\n", "utf-8")
    transport = answering(monkeypatch, REGISTRY)
    assert cli.main(["cache", "fetch", str(path), "-o", str(tmp_path / "a"), "--maven-mirror", "https://mirror.example/central/"]) == 0
    assert sorted(url for _, url, _ in transport.calls if "deps.dev" not in url) == [
        "https://mirror.example/central/org/example/lib/1.0/lib-1.0.pom", "https://mirror.example/central/org/example/parent/7/parent-7.pom"]
    kept = Net(cache_dir=tmp_path / "a", offline=True, mirrors={maven.CENTRAL: "https://mirror.example/central"})
    assert maven.published_pom(kept, ("org.example", "lib", "1.0"))[0] == LIBRARY_POM
    # The cache is kept under the mirror's addresses, so the scan has to be told of it as well.
    assert "--maven-mirror https://mirror.example/central/" in capsys.readouterr().out


# --- libraries merged into another jar ----------------------------------------------------------------------------

def licenses_of(tmp_path, *jars, transport=None):
    path = tmp_path / "hosts.zip"
    path.write_bytes(make_zip({f"host{i}.jar": jar for i, jar in enumerate(jars)}))
    net = Net(cache_dir=tmp_path / "cache", offline=transport is None, transport=transport or never, sleep=lambda s: None, retries=1)
    result = scan([path], net, Options(scan_js=False, vulnerabilities=False), log=lambda m: None)
    return {c["name"].split(":")[1]: c["license"] for c in result["components"]}, result


def test_a_merged_library_brings_its_license(tmp_path):
    found, result = licenses_of(tmp_path, merged(("lib", "1.0", pom("org.merged", "lib", "1.0"))))
    assert found["lib"] == {"names": ["Apache-2.0"], "source": "pom.xml in the jar it is merged into", "family": "permissive"}
    assert found["bare"] == {"family": "unknown", "source": None, "looked_up": False}
    assert result["summary"]["incomplete"]["licenses_not_looked_up"] == 1


@pytest.mark.parametrize("text", [
    pom("org.merged", "lib", "0.9"), pom("org.merged", "another", "1.0"), pom("org.else", "lib", "1.0"), pom("org.merged", "lib", "${revision}"),
    pom("org.merged", "lib", "1.0", "", f"<build><plugins><plugin><configuration>{APACHE}</configuration></plugin></plugins></build>"),
    pom("org.merged", "lib", "1.0", "", f"<build><plugins><plugin><configuration><build/>{APACHE}</configuration></plugin></plugins></build>"),
    pom("org.merged", "lib", "1.0", f"<!-- {APACHE} -->"), pom("org.merged", "lib", "1.0", f"<description><![CDATA[{APACHE}]]></description>"),
    # Of version 2.0, by its parent and by itself; the 1.0 is another's.
    f"<project><parent><groupId>org.merged</groupId><artifactId>p</artifactId><version>2.0</version></parent><artifactId>lib</artifactId>"
    f"<distributionManagement><relocation><version>1.0</version></relocation></distributionManagement>{APACHE}</project>",
    f"<project><parent><groupId>org.merged</groupId><artifactId>p</artifactId><version>1.0</version></parent><artifactId>lib</artifactId>"
    f"<version >2.0</version>{APACHE}</project>",
    pom("org.merged", "lib", "1.0").replace("project>", "other>"), pom("org.merged", "lib", "1.0")[:-10], "not XML",
    pom("org.merged", "lib", "1.0", "<licenses><license><name>All rights reserved</name></license></licenses>"),
    "<!DOCTYPE project [<!ENTITY a 'b'>]>" + pom("org.merged", "lib", "1.0"),
    pom("org.merged", "lib", "1.0", f"<!-- {'x' * 2**21} -->{APACHE}"),
], ids=["version", "artifact", "group", "property", "plugin", "nested plugin", "comment", "CDATA", "relocation", "space in a tag",
        "another document", "cut short", "garbage", "unknown license", "entities", "large"])
def test_a_pom_that_is_not_surely_the_librarys_says_nothing(tmp_path, text):
    found, _ = licenses_of(tmp_path, merged(("lib", "1.0", text)))
    assert found["lib"] == {"family": "unknown", "source": None, "looked_up": False}


def test_copies_that_state_different_licenses_say_nothing(tmp_path):
    first, second = (merged(("lib", "1.0", pom("org.merged", "lib", "1.0", stated))) for stated in (APACHE, MIT))
    assert licenses_of(tmp_path, first, second)[0]["lib"]["source"] is None
    # One without a license does not contradict the other.
    without = merged(("lib", "1.0", pom("org.merged", "lib", "1.0", "")), **{"com/host/B.class": b"\xca\xfe b"})
    assert licenses_of(tmp_path, first, without)[0]["lib"]["names"] == ["Apache-2.0"]
    # One that nobody can tell the meaning of may, and one that cannot be read.
    for text in (pom("org.merged", "lib", "1.0", MIT.replace("MIT License", "All rights reserved")), pom("org.merged", "lib", "1.0")[:-10]):
        assert licenses_of(tmp_path, first, merged(("lib", "1.0", text)))[0]["lib"]["source"] is None


def test_two_licenses_are_the_same_in_either_order(tmp_path):
    names = [stated.removeprefix("<licenses>").removesuffix("</licenses>") for stated in (APACHE, MIT)]
    hosts = [merged(("lib", "1.0", pom("org.merged", "lib", "1.0", f"<licenses>{''.join(order)}</licenses>"))) for order in (names, names[::-1])]
    assert licenses_of(tmp_path, *hosts)[0]["lib"]["names"] == ["Apache-2.0", "MIT"]


@pytest.mark.parametrize("order", [(APACHE, MIT), (MIT, APACHE)], ids=["one way", "the other"])
def test_a_jar_that_lists_one_pom_twice_is_read_to_the_end(tmp_path, order):
    first, second = (pom("org.merged", "lib", "1.0", stated) for stated in order)
    buffer = BytesIO(merged(("lib", "1.0", first)))
    with warnings.catch_warnings(), zipfile.ZipFile(buffer, "a") as archive:
        warnings.simplefilter("ignore", UserWarning)
        archive.writestr("META-INF/maven/org.merged/lib/pom.xml", second)
    assert licenses_of(tmp_path, buffer.getvalue())[0]["lib"]["source"] is None


@pytest.mark.parametrize("empty_answer", [False, True], ids=["nothing", "that the registry knows none"])
def test_a_pom_brought_for_the_dependencies_counts_whatever_else_the_cache_holds(tmp_path, empty_answer):
    host = merged(("lib", "1.0", pom("org.merged", "lib", "1.0", MIT)))
    published = pom("org.merged", "lib", "1.0", APACHE).encode()
    net = Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({"versions/1.0": {"licenses": []}, "lib-1.0.pom": published}))
    maven.published_pom(net, ("org.merged", "lib", "1.0"))
    if empty_answer:
        maven.registry_licenses(net, ("org.merged", "lib", "1.0"))
    assert licenses_of(tmp_path, host)[0]["lib"] == {"names": ["Apache-2.0"], "source": "Maven Central POM", "family": "permissive"}


@pytest.mark.parametrize("answer, expected", [
    ({"licenses": ["MIT"]}, "deps.dev"), ({"licenses": []}, "pom.xml in the jar it is merged into"),
    ((500, b""), "pom.xml in the jar it is merged into"),
], ids=["answers", "knows none", "fails"])
def test_the_registry_goes_before_the_jars_own_word(tmp_path, answer, expected):
    transport = ScriptedTransport({"/systems/maven/packages/": answer, "hash.value=": {"results": []},
                                   "solrsearch": {"response": {"docs": []}}})
    found, result = licenses_of(tmp_path, merged(("lib", "1.0", pom("org.merged", "lib", "1.0"))), transport=transport)
    assert found["lib"]["source"] == expected
    assert not [w for w in result["warnings"] if "license lookup failed" in w and "org.merged/lib@" in w]


@pytest.mark.parametrize("text, expected", [
    (f"<project>{PARENT}<artifactId>lib</artifactId></project>", ("org.example", "lib", "7")),
    (f"<project>{PARENT}<groupId>g</groupId><artifactId>lib</artifactId><version>1</version></project>", ("g", "lib", "1")),
    ("<project><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version><properties><v>2</v></properties></project>", ("g", "a", "2")),
    ("<project><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version></project>", None),
    ("<project><artifactId>a</artifactId><version>1</version></project>", None), ("", None),
])
def test_the_coordinate_a_pom_states(text, expected):
    assert (found := project(text)) == expected or found.coordinate == expected


@pytest.mark.parametrize("raw", [
    MIT.encode("utf-16"), b"\xef\xbb\xbf" + MIT.encode(), MIT.encode("utf-16-le"), MIT.encode("utf-16-be"),
    b"<?xml version='1.0' encoding='ISO-8859-1'?>" + MIT.encode(), b'<?xml version="1.0" encoding="unicode_escape"?>' + MIT.encode(),
    b'<?xml version="1.0" encoding="windows-1"?>' + MIT.encode(),
], ids=["UTF-16", "byte order mark", "little-endian", "big-endian", "Latin-1", "no encoding of XML", "none at all"])
def test_a_pom_is_read_in_the_encoding_it_is_in(raw):
    text = decoded(raw.replace(MIT.encode(), b"<project>" + MIT.encode() + b"</project>") if MIT.encode() in raw else raw)
    assert "MIT License" in text and "\ufffd" not in text


def test_an_encoding_that_no_xml_has_is_not_used():
    """Python has some that rewrite the text."""
    assert decoded(rb'<?xml version="1.0" encoding="unicode_escape"?><project>\x3c</project>').endswith(r"<project>\x3c</project>")


def test_names_only_html_defines_and_wrong_bytes_do_not_make_a_pom_unreadable():
    raw = pom("g", "a", "1", MIT, "<developers><developer><name>S&oslash;ren J\xf8rgensen</name></developer></developers>").encode("latin-1")
    assert detect(project(decoded(raw)).licenses) == ["MIT"]


@pytest.mark.parametrize("text", [
    f"<project><groupId>{' ' * 200_000}<x/></groupId></project>", f"<project><properties>{f'<p>{chr(32) * 200_000}<x/></p>'}</properties></project>",
    f"<project><groupId>${{a}}</groupId><artifactId>${{b}}</artifactId><version>1</version><properties><a>{'${a}' * 60}</a>"
    f"<b>{'${b}' * 100_000}</b></properties></project>",
], ids=["spaces", "spaces in a property", "properties of themselves"])
def test_a_pom_made_to_take_long_does_not(tmp_path, text):
    """Each took minutes, or all of the memory."""
    assert licenses_of(tmp_path, merged(("lib", "1.0", text)), make_zip({
        "META-INF/maven/g/a/pom.properties": "groupId=g\nartifactId=a\nversion=1\n", "META-INF/maven/g/a/pom.xml": text}))


def test_no_lookup_of_a_list_goes_unanswered(tmp_path):
    """What fetch asks is what the scan asks: an answer kept under another request would never be found."""
    net = Net(cache_dir=tmp_path, transport=ScriptedTransport(REGISTRY), sleep=lambda s: None)
    carried.fetch({"org.example:lib:1.0": ["license"]}, net, 1)
    kept = Net(cache_dir=tmp_path, offline=True)
    assert carried.ASKED["license"](kept, ("org.example", "lib", "1.0"))
    with pytest.raises(NetError):
        carried.ASKED["pom"](kept, ("org.example", "other", "2.0"))
