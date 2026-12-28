"""The dependency graph (what each delivered jar depends on among the jars delivered with it) and SPDX output."""
import base64
import hashlib

import pytest

from binwitness import maven
from binwitness.dependencies import edges, expand, names, shipped, stated, unit
from binwitness.licenses import is_spdx_expression
from binwitness.net import Net
from binwitness.output import cyclonedx, render_summary, spdx, write_all
from binwitness.scan import Options, scan

from helpers import ScriptedTransport, Served, make_jar, make_zip


def pom(group, artifact, *needs, extra=""):
    listed = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>"
                     + (f"<scope>{s[0]}</scope>" if s else "") + "</dependency>" for g, a, *s in needs)
    return (f"<project><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{extra}"
            f"<dependencies>{listed}</dependencies></project>")


def library(group, artifact, version, *needs, own_pom=True):
    extra = {f"org/{artifact}/Main.class": f"\xca\xfe {artifact} {version}"}
    if own_pom:
        extra[f"META-INF/maven/{group}/{artifact}/pom.xml"] = pom(group, artifact, *needs)
    return make_jar(group, artifact, version, extra)


def known(data, name, version, licenses=("Apache-2.0",), also=()):
    """deps.dev knows this file (under ``also`` too): it is identified by its hash."""
    encoded = base64.b64encode(hashlib.sha1(data).digest()).decode()
    encoded = encoded.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    return {f"hash.value={encoded}": {"results": [{"version": {
        "versionKey": {"system": "MAVEN", "name": n, "version": version}, "licenses": list(licenses)}}
        for n in (name, *also)]}}


QUIET = {"hash.value=": {"results": []}, "solrsearch": {"response": {"docs": []}},
         "querybatch": {"results": []}, "/systems/maven/packages/": {"licenses": ["Apache-2.0"]}}


def scan_of(tmp_path, files, table, offline=False, cache="cache"):
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip(files))
    transport = ScriptedTransport({**table, **QUIET})
    net = Net(cache_dir=tmp_path / cache, transport=transport, sleep=lambda s: None, offline=offline)
    return scan([path], net, Options(first_party_groups=("com.acme",), scan_js=False), log=lambda m: None), transport


REZIPPED_POM = "groupId=org.example\nartifactId=rezipped\nversion=3.0\n"
REZIPPED = {"org/example/Lib.class": b"\xca\xfe\xba\xbe" + bytes(range(256)) * 4, "org/example/messages.txt": "hello"}


def sha1(data):
    return hashlib.sha1(data).hexdigest()


# --- what a POM declares -------------------------------------------------------------------------------------

def declared(text):
    return names(stated(text))


def test_a_property_named_like_a_section_does_not_hide_the_dependencies():
    pom = """<project><properties><build.number>4</build.number></properties>
      <dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId></dependency></dependencies>
      <build><plugins/></build></project>"""
    assert set(declared(pom)) == {"g:a"}


def test_a_pom_declares_its_projects_own_dependencies_and_not_the_others_it_mentions():
    text = """<project>
      <parent><groupId>org.parent</groupId><artifactId>parent</artifactId><version>1</version></parent>
      <artifactId>child</artifactId>
      <properties><netty.group>io.netty</netty.group></properties>
      <!-- <dependency><groupId>x</groupId><artifactId>commented-out</artifactId></dependency> -->
      <dependencyManagement><dependencies>
        <dependency><groupId>m</groupId><artifactId>managed</artifactId></dependency>
      </dependencies></dependencyManagement>
      <dependencies>
        <dependency><groupId>${project.groupId}</groupId><artifactId>sibling</artifactId></dependency>
        <dependency><groupId>${netty.group}</groupId><artifactId>netty-buffer</artifactId>
          <exclusions><exclusion><groupId>e</groupId><artifactId>excluded</artifactId></exclusion></exclusions>
        </dependency>
        <dependency><groupId>${grandparent.group}</groupId><artifactId>loose</artifactId></dependency>
        <dependency><groupId>junit</groupId><artifactId>junit</artifactId><scope>test</scope></dependency>
        <dependency><groupId>javax.servlet</groupId><artifactId>servlet-api</artifactId><scope>provided</scope>
        </dependency>
        <dependency><groupId>o</groupId><artifactId>${unknown.artifact}</artifactId></dependency>
        <dependency><groupId>org.parent</groupId><artifactId>sibling</artifactId></dependency>
        <dependency><exclusions><exclusion><groupId>e</groupId><artifactId>excluded-first</artifactId></exclusion>
          </exclusions><groupId>org.later</groupId><artifactId>after-exclusions</artifactId></dependency>
      </dependencies>
      <build><plugins><plugin><dependencies>
        <dependency><groupId>b</groupId><artifactId>plugin-classpath</artifactId></dependency>
      </dependencies></plugin></plugins></build>
      <profiles><profile><dependencies>
        <dependency><groupId>p</groupId><artifactId>profiled</artifactId></dependency>
      </dependencies></profile></profiles>
    </project>"""
    assert declared(text) == ["org.parent:sibling", "io.netty:netty-buffer", "${grandparent.group}:loose",
                              "javax.servlet:servlet-api", "org.later:after-exclusions"]
    assert ("org.later", "after-exclusions") in shipped(text) and not any(group == "e" for group, _ in shipped(text))


def test_properties_of_themselves_do_not_grow_without_end():
    assert len(expand("${a}" * 100, {"a": "${a}" * 60})) <= 100 * 240


def test_a_projects_own_group_wins_over_its_parents():
    text = ("<project><parent><groupId>org.parent</groupId></parent><groupId>org.own</groupId>"
            "<dependencies><dependency><groupId>${project.groupId}</groupId><artifactId>a</artifactId></dependency>"
            "<dependency><groupId>${project.parent.groupId}</groupId><artifactId>b</artifactId></dependency>"
            "</dependencies></project>")
    assert declared(text) == ["org.own:a", "org.parent:b"]


@pytest.mark.parametrize("location, expected", [
    ("app.war!/WEB-INF/lib/a.jar", "app.war"),
    ("dist.zip!/app.jar!/BOOT-INF/lib/a.jar", "dist.zip!/app.jar"),
    ("image.tar!/<example/app:1.0>/opt/lib/a.jar", "image.tar!/<example/app:1.0>"),
    ("image.tar!/<example/app:1.0>/opt/app.war!/WEB-INF/lib/a.jar", "image.tar!/<example/app:1.0>/opt/app.war"),
    ("delivery/rootfs/<example/app:1.0>/opt/lib/a.jar", "delivery/rootfs/<example/app:1.0>"),
    ("delivery/lib/optional/a.jar", "delivery"),
    ("a.jar", ""),
])
def test_a_jar_is_delivered_with_the_jars_of_its_innermost_archive(location, expected):
    assert unit(location) == expected


# --- the graph ------------------------------------------------------------------------------------------------

CORE = library("org.example", "core", "1.0", ("org.example", "codec"), ("org.example", "absent"),
               ("junit", "junit", "test"))
CODEC = library("org.example", "codec", "1.0")
JUNIT = library("junit", "junit", "4.13")
OTHER_CODEC = library("org.example", "codec", "2.0")
SERVICE = library("com.acme", "service", "1.0", ("org.example", "core"))


def graph_scan(tmp_path, **kwargs):
    app = make_zip({"WEB-INF/lib/core-1.0.jar": CORE, "WEB-INF/lib/codec-1.0.jar": CODEC,
                    "WEB-INF/lib/junit-4.13.jar": JUNIT, "WEB-INF/lib/service-1.0.jar": SERVICE})
    table = {**known(CORE, "org.example:core", "1.0"), **known(CODEC, "org.example:codec", "1.0"),
             **known(JUNIT, "junit:junit", "4.13"), **known(OTHER_CODEC, "org.example:codec", "2.0")}
    # Another application of the delivery has its own codec: core does not depend on that one.
    other = make_zip({"WEB-INF/lib/codec-2.0.jar": OTHER_CODEC})
    return scan_of(tmp_path, {"app.war": app, "other.war": other}, table, **kwargs)


def test_a_jar_depends_on_the_jars_its_pom_declares_that_are_delivered_with_it(tmp_path):
    result, _ = graph_scan(tmp_path)
    by_name = {c["name"]: c for c in result["components"]}
    # The undelivered one is not there; the test one is delivered but not depended on; the codec of the other
    # war is not.
    assert by_name["org.example:core"]["depends_on"] == ["pkg:maven/org.example/codec@1.0"]
    assert by_name["org.example:codec"]["depends_on"] == []
    (service,) = result["first_party"]
    assert service["depends_on"] == ["pkg:maven/org.example/core@1.0"]
    assert service["dependencies"] == {"source": "jar: pom.xml", "declared": ["org.example:core"]}
    assert result["summary"]["dependencies"] == {
        "jars": 5, "declared_in_jar": 5, "from_published_pom": 0, "not_known": 0, "edges": 2, "parents_not_read": 0,
        "merged_libraries": {"copies": 0, "declared_in_jar": 0, "not_known": 0}}


def test_a_spring_boot_jar_depends_on_the_jars_it_carries(tmp_path):
    boot = make_zip({"META-INF/maven/com.acme/boot/pom.xml": pom("com.acme", "boot", ("org.example", "codec")),
                     "META-INF/maven/com.acme/boot/pom.properties": "groupId=com.acme\nartifactId=boot\nversion=1\n",
                     "BOOT-INF/lib/codec-1.0.jar": CODEC})
    result, _ = scan_of(tmp_path, {"boot.jar": boot}, known(CODEC, "org.example:codec", "1.0"))
    (own,) = result["first_party"]
    assert own["depends_on"] == ["pkg:maven/org.example/codec@1.0"]


def test_a_group_left_to_a_parents_property_matches_by_artifact_when_only_one_jar_has_it(tmp_path):
    loose = library("org.example", "loose", "1.0", ("${netty.group}", "codec"), ("${netty.group}", "core"))
    other_core = library("org.other", "core", "1.0")
    table = {**known(loose, "org.example:loose", "1.0"), **known(CODEC, "org.example:codec", "1.0"),
             **known(CORE, "org.example:core", "1.0"), **known(other_core, "org.other:core", "1.0")}
    result, _ = scan_of(tmp_path, {"lib/loose.jar": loose, "lib/codec.jar": CODEC, "lib/core.jar": CORE,
                                   "lib/other-core.jar": other_core}, table)
    by_name = {c["name"]: c for c in result["components"]}
    # Two jars are named core: which one is meant is not known.
    assert by_name["org.example:loose"]["depends_on"] == ["pkg:maven/org.example/codec@1.0"]


GRADLE = library("org.example", "gradle-built", "1.0", own_pom=False)
GRADLE_POM = "/org/example/gradle-built/1.0/gradle-built-1.0.pom"
GRADLE_FILES = {"lib/gradle-built-1.0.jar": GRADLE, "lib/codec-1.0.jar": CODEC}
GRADLE_TABLE = {**known(GRADLE, "org.example:gradle-built", "1.0"), **known(CODEC, "org.example:codec", "1.0")}


def test_a_jar_does_not_depend_on_itself_under_its_other_coordinate(tmp_path):
    # A relocated library: the old coordinate's POM depends on the new one, which is the same file.
    relocated = library("org.old", "lib", "2.0", ("org.new", "lib"))
    result, _ = scan_of(tmp_path, {"lib/lib-2.0.jar": relocated},
                        known(relocated, "org.new:lib", "2.0", also=("org.old:lib",)))
    (component,) = result["components"]
    assert component["files"][0]["also_published_as"]
    assert component["depends_on"] == []


def test_a_jar_without_a_pom_of_its_own_takes_the_dependencies_of_its_published_pom(tmp_path):
    table = {**GRADLE_TABLE, GRADLE_POM: pom("org.example", "gradle-built", ("org.example", "codec")).encode()}
    result, transport = scan_of(tmp_path, GRADLE_FILES, table)
    by_name = {c["name"]: c for c in result["components"]}
    assert by_name["org.example:gradle-built"]["depends_on"] == ["pkg:maven/org.example/codec@1.0"]
    (file,) = by_name["org.example:gradle-built"]["files"]
    assert file["dependencies"] == {"source": "Maven Central POM", "declared": ["org.example:codec"]}
    assert result["summary"]["dependencies"]["from_published_pom"] == 1
    assert "dependencies_not_read" not in result["summary"]["incomplete"]
    assert sum("gradle-built-1.0.pom" in url for _, url, _ in transport.calls) == 1


def test_a_published_pom_not_read_leaves_the_dependencies_unknown_and_says_why(tmp_path):
    failing, _ = scan_of(tmp_path, GRADLE_FILES, {**GRADLE_TABLE, GRADLE_POM: (500, b"")})
    by_name = {c["name"]: c for c in failing["components"]}
    assert by_name["org.example:gradle-built"]["depends_on"] is None
    assert failing["summary"]["incomplete"]["dependencies_not_read"] == 1
    (said,) = [w for w in failing["warnings"] if w.startswith("dependencies not known")]
    assert "could not be read (org.example:gradle-built:1.0" in said

    # Offline, with what that scan cached: the POM is not there.
    offline, _ = scan_of(tmp_path, GRADLE_FILES, GRADLE_TABLE, offline=True)
    assert offline["summary"]["dependencies"]["not_known"] == 1
    assert offline["summary"]["incomplete"]["dependencies_not_read"] == 1
    assert [w for w in offline["warnings"] if w.startswith("dependencies not known")] == [
        "dependencies not known for 1 jar without a pom.xml of their own: the published POM is not in the cache, "
        "and this scan does not go online (binwitness cache wanted lists the public Maven artifacts among them, to look up "
        "on a machine that does)"]
    assert "dependencies not read for 1 jars" in render_summary(offline)


def test_a_jar_known_only_by_what_it_declares_is_not_given_its_published_pom(tmp_path):
    # Not the published file: what was published under that name says nothing about this one.
    rebuilt = library("org.example", "rebuilt", "1.0", own_pom=False)
    table = {"/org/example/rebuilt/1.0/rebuilt-1.0.pom": pom("org.example", "rebuilt").encode()}
    result, _ = scan_of(tmp_path, {"lib/rebuilt-1.0.jar": rebuilt}, table)
    (component,) = result["components"]
    assert component["name"] == "org.example:rebuilt" and component["confidence"] not in ("exact", "content")
    assert component["depends_on"] is None and "dependencies" not in component["files"][0]


def test_a_pom_xml_that_cannot_be_read_says_nothing_about_dependencies(tmp_path):
    damaged = make_jar("org.example", "damaged", "1.0", {"META-INF/maven/org.example/damaged/pom.xml": b"\x00\x01"})
    result, _ = scan_of(tmp_path, {"lib/damaged-1.0.jar": damaged}, known(damaged, "org.example:damaged", "1.0"))
    (component,) = result["components"]
    assert component["depends_on"] is None
    assert result["summary"]["dependencies"]["not_known"] == 1


def test_the_dependencies_a_shaded_librarys_pom_declares_are_not_the_jars(tmp_path):
    # The only pom.properties names a library the jar bundles: its pom.xml is that library's, as is the license.
    release = make_zip({"META-INF/": b"", "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nBundle-Version: 3.0\r\n\r\n",
                        "META-INF/maven/org.example/rezipped/pom.properties": REZIPPED_POM, "org/": b"",
                        "org/example/": b"", **REZIPPED})
    host = make_zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\n\r\n",
                     "META-INF/maven/org.example/rezipped/pom.properties": REZIPPED_POM,
                     "META-INF/maven/org.example/rezipped/pom.xml": pom("org.example", "rezipped",
                                                                         ("org.example", "core")),
                     **{f"com/host/C{i}.class": bytes([i]) for i in range(10)},
                     "com/host/internal/example/Lib.class": REZIPPED["org/example/Lib.class"]})
    table = {"/org/example/rezipped/3.0/rezipped-3.0.jar.sha1": b"0123456789abcdef0123456789abcdef01234567",
             "/org/example/rezipped/3.0/rezipped-3.0.jar": Served(release), **known(CORE, "org.example:core", "1.0")}
    result, _ = scan_of(tmp_path, {"lib/kxvw-4.1.0.jar": host, "lib/core-1.0.jar": CORE}, table)
    (unidentified,) = result["unidentified"]
    assert unidentified["embedded_coordinates"] == ["org.example:rezipped:3.0"]
    assert unidentified["depends_on"] is None and "dependencies" not in unidentified
    # In SPDX the library is in the jar it is shaded into.
    document = spdx(result)
    name = {p["SPDXID"]: p["name"] for p in document["packages"]}
    assert ("kxvw-4.1.0.jar", "org.example:rezipped") in {
        (name[r["spdxElementId"]], name[r["relatedSpdxElement"]]) for r in document["relationships"]
        if r["relationshipType"] == "CONTAINS"}


# --- libraries merged into a jar ------------------------------------------------------------------------------

def merged(*libraries, **more):
    """The files of a jar with these libraries merged into it, each as (artifactId, what it needs, or None without a pom.xml)."""
    files = {}
    for artifact, needs in libraries:
        at = f"META-INF/maven/org.example/{artifact}"
        files[f"{at}/pom.properties"] = f"groupId=org.example\nartifactId={artifact}\nversion=1.0\n"
        files[f"org/{artifact}/Main.class"] = f"\xca\xfe {artifact}"
        if needs is not None:
            files[f"{at}/pom.xml"] = pom("org.example", artifact, *(("org.example", *need) for need in needs))
    return files | more


OWN_FILES = {"META-INF/maven/com.acme/shop/pom.properties": "groupId=com.acme\nartifactId=shop\nversion=1.0\n",
             "META-INF/maven/com.acme/shop/pom.xml": pom("com.acme", "shop", ("org.example", "client"))}


def depends_on(result):
    return {c["name"]: c["depends_on"] and [purl.partition("/")[2] for purl in c["depends_on"]] for c in result["components"]}


def test_a_library_merged_into_a_jar_depends_on_what_its_own_pom_declares(tmp_path):
    everything = merged(("client", [("core",), ("not-there",), ("runner", "test")]), ("core", [("codec", "runtime")]), ("codec", []), ("runner", None))
    result, _ = scan_of(tmp_path, {"shop-1.0.jar": make_zip(OWN_FILES | everything)}, {})
    assert depends_on(result) == {"org.example:client": ["org.example/core@1.0"], "org.example:core": ["org.example/codec@1.0"],
                                  "org.example:codec": [], "org.example:runner": None}
    (own,) = result["first_party"]
    assert own["depends_on"] == ["pkg:maven/org.example/client@1.0"]
    assert result["summary"]["dependencies"] == {
        "jars": 1, "declared_in_jar": 1, "from_published_pom": 0, "not_known": 0, "edges": 3, "parents_not_read": 0,
        "merged_libraries": {"copies": 4, "declared_in_jar": 3, "not_known": 1}}
    assert next(c for c in result["components"] if c["name"] == "org.example:core")["merged_copies"] == [
        {"jar": own["sha1"], "dependencies": {"source": "jar: pom.xml", "declared": ["org.example:codec"]}}]

    bom = {d["ref"]: d["dependsOn"] for d in cyclonedx(result)["dependencies"]}
    assert bom == {"input:delivery.zip": [f"file:{own['sha1']}"], f"file:{own['sha1']}": ["pkg:maven/org.example/client@1.0"],
                   "pkg:maven/org.example/client@1.0": ["pkg:maven/org.example/core@1.0"],
                   "pkg:maven/org.example/core@1.0": ["pkg:maven/org.example/codec@1.0"], "pkg:maven/org.example/codec@1.0": []}
    document = spdx(result)
    name = {p["SPDXID"]: p["name"] for p in document["packages"]}
    assert sorted((name[r["spdxElementId"]], name[r["relatedSpdxElement"]]) for r in document["relationships"] if r["relationshipType"] == "DEPENDS_ON") == [
        ("org.example:client", "org.example:core"), ("org.example:core", "org.example:codec"), ("shop-1.0.jar", "org.example:client")]


def test_what_a_merged_library_needs_is_looked_for_in_its_jar_and_only_then_beside_it(tmp_path):
    host = make_zip(OWN_FILES | merged(("client", [("core",), ("codec",)]), ("core", [])))
    other = make_zip(merged(("codec", []), ("core", [])))
    core = library("org.example", "core", "2.0")
    table = {**known(core, "org.example:core", "2.0"), **known(CODEC, "org.example:codec", "1.0")}
    result, _ = scan_of(tmp_path, {"app.war": make_zip({"WEB-INF/lib/shop-1.0.jar": host, "WEB-INF/lib/core-2.0.jar": core, "WEB-INF/lib/codec-1.0.jar": CODEC}),
                                   "other/tool.jar": other}, table)
    needs = {c["purl"]: c["depends_on"] for c in result["components"]}
    # It was built with the core that is merged with it; the other one is there for somebody else. The codec is beside the jar.
    assert needs["pkg:maven/org.example/client@1.0"] == ["pkg:maven/org.example/codec@1.0", "pkg:maven/org.example/core@1.0"]
    targets = {f["sha1"] for c in result["components"] for f in c["files"]}
    from_client = next(there for ident, there in edges(result).items() if ident.startswith("pkg:maven/org.example/client@1.0 in "))
    assert sorted(ident in targets for ident in from_client) == [False, True]       # the codec of the war, not that merged into the tool


def test_two_applications_that_merge_the_same_libraries_do_not_share_them(tmp_path):
    full = make_zip(OWN_FILES | merged(("client", [("core",)]), ("core", [])))
    without = make_zip(merged(("client", None), ("extra", [("core",)])))
    result, _ = scan_of(tmp_path, {"a/shop-1.0.jar": full, "b/tool.jar": without}, {})
    assert depends_on(result) == {"org.example:client": ["org.example/core@1.0"], "org.example:core": [], "org.example:extra": []}


def test_a_library_that_is_there_as_a_jar_and_merged_into_one_has_what_both_say(tmp_path):
    host = make_zip(OWN_FILES | merged(("client", [("core",)]), ("codec", [("client",)])))
    result, _ = scan_of(tmp_path, {"lib/shop-1.0.jar": host, "lib/codec-1.0.jar": CODEC, "lib/core-1.0.jar": CORE},
                        {**known(CODEC, "org.example:codec", "1.0"), **known(CORE, "org.example:core", "1.0")})
    assert depends_on(result) == {"org.example:client": ["org.example/core@1.0"], "org.example:codec": ["org.example/client@1.0"],
                                  "org.example:core": ["org.example/codec@1.0"]}
    bom = {d["ref"]: d["dependsOn"] for d in cyclonedx(result)["dependencies"]}
    # The jar does not need what only the copy of it needs that is merged into another.
    assert bom["pkg:maven/org.example/codec@1.0"] == [] and bom["pkg:maven/org.example/codec@1.0#merged"] == ["pkg:maven/org.example/client@1.0"]
    assert len(cyclonedx(result)["dependencies"]) == len(bom)


@pytest.mark.parametrize("order", [1, -1])
def test_a_merged_copy_is_told_from_the_files_of_the_same_library(tmp_path, order):
    clients = [make_jar("org.example", "client", "1.0", {"org/client/Main.class": text, "META-INF/maven/org.example/client/pom.xml": pom("org.example", "client")})
               for text in ("one", "another")]
    host = make_zip(OWN_FILES | merged(("client", [("codec",)]), ("codec", [])))
    files = {"lib/shop-1.0.jar": host} | {f"{folder}/client-1.0.jar": jar for folder, jar in zip("ab", clients[::order])}
    result, _ = scan_of(tmp_path, files, {})
    bom, document = cyclonedx(result), spdx(result)
    client, codec = "pkg:maven/org.example/client@1.0", "pkg:maven/org.example/codec@1.0"
    of_files = {f"{client}#{sha1(jar)}" for jar in clients}
    entries = {c["bom-ref"]: c for c in bom["components"]}
    assert set(entries) >= {*of_files, f"{client}#merged", codec} and "hashes" not in entries[f"{client}#merged"]
    assert entries[f"{client}#merged"]["evidence"]["occurrences"] == [{"location": "delivery.zip!/lib/shop-1.0.jar"}]
    graph = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert graph[f"{client}#merged"] == [codec] and [graph[ref] for ref in of_files] == [[], []]
    packages = {p["SPDXID"]: p for p in document["packages"]}
    (needing,) = [r["spdxElementId"] for r in document["relationships"] if r["relationshipType"] == "DEPENDS_ON" and packages[r["relatedSpdxElement"]]["name"] == "org.example:codec"]
    assert packages[needing]["name"] == "org.example:client" and "checksums" not in packages[needing]
    (holder,) = [r["spdxElementId"] for r in document["relationships"] if r["relationshipType"] == "CONTAINS" and r["relatedSpdxElement"] == needing]
    assert packages[holder]["name"] == "shop-1.0.jar"


def test_the_pom_of_another_library_or_version_says_nothing_of_a_merged_one(tmp_path):
    at = "META-INF/maven/org.example/client/pom.xml"
    head = "<project><groupId>org.example</groupId><artifactId>{}</artifactId><version>{}</version>{}</project>"
    needs = "<dependencies><dependency><groupId>org.example</groupId><artifactId>core</artifactId></dependency></dependencies>"
    for number, (artifact, version, expected) in enumerate((
            ("client", "1.0", ["org.example/core@1.0"]), ("client", "0.9", None), ("server", "1.0", None),
            # What the version is was said when it was built.
            ("client", "${revision}", ["org.example/core@1.0"]))):
        folder = tmp_path / str(number)
        folder.mkdir()
        jar = make_zip(OWN_FILES | merged(("client", None), ("core", None)) | {at: head.format(artifact, version, needs)})
        result, _ = scan_of(folder, {"shop-1.0.jar": jar}, {})
        assert depends_on(result) == {"org.example:client": expected, "org.example:core": None}


@pytest.mark.parametrize("artifact, expected", [("client", ["org.example/codec@1.0"]), ("server", None)])
def test_a_pom_of_another_project_says_nothing_of_the_jar_that_it_was_left_in(tmp_path, artifact, expected):
    client = make_jar("org.example", "client", "1.0", {
        "META-INF/maven/org.example/client/pom.xml": pom("org.example", artifact, ("org.example", "codec"), extra="<licenses><license><name>MIT</name></license></licenses>")})
    result, _ = scan_of(tmp_path, {"lib/client-1.0.jar": client, "lib/codec-1.0.jar": CODEC}, known(CODEC, "org.example:codec", "1.0"))
    assert depends_on(result)["org.example:client"] == expected
    assert next(c for c in result["components"] if c["name"] == "org.example:client")["license"].get("names") == (["MIT"] if expected else None)


@pytest.mark.parametrize("text, expected", [
    ("<project><artifactId>a</artifactId><dependencies>", None), ("<project><artifactId>a</artifactId></project", None), ("", None), ("<html></html>", None),
    ("<project/>", []), ('<project xmlns="http://maven.apache.org/POM/4.0.0" />', []), ("<project><artifactId>a</artifactId></project >", []),
    ("<!-- </project> --><project><artifactId>a</artifactId>", None)])
def test_only_a_whole_pom_says_that_there_are_no_dependencies(text, expected):
    found = stated(text)
    assert (found and names(found)) == expected


def test_what_is_in_a_cdata_section_is_text():
    listed = "<dependencies><dependency><groupId>org.example</groupId><artifactId>{}</artifactId></dependency></dependencies>"
    text = f"""<project><artifactId>a</artifactId><description><![CDATA[Write <!-- and {listed.format("quoted")}]]></description>
      <properties><which><![CDATA[real]]></which></properties>{listed.format("${which}")}<name><![CDATA[ no end {listed.format("last")}</project>"""
    assert stated(text) is None
    assert declared(text.replace("<name><![CDATA[ no end", "<name/><!-- -->")) == ["org.example:real", "org.example:last"]


def test_a_jar_is_known_by_its_coordinate_among_the_poms_in_it(tmp_path):
    # Its file has another name, so that nothing but the registry says which of the three is its own.
    jar = make_zip(merged(("suite", [("client",)]), ("client", [("core",)]), ("core", [])))
    result, transport = scan_of(tmp_path, {"lib/all-in-one.jar": jar}, known(jar, "org.example:suite", "1.0"))
    assert depends_on(result) == {"org.example:suite": ["org.example/client@1.0"], "org.example:client": ["org.example/core@1.0"], "org.example:core": []}
    assert result["summary"]["dependencies"]["declared_in_jar"] == 1
    assert not any(url.endswith(".pom") and "suite" in url for _, url, _ in transport.calls)


def test_a_published_pom_that_names_nothing_that_was_merged_is_not_taken_for_none(tmp_path):
    suite = "/org/example/suite/1.0/suite-1.0.pom"
    jar = make_zip(merged(("client", [("core",)]), ("core", [])))
    table = known(jar, "org.example:suite", "1.0")
    # What the shade plugin writes: without the dependencies that are in the jar now.
    result, _ = scan_of(tmp_path, {"lib/suite-1.0.jar": jar}, {**table, suite: pom("org.example", "suite").encode()})
    assert depends_on(result)["org.example:suite"] is None
    assert result["summary"]["dependencies"]["not_known"] == 1 and result["summary"]["dependencies"]["from_published_pom"] == 0
    assert "pkg:maven/org.example/suite@1.0" not in {d["ref"] for d in cyclonedx(result)["dependencies"]}
    # One that names them says it all.
    whole, _ = scan_of(tmp_path, {"lib/suite-1.0.jar": jar}, {**table, suite: pom("org.example", "suite", ("org.example", "client")).encode()}, cache="other")
    assert depends_on(whole)["org.example:suite"] == ["org.example/client@1.0"]


# --- what the parents of a POM add ----------------------------------------------------------------------------

def child(artifact, *needs, parent="parent", version="1.0", group="org.example", extra=""):
    return pom("org.example", artifact, *needs, extra=f"<version>1.0</version><parent><groupId>{group}</groupId><artifactId>{parent}</artifactId>"
                                                      f"<version>{version}</version></parent>{extra}")


def published(artifact, version="1.0", group="org.example"):
    return f"/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"


def with_parent(artifact, text):
    return make_jar("org.example", artifact, "1.0", {f"org/{artifact}/Main.class": f"\xca\xfe {artifact}", f"META-INF/maven/org.example/{artifact}/pom.xml": text})


def asked_for(transport):
    return [url.rpartition("/")[2] for _, url, _ in transport.calls if url.endswith(".pom")]


def test_what_a_parent_declares_is_read_as_the_project_would_have_it():
    parent = stated("""<project><groupId>org.parent</groupId><artifactId>parent</artifactId><properties><name>of-parent</name><core>core</core></properties>
      <dependencyManagement><dependencies>
        <dependency><groupId>org.managed</groupId><artifactId>for-tests</artifactId><scope>test</scope></dependency>
        <dependency><groupId>org.own</groupId><artifactId>used</artifactId><scope>test</scope></dependency></dependencies></dependencyManagement>
      <dependencies>
        <dependency><groupId>${project.groupId}</groupId><artifactId>${name}</artifactId></dependency>
        <dependency><groupId>org.parent</groupId><artifactId>only-tested-here</artifactId></dependency></dependencies></project>""")
    own = """<project><parent><groupId>org.parent</groupId><artifactId>parent</artifactId><version>1</version></parent><groupId>org.own</groupId>
      <artifactId>own</artifactId><properties><name>of-child</name></properties><dependencies>
        <dependency><groupId>org.own</groupId><artifactId>${core}</artifactId><type>test-jar</type><scope>test</scope></dependency>
        <dependency><groupId>org.own</groupId><artifactId>${core}</artifactId><classifier>tests</classifier><scope>test</scope></dependency>
        <dependency><groupId>org.own</groupId><artifactId>${core}</artifactId></dependency>
        <dependency><groupId>org.own</groupId><artifactId>used</artifactId><scope>runtime</scope></dependency>
        <dependency><groupId>org.managed</groupId><artifactId>for-tests</artifactId></dependency>
        <dependency><groupId>org.parent</groupId><artifactId>only-tested-here</artifactId><scope>test</scope></dependency></dependencies></project>"""
    assert names(stated(own), [parent]) == ["org.own:core", "org.own:used", "org.own:of-child"]
    # By itself it does not say what "core" stands for, nor that one of them is for tests.
    assert names(stated(own)) == ["org.own:used", "org.managed:for-tests"]


def test_a_name_that_a_property_makes_endless_is_none():
    long = f"<properties><name>{'a' * 300}</name></properties>"
    assert declared(pom("org.example", "lib", ("org.example", "${name}"), ("org.example", "core"), extra=long)) == ["org.example:core"]


@pytest.mark.parametrize("activation, counts", [
    ("<jdk>[9,)</jdk>", True), ("<jdk>[1.9,]</jdk>", True), ("<jdk>!1.8</jdk>", True), ("<jdk>1.8</jdk>", False), ("<jdk>[,1.8]</jdk>", False),
    ("<jdk>[1.8,9)</jdk>", False), ("<jdk>[9,)</jdk><os><family>mac</family></os>", False), ("<property><name>release</name></property>", False),
    ("<activeByDefault>true</activeByDefault>", True), ("<activeByDefault>false</activeByDefault>", False), ("", False)])
def test_a_profile_counts_when_a_build_with_a_current_java_has_it(activation, counts):
    text = pom("org.example", "lib", ("org.example", "always"), extra=f"""<profiles><profile><id>one</id><activation>{activation}</activation>
      <properties><which>added</which></properties><build><plugins><plugin><dependencies><dependency><groupId>org.example</groupId><artifactId>plugins</artifactId>
      </dependency></dependencies></plugin></plugins></build>
      <dependencies><dependency><groupId>org.example</groupId><artifactId>${{which}}</artifactId></dependency></dependencies></profile></profiles>""")
    assert declared(text) == [*["org.example:added"] * counts, "org.example:always"]


def test_what_a_profile_only_manages_is_no_dependency():
    managed = "<dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>managed</artifactId></dependency></dependencies></dependencyManagement>"
    assert declared(pom("org.example", "lib", extra=f"<profiles><profile><activation><jdk>[9,)</jdk></activation>{managed}</profile></profiles>")) == []


FOR_TESTS = "<dependency><groupId>org.example</groupId><artifactId>codec</artifactId><scope>{}</scope></dependency>"


@pytest.mark.parametrize("extra, needs", [
    # Said by a property of its own, by a profile that manages the version, and by a profile that says it again.
    ("<properties><test.scope>test</test.scope></properties>", ("org.example", "codec", "${test.scope}")),
    ("<profiles><profile><activation><jdk>[9,)</jdk></activation><dependencyManagement><dependencies>" + FOR_TESTS.format("test")
     + "</dependencies></dependencyManagement></profile></profiles>", ("org.example", "codec")),
    ("<profiles><profile><activation><jdk>[9,)</jdk></activation><dependencies>" + FOR_TESTS.format("test") + "</dependencies></profile></profiles>",
     ("org.example", "codec", "compile")),
    ("<profiles>" + "".join(f"<profile><activation><jdk>[9,)</jdk></activation><dependencies>{FOR_TESTS.format(scope)}</dependencies></profile>"
                            for scope in ("compile", "test")) + "</profiles>", ("org.example", "codec"))])
def test_a_dependency_that_is_for_tests_is_none_whoever_says_so(extra, needs):
    assert declared(pom("org.example", "lib", needs, ("org.example", "core"), extra=extra)) == ["org.example:core"]


@pytest.mark.parametrize("scope, there", [("runtime", True), ("test", False)])
def test_a_scope_that_a_property_says_decides_what_a_project_is_shipped_with(scope, there):
    said = pom("org.example", "lib", ("org.example", "codec", "${deployScope}"), extra=f"<properties><deployScope>{scope}</deployScope></properties>")
    assert shipped(said) == [("org.example", "codec")] * there


def test_a_parent_can_say_what_the_scope_is():
    own = stated(pom("org.example", "lib", ("org.example", "codec", "${test.scope}"), ("org.example", "core", "${unknown.scope}")))
    assert names(own) == ["org.example:codec", "org.example:core"]
    assert names(own, [stated(pom("org.example", "parent", extra="<properties><test.scope>test</test.scope></properties>"))]) == ["org.example:core"]


def test_a_parent_without_a_version_is_none_to_ask_for(tmp_path):
    text = pom("org.example", "client", extra="<version>1.0</version><parent><groupId>org.example</groupId><artifactId>parent</artifactId></parent>")
    client = with_parent("client", text)
    result, transport = scan_of(tmp_path, {"lib/client-1.0.jar": client}, known(client, "org.example:client", "1.0"))
    assert depends_on(result) == {"org.example:client": []} and asked_for(transport) == []


def test_a_profile_that_is_active_by_default_is_not_beside_one_for_the_java_version():
    profile = "<profile><activation>{}</activation><dependencies><dependency><groupId>org.example</groupId><artifactId>{}</artifactId></dependency></dependencies></profile>"
    text = "<profiles>" + profile.format("<activeByDefault>true</activeByDefault>", "old") + profile.format("<jdk>[11,)</jdk>", "new") + "</profiles>"
    assert declared(pom("org.example", "lib", extra=text)) == ["org.example:new"]


def test_a_published_jar_has_what_the_parents_that_its_pom_names_declare(tmp_path):
    client, core = with_parent("client", child("client", ("org.example", "codec"))), library("org.example", "core", "1.0")
    table = {**known(client, "org.example:client", "1.0"), **known(core, "org.example:core", "1.0"), **known(CODEC, "org.example:codec", "1.0"),
             published("parent"): child("parent", parent="grandparent").encode(),
             published("grandparent"): pom("org.example", "grandparent", ("org.example", "core"), ("org.example", "not-there")).encode()}
    files = {"lib/client-1.0.jar": client, "lib/core-1.0.jar": core, "lib/codec-1.0.jar": CODEC}
    result, transport = scan_of(tmp_path, files, table)
    assert depends_on(result) == {"org.example:client": ["org.example/codec@1.0", "org.example/core@1.0"], "org.example:codec": [], "org.example:core": []}
    (file,) = next(c for c in result["components"] if c["name"] == "org.example:client")["files"]
    assert file["dependencies"] == {"source": "jar: pom.xml", "declared": ["org.example:codec", "org.example:core", "org.example:not-there"],
                                    "also_from": ["org.example:parent:1.0", "org.example:grandparent:1.0"]}
    assert asked_for(transport) == ["parent-1.0.pom", "grandparent-1.0.pom"]
    assert result["summary"]["dependencies"]["parents_not_read"] == 0 and not any("parent" in w for w in result["warnings"])


def test_parents_that_name_each_other_come_to_an_end(tmp_path):
    client = with_parent("client", child("client"))
    table = {**known(client, "org.example:client", "1.0"), published("parent"): child("parent", ("org.example", "codec"), parent="other").encode(),
             published("other"): child("other").encode(), **known(CODEC, "org.example:codec", "1.0")}
    result, transport = scan_of(tmp_path, {"lib/client-1.0.jar": client, "lib/codec-1.0.jar": CODEC}, table)
    assert depends_on(result)["org.example:client"] == ["org.example/codec@1.0"]
    assert asked_for(transport) == ["parent-1.0.pom", "other-1.0.pom"]


def test_a_merged_library_has_what_its_published_pom_and_the_parents_of_that_declare(tmp_path):
    at = "META-INF/maven/org.example/client/pom.xml"
    # The version of the parent was said when it was built; and the file in the jar lacks what the published one has.
    jar = make_zip(OWN_FILES | merged(("client", None), ("core", []), ("codec", None)) | {at: child("client", version="${revision}")})
    table = {published("client"): child("client", ("org.example", "codec")).encode(), published("parent"): pom("org.example", "parent", ("org.example", "core")).encode()}
    result, transport = scan_of(tmp_path, {"shop-1.0.jar": jar}, table)
    assert depends_on(result) == {"org.example:client": ["org.example/codec@1.0", "org.example/core@1.0"], "org.example:core": [], "org.example:codec": None}
    copy, = next(c for c in result["components"] if c["name"] == "org.example:client")["merged_copies"]
    assert copy["dependencies"] == {"source": "jar: pom.xml", "declared": ["org.example:codec", "org.example:core"],
                                    "also_from": ["org.example:client:1.0", "org.example:parent:1.0"]}
    # Only for the one whose pom.xml names a parent.
    assert asked_for(transport) == ["client-1.0.pom", "parent-1.0.pom"]


@pytest.mark.parametrize("as_a_jar", [False, True], ids=["merged", "jar"])
def test_a_parent_that_only_the_delivered_pom_names_is_not_asked_for(tmp_path, as_a_jar):
    # A library that somebody built again, with a parent of their own.
    changed = child("client", ("org.example", "codec"), parent="private-parent", group="com.somebody")
    files = {"lib/client-1.0.jar": with_parent("client", changed), "lib/codec-1.0.jar": CODEC} if as_a_jar else {
        "shop-1.0.jar": make_zip(OWN_FILES | merged(("client", None), ("codec", [])) | {"META-INF/maven/org.example/client/pom.xml": changed})}
    table = {published("client"): child("client").encode(), published("parent"): pom("org.example", "parent").encode(), **known(CODEC, "org.example:codec", "1.0")}
    result, transport = scan_of(tmp_path, files, table)
    assert "client-1.0.pom" in asked_for(transport) and not any("somebody" in url or "private-parent" in url for _, url, _ in transport.calls)
    assert depends_on(result)["org.example:client"] == ["org.example/codec@1.0"]
    client = next(c for c in result["components"] if c["name"] == "org.example:client")
    (entry,) = client["files"] or client["merged_copies"]
    assert entry["dependencies"]["parent_not_read"] is True and result["summary"]["dependencies"]["parents_not_read"] == 1


def test_a_parent_is_looked_for_first_in_the_repository_that_has_the_jar(tmp_path):
    client = with_parent("client", child("client"))
    there = "https://repo.example.org/m2"
    table = {f"{there}/org/example/client/1.0/client-1.0.jar.sha1": sha1(client).encode(), f"{there}{published('parent')}": pom("org.example", "parent", ("org.example", "codec")).encode()}
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/client-1.0.jar": client, "lib/codec-1.0.jar": CODEC}))
    transport = ScriptedTransport({**table, **known(CODEC, "org.example:codec", "1.0"), **QUIET})
    result = scan([path], Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None),
                  Options(maven_repos=(there,), scan_js=False), log=lambda m: None)
    assert depends_on(result)["org.example:client"] == ["org.example/codec@1.0"]
    assert [url for _, url, _ in transport.calls if "/parent/" in url] == [f"{there}{published('parent')}"]


@pytest.mark.parametrize("group, released, asked", [
    # That others of its group are public makes no name public, nor does the name a version.
    pytest.param("org.example", ("1.0",), False, marks=pytest.mark.judged("org.example:codec")),
    pytest.param("org.example", ("1.0",), True, marks=pytest.mark.judged("org.example:parent")),
    pytest.param("org.example", ("0.9",), False, marks=pytest.mark.judged("org.example:parent")),
    pytest.param("corp.internal", ("1.0",), False, marks=pytest.mark.judged("org.example:parent"))])
def test_a_parent_that_only_another_repository_tells_of_is_named_to_maven_central_where_it_is_public(tmp_path, group, released, asked):
    client = with_parent("client", child("client", group=group))
    there = "https://repo.example.org/m2"
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/client-1.0.jar": client, "lib/codec-1.0.jar": CODEC}))
    table = {f"{there}/org/example/client/1.0/client-1.0.jar.sha1": sha1(client).encode(), f"{there}{published('client')}": child("client", group=group).encode(),
             "maven2/org/example/parent/maven-metadata.xml": f"<metadata><versions>{''.join(f'<version>{one}</version>' for one in released)}</versions></metadata>".encode(),
             **known(CODEC, "org.example:codec", "1.0")}
    transport = ScriptedTransport({**table, **QUIET, "/systems/maven/packages/": lambda method, url, body: {"licenses": []} if "/versions/" in url else None})
    result = scan([path], Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None), Options(maven_repos=(there,), scan_js=False), log=lambda m: None)
    at = f"{group.replace('.', '/')}/parent/1.0/parent-1.0.pom"
    # For the license and for the dependencies: the repository that has the jar is asked for both.
    assert {url.removesuffix(at) for _, url, _ in transport.calls if url.endswith("parent-1.0.pom")} == {there + "/", *["https://repo1.maven.org/maven2/"] * asked}
    assert result["summary"]["dependencies"]["parents_not_read"] == 1


def test_two_repositories_can_have_different_parents_of_one_name(tmp_path):
    one, two = with_parent("one", child("one")), with_parent("two", child("two"))
    there = "https://repo.example.org/m2"
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/one-1.0.jar": one, "lib/two-1.0.jar": two, "lib/codec-1.0.jar": CODEC}))
    table = {**known(one, "org.example:one", "1.0"), **known(CODEC, "org.example:codec", "1.0"), f"{there}/org/example/two/1.0/two-1.0.jar.sha1": sha1(two).encode(),
             f"{there}{published('parent')}": pom("org.example", "parent", ("org.example", "codec")).encode(),
             f"maven2{published('parent')}": pom("org.example", "parent").encode()}
    result = scan([path], Net(cache_dir=tmp_path / "cache", transport=ScriptedTransport({**table, **QUIET}), sleep=lambda s: None),
                  Options(maven_repos=(there,), scan_js=False), log=lambda m: None)
    assert depends_on(result) == {"org.example:one": [], "org.example:two": ["org.example/codec@1.0"], "org.example:codec": []}


def test_a_pom_is_looked_for_in_the_other_repositories_too(tmp_path):
    one, two = "https://one.example.org/m2", "https://two.example.org/m2"
    transport = ScriptedTransport({f"{two}{published('parent')}": pom("org.example", "parent").encode(), published("parent"): None})
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None)
    found = maven.published_pom(net, ("org.example", "parent", "1.0"), (one, two), first=one)
    assert found and found[1] == two and [url for _, url, _ in transport.calls] == [f"{one}{published('parent')}", f"{two}{published('parent')}"]


def test_what_another_repository_has_is_not_asked_of_maven_central(tmp_path):
    client, bare = with_parent("client", child("client")), library("org.example", "bare", "1.0", own_pom=False)
    there = "https://repo.example.org/m2"
    table = {f"{there}/org/example/client/1.0/client-1.0.jar.sha1": sha1(client).encode(), f"{there}/org/example/bare/1.0/bare-1.0.jar.sha1": sha1(bare).encode(),
             f"{there}{published('bare')}": pom("org.example", "bare", ("org.example", "client")).encode(),
             f"{there}{published('parent')}": child("parent", parent="grandparent").encode(),
             f"{there}{published('grandparent')}": pom("org.example", "grandparent", ("org.example", "bare")).encode()}
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/client-1.0.jar": client, "lib/bare-1.0.jar": bare}))
    transport = ScriptedTransport({**table, **QUIET})
    result = scan([path], Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None),
                  Options(maven_repos=(there,), scan_js=False, licenses=False), log=lambda m: None)
    assert depends_on(result) == {"org.example:client": ["org.example/bare@1.0"], "org.example:bare": ["org.example/client@1.0"]}
    assert sorted(url for _, url, _ in transport.calls if url.endswith(".pom")) == sorted(
        f"{there}{published(name)}" for name in ("bare", "parent", "grandparent"))


def test_of_a_published_jar_whose_parent_is_left_to_a_property_the_published_pom_tells_the_parent(tmp_path):
    client = with_parent("client", child("client", version="${revision}"))
    table = {**known(client, "org.example:client", "1.0"), **known(CODEC, "org.example:codec", "1.0"), published("client"): child("client").encode(),
             published("parent"): pom("org.example", "parent", ("org.example", "codec")).encode()}
    result, transport = scan_of(tmp_path, {"lib/client-1.0.jar": client, "lib/codec-1.0.jar": CODEC}, table)
    assert depends_on(result)["org.example:client"] == ["org.example/codec@1.0"]
    assert asked_for(transport) == ["client-1.0.pom", "parent-1.0.pom"] and result["summary"]["dependencies"]["parents_not_read"] == 0


@pytest.mark.parametrize("parent", [{"group": "com.acme"}, {"version": "1.0/../../secret"}, {"parent": "a b"}])
def test_a_parent_that_is_ones_own_or_has_no_name_that_could_be_published_is_not_asked_for(tmp_path, parent):
    client = with_parent("client", child("client", ("org.example", "codec"), **parent))
    result, transport = scan_of(tmp_path, {"lib/client-1.0.jar": client}, known(client, "org.example:client", "1.0"))
    assert asked_for(transport) == [] and not any("acme" in url or "secret" in url for _, url, _ in transport.calls)
    assert result["summary"]["dependencies"]["parents_not_read"] == 1
    # It is known why, so nothing is said to have gone wrong.
    assert not any("parent POM" in warning for warning in result["warnings"])


def test_a_published_pom_that_has_the_parent_s_part_written_into_it_is_all_that_there_is(tmp_path):
    client = with_parent("client", child("client", version="${revision}"))
    table = {**known(client, "org.example:client", "1.0"), **known(CODEC, "org.example:codec", "1.0"),
             published("client"): pom("org.example", "client", ("org.example", "codec")).encode(),
             published("parent"): pom("org.example", "parent").encode()}
    result, _ = scan_of(tmp_path, {"lib/client-1.0.jar": client, "lib/codec-1.0.jar": CODEC}, table)
    assert depends_on(result)["org.example:client"] == ["org.example/codec@1.0"]
    assert result["summary"]["dependencies"]["parents_not_read"] == 0


def test_the_pom_of_a_library_that_only_its_parent_gives_another_group_is_not_used(tmp_path):
    other = child("client", ("org.example", "codec"), group="org.elsewhere")
    jar = make_zip(OWN_FILES | merged(("client", None), ("codec", [])) | {
        "META-INF/maven/org.example/client/pom.xml": other.replace("<project><groupId>org.example</groupId>", "<project>", 1)})
    result, _ = scan_of(tmp_path, {"shop-1.0.jar": jar}, {})
    assert depends_on(result)["org.example:client"] is None


def test_a_parent_that_could_not_be_read_is_said(tmp_path):
    client = with_parent("client", child("client", ("org.example", "codec")))
    files, table = {"lib/client-1.0.jar": client, "lib/codec-1.0.jar": CODEC}, {**known(client, "org.example:client", "1.0"), **known(CODEC, "org.example:codec", "1.0")}
    failing, _ = scan_of(tmp_path, files, {**table, published("parent"): (500, b"")})
    assert depends_on(failing)["org.example:client"] == ["org.example/codec@1.0"]
    assert failing["summary"]["dependencies"]["parents_not_read"] == failing["summary"]["incomplete"]["dependencies_not_read"] == 1
    (said,) = [w for w in failing["warnings"] if "parent" in w]
    assert said.startswith("the dependencies that only a parent POM declares are not known for 1 jar or merged library: a published POM could not be read "
                           "(org.example:client:1.0: ")
    # A scan that does not go online has all that there is to be had. It says what is missing, and is not incomplete for it.
    offline, _ = scan_of(tmp_path, files, table, offline=True)
    assert offline["summary"]["dependencies"]["parents_not_read"] == 1 and "dependencies_not_read" not in offline["summary"]["incomplete"]
    (said,) = [w for w in offline["warnings"] if "parent" in w]
    assert "for 1 jar or merged library: a published POM is not in the cache, and this scan does not go online" in said and "cache wanted" in said
    # One that nobody has is no failure, and nothing that another machine could look up.
    absent, _ = scan_of(tmp_path, files, table, cache="other")
    assert absent["summary"]["dependencies"]["parents_not_read"] == 1 and not any("parent" in w for w in absent["warnings"])


# --- CycloneDX ------------------------------------------------------------------------------------------------

def test_cyclonedx_lists_known_dependencies_and_what_each_input_holds(tmp_path):
    unknown = library("org.example", "unknown", "1.0", own_pom=False)
    app = make_zip({"WEB-INF/lib/core-1.0.jar": CORE, "WEB-INF/lib/codec-1.0.jar": CODEC,
                    "WEB-INF/lib/unknown-1.0.jar": unknown})
    table = {**known(CORE, "org.example:core", "1.0"), **known(CODEC, "org.example:codec", "1.0"),
             **known(unknown, "org.example:unknown", "1.0")}
    result, _ = scan_of(tmp_path, {"app.war": app}, table)
    bom = cyclonedx(result)
    ref = {c["name"]: c["bom-ref"] for c in bom["components"]}
    graph = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert graph[ref["core"]] == [ref["codec"]]
    assert graph[ref["codec"]] == []
    # Not listed means not known; an empty list would claim it depends on nothing.
    assert ref["unknown"] not in graph
    root = bom["metadata"]["component"]["bom-ref"]
    assert graph[root] == sorted([ref["core"], ref["unknown"]])
    assert set(graph) <= {c["bom-ref"] for c in bom["components"]} | {root}
    assert list(bom).index("dependencies") < list(bom).index("vulnerabilities")


# --- SPDX -----------------------------------------------------------------------------------------------------

def test_spdx_contains_follows_where_each_file_was_found_and_depends_on_the_graph(tmp_path):
    result, _ = graph_scan(tmp_path)
    document = spdx(result)
    paths = write_all(result, tmp_path / "out")
    assert tmp_path / "out" / "sbom.spdx.json" in paths
    assert document["spdxVersion"] == "SPDX-2.3" and document["dataLicense"] == "CC0-1.0"
    assert document["documentNamespace"].startswith("https://spdx.org/spdxdocs/binwitness-")
    ids = [p["SPDXID"] for p in document["packages"]]
    assert len(ids) == len(set(ids))
    name = {p["SPDXID"]: p.get("versionInfo") and f"{p['name']}@{p['versionInfo']}" or p["name"]
            for p in document["packages"]}
    relations = {(name.get(r["spdxElementId"], r["spdxElementId"]), r["relationshipType"],
                  name[r["relatedSpdxElement"]]) for r in document["relationships"]}
    assert ("SPDXRef-DOCUMENT", "DESCRIBES", "delivery.zip") in relations
    assert ("delivery.zip", "CONTAINS", "org.example:core@1.0") in relations
    assert ("org.example:core@1.0", "DEPENDS_ON", "org.example:codec@1.0") in relations
    assert ("service-1.0.jar", "DEPENDS_ON", "org.example:core@1.0") in relations
    assert ("org.example:core@1.0", "DEPENDS_ON", "org.example:codec@2.0") not in relations
    contained = {r["relatedSpdxElement"] for r in document["relationships"] if r["relationshipType"] in
                 ("CONTAINS", "DESCRIBES")}
    assert contained == set(ids)
    core = next(p for p in document["packages"] if p.get("versionInfo") == "1.0" and p["name"] == "org.example:core")
    assert core["checksums"][0] == {"algorithm": "SHA1", "checksumValue": sha1(CORE)}
    assert core["externalRefs"][0]["referenceLocator"] == "pkg:maven/org.example/core@1.0"
    assert core["licenseDeclared"] == "Apache-2.0"


def test_spdx_nests_a_jar_in_the_jar_that_carries_it(tmp_path):
    boot = make_zip({"META-INF/maven/com.acme/boot/pom.xml": pom("com.acme", "boot"),
                     "META-INF/maven/com.acme/boot/pom.properties": "groupId=com.acme\nartifactId=boot\nversion=1\n",
                     "BOOT-INF/lib/codec-1.0.jar": CODEC})
    result, _ = scan_of(tmp_path, {"boot.jar": boot}, known(CODEC, "org.example:codec", "1.0"))
    document = spdx(result)
    name = {p["SPDXID"]: p["name"] for p in document["packages"]}
    assert {(name[r["spdxElementId"]], name[r["relatedSpdxElement"]]) for r in document["relationships"]
            if r["relationshipType"] == "CONTAINS"} == {("delivery.zip", "boot.jar"), ("boot.jar", "org.example:codec")}


@pytest.mark.parametrize("licenses, declared_as, extracted", [
    (["Apache-2.0"], "Apache-2.0", []),
    (["MIT", "Apache-2.0"], "MIT OR Apache-2.0", []),
    (["GPL-2.0-with-classpath-exception"], "GPL-2.0 WITH Classpath-exception-2.0", []),
    (["MIT AND BSD-3-Clause", "Apache-2.0"], "(MIT AND BSD-3-Clause) OR Apache-2.0", []),
    # A reference SPDX tools would look for among the document's declarations.
    (["Apache-2.0 AND LicenseRef-vendor"], "LicenseRef-Apache-2.0-AND-LicenseRef-vendor",
     ["Apache-2.0 AND LicenseRef-vendor"]),
])
def test_spdx_license_declared_is_an_expression_spdx_tools_read(tmp_path, licenses, declared_as, extracted):
    result, _ = scan_of(tmp_path, {"lib/codec-1.0.jar": CODEC}, known(CODEC, "org.example:codec", "1.0", licenses))
    document = spdx(result)
    (package,) = [p for p in document["packages"] if p["name"] == "org.example:codec"]
    assert package["licenseDeclared"] == declared_as
    assert [e["extractedText"] for e in document.get("hasExtractedLicensingInfos", [])] == extracted


def test_a_license_name_without_an_spdx_id_is_carried_as_a_license_ref():
    from binwitness.output import _spdx_license
    extracted = {}
    assert _spdx_license({"names": ["Bouncy Castle"], "source": "jar: pom.xml"}, extracted) == \
        "LicenseRef-Bouncy-Castle"
    assert _spdx_license({"names": ["Bouncy Castle", "MIT"], "source": "Maven Central POM"},
                         extracted) == "LicenseRef-Bouncy-Castle OR MIT"
    assert list(extracted) == ["LicenseRef-Bouncy-Castle"]
    assert extracted["LicenseRef-Bouncy-Castle"]["extractedText"] == "Bouncy Castle"
    assert _spdx_license(None, extracted) == "NOASSERTION"


@pytest.mark.parametrize("expression, any_id, valid", [
    ("Apache-2.0", False, True),
    ("(MIT OR Apache-2.0) AND BSD-3-Clause", False, True),
    ("MIT or Apache-2.0", False, False),
    ("MIT OR", False, False),
    ("(MIT", False, False),
    ("Not-A-License", False, False),
    ("Not-A-License", True, True),
    ("GPL-2.0-only WITH Classpath-exception-2.0", False, True),
    ("GPL-2.0-only WITH Classpath-exception-2.0", True, True),
    ("LicenseRef-vendor", True, False),
])
def test_spdx_expressions_are_checked_before_they_are_passed_on(expression, any_id, valid):
    assert is_spdx_expression(expression, any_id=any_id) is valid
